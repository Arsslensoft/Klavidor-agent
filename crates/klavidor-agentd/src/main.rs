//! `klavidor-agentd` binary entrypoint (`docs/agent-access.md` §9).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use klavidor_agent_policy::presets;
use klavidor_agentd::{
    remote::RemoteKlavidorApprover,
    server::{AgentRunnerServer, ApprovalBackend, DevMockApprover},
    slab::harden_process_memory,
};
use tokio::sync::oneshot;

#[tokio::main]
async fn main() -> ExitCode {
    klavidor_agentd::install_crypto_provider();
    harden_process_memory();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .json()
        .init();

    let mut socket_path = PathBuf::from("/run/klavidor-agent/agent.sock");
    let mut admin_socket_path: Option<PathBuf> = None;
    let mut state_path: Option<PathBuf> = None;
    let mut pill_path: Option<PathBuf> = None;
    let mut mock_mode = false;
    let mut strict_mlock: Option<bool> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => match args.next() {
                Some(p) => socket_path = PathBuf::from(p),
                None => {
                    eprintln!("klavidor-agentd: --socket requires a path");
                    return ExitCode::FAILURE;
                }
            },
            "--admin-socket" => match args.next() {
                Some(p) => admin_socket_path = Some(PathBuf::from(p)),
                None => {
                    eprintln!("klavidor-agentd: --admin-socket requires a path");
                    return ExitCode::FAILURE;
                }
            },
            "--state" => match args.next() {
                Some(p) => state_path = Some(PathBuf::from(p)),
                None => {
                    eprintln!("klavidor-agentd: --state requires a path");
                    return ExitCode::FAILURE;
                }
            },
            "--pill-path" => match args.next() {
                Some(p) => pill_path = Some(PathBuf::from(p)),
                None => {
                    eprintln!("klavidor-agentd: --pill-path requires a path");
                    return ExitCode::FAILURE;
                }
            },
            "--dev-mock" => mock_mode = true,
            "--strict-mlock" => strict_mlock = Some(true),
            "--no-strict-mlock" => strict_mlock = Some(false),
            "-h" | "--help" => {
                println!(
                    "klavidor-agentd {}\n\
                     USAGE:\n  \
                       klavidor-agentd --state <runner-state.json> [--socket <path>] [--admin-socket <path>] [--pill-path <path>] [--strict-mlock]\n  \
                       klavidor-agentd --dev-mock [--socket <path>] [--admin-socket <path>]",
                    env!("CARGO_PKG_VERSION")
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("klavidor-agentd: unrecognized flag '{other}'");
                return ExitCode::FAILURE;
            }
        }
    }

    // Default `strict_mlock = true` in production remote mode, `false` in local `--dev-mock`.
    let effective_strict_mlock = strict_mlock.unwrap_or(!mock_mode);

    let approver: Arc<dyn ApprovalBackend> = if mock_mode {
        tracing::warn!(
            socket = %socket_path.display(),
            "[MOCK] starting klavidor-agentd in local dev-mock mode (fake credentials only)"
        );
        let mock = DevMockApprover::new();
        if let Some(gh) = presets::builtin_preset("github-releases-v1", "github") {
            mock.add_grant_sync(gh, b"klv_mock_github_token_not_real".to_vec(), None);
        }
        if let Some(st) = presets::builtin_preset("stripe-refund-capped-v1", "stripe") {
            mock.add_grant_sync(st, b"klv_mock_stripe_key_not_real".to_vec(), None);
        }
        mock
    } else if let Some(path) = state_path {
        match RemoteKlavidorApprover::load(&path) {
            Ok(remote) => {
                tracing::info!(
                    socket = %socket_path.display(),
                    state = %path.display(),
                    "starting klavidor-agentd in remote Klavidor Server mode"
                );
                let claimed = Arc::clone(&remote);
                tokio::spawn(async move { claimed.enroll_second_key().await });
                remote
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to load paired runner state");
                return ExitCode::FAILURE;
            }
        }
    } else {
        eprintln!("klavidor-agentd: specify either --state <runner-state.json> or --dev-mock");
        return ExitCode::FAILURE;
    };

    let server = match AgentRunnerServer::new(approver, effective_strict_mlock) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "failed to initialize runner secret slab");
            return ExitCode::FAILURE;
        }
    };
    let sandbox_dir = socket_path
        .parent()
        .map(|p| p.join("sandboxes"))
        .unwrap_or_else(|| PathBuf::from("/run/klavidor-agent/sandboxes"));
    let server = match Arc::try_unwrap(server) {
        Ok(inner) => {
            let inner = inner.with_sandbox_dir(sandbox_dir);
            let inner = if let Some(p) = pill_path {
                inner.with_pill_path(p)
            } else {
                inner
            };
            Arc::new(inner)
        }
        Err(arc) => arc,
    };

    let admin_sock = admin_socket_path.unwrap_or_else(|| {
        socket_path
            .parent()
            .map(|p| p.join("admin.sock"))
            .unwrap_or_else(|| PathBuf::from("/run/klavidor-agent/admin.sock"))
    });

    let (tx, rx) = oneshot::channel();
    let (admin_tx, admin_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(());
        let _ = admin_tx.send(());
    });

    let admin_srv = Arc::clone(&server);
    let admin_handle = tokio::spawn(async move {
        if let Err(e) = admin_srv.serve_admin_unix(&admin_sock, admin_rx).await {
            tracing::error!(error = %e, "klavidor-agentd admin socket exited with error");
        }
    });

    let res = match server.serve_unix(&socket_path, None, rx).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "klavidor-agentd exited with error");
            ExitCode::FAILURE
        }
    };
    let _ = admin_handle.await;
    res
}
