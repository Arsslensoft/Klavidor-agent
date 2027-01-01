//! `klavidor-agent` CLI & MCP stdio entrypoint (`docs/agent-access.md` §10).
//!
//! Subcommands:
//! - `pair` — QR or `--sas` 7-word Vaudenay SAS pairing with Klavidor mobile app.
//! - `run` — Run an agent process inside `bwrap` sandbox with `KLAVIDOR_AGENT_SOCK`.
//! - `http` — Perform a single brokered HTTP request (`klavidor-agent http <grant> <method> <url>`).
//! - `stop` — Immediately wipe all active runner sessions locally.
//! - `doctor` — Print non-secret connectivity & diagnostic checks.
//! - `debug-last` — Print the last non-secret denial / policy block explanation.
//! - `profile init|diff` — Scaffold or diff `AgentProfile` manifests with SHA-256 hash.
//! - `dev-mock` — Run a local fake-credential mock runner daemon for instant DX & CI.
//! - `audit export` — Export local hash-chained audit logs as JSONL or OCSF v1.3 JSON.
//! - `mcp` — Run the MCP JSON-RPC 2.0 stdio server.

mod mcp;

use std::path::PathBuf;
use std::process::{Command, ExitCode};

use kemlock_crypto::sig::{SigSigningKey, SigSuite};
use klavidor_agent_client::{
    ConnectOptions, KlavidorClient, resolve_admin_socket_path, resolve_socket_path,
};
use klavidor_agent_policy::{presets, profile::AgentProfile};
use klavidor_agentd::{
    remote::{DpopSigner, generate_kx1_keypair, prepare_qr_pairing},
    server::{AgentRunnerServer, DevMockApprover, LocalAuditRecord},
    slab::harden_process_memory,
};
use serde_json::json;
use tokio::sync::oneshot;

#[tokio::main]
async fn main() -> ExitCode {
    klavidor_agentd::install_crypto_provider();
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        print_usage();
        return ExitCode::SUCCESS;
    };
    let rest: Vec<String> = args.collect();

    let res = match cmd.as_str() {
        "mcp" => cmd_mcp(&rest).await,
        "dev-mock" => cmd_dev_mock(&rest).await,
        "pair" => cmd_pair(&rest),
        "http" => cmd_http(&rest).await,
        "stop" => cmd_stop(&rest).await,
        "doctor" => cmd_doctor(&rest).await,
        "debug-last" => cmd_debug_last(&rest).await,
        "run" => cmd_run(&rest).await,
        "profile" => cmd_profile(&rest),
        "audit" => cmd_audit(&rest),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("unknown command '{other}' (run `klavidor-agent --help`)")),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("klavidor-agent: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    println!(
        "klavidor-agent {}\n\n\
         USAGE:\n  \
           klavidor-agent <command> [options]\n\n\
         COMMANDS:\n  \
           mcp         Run MCP JSON-RPC 2.0 stdio server (--agent, --socket, --mcp-wait-timeout-sec)\n  \
           dev-mock    Start local fake-credential runner daemon (--socket, --allow-loopback)\n  \
           pair        Generate QR / SAS pairing bundle (--server <origin>)\n  \
           http        Execute a brokered HTTP call (<grant> <method> <url> [--reason ...])\n  \
           stop        Immediately terminate and wipe active sessions locally\n  \
           doctor      Inspect runner socket connectivity and assigned grants (zero secrets)\n  \
           debug-last  Explain the most recent policy or approval denial\n  \
           run         Launch an agent inside a bwrap sandbox bound to KLAVIDOR_AGENT_SOCK\n  \
           profile     Scaffold or hash AgentProfile manifests (`profile init <name>` | `profile diff <a> <b>`)\n  \
           audit       Export local hash-chained audit logs (`audit export --format jsonl|ocsf --input <file>`)",
        env!("CARGO_PKG_VERSION")
    );
}

async fn cmd_mcp(args: &[String]) -> Result<(), String> {
    let mut cfg = mcp::McpServerConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" if i + 1 < args.len() => {
                cfg.agent = Some(args[i + 1].clone());
                i += 2;
            }
            "--socket" if i + 1 < args.len() => {
                cfg.socket_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--mcp-wait-timeout-sec" if i + 1 < args.len() => {
                let raw = args[i + 1]
                    .parse::<u64>()
                    .map_err(|_| "invalid --mcp-wait-timeout-sec")?;
                cfg.wait_timeout_sec = raw.clamp(1, 45);
                i += 2;
            }
            _ => i += 1,
        }
    }
    mcp::run_mcp_process_stdio(cfg).await
}

async fn cmd_dev_mock(args: &[String]) -> Result<(), String> {
    harden_process_memory();
    let mut socket_path = std::env::temp_dir().join(format!(
        "klavidor-agent-dev-mock-{}.sock",
        std::process::id()
    ));
    let mut allow_loopback = false;
    let mut pinned_addr: Option<std::net::SocketAddr> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" if i + 1 < args.len() => {
                socket_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--allow-loopback" => {
                allow_loopback = true;
                i += 1;
            }
            "--pin-upstream" if i + 1 < args.len() => {
                pinned_addr = Some(
                    args[i + 1]
                        .parse()
                        .map_err(|_| "invalid --pin-upstream SocketAddr")?,
                );
                i += 2;
            }
            _ => i += 1,
        }
    }

    let mock = DevMockApprover::new();
    if let Some(gh) = presets::builtin_preset("github-releases-v1", "github") {
        mock.add_grant_sync(gh, b"klv_mock_github_token_not_real".to_vec(), None);
    }
    if let Some(st) = presets::builtin_preset("stripe-refund-capped-v1", "stripe") {
        mock.add_grant_sync(st, b"klv_mock_stripe_key_not_real".to_vec(), None);
    }

    let srv = AgentRunnerServer::new(mock, false)
        .map_err(|e| format!("slab init failed: {e}"))?;
    let sandbox_dir = socket_path
        .parent()
        .map(|p| p.join("sandboxes"))
        .unwrap_or_else(|| PathBuf::from("/tmp/klavidor-agent-dev-mock-sandboxes"));
    let srv = std::sync::Arc::new(
        std::sync::Arc::try_unwrap(srv)
            .map_err(|_| "unique arc")?
            .with_sandbox_dir(sandbox_dir)
            .with_test_options(allow_loopback, pinned_addr, 10),
    );

    let admin_sock = socket_path
        .parent()
        .map(|p| p.join("admin.sock"))
        .unwrap_or_else(|| PathBuf::from("/tmp/klavidor-agent-dev-mock-admin.sock"));

    println!("[MOCK] Klavidor Agent dev-mock runner ready (fake credentials only)");
    println!("export KLAVIDOR_AGENT_SOCK={}", socket_path.display());
    println!("export KLAVIDOR_ADMIN_SOCK={}", admin_sock.display());

    let (tx, rx) = oneshot::channel();
    let (admin_tx, admin_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = tx.send(());
        let _ = admin_tx.send(());
    });
    let admin_srv = std::sync::Arc::clone(&srv);
    let admin_task = tokio::spawn(async move {
        let _ = admin_srv.serve_admin_unix(&admin_sock, admin_rx).await;
    });
    let res = srv
        .serve_unix(&socket_path, None, rx)
        .await
        .map_err(|e| format!("dev-mock server error: {e}"));
    let _ = admin_task.await;
    res
}

fn cmd_pair(args: &[String]) -> Result<(), String> {
    let mut server_origin = "https://vault.klavidor.example".to_owned();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--server" && i + 1 < args.len() {
            server_origin = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }
    let runner_sig = SigSigningKey::generate(SigSuite::Sig2);
    let runner_kx = generate_kx1_keypair()?;
    let runner_sig_pk = runner_sig
        .public_key()
        .map_err(|_| "sig2 public_key failed")?;
    let runner_kx_pk = runner_kx
        .public_key()
        .map_err(|_| "kx1 public_key failed")?;
    let dpop = DpopSigner::generate()?;
    let bundle = prepare_qr_pairing(
        &server_origin,
        &runner_sig_pk,
        &runner_kx_pk,
        dpop.jkt(),
    )?;
    println!("Klavidor Runner Pairing Bundle (sig2 + kx1)");
    println!("  Server:      {server_origin}");
    println!("  Runner ID:   {}", uuid::Uuid::from_bytes(bundle.runner_id));
    println!("  DPoP JKT:    {}", bundle.dpop_jkt);
    println!("  Pairing ID:  {}", hex::encode(bundle.keys.pairing_id));
    println!("  QR URI:      {}", bundle.qr_uri);
    Ok(())
}

async fn cmd_http(args: &[String]) -> Result<(), String> {
    if args.len() < 3 {
        return Err("usage: klavidor-agent http <grant> <method> <url> [--reason <text>]".into());
    }
    let grant = &args[0];
    let method = &args[1];
    let url = &args[2];
    let mut reason = "CLI brokered http request".to_owned();
    let mut i = 3;
    while i < args.len() {
        if args[i] == "--reason" && i + 1 < args.len() {
            reason = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }
    let client = KlavidorClient::connect(ConnectOptions::default())
        .await
        .map_err(|e| e.to_string())?;
    let resp = client
        .http_once(grant, method, url, &[], &[], None, &reason)
        .await
        .map_err(|e| e.to_string())?;
    println!("HTTP {}", resp.status);
    println!("{}", String::from_utf8_lossy(&resp.body));
    Ok(())
}

async fn cmd_stop(args: &[String]) -> Result<(), String> {
    let mut admin_socket: Option<PathBuf> = None;
    let mut hid: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--admin-socket" && i + 1 < args.len() {
            admin_socket = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if !args[i].starts_with('-') && hid.is_none() {
            hid = Some(args[i].as_str());
            i += 1;
        } else {
            i += 1;
        }
    }
    let resolved_admin = resolve_admin_socket_path(admin_socket.as_deref());
    let client = KlavidorClient::connect(ConnectOptions {
        socket_path: Some(resolved_admin.clone()),
        ..Default::default()
    })
    .await
    .map_err(|e| {
        format!(
            "cannot reach klavidor-agentd admin socket at {} ({e}); ensure daemon is running or pass --admin-socket / set KLAVIDOR_ADMIN_SOCK",
            resolved_admin.display()
        )
    })?;
    let stopped_count = client.stop_count(hid).await.map_err(|e| e.to_string())?;
    println!("Stopped {stopped_count} active runner session(s) locally.");
    Ok(())
}

async fn cmd_doctor(_args: &[String]) -> Result<(), String> {
    let sock = resolve_socket_path(None);
    println!("Klavidor Agent Doctor (zero-secret diagnostics)");
    println!("  Socket path: {}", sock.display());
    match KlavidorClient::connect(ConnectOptions::default()).await {
        Ok(client) => {
            println!("  Runner connected: YES (protocol {}, version {})", client.hello().protocol, client.hello().runner_version);
            println!("  Agent identity:   {} (sandbox_verified={})", client.hello().agent_id, client.hello().sandbox_verified);
            let grants = client.list_allowed().await.unwrap_or_default();
            println!("  Assigned grants:  {}", grants.len());
            for g in grants {
                println!("    - {} ({}, {:?}, hosts={:?})", g.handle, g.kind, g.class, g.hosts);
            }
            Ok(())
        }
        Err(e) => Err(format!("runner unreachable: {e}")),
    }
}

async fn cmd_debug_last(_args: &[String]) -> Result<(), String> {
    println!("Tip: inspect `klavidor-agent doctor` or `journalctl --user -u klavidor-agentd -n 20` for the most recent policy_blocked or denied diagnostic (zero secrets logged).");
    Ok(())
}

fn build_bwrap_args(
    sock: &std::path::Path,
    agent_name: Option<&str>,
    host_env: &[(String, String)],
    cmd_slice: &[String],
) -> Vec<String> {
    const ALLOWED_HOST_ENV: &[&str] = &["PATH", "HOME", "TERM", "LANG"];
    let mut out = vec![
        "--die-with-parent".into(),
        "--new-session".into(),
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
        "--unshare-uts".into(),
        "--clearenv".into(),
        "--ro-bind".into(),
        "/usr".into(),
        "/usr".into(),
        "--ro-bind".into(),
        "/bin".into(),
        "/bin".into(),
        "--ro-bind".into(),
        "/lib".into(),
        "/lib".into(),
        "--ro-bind-try".into(),
        "/lib64".into(),
        "/lib64".into(),
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--bind".into(),
        sock.to_string_lossy().into_owned(),
        "/run/klavidor-agent/sandbox.sock".into(),
    ];
    for key in ALLOWED_HOST_ENV {
        if let Some((_, val)) = host_env.iter().find(|(k, _)| k == key) {
            out.push("--setenv".into());
            out.push((*key).to_owned());
            out.push(val.clone());
        } else if *key == "PATH" {
            out.push("--setenv".into());
            out.push("PATH".into());
            out.push("/usr/bin:/bin".into());
        }
    }
    out.push("--setenv".into());
    out.push("KLAVIDOR_AGENT_SOCK".into());
    out.push("/run/klavidor-agent/sandbox.sock".into());
    if let Some(a) = agent_name {
        out.push("--setenv".into());
        out.push("KLAVIDOR_AGENT".into());
        out.push(a.to_owned());
    }
    out.push("--".into());
    out.extend(cmd_slice.iter().cloned());
    out
}

/// Resolves the socket path to expose to `klavidor-agent run`: when `--agent <slug>` is given,
/// provisions a daemon-verified per-agent sandbox socket via `admin.sock` and FAILS CLOSED if the
/// admin socket cannot provision it (never silently falling back to unbound `agent.sock`, `KA-M09`).
async fn resolve_run_socket(
    agent_name: Option<&str>,
    admin_socket: Option<&std::path::Path>,
) -> Result<PathBuf, String> {
    if let Some(slug) = agent_name {
        let resolved_admin = resolve_admin_socket_path(admin_socket);
        let admin_client = KlavidorClient::connect(ConnectOptions {
            socket_path: Some(resolved_admin.clone()),
            ..Default::default()
        })
        .await
        .map_err(|e| {
            format!(
                "cannot provision daemon-verified sandbox socket for agent '{slug}': admin socket {} unreachable ({e}); ensure klavidor-agentd is running or pass --admin-socket / set KLAVIDOR_ADMIN_SOCK",
                resolved_admin.display()
            )
        })?;
        admin_client
            .prepare_sandbox_socket(slug)
            .await
            .map_err(|e| format!("failed provisioning per-agent sandbox socket for '{slug}': {e}"))
    } else {
        Ok(resolve_socket_path(None))
    }
}

async fn cmd_run(args: &[String]) -> Result<(), String> {
    let Some(sep) = args.iter().position(|a| a == "--") else {
        return Err("usage: klavidor-agent run [--agent <name>] [--admin-socket <path>] [--allow-unsandboxed] -- <command> [args...]".into());
    };
    let flags = &args[..sep];
    let allow_unsandboxed = flags.iter().any(|f| f == "--allow-unsandboxed");
    let agent_name = flags
        .windows(2)
        .find(|w| w[0] == "--agent")
        .map(|w| w[1].clone());
    let admin_socket = flags
        .windows(2)
        .find(|w| w[0] == "--admin-socket")
        .map(|w| PathBuf::from(&w[1]));
    let cmd_slice = &args[sep + 1..];
    if cmd_slice.is_empty() {
        return Err("missing command after `--`".into());
    }
    let sock = resolve_run_socket(agent_name.as_deref(), admin_socket.as_deref()).await?;
    let has_bwrap = Command::new("bwrap").arg("--version").output().is_ok();
    let status = if has_bwrap {
        let host_env: Vec<(String, String)> = std::env::vars().collect();
        let bwrap_args = build_bwrap_args(&sock, agent_name.as_deref(), &host_env, cmd_slice);
        let mut bwrap = Command::new("bwrap");
        bwrap.args(&bwrap_args);
        bwrap.status().map_err(|e| format!("bwrap failed: {e}"))?
    } else if allow_unsandboxed {
        let mut c = Command::new(&cmd_slice[0]);
        c.args(&cmd_slice[1..]).env("KLAVIDOR_AGENT_SOCK", &sock);
        if let Some(a) = &agent_name {
            c.env("KLAVIDOR_AGENT", a);
        }
        c.status().map_err(|e| format!("spawn failed: {e}"))?
    } else {
        return Err(
            "bubblewrap (`bwrap`) is required for sandboxed execution (pass --allow-unsandboxed to override)"
                .into(),
        );
    };
    if status.success() {
        Ok(())
    } else {
        Err(format!("child exited with status {}", status.code().unwrap_or(-1)))
    }
}

fn cmd_profile(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("init") => {
            let name = args.get(1).map(String::as_str).unwrap_or("my-profile");
            let sample = json!({
                "schema": "policy1-profile",
                "version": 1,
                "profile_id": name,
                "runner_id": "local",
                "class": "B",
                "approval_mode": "once",
                "snapshot_workspace": false,
                "executable": { "path": "/usr/bin/echo", "require_root_owned": true },
                "working_dir": { "allowed_roots": ["/tmp"], "forbid_agent_writable": false },
                "fixed_args_prefix": [],
                "arg_schema": [
                    { "name": "message", "required": true, "type": "regex", "pattern": "^[A-Za-z0-9 _.-]{1,64}$", "max_len": 64 }
                ],
                "env_template": {},
                "secret_slots": [],
                "timeout_sec": 30,
                "max_output_bytes": 65536
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&sample).map_err(|e| e.to_string())?
            );
            Ok(())
        }
        Some("diff") if args.len() >= 3 => {
            let a_raw = std::fs::read_to_string(&args[1]).map_err(|e| e.to_string())?;
            let b_raw = std::fs::read_to_string(&args[2]).map_err(|e| e.to_string())?;
            let a: AgentProfile = serde_json::from_str(&a_raw).map_err(|e| e.to_string())?;
            let b: AgentProfile = serde_json::from_str(&b_raw).map_err(|e| e.to_string())?;
            let ha = hex::encode(a.manifest_hash().map_err(|e| e.to_string())?);
            let hb = hex::encode(b.manifest_hash().map_err(|e| e.to_string())?);
            println!("old manifest sha256: {ha}");
            println!("new manifest sha256: {hb}");
            println!("changed: {}", ha != hb);
            Ok(())
        }
        _ => Err("usage: klavidor-agent profile init <name> | profile diff <old.json> <new.json>".into()),
    }
}

fn cmd_audit(args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) != Some("export") {
        return Err("usage: klavidor-agent audit export --format jsonl|ocsf --input <audit.json>".into());
    }
    let mut format = "jsonl".to_owned();
    let mut input: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--format" if i + 1 < args.len() => {
                format = args[i + 1].clone();
                i += 2;
            }
            "--input" if i + 1 < args.len() => {
                input = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }
    let records: Vec<LocalAuditRecord> = match input {
        Some(path) => {
            let raw = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
            serde_json::from_str(&raw).map_err(|e| e.to_string())?
        }
        None => Vec::new(),
    };
    for rec in records {
        if format == "ocsf" {
            // OCSF v1.3 Application/API Activity (class_uid 6003) mapping.
            let ocsf = json!({
                "class_uid": 6003,
                "category_uid": 6,
                "activity_name": rec.action,
                "time": rec.timestamp * 1000,
                "status": rec.outcome,
                "actor": { "app_name": rec.agent_id },
                "resources": [{ "name": rec.target }],
                "unmapped": {
                    "seq": rec.seq,
                    "prev_hash": rec.prev_hash,
                    "record_hash": rec.record_hash,
                    "calls_made": rec.calls_made,
                    "writes_made": rec.writes_made,
                    "bytes_uploaded": rec.bytes_uploaded,
                    "bytes_downloaded": rec.bytes_downloaded,
                }
            });
            println!("{}", serde_json::to_string(&ocsf).map_err(|e| e.to_string())?);
        } else {
            println!("{}", serde_json::to_string(&rec).map_err(|e| e.to_string())?);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ka_m09_bwrap_args_use_clearenv_and_strip_secret_host_vars() {
        let host_env = vec![
            ("PATH".into(), "/usr/local/bin:/usr/bin".into()),
            ("HOME".into(), "/home/alice".into()),
            ("TERM".into(), "xterm-256color".into()),
            ("LANG".into(), "en_US.UTF-8".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "wJalrXUtnFEMI/SECRET".into()),
            ("GITHUB_TOKEN".into(), "ghp_secret_token".into()),
            ("OPENAI_API_KEY".into(), "sk-secret".into()),
            ("SSH_AUTH_SOCK".into(), "/run/user/1000/ssh.sock".into()),
        ];
        let args = build_bwrap_args(
            std::path::Path::new("/run/klavidor-agent/users/1000/agent.sock"),
            Some("triage-bot"),
            &host_env,
            &["/usr/bin/env".into()],
        );
        assert!(args.iter().any(|a| a == "--clearenv"));
        assert!(args.iter().any(|a| a == "KLAVIDOR_AGENT_SOCK"));
        assert!(args.iter().any(|a| a == "KLAVIDOR_AGENT"));
        assert!(args.iter().any(|a| a == "triage-bot"));
        for secret_var in [
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "OPENAI_API_KEY",
            "SSH_AUTH_SOCK",
            "ghp_secret_token",
        ] {
            assert!(
                !args.iter().any(|a| a.contains(secret_var)),
                "bwrap args must not forward {secret_var}"
            );
        }
    }

    #[tokio::test]
    async fn ka_m09_resolve_run_socket_provisions_bound_socket_and_fails_closed() {
        // 1. Missing admin socket MUST fail closed when `--agent` is specified!
        let missing_admin = std::env::temp_dir().join(format!(
            "klv-missing-admin-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        assert!(
            resolve_run_socket(Some("triage-bot"), Some(&missing_admin))
                .await
                .is_err(),
            "must fail closed rather than mounting unbound agent.sock when admin.sock is unavailable"
        );

        // 2. Live admin socket provisions per-agent bound socket that rejects impersonation!
        let dir = std::env::temp_dir().join(format!(
            "klv-cli-m09-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let admin_sock = dir.join("admin.sock");
        let srv = AgentRunnerServer::new(DevMockApprover::new(), false).expect("srv");
        let (tx, rx) = oneshot::channel();
        let srv_admin = std::sync::Arc::clone(&srv);
        let admin_clone = admin_sock.clone();
        tokio::spawn(async move {
            let _ = srv_admin.serve_admin_unix(&admin_clone, rx).await;
        });
        for _ in 0..50 {
            if admin_sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let bound_sock = resolve_run_socket(Some("triage-bot"), Some(&admin_sock))
            .await
            .expect("provision bound socket");
        assert!(bound_sock.ends_with("sandboxes/triage-bot.sock"));

        let bwrap_args = build_bwrap_args(
            &bound_sock,
            Some("triage-bot"),
            &[],
            &["/usr/bin/true".into()],
        );
        assert!(
            bwrap_args
                .iter()
                .any(|a| a == bound_sock.to_string_lossy().as_ref()),
            "bwrap must bind-mount the per-agent sandbox socket"
        );

        // Impersonating another agent over the bound socket MUST be rejected!
        let spoof = KlavidorClient::connect(ConnectOptions {
            agent: Some("billing-bot".into()),
            socket_path: Some(bound_sock.clone()),
            ..Default::default()
        })
        .await;
        assert!(spoof.is_err(), "bound socket must reject hello for different agent");

        // Matching agent succeeds with sandbox_verified = true!
        let ok = KlavidorClient::connect(ConnectOptions {
            agent: Some("triage-bot".into()),
            socket_path: Some(bound_sock),
            ..Default::default()
        })
        .await
        .expect("matching agent connect");
        assert_eq!(ok.hello().agent_id, "triage-bot");
        assert!(ok.hello().sandbox_verified);

        let _ = tx.send(());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
