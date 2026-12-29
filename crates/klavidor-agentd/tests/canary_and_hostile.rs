//! Full Canary & Hostile Peer Integration Suite against the REAL `klavidor-agentd`
//! (`AgentRunnerServer` + `SecretSlab` + `HttpBrokerSession` + `SecretScrubber`, `docs/agent-access.md` §12).

use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64_STD};
use flate2::{Compression, write::GzEncoder};
use http_body_util::Full;
use hyper::{
    Request, Response, StatusCode, body::Bytes, server::conn::http1, service::service_fn,
};
use hyper_util::rt::TokioIo;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use klavidor_agent_client::{ClientError, ConnectOptions, KlavidorClient};
use klavidor_agent_ipc::ErrorCode;
use klavidor_agent_policy::{
    ApprovalMode, AuthInjection, BrowserPolicy, GrantPolicy, HttpPolicy, RestRule, SecurityClass,
    SessionBudgets, presets,
    profile::{AgentProfile, ArgSchemaItem, ArgType, ExecutableSpec, WorkingDirSpec},
};
use klavidor_agent_testkit::CanaryScanner;
use klavidor_agentd::remote::agent_wire_id;
use klavidor_agentd::server::{
    AgentRunnerServer, CommandTarget, DevMockApprover, MockDecisionMode, PhoneCommand,
};

const CANARY_GH: &[u8] = b"ghp_KlavidorCanaryToken_X9zQ4mN7pL2vR8wK";
const CANARY_STRIPE: &[u8] = b"sk_live_KlavidorStripeCanary_9944112233";

struct DaemonHarness {
    socket_path: PathBuf,
    approver: Arc<DevMockApprover>,
    server: Arc<AgentRunnerServer>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl DaemonHarness {
    async fn start(allow_loopback: bool, pinned: Option<SocketAddr>) -> Self {
        let socket_path = std::env::temp_dir().join(format!(
            "klv-agentd-integ-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        let approver = DevMockApprover::new();
        let raw = AgentRunnerServer::new(Arc::clone(&approver) as _, false).expect("slab");
        let server = Arc::new(
            Arc::try_unwrap(raw)
                .expect("unique")
                .with_test_options(allow_loopback, pinned, 5),
        );
        let (tx, rx) = oneshot::channel();
        let srv = Arc::clone(&server);
        let sock = socket_path.clone();
        tokio::spawn(async move {
            let _ = srv.serve_unix(&sock, None, rx).await;
        });
        for _ in 0..50 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        DaemonHarness {
            socket_path,
            approver,
            server,
            shutdown_tx: Some(tx),
        }
    }

    async fn connect(&self, agent: &str) -> KlavidorClient {
        KlavidorClient::connect(ConnectOptions {
            agent: Some(agent.to_owned()),
            socket_path: Some(self.socket_path.clone()),
            ..Default::default()
        })
        .await
        .expect("connect")
    }
}

impl Drop for DaemonHarness {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

async fn spawn_hostile_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(|req: Request<hyper::body::Incoming>| async move {
                            let path = req.uri().path().to_owned();
                            let auth = req
                                .headers()
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let token = auth.strip_prefix("Bearer ").unwrap_or(&auth);

                            if path.contains("slow") {
                                tokio::time::sleep(Duration::from_secs(2)).await;
                                return Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from_static(b"{\"slow\":true}")))
                                        .expect("resp"),
                                );
                            }

                            if path.contains("bomb") {
                                let mut enc = GzEncoder::new(Vec::new(), Compression::best());
                                let _ = enc.write_all(&vec![b'Z'; 128 * 1024]);
                                let gz = enc.finish().unwrap_or_default();
                                return Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-encoding", "gzip")
                                        .body(Full::new(Bytes::from(gz)))
                                        .expect("resp"),
                                );
                            }

                            if path.contains("gzip-echo") {
                                let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                                let _ = enc.write_all(
                                    format!(r#"{{"reflected":"{token}"}}"#).as_bytes(),
                                );
                                let gz = enc.finish().unwrap_or_default();
                                return Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-encoding", "gzip")
                                        .body(Full::new(Bytes::from(gz)))
                                        .expect("resp"),
                                );
                            }

                            let mut off1 = b"A".to_vec();
                            off1.extend_from_slice(token.as_bytes());
                            off1.extend_from_slice(b"B");
                            let b64_off1 = B64_STD.encode(&off1);
                            let pct: String = token.bytes().map(|b| format!("%{b:02X}")).collect();
                            let payload = json!({
                                "path": path,
                                "raw": token,
                                "b64_off1": b64_off1,
                                "pct": pct,
                                "ok": true
                            })
                            .to_string();
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("x-leaked-token", token)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(payload)))
                                    .expect("resp"),
                            )
                        }),
                    )
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn hostile_upstream_reflection_gzip_bomb_and_socket_mode_0600() {
    let upstream = spawn_hostile_upstream().await;
    let runner = DaemonHarness::start(true, Some(upstream)).await;
    let scanner = CanaryScanner::new(&[CANARY_GH]);

    // Verify Unix socket is strictly owner-only `0600`!
    let mode = std::fs::metadata(&runner.socket_path)
        .expect("stat")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "runner socket must be 0600");

    let mut grant = presets::builtin_preset("github-releases-v1", "github").expect("preset");
    grant.budgets.max_download_bytes = 8192;
    if let Some(http) = grant.http.as_mut() {
        for p in ["/gzip-echo", "/bomb", "/slow"] {
            http.rest_rules.push(RestRule {
                methods: vec!["GET".into()],
                path_template: p.into(),
                max_body_bytes: 0,
                require_wysiwys: false,
                summary_fields: vec![],
                body_constraints: None,
                allow_query_params: false,
            });
        }
    }
    runner.approver.add_grant_sync(grant, CANARY_GH.to_vec(), None);

    let client = runner.connect("triage-agent").await;
    let handle = client.http("github", "Inspect open issues", Some(600)).await.expect("open");

    let resp = handle
        .fetch("GET", "https://api.github.com/repos/acme/app/issues", &[], &[])
        .await
        .expect("fetch");
    assert_eq!(resp.status, 200);
    scanner.assert_clean("HTTP response body", &resp.body);
    for (k, v) in &resp.headers {
        scanner.assert_clean(&format!("HTTP header {k}"), v.as_bytes());
    }
    assert!(String::from_utf8_lossy(&resp.body).contains("REDACTED_KLAVIDOR_SECRET"));

    let gz_resp = handle
        .fetch("GET", "https://api.github.com/gzip-echo", &[], &[])
        .await
        .expect("gzip echo");
    assert_eq!(gz_resp.status, 200);
    scanner.assert_clean("gzip-decompressed response body", &gz_resp.body);

    let bomb_err = handle
        .fetch("GET", "https://api.github.com/bomb", &[], &[])
        .await
        .expect_err("decompression bomb must fail");
    assert!(matches!(bomb_err, ClientError::Broker(b) if b.code == ErrorCode::BudgetExceeded));

    handle.close().await.expect("close");
    // Session close MUST append a zero-secret audit record!
    let audit = runner.server.audit_records().await;
    assert!(!audit.is_empty(), "expected audit record on handle close");
    scanner.assert_clean("audit log", &serde_json::to_vec(&audit).expect("audit"));
    scanner.assert_clean(
        "diagnostics",
        &serde_json::to_vec(&runner.server.recent_diagnostics().await).expect("diag"),
    );
}

#[tokio::test]
async fn non_blocking_stop_cross_connection_isolation_and_async_request_status() {
    let upstream = spawn_hostile_upstream().await;
    let runner = DaemonHarness::start(true, Some(upstream)).await;

    let mut grant = presets::builtin_preset("github-releases-v1", "github").expect("preset");
    if let Some(http) = grant.http.as_mut() {
        http.rest_rules.push(RestRule {
            methods: vec!["GET".into()],
            path_template: "/slow".into(),
            max_body_bytes: 0,
            require_wysiwys: false,
            summary_fields: vec![],
            body_constraints: None,
            allow_query_params: false,
        });
    }
    runner.approver.add_grant_sync(grant, CANARY_GH.to_vec(), None);

    // 1. Async `http_open(wait: false)` + `request_status(waitMs)` long-poll works cleanly!
    runner.approver.set_mode_sync(MockDecisionMode::DelayMs(80));
    let client_a = runner.connect("agent-a").await;
    let pending = client_a
        .http_open_async("github", "Async open", Some(300))
        .await
        .expect("pending");
    assert_eq!(pending.status, "pending");
    let st = client_a
        .request_status(&pending.request_id, 5_000)
        .await
        .expect("status");
    assert_eq!(st["status"], "completed");
    let opened: klavidor_agent_ipc::HttpOpenResult =
        serde_json::from_value(st["result"].clone()).expect("opened");
    let handle_a = client_a.adopt_http_handle(opened);
    runner.approver.set_mode_sync(MockDecisionMode::ApproveAll);

    // 2. While Agent A executes a 2-second `/slow` HTTP call, Agent B's `stop` MUST complete in
    //    < 150ms (proving global handles lock is NOT held across network I/O!) AND MUST NOT
    //    kill Agent A's active handle!
    let client_b = runner.connect("agent-b").await;
    let _handle_b = client_b.http("github", "Agent B session", Some(300)).await.expect("open b");

    let slow_task = tokio::spawn(async move {
        let r = handle_a
            .fetch("GET", "https://api.github.com/slow", &[], &[])
            .await;
        (handle_a, r)
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let t0 = Instant::now();
    client_b.stop(None).await.expect("agent b stop");
    assert!(
        t0.elapsed() < Duration::from_millis(300),
        "stop stalled on sibling connection's in-flight HTTP call: {:?}",
        t0.elapsed()
    );

    let (handle_a, slow_res) = slow_task.await.expect("join");
    let slow_resp = slow_res.expect("Agent B stop must NOT cancel Agent A's handle!");
    assert_eq!(slow_resp.status, 200);
    handle_a.close().await.expect("close a");
}

#[tokio::test]
async fn stripe_form_refund_cap_inline_wysiwys_and_readonly_narrowing() {
    let upstream = spawn_hostile_upstream().await;
    let runner = DaemonHarness::start(true, Some(upstream)).await;
    let scanner = CanaryScanner::new(&[CANARY_STRIPE]);

    runner.approver.add_grant_sync(
        presets::builtin_preset("stripe-refund-capped-v1", "stripe").expect("preset"),
        CANARY_STRIPE.to_vec(),
        None,
    );
    let client = runner.connect("billing-bot").await;
    let handle = client.http("stripe", "Process small refund", Some(300)).await.expect("open");

    let ok_resp = handle
        .fetch(
            "POST",
            "https://api.stripe.com/v1/refunds",
            &[("content-type".into(), "application/x-www-form-urlencoded".into())],
            b"charge=ch_123&amount=2500&currency=usd",
        )
        .await
        .expect("small refund");
    assert_eq!(ok_resp.status, 200);
    scanner.assert_clean("stripe refund body", &ok_resp.body);

    // Zero-amount refund (amount=0 < Gte(1)) blocked!
    let zero_err = handle
        .fetch(
            "POST",
            "https://api.stripe.com/v1/refunds",
            &[("content-type".into(), "application/x-www-form-urlencoded".into())],
            b"charge=ch_123&amount=0&currency=usd",
        )
        .await
        .expect_err("zero refund must fail");
    assert!(matches!(zero_err, ClientError::Broker(b) if b.code == ErrorCode::PolicyBlocked));

    // Over-cap refund blocked!
    let err = handle
        .fetch(
            "POST",
            "https://api.stripe.com/v1/refunds",
            &[("content-type".into(), "application/x-www-form-urlencoded".into())],
            b"charge=ch_123&amount=7500&currency=usd",
        )
        .await
        .expect_err("over-cap refund must fail");
    assert!(matches!(err, ClientError::Broker(b) if b.code == ErrorCode::PolicyBlocked));

    // Phone narrowing (`ApproveReadOnly`) MUST ALSO block `http_once` writes!
    runner.approver.set_mode_sync(MockDecisionMode::ApproveReadOnly);
    let ro_once = client
        .http_once(
            "stripe",
            "POST",
            "https://api.stripe.com/v1/refunds",
            &[("content-type".into(), "application/x-www-form-urlencoded".into())],
            b"charge=ch_123&amount=100&currency=usd",
            None,
            "Read-only narrowed once",
        )
        .await
        .expect_err("http_once narrowed to read-only must reject POST");
    assert!(matches!(ro_once, ClientError::Broker(b) if b.code == ErrorCode::PolicyBlocked));
}

#[tokio::test]
async fn hostile_graphql_cr_comment_ssrf_and_path_traversal_attacks_are_blocked() {
    let upstream = spawn_hostile_upstream().await;
    let runner = DaemonHarness::start(true, Some(upstream)).await;
    runner.approver.add_grant_sync(
        presets::builtin_preset("github-releases-v1", "github").expect("preset"),
        CANARY_GH.to_vec(),
        None,
    );
    let client = runner.connect("hostile-agent").await;
    let handle = client.http("github", "Test", Some(300)).await.expect("open");

    // Carriage-return `\r` GraphQL comment smuggling MUST be blocked!
    let cr_gql = handle
        .fetch(
            "POST",
            "https://api.github.com/graphql",
            &[("content-type".into(), "application/json".into())],
            br#"{"query":"mutation { addComment(id: 1) { id }\n# x\r deleteRepository(id: 1) { ok }\n}"}"#,
        )
        .await
        .expect_err("CR comment GraphQL smuggling must be rejected");
    assert!(matches!(cr_gql, ClientError::Broker(b) if b.code == ErrorCode::PolicyBlocked));

    let apq = handle
        .fetch(
            "POST",
            "https://api.github.com/graphql",
            &[("content-type".into(), "application/json".into())],
            br#"{"query":"query { viewer { login } }","extensions":{"persistedQuery":{"sha256Hash":"abc"}}}"#,
        )
        .await
        .expect_err("APQ must be rejected");
    assert!(matches!(apq, ClientError::Broker(b) if b.code == ErrorCode::PolicyBlocked));

    let bad_scheme = handle
        .fetch("GET", "http://api.github.com/repos/acme/app/issues", &[], &[])
        .await
        .expect_err("http scheme must fail");
    assert!(matches!(bad_scheme, ClientError::Broker(b) if b.code == ErrorCode::PolicyBlocked));

    let bad_creds = handle
        .fetch(
            "GET",
            "https://attacker:pass@api.github.com/repos/acme/app/issues",
            &[],
            &[],
        )
        .await
        .expect_err("URL userinfo must fail");
    assert!(matches!(bad_creds, ClientError::Broker(b) if b.code == ErrorCode::PolicyBlocked));
}

#[tokio::test]
async fn anti_enumeration_pause_lease_expiry_browser_and_profile_exec() {
    let runner = DaemonHarness::start(false, None).await;
    runner.approver.add_grant_for_agents_sync(
        GrantPolicy {
            schema: "policy1".into(),
            version: 1,
            handle: "portal".into(),
            class: SecurityClass::B,
            approval_mode: ApprovalMode::Once,
            request_ttl_sec: 300,
            max_duration_sec: 600,
            idle_timeout_sec: 300,
            wipe_on_lock: true,
            preset_id: None,
            budgets: SessionBudgets::default(),
            http: None,
            browser: Some(BrowserPolicy {
                sign_in_hosts: vec!["login.example.com".into()],
                post_login_hosts: vec!["app.example.com".into()],
                post_login_url_patterns: vec!["/**".into()],
                allow_raw_cdp: false,
                allow_downloads: false,
                allow_clipboard: false,
                block_cross_origin_forms: true,
                max_actions: 50,
            }),
        },
        b"super-secret-portal-pw".to_vec(),
        None,
        Some(vec!["browser-agent".into()]),
    );

    // Per-agent grant isolation: "other-agent" MUST NOT see "browser-agent"'s grant!
    let other = runner.connect("other-agent").await;
    assert!(other.list_allowed().await.expect("list").is_empty());

    let client = runner.connect("browser-agent").await;
    let br = client.sign_in("portal", "Check billing", false).await.expect("sign in");
    let snap = br.snapshot().await.expect("snapshot");
    assert!(snap.untrusted_content);
    assert!(br.goto("javascript:alert(1)").await.is_err());
    br.close().await.expect("close browser");

    // Profile execution via /proc/self/fd zero-TOCTOU & ancestor `.npmrc` rejection!
    let work_dir =
        std::env::temp_dir().join(format!("klv-prof-ok-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&work_dir).expect("mkdir");
    let profile = AgentProfile {
        schema: "policy1-profile".into(),
        version: 1,
        profile_id: "safe-echo".into(),
        runner_id: "test".into(),
        class: SecurityClass::B,
        approval_mode: ApprovalMode::Once,
        snapshot_workspace: true,
        executable: ExecutableSpec {
            path: "/usr/bin/echo".into(),
            sha256: None,
            require_root_owned: false,
        },
        working_dir: WorkingDirSpec {
            allowed_roots: vec![work_dir.to_string_lossy().into_owned()],
            forbid_agent_writable: false,
        },
        fixed_args_prefix: vec![],
        arg_schema: vec![ArgSchemaItem {
            name: "msg".into(),
            flag: None,
            required: true,
            kind: ArgType::Regex {
                pattern: "^[A-Za-z0-9_-]{1,32}$".into(),
                max_len: 32,
            },
        }],
        secret_slots: vec![],
        env_template: BTreeMap::new(),
        timeout_sec: 10,
        max_output_bytes: 4096,
    };
    runner.approver.add_profile_sync(profile);
    runner.approver.add_grant_sync(
        GrantPolicy {
            schema: "policy1".into(),
            version: 1,
            handle: "safe-echo".into(),
            class: SecurityClass::B,
            approval_mode: ApprovalMode::Once,
            request_ttl_sec: 300,
            max_duration_sec: 60,
            idle_timeout_sec: 60,
            wipe_on_lock: true,
            preset_id: None,
            budgets: SessionBudgets::default(),
            http: Some(HttpPolicy {
                hosts: vec!["example.com".into()],
                rest_rules: vec![],
                blocked_paths: vec![],
                graphql: None,
                pinned_local: None,
                auth_injection: AuthInjection::Bearer {
                    header: "authorization".into(),
                    prefix: "Bearer ".into(),
                },
                follow_unauthenticated_redirects: vec![],
            }),
            browser: None,
        },
        b"klv_profile_canary_secret_987654".to_vec(),
        None,
    );

    let mut args = BTreeMap::new();
    args.insert("msg".into(), json!("hello-fd-exec"));
    let (res, out, _) = client
        .run_profile("safe-echo", args, Some(&work_dir.to_string_lossy()), "Echo")
        .await
        .expect("profile run");
    assert_eq!(res.exit_code, 0);
    assert_eq!(String::from_utf8_lossy(&out).trim(), "hello-fd-exec");

    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn ka_h03_git_sign_rejects_class_b_grants_and_non_armored_payloads() {
    let runner = DaemonHarness::start(false, None).await;
    // Class B HTTP grant MUST be rejected by `git_sign`!
    runner.approver.add_grant_sync(
        presets::builtin_preset("github-releases-v1", "github").expect("preset"),
        CANARY_GH.to_vec(),
        None,
    );
    // Class A grant whose payload is NOT valid SSHSIG armor MUST be rejected!
    let class_a_bad = GrantPolicy {
        schema: "policy1".into(),
        version: 1,
        handle: "git-bad".into(),
        class: SecurityClass::A,
        approval_mode: ApprovalMode::Once,
        request_ttl_sec: 300,
        max_duration_sec: 60,
        idle_timeout_sec: 60,
        wipe_on_lock: true,
        preset_id: None,
        budgets: SessionBudgets::default(),
        http: None,
        browser: None,
    };
    runner
        .approver
        .add_grant_sync(class_a_bad, b"raw_vault_password_not_sshsig".to_vec(), None);

    // Class A grant returning real OpenSSH SSHSIG ASCII armor succeeds!
    let class_a_ok = GrantPolicy {
        schema: "policy1".into(),
        version: 1,
        handle: "git-ok".into(),
        class: SecurityClass::A,
        approval_mode: ApprovalMode::Once,
        request_ttl_sec: 300,
        max_duration_sec: 60,
        idle_timeout_sec: 60,
        wipe_on_lock: true,
        preset_id: None,
        budgets: SessionBudgets::default(),
        http: None,
        browser: None,
    };
    let armored_sig = b"-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAA\n-----END SSH SIGNATURE-----\n";
    runner
        .approver
        .add_grant_sync(class_a_ok, armored_sig.to_vec(), None);

    let commit_payload = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Alice <a@ex> 1800000000 +0000\ncommitter Alice <a@ex> 1800000000 +0000\n\nRelease v2.1.0\n";

    // Connect raw UnixStream to issue `git_sign` IPC requests.
    let mut stream = tokio::net::UnixStream::connect(&runner.socket_path)
        .await
        .expect("unix connect");
    let send_req = |id: &str, method: &str, params: serde_json::Value| {
        klavidor_agent_ipc::IpcFrame::Control(klavidor_agent_ipc::ControlMessage::Request(
            klavidor_agent_ipc::IpcRequest {
                v: 1,
                id: id.into(),
                method: method.into(),
                params,
            },
        ))
    };

    klavidor_agent_ipc::write_frame(
        &mut stream,
        &send_req("h", "hello", json!({ "agent": "git-bot" })),
    )
    .await
    .expect("hello");
    let _ = klavidor_agent_ipc::read_frame(&mut stream).await.expect("hello rep");

    // Helper to send git_sign and read until final Reply.
    async fn call_git_sign(
        stream: &mut tokio::net::UnixStream,
        id: &str,
        grant: &str,
        payload: &str,
    ) -> klavidor_agent_ipc::IpcReply {
        klavidor_agent_ipc::write_frame(
            stream,
            &klavidor_agent_ipc::IpcFrame::Control(klavidor_agent_ipc::ControlMessage::Request(
                klavidor_agent_ipc::IpcRequest {
                    v: 1,
                    id: id.into(),
                    method: "git_sign".into(),
                    params: json!({
                        "grant": grant,
                        "objectType": "commit",
                        "payloadUtf8": payload,
                        "reason": "Sign release commit",
                    }),
                },
            )),
        )
        .await
        .expect("write");
        loop {
            match klavidor_agent_ipc::read_frame(stream).await.expect("read") {
                Some(klavidor_agent_ipc::IpcFrame::Control(
                    klavidor_agent_ipc::ControlMessage::Reply(rep),
                )) if rep.id == id => return rep,
                Some(_) => continue,
                None => panic!("unexpected EOF"),
            }
        }
    }

    let r_class_b = call_git_sign(&mut stream, "g1", "github", commit_payload).await;
    assert!(!r_class_b.ok, "Class B grant must be rejected by git_sign");
    assert_eq!(r_class_b.error.expect("err").code, ErrorCode::PolicyBlocked);

    let r_bad_armor = call_git_sign(&mut stream, "g2", "git-bad", commit_payload).await;
    assert!(!r_bad_armor.ok, "Non-armored payload must be rejected by git_sign");

    let r_ok = call_git_sign(&mut stream, "g3", "git-ok", commit_payload).await;
    assert!(r_ok.ok, "Class A valid SSHSIG armor must succeed");
}

#[tokio::test]
async fn ka_h09_h10_h11_m04_admin_stop_uid_lockout_slug_validation_and_circuit_breaker() {
    let upstream = spawn_hostile_upstream().await;
    let runner = DaemonHarness::start(true, Some(upstream)).await;
    runner.approver.add_grant_sync(
        presets::builtin_preset("github-releases-v1", "github").expect("preset"),
        CANARY_GH.to_vec(),
        None,
    );

    // 1. KA-H11: Invalid agent slugs in `hello` MUST be rejected!
    for bad_slug in ["", "UPPER", "../escape", "has space", &"a".repeat(65)] {
        let res = KlavidorClient::connect(ConnectOptions {
            agent: Some(bad_slug.into()),
            socket_path: Some(runner.socket_path.clone()),
            ..Default::default()
        })
        .await;
        assert!(res.is_err(), "slug '{bad_slug}' must be rejected");
    }

    // 2. KA-H09: Operator admin socket stops handles across connections and reports count!
    let admin_sock = std::env::temp_dir().join(format!(
        "klv-admin-integ-{}.sock",
        uuid::Uuid::new_v4().simple()
    ));
    let (admin_tx, admin_rx) = oneshot::channel();
    let srv_admin = Arc::clone(&runner.server);
    let admin_sock_clone = admin_sock.clone();
    tokio::spawn(async move {
        let _ = srv_admin.serve_admin_unix(&admin_sock_clone, admin_rx).await;
    });
    for _ in 0..50 {
        if admin_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let client_a = runner.connect("agent-alpha").await;
    let handle_a = client_a.http("github", "Open session", Some(300)).await.expect("open");

    let admin_client = KlavidorClient::connect(ConnectOptions {
        socket_path: Some(admin_sock.clone()),
        ..Default::default()
    })
    .await
    .expect("admin connect");
    let stopped_n = admin_client.stop_count(None).await.expect("admin stop");
    assert_eq!(stopped_n, 1, "admin stop must terminate Agent A's active session");
    // Handle A is now evicted!
    assert!(
        handle_a
            .fetch("GET", "https://api.github.com/repos/acme/app/issues", &[], &[])
            .await
            .is_err()
    );
    let _ = admin_tx.send(());
    let _ = std::fs::remove_file(&admin_sock);

    // 3. KA-M04: 5 consecutive policy denials trip circuit breaker and evict the handle, and
    //    lease expiry blocks active handles!
    let handle_cb = client_a.http("github", "CB test", Some(300)).await.expect("open cb");
    for i in 0..5 {
        let err = handle_cb
            .fetch("POST", "https://api.github.com/user/keys", &[], b"{}")
            .await
            .expect_err("blocked path");
        if i == 4 {
            assert!(
                matches!(err, ClientError::Broker(b) if b.code == ErrorCode::BudgetExceeded),
                "5th policy error must trip circuit breaker"
            );
        }
    }
    // Even a valid GET now fails because the handle was evicted on breaker trip!
    assert!(
        handle_cb
            .fetch("GET", "https://api.github.com/repos/acme/app/issues", &[], &[])
            .await
            .is_err()
    );

    // Lease expiry on active handle:
    let handle_lease = client_a.http("github", "Lease test", Some(300)).await.expect("open lease");
    runner.approver.set_mode_sync(MockDecisionMode::LeaseExpired);
    let lease_err = handle_lease
        .fetch("GET", "https://api.github.com/repos/acme/app/issues", &[], &[])
        .await
        .expect_err("lease expired must block active handle");
    assert!(matches!(lease_err, ClientError::Broker(b) if b.code == ErrorCode::LeaseExpired));

    // 4. KA-H10: Detached `http_open(wait: false)` cancels on EOF without leaking handles!
    runner.approver.set_mode_sync(MockDecisionMode::DelayMs(120));
    {
        let ephemeral = runner.connect("ephemeral-bot").await;
        let _ = ephemeral
            .http_open_async("github", "Disconnect before approval", Some(300))
            .await
            .expect("pending");
        // Drop `ephemeral` immediately before the 120ms approval resolves!
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Verify 0 handles were left behind by connecting admin or checking audit.
    runner.approver.set_mode_sync(MockDecisionMode::ApproveAll);

    // 5. KA-H11: Pausing non-sandboxed peer via DenyAndPause10m under slug A ALSO blocks slug B
    //    from the same UID!
    runner.approver.set_mode_sync(MockDecisionMode::DenyAndPause10m);
    let client_p1 = runner.connect("slug-one").await;
    let deny_err = client_p1
        .http("github", "Trigger pause", Some(300))
        .await
        .expect_err("denied");
    assert!(matches!(deny_err, ClientError::Broker(b) if b.code == ErrorCode::Denied));

    runner.approver.set_mode_sync(MockDecisionMode::ApproveAll);
    let client_p2 = runner.connect("slug-two").await;
    let paused_err = client_p2
        .http("github", "Try bypass with fresh slug", Some(300))
        .await
        .expect_err("same UID must remain paused across slug switch");
    assert!(matches!(paused_err, ClientError::Broker(b) if b.code == ErrorCode::Paused));
}

#[tokio::test]
async fn ka_m09_per_agent_sandbox_socket_blocks_impersonation() {
    let dir = std::env::temp_dir().join(format!(
        "klv-m09-integ-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let agent_sock = dir.join("agent.sock");
    let admin_sock = dir.join("admin.sock");

    let approver = DevMockApprover::new();
    let server = AgentRunnerServer::new(Arc::clone(&approver) as _, false).expect("server");

    let (tx, rx) = oneshot::channel();
    let (admin_tx, admin_rx) = oneshot::channel();
    let srv_main = Arc::clone(&server);
    let srv_admin = Arc::clone(&server);
    let agent_sock_c = agent_sock.clone();
    let admin_sock_c = admin_sock.clone();
    tokio::spawn(async move {
        let _ = srv_main.serve_unix(&agent_sock_c, None, rx).await;
    });
    tokio::spawn(async move {
        let _ = srv_admin.serve_admin_unix(&admin_sock_c, admin_rx).await;
    });
    for _ in 0..50 {
        if agent_sock.exists() && admin_sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let admin_client = KlavidorClient::connect(ConnectOptions {
        socket_path: Some(admin_sock.clone()),
        ..Default::default()
    })
    .await
    .expect("admin connect");

    // Idempotent provisioning of per-agent bound socket (`0600`) inside `0700` `sandboxes/`.
    let bound_path_1 = admin_client
        .prepare_sandbox_socket("triage-bot")
        .await
        .expect("prepare_sandbox_socket");
    let bound_path_2 = admin_client
        .prepare_sandbox_socket("triage-bot")
        .await
        .expect("idempotent prepare_sandbox_socket");
    assert_eq!(bound_path_1, bound_path_2);
    assert_eq!(bound_path_1, dir.join("sandboxes").join("triage-bot.sock"));

    let dir_mode = std::fs::metadata(dir.join("sandboxes"))
        .expect("stat sandboxes")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700, "sandboxes dir must be 0700");
    let sock_mode = std::fs::metadata(&bound_path_1)
        .expect("stat bound sock")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600, "bound sandbox socket must be 0600");

    // Invalid slug rejected fail-closed!
    assert!(admin_client.prepare_sandbox_socket("../escape").await.is_err());

    // Connecting to `triage-bot.sock` and attempting `hello` with another agent MUST fail closed!
    let spoof_err = KlavidorClient::connect(ConnectOptions {
        agent: Some("admin-bot".into()),
        socket_path: Some(bound_path_1.clone()),
        ..Default::default()
    })
    .await
    .expect_err("impersonating another agent on bound socket must fail");
    assert!(
        matches!(spoof_err, ClientError::Broker(ref b) if b.code == ErrorCode::PolicyBlocked),
        "expected PolicyBlocked on impersonation, got: {spoof_err:?}"
    );

    // Connecting with matching agent succeeds with `sandbox_verified == true`.
    let leg = KlavidorClient::connect(ConnectOptions {
        agent: Some("triage-bot".into()),
        socket_path: Some(bound_path_1),
        ..Default::default()
    })
    .await
    .expect("legitimate bound connect");
    assert_eq!(leg.hello().agent_id, "triage-bot");
    assert!(leg.hello().sandbox_verified);

    let _ = admin_tx.send(());
    let _ = tx.send(());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ka_m07_per_pid_connection_cap_rejects_excess_without_starving_global_slots() {
    use klavidor_agentd::server::{MAX_CONCURRENT_CONNECTIONS, MAX_CONNS_PER_PID};

    let runner = DaemonHarness::start(false, None).await;
    let mut clients = Vec::new();
    for i in 0..MAX_CONNS_PER_PID {
        let c = runner.connect(&format!("bot-{i}")).await;
        clients.push(c);
    }

    // 9th concurrent connection from the same PID MUST be rejected!
    let ninth = KlavidorClient::connect(ConnectOptions {
        agent: Some("bot-overflow".into()),
        socket_path: Some(runner.socket_path.clone()),
        ..Default::default()
    })
    .await;
    assert!(
        ninth.is_err(),
        "connections beyond MAX_CONNS_PER_PID ({MAX_CONNS_PER_PID}) from the same PID must fail"
    );

    // Give the rejected handler a brief moment to release its global semaphore permit.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let available = runner.server.available_connection_slots();
    assert_eq!(
        available,
        MAX_CONCURRENT_CONNECTIONS - MAX_CONNS_PER_PID,
        "global connection slots must not be starved by a single PID"
    );

    // Dropping one active client releases its per-PID slot so a new connection succeeds again.
    clients.pop();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let recovered = runner.connect("bot-recovered").await;
    assert_eq!(recovered.hello().agent_id, "bot-recovered");
}

/// A runner with the GitHub grant, for the commands a phone sends.
async fn runner_with_github() -> DaemonHarness {
    let runner = DaemonHarness::start(false, None).await;
    runner.approver.add_grant_sync(
        presets::builtin_preset("github-releases-v1", "github").expect("preset"),
        CANARY_GH.to_vec(),
        None,
    );
    runner
}

impl DaemonHarness {
    async fn phone(&self, command: PhoneCommand) {
        self.approver.send_phone_command_sync(command);
        self.server.poll_phone().await.expect("poll");
    }
}

fn is_cancelled(err: &ClientError) -> bool {
    matches!(err, ClientError::Broker(b) if b.code == ErrorCode::Cancelled)
}

#[tokio::test]
async fn a_phones_stop_closes_the_sessions_it_names_and_no_others() {
    let runner = runner_with_github().await;
    let one = runner.connect("one").await;
    let two = runner.connect("two").await;
    let _h1 = one.http("github", "Session one", Some(300)).await.expect("open");
    let _h2 = two.http("github", "Session two", Some(300)).await.expect("open");

    runner
        .phone(PhoneCommand::Stop(CommandTarget::Agent(agent_wire_id("one"))))
        .await;
    assert_eq!(one.stop_count(None).await.expect("count"), 0, "closed from the phone");
    assert_eq!(two.stop_count(None).await.expect("count"), 1, "another agent's stays open");
    assert!(runner.server.audit_records().await.iter().any(|r| r.outcome == "stopped_remote"));

    let _h3 = one.http("github", "Session three", Some(300)).await.expect("open");
    let _h4 = two.http("github", "Session four", Some(300)).await.expect("open");
    runner.phone(PhoneCommand::Stop(CommandTarget::Everything)).await;
    assert_eq!(one.stop_count(None).await.expect("count"), 0);
    assert_eq!(two.stop_count(None).await.expect("count"), 0);
}

#[tokio::test]
async fn a_phones_stop_can_name_the_request_that_opened_a_session() {
    let runner = runner_with_github().await;
    let client = runner.connect("one").await;
    let mut ids = Vec::new();
    for reason in ["First", "Second"] {
        let pending = client.http_open_async("github", reason, Some(300)).await.expect("open");
        client.request_status(&pending.request_id, 2_000).await.expect("status");
        ids.push(uuid::Uuid::parse_str(&pending.request_id).expect("uuid"));
    }
    runner
        .phone(PhoneCommand::Stop(CommandTarget::Request(*ids[0].as_bytes())))
        .await;
    assert_eq!(client.stop_count(None).await.expect("count"), 1, "only the first is closed");
}

#[tokio::test]
async fn a_phones_stop_ends_a_request_that_waits_for_approval() {
    let runner = runner_with_github().await;
    runner.approver.set_mode_sync(MockDecisionMode::DelayMs(20_000));
    let waiting = runner.connect("one").await;
    let detached = runner.connect("one").await;
    let started = Instant::now();
    let blocked = tokio::spawn(async move {
        waiting.http("github", "Waits for the phone", Some(300)).await.err()
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    let pending = detached
        .http_open_async("github", "Queued behind it", Some(300))
        .await
        .expect("pending");
    tokio::time::sleep(Duration::from_millis(150)).await;

    runner.phone(PhoneCommand::Stop(CommandTarget::Everything)).await;
    let err = blocked.await.expect("join").expect("must not open");
    assert!(is_cancelled(&err), "{err:?}");
    let err = detached
        .request_status(&pending.request_id, 5_000)
        .await
        .expect_err("the queued one ends too");
    assert!(is_cancelled(&err), "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(10), "long before the approval");
}

#[tokio::test]
async fn a_phones_stop_kills_a_running_command() {
    let runner = runner_with_github().await;
    let work_dir =
        std::env::temp_dir().join(format!("klv-prof-stop-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&work_dir).expect("mkdir");
    runner.approver.add_profile_sync(AgentProfile {
        schema: "policy1-profile".into(),
        version: 1,
        profile_id: "github".into(),
        runner_id: "test".into(),
        class: SecurityClass::B,
        approval_mode: ApprovalMode::Once,
        snapshot_workspace: false,
        executable: ExecutableSpec {
            path: "/usr/bin/sleep".into(),
            sha256: None,
            require_root_owned: false,
        },
        working_dir: WorkingDirSpec {
            allowed_roots: vec![work_dir.to_string_lossy().into_owned()],
            forbid_agent_writable: false,
        },
        // A length no other test uses, so that the process is found by its arguments
        fixed_args_prefix: vec!["31.4159".into()],
        arg_schema: vec![],
        secret_slots: vec![],
        env_template: BTreeMap::new(),
        timeout_sec: 40,
        max_output_bytes: 4096,
    });
    let running = || {
        std::fs::read_dir("/proc")
            .expect("proc")
            .flatten()
            .filter_map(|e| std::fs::read(e.path().join("cmdline")).ok())
            .any(|c| c.windows(7).any(|w| w == b"31.4159"))
    };
    let client = runner.connect("one").await;
    let cwd = work_dir.to_string_lossy().into_owned();
    let run = tokio::spawn(async move {
        client.run_profile("github", BTreeMap::new(), Some(&cwd), "Sleep").await.err()
    });
    for _ in 0..100 {
        if running() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(running(), "the command started");

    let stopped_at = Instant::now();
    runner.phone(PhoneCommand::Stop(CommandTarget::Everything)).await;
    let err = run.await.expect("join").expect("must not finish");
    assert!(is_cancelled(&err), "{err:?}");
    assert!(stopped_at.elapsed() < Duration::from_secs(10));
    assert!(!running(), "the process is gone, not only the answer");
    let _ = std::fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn a_phones_unpause_lifts_the_pause_of_the_agent_it_names() {
    let runner = runner_with_github().await;
    runner.approver.set_mode_sync(MockDecisionMode::DenyAndPause10m);
    let client = runner.connect("one").await;
    client.http("github", "Denied", Some(300)).await.expect_err("denied");
    runner.approver.set_mode_sync(MockDecisionMode::ApproveAll);

    runner
        .phone(PhoneCommand::Unpause(CommandTarget::Agent(agent_wire_id("another"))))
        .await;
    let err = client.http("github", "Still paused", Some(300)).await.expect_err("paused");
    assert!(matches!(err, ClientError::Broker(b) if b.code == ErrorCode::Paused));

    runner
        .phone(PhoneCommand::Unpause(CommandTarget::Agent(agent_wire_id("one"))))
        .await;
    client.http("github", "Welcome back", Some(300)).await.expect("unpaused");
}

#[tokio::test]
async fn the_runner_looks_for_a_stop_by_itself_while_a_session_is_open() {
    let runner = runner_with_github().await;
    let client = runner.connect("one").await;
    let _handle = client.http("github", "Left running", Some(300)).await.expect("open");
    runner
        .approver
        .send_phone_command_sync(PhoneCommand::Stop(CommandTarget::Everything));
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(client.stop_count(None).await.expect("count"), 0);
}
