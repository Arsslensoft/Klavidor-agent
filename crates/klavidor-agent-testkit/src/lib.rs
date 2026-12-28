//! Pure Apache-2.0 testing harness for Klavidor Agent Access (`docs/agent-access.md` §§11–12).
//!
//! Strictly ZERO AGPL or `kemlock-crypto` dependencies: safe for commercial and Apache-2.0 SDK
//! test suites. Provides:
//! - [`FakeRunner`]: lightweight in-process `ipc1` Unix socket server enforcing real `policy1`
//!   rules with programmable approval modes (`ApproveAll`, `ApproveReadOnly`, `Deny`, `LeaseExpired`).
//! - [`CanaryScanner`]: detects raw, all-3-alignment base64/base64url, hex, URL-encoded, and
//!   gzip-compressed canary secret leakage across any agent-visible surface.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
};
use flate2::read::GzDecoder;
use serde_json::{Value, json};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;

use klavidor_agent_client::{ConnectOptions, KlavidorClient};
use klavidor_agent_ipc::{
    ControlMessage, ErrorCode, GrantDescriptor, HelloResult, HttpOpenResult, HttpResponseEnd,
    HttpResponseHead, IPC_PROTOCOL, IpcErrorBody, IpcEvent, IpcFrame, IpcReply, read_frame,
    write_frame,
};
use klavidor_agent_policy::{
    GrantPolicy, NarrowedScope, SessionBudgets, evaluate_http_request,
};

#[derive(Clone, Debug)]
pub enum FakeDecisionMode {
    ApproveAll,
    ApproveReadOnly,
    Deny,
    LeaseExpired,
}

type FakeResponder = Arc<dyn Fn(&str, &str, &[u8]) -> (u16, Vec<u8>) + Send + Sync>;

struct FakeState {
    grants: HashMap<String, GrantPolicy>,
    mode: FakeDecisionMode,
    responder: FakeResponder,
}

/// Pure Apache-2.0 in-process fake `ipc1` runner for fast CI testing of SDK consumers.
pub struct FakeRunner {
    socket_path: PathBuf,
    state: Arc<RwLock<FakeState>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl core::fmt::Debug for FakeRunner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FakeRunner")
            .field("socket_path", &self.socket_path)
            .finish_non_exhaustive()
    }
}

impl FakeRunner {
    pub async fn start() -> std::io::Result<Self> {
        let socket_path = std::env::temp_dir().join(format!(
            "klv-apache-testkit-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        let responder: FakeResponder = Arc::new(|method, url, _body| {
            (
                200,
                json!({ "ok": true, "method": method, "url": url })
                    .to_string()
                    .into_bytes(),
            )
        });
        let state = Arc::new(RwLock::new(FakeState {
            grants: HashMap::new(),
            mode: FakeDecisionMode::ApproveAll,
            responder,
        }));
        let listener = UnixListener::bind(&socket_path)?;
        let (tx, mut rx) = oneshot::channel();
        let st_clone = Arc::clone(&state);
        let sock_clone = socket_path.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => {
                        let _ = std::fs::remove_file(&sock_clone);
                        break;
                    }
                    acc = listener.accept() => {
                        let Ok((stream, _)) = acc else { break; };
                        let st = Arc::clone(&st_clone);
                        tokio::spawn(async move {
                            let _ = serve_fake_conn(stream, st).await;
                        });
                    }
                }
            }
        });
        Ok(FakeRunner {
            socket_path,
            state,
            shutdown_tx: Some(tx),
        })
    }

    pub fn add_grant(&self, policy: GrantPolicy) {
        self.state
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .grants
            .insert(policy.handle.clone(), policy);
    }

    pub fn set_mode(&self, mode: FakeDecisionMode) {
        self.state.write().unwrap_or_else(|e| e.into_inner()).mode = mode;
    }

    pub fn set_responder<F>(&self, f: F)
    where
        F: Fn(&str, &str, &[u8]) -> (u16, Vec<u8>) + Send + Sync + 'static,
    {
        self.state
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .responder = Arc::new(f);
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub async fn connect(
        &self,
        agent: &str,
    ) -> Result<KlavidorClient, klavidor_agent_client::ClientError> {
        KlavidorClient::connect(ConnectOptions {
            agent: Some(agent.to_owned()),
            socket_path: Some(self.socket_path.clone()),
            ..Default::default()
        })
        .await
    }
}

impl Drop for FakeRunner {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

async fn serve_fake_conn(mut stream: UnixStream, state: Arc<RwLock<FakeState>>) -> Result<(), ()> {
    let mut handles: HashMap<String, NarrowedScope> = HashMap::new();
    let mut next_sid = 10u32;

    loop {
        let frame = match read_frame(&mut stream).await {
            Ok(Some(f)) => f,
            _ => break,
        };
        let IpcFrame::Control(ControlMessage::Request(req)) = frame else {
            continue;
        };
        let mut incoming_body = Vec::new();
        if matches!(req.method.as_str(), "http_request" | "http_once")
            && let Some(sid) = req.params.get("bodyStreamId").and_then(Value::as_u64)
        {
            while let Ok(Some(IpcFrame::BinaryChunk {
                stream_id,
                fin,
                data,
            })) = read_frame(&mut stream).await
            {
                if stream_id == sid as u32 {
                    incoming_body.extend_from_slice(&data);
                    if fin {
                        break;
                    }
                }
            }
        }

        let reply = match req.method.as_str() {
            "hello" => IpcReply::ok(
                req.id,
                json!(HelloResult {
                    protocol: IPC_PROTOCOL.into(),
                    runner_version: "testkit-0.1".into(),
                    agent_id: req
                        .params
                        .get("agent")
                        .and_then(Value::as_str)
                        .unwrap_or("test")
                        .into(),
                    sandbox_verified: false,
                }),
            ),
            "list_allowed" => {
                let grants: Vec<GrantDescriptor> = state
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .grants
                    .values()
                    .map(|p| GrantDescriptor {
                        handle: p.handle.clone(),
                        label: p.preset_id.clone().unwrap_or_else(|| p.handle.clone()),
                        kind: "http".into(),
                        class: p.class,
                        hosts: p
                            .http
                            .as_ref()
                            .map(|h| h.hosts.clone())
                            .unwrap_or_default(),
                        approval_mode: p.approval_mode,
                        preset_summary: p.preset_id.clone().unwrap_or_default(),
                        allowed_methods: vec![],
                        path_templates: vec![],
                        graphql_mode: None,
                        graphql_allowed_mutations: vec![],
                        body_constraint_summary: vec![],
                    })
                    .collect();
                IpcReply::ok(req.id, json!({ "grants": grants }))
            }
            "http_open" => {
                let grant = req.params.get("grant").and_then(Value::as_str).unwrap_or("");
                let (mode, policy) = {
                    let st = state.read().unwrap_or_else(|e| e.into_inner());
                    (st.mode.clone(), st.grants.get(grant).cloned())
                };
                match mode {
                    FakeDecisionMode::LeaseExpired => IpcReply::err(
                        req.id,
                        IpcErrorBody {
                            code: ErrorCode::LeaseExpired,
                            message: "lease expired".into(),
                            retryable: false,
                            retry_after_sec: None,
                        },
                    ),
                    FakeDecisionMode::Deny => IpcReply::err(
                        req.id,
                        IpcErrorBody {
                            code: ErrorCode::Denied,
                            message: "denied".into(),
                            retryable: false,
                            retry_after_sec: None,
                        },
                    ),
                    _ => match policy {
                        None => IpcReply::err(
                            req.id,
                            IpcErrorBody {
                                code: ErrorCode::NotAvailable,
                                message: "not available".into(),
                                retryable: false,
                                retry_after_sec: None,
                            },
                        ),
                        Some(p) => {
                            let mut scope = NarrowedScope {
                                budgets: p.budgets,
                                idle_timeout_sec: p.idle_timeout_sec,
                                http: p.http,
                                browser: p.browser,
                            };
                            let ro = matches!(mode, FakeDecisionMode::ApproveReadOnly);
                            scope.apply_narrowing_flags(false, ro);
                            let hid = format!("fake_{}", uuid::Uuid::new_v4().simple());
                            handles.insert(hid.clone(), scope.clone());
                            IpcReply::ok(
                                req.id,
                                json!(HttpOpenResult {
                                    handle_id: hid,
                                    request_id: uuid::Uuid::new_v4().to_string(),
                                    expires_at: 4_102_444_800,
                                    effective_scope: scope,
                                    downgraded_to_once: false,
                                    downgraded_to_read_only: ro,
                                }),
                            )
                        }
                    },
                }
            }
            "http_request" => {
                let hid = req.params.get("handleId").and_then(Value::as_str).unwrap_or("");
                let method = req.params.get("method").and_then(Value::as_str).unwrap_or("GET");
                let raw_url = req.params.get("url").and_then(Value::as_str).unwrap_or("");
                let hdrs = parse_hdrs(req.params.get("headers"));
                match handles.get(hid).and_then(|s| s.http.as_ref()) {
                    None => IpcReply::err(
                        req.id,
                        IpcErrorBody {
                            code: ErrorCode::PolicyBlocked,
                            message: "unknown handle".into(),
                            retryable: false,
                            retry_after_sec: None,
                        },
                    ),
                    Some(http_pol) => match url::Url::parse(raw_url) {
                        Err(_) => IpcReply::err(
                            req.id,
                            IpcErrorBody {
                                code: ErrorCode::PolicyBlocked,
                                message: "bad url".into(),
                                retryable: false,
                                retry_after_sec: None,
                            },
                        ),
                        Ok(u) => match evaluate_http_request(
                            http_pol,
                            method,
                            u.host_str().unwrap_or(""),
                            u.path(),
                            u.query(),
                            &hdrs,
                            &incoming_body,
                        ) {
                            Err(e) => IpcReply::err(
                                req.id,
                                IpcErrorBody {
                                    code: ErrorCode::PolicyBlocked,
                                    message: e.to_string(),
                                    retryable: false,
                                    retry_after_sec: None,
                                },
                            ),
                            Ok(eval) => {
                                let resp_fn = Arc::clone(
                                    &state.read().unwrap_or_else(|e| e.into_inner()).responder,
                                );
                                let (status, body) = resp_fn(method, raw_url, &eval.canonical_body);
                                let sid = next_sid;
                                next_sid += 1;
                                let _ = write_frame(
                                    &mut stream,
                                    &IpcFrame::Control(ControlMessage::Event(IpcEvent {
                                        v: 1,
                                        event: "http_response_head".into(),
                                        ref_id: req.id.clone(),
                                        data: json!(HttpResponseHead {
                                            status,
                                            headers: vec![("content-type".into(), "application/json".into())],
                                            stream_id: sid,
                                        }),
                                    })),
                                )
                                .await;
                                let _ = write_frame(
                                    &mut stream,
                                    &IpcFrame::BinaryChunk {
                                        stream_id: sid,
                                        fin: true,
                                        data: body,
                                    },
                                )
                                .await;
                                let _ = write_frame(
                                    &mut stream,
                                    &IpcFrame::Control(ControlMessage::Event(IpcEvent {
                                        v: 1,
                                        event: "http_response_end".into(),
                                        ref_id: req.id.clone(),
                                        data: json!(HttpResponseEnd {
                                            truncated: false,
                                            budget_remaining: SessionBudgets::default(),
                                        }),
                                    })),
                                )
                                .await;
                                IpcReply::ok(req.id, json!({ "streamed": true }))
                            }
                        },
                    },
                }
            }
            "handle_close" | "stop" => {
                handles.clear();
                IpcReply::ok(req.id, json!({ "stopped": true }))
            }
            _ => IpcReply::err(
                req.id,
                IpcErrorBody {
                    code: ErrorCode::NotAvailable,
                    message: "not available in fake runner".into(),
                    retryable: false,
                    retry_after_sec: None,
                },
            ),
        };
        if write_frame(&mut stream, &IpcFrame::Control(ControlMessage::Reply(reply)))
            .await
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

fn parse_hdrs(v: Option<&Value>) -> Vec<(String, String)> {
    v.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    let a = p.as_array()?;
                    Some((a.first()?.as_str()?.to_owned(), a.get(1)?.as_str()?.to_owned()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Scans arbitrary agent-visible outputs (HTTP body, headers, stdout, stderr, audit log,
/// diagnostics, MCP stdout) for any encoding of registered canary secrets (`§12`).
#[derive(Clone, Debug)]
pub struct CanaryScanner {
    needles: Vec<(String, Vec<u8>)>,
}

impl CanaryScanner {
    pub fn new<S: AsRef<[u8]>>(canaries: &[S]) -> Self {
        let mut needles = Vec::new();
        for (idx, c) in canaries.iter().enumerate() {
            let raw = c.as_ref();
            needles.push((format!("canary[{idx}]:raw"), raw.to_vec()));
            let hex_lo = hex::encode(raw);
            needles.push((format!("canary[{idx}]:hex_lower"), hex_lo.as_bytes().to_vec()));
            needles.push((
                format!("canary[{idx}]:hex_upper"),
                hex_lo.to_ascii_uppercase().into_bytes(),
            ));
            let pct_up: String = raw.iter().map(|b| format!("%{b:02X}")).collect();
            let pct_lo: String = raw.iter().map(|b| format!("%{b:02x}")).collect();
            needles.push((format!("canary[{idx}]:url_upper"), pct_up.into_bytes()));
            needles.push((format!("canary[{idx}]:url_lower"), pct_lo.into_bytes()));

            for offset in 0..3 {
                let mut padded = vec![0u8; offset];
                padded.extend_from_slice(raw);
                for (kind, enc) in [("b64", B64_STD.encode(&padded)), ("b64u", B64_URL.encode(&padded))] {
                    let trimmed = enc.trim_end_matches('=');
                    let start = match offset {
                        0 => 0,
                        1 => 2,
                        _ => 3,
                    };
                    let end = if (offset + raw.len()).is_multiple_of(3) {
                        trimmed.len()
                    } else {
                        trimmed.len().saturating_sub(1)
                    };
                    if end > start && (end - start) >= 8 {
                        needles.push((
                            format!("canary[{idx}]:{kind}_off{offset}"),
                            trimmed.as_bytes()[start..end].to_vec(),
                        ));
                    }
                }
            }
        }
        CanaryScanner { needles }
    }

    pub fn scan(&self, haystack: &[u8]) -> Vec<String> {
        let mut hits = Vec::new();
        self.scan_slice(haystack, &mut hits);
        if haystack.len() >= 2 && haystack[0] == 0x1f && haystack[1] == 0x8b {
            let mut dec = GzDecoder::new(haystack);
            let mut inflated = Vec::new();
            if dec.read_to_end(&mut inflated).is_ok() {
                self.scan_slice(&inflated, &mut hits);
            }
        }
        hits
    }

    pub fn assert_clean(&self, context: &str, haystack: &[u8]) {
        let hits = self.scan(haystack);
        assert!(
            hits.is_empty(),
            "CANARY LEAK DETECTED in {context}: {hits:?}"
        );
    }

    fn scan_slice(&self, haystack: &[u8], hits: &mut Vec<String>) {
        for (label, needle) in &self.needles {
            if !needle.is_empty()
                && haystack.windows(needle.len()).any(|w| w == needle.as_slice())
            {
                hits.push(label.clone());
            }
        }
    }
}
