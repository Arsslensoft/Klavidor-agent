//! Apache-2.0 zero-secret Rust client SDK for Klavidor Agent Access (`docs/agent-access.md` §8.5).
//!
//! Invariant 1 enforced at the dependency graph level: this crate NEVER depends on `kemlock-crypto`
//! or any vault crate, and has no type representing a stored secret.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use serde_json::{Value, json};
use thiserror::Error;
use tokio::net::UnixStream;
use tokio::sync::Mutex;

use klavidor_agent_ipc::{
    BrowserActionResult, BrowserSignInResult, ControlMessage, ENV_AGENT_SOCK, ErrorCode,
    GrantDescriptor, HelloResult, HttpOpenResult, HttpResponseEnd, HttpResponseHead, IpcErrorBody,
    IpcFrame, IpcRequest, MAX_BINARY_CHUNK_DATA, PLACEHOLDER_KEY, ProfileRunResult, WireError,
    read_frame, write_frame,
};
use klavidor_agent_policy::NarrowedScope;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("IPC wire error: {0}")]
    Wire(#[from] WireError),
    #[error("runner error: {0}")]
    Broker(#[from] IpcErrorBody),
    #[error("unexpected runner response: {0}")]
    Protocol(String),
    #[error("could not connect to klavidor-agentd at {path}: {source}")]
    Connect {
        path: PathBuf,
        source: std::io::Error,
    },
}

/// Options for connecting to `klavidor-agentd`.
#[derive(Clone, Debug, Default)]
pub struct ConnectOptions {
    pub agent: Option<String>,
    pub socket_path: Option<PathBuf>,
    pub run_id: Option<String>,
    pub parent_run_id: Option<String>,
}

/// Streaming HTTP response returned by [`HttpHandle::fetch`] or [`KlavidorClient::http_once`].
#[derive(Clone, Debug)]
pub struct BrokerHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
    pub budget_remaining: klavidor_agent_policy::SessionBudgets,
}

/// Connection to `klavidor-agentd` over `AF_UNIX`. Dropping closes the socket, immediately wiping
/// all connection-bound runner secrets.
#[derive(Clone, Debug)]
pub struct KlavidorClient {
    inner: Arc<ClientInner>,
}

#[derive(Debug)]
struct ClientInner {
    stream: Mutex<UnixStream>,
    next_id: AtomicU64,
    next_stream_id: AtomicU32,
    hello: HelloResult,
}

impl KlavidorClient {
    /// Connects to `klavidor-agentd`, honoring `KLAVIDOR_AGENT_SOCK`, explicit `socket_path`, or
    /// the standard user/sandbox socket path.
    pub async fn connect(opts: ConnectOptions) -> Result<Self, ClientError> {
        let path = resolve_socket_path(opts.socket_path.as_deref());
        let mut stream = UnixStream::connect(&path).await.map_err(|source| ClientError::Connect {
            path: path.clone(),
            source,
        })?;

        let req = IpcRequest {
            v: 1,
            id: "req-0".into(),
            method: "hello".into(),
            params: json!({
                "agent": opts.agent,
                "clientName": "klavidor-agent-client-rust",
                "clientVersion": env!("CARGO_PKG_VERSION"),
                "runId": opts.run_id,
                "parentRunId": opts.parent_run_id,
            }),
        };
        write_frame(&mut stream, &IpcFrame::Control(ControlMessage::Request(req))).await?;
        let hello_val = read_reply_value(&mut stream, "req-0").await?;
        let hello: HelloResult = serde_json::from_value(hello_val)
            .map_err(|e| ClientError::Protocol(format!("invalid hello result: {e}")))?;

        Ok(KlavidorClient {
            inner: Arc::new(ClientInner {
                stream: Mutex::new(stream),
                next_id: AtomicU64::new(1),
                next_stream_id: AtomicU32::new(1),
                hello,
            }),
        })
    }

    pub fn hello(&self) -> &HelloResult {
        &self.inner.hello
    }

    /// Worthless placeholder key for third-party SDK constructors that reject empty strings.
    pub const fn placeholder_key(&self) -> &'static str {
        PLACEHOLDER_KEY
    }

    fn alloc_id(&self) -> String {
        let n = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        format!("req-{n}")
    }

    fn alloc_stream_id(&self) -> u32 {
        self.inner.next_stream_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn call_simple(&self, method: &str, params: Value) -> Result<Value, ClientError> {
        let id = self.alloc_id();
        let mut guard = self.inner.stream.lock().await;
        write_frame(
            &mut *guard,
            &IpcFrame::Control(ControlMessage::Request(IpcRequest {
                v: 1,
                id: id.clone(),
                method: method.into(),
                params,
            })),
        )
        .await?;
        read_reply_value(&mut guard, &id).await
    }

    /// Lists only grants explicitly assigned to this agent (zero secrets, zero vault enumeration).
    pub async fn list_allowed(&self) -> Result<Vec<GrantDescriptor>, ClientError> {
        let val = self.call_simple("list_allowed", json!({})).await?;
        let grants = val
            .get("grants")
            .cloned()
            .ok_or_else(|| ClientError::Protocol("missing grants".into()))?;
        serde_json::from_value(grants)
            .map_err(|e| ClientError::Protocol(format!("invalid grants: {e}")))
    }

    /// Opens a Class B runner HTTP broker handle asynchronously (`wait: false`), returning the
    /// real runner `request_id` for non-cancelling `request_status` long-polling.
    pub async fn http_open_async(
        &self,
        grant: &str,
        reason: &str,
        duration_sec: Option<u32>,
    ) -> Result<klavidor_agent_ipc::PendingRequestResult, ClientError> {
        let val = self
            .call_simple(
                "http_open",
                json!({
                    "grant": grant,
                    "reason": reason,
                    "durationSec": duration_sec,
                    "wait": false,
                }),
            )
            .await?;
        serde_json::from_value(val)
            .map_err(|e| ClientError::Protocol(format!("invalid pending http_open result: {e}")))
    }

    /// Long-polls `request_status` for an asynchronous `request_id` up to `wait_ms` milliseconds.
    pub async fn request_status(
        &self,
        request_id: &str,
        wait_ms: u64,
    ) -> Result<Value, ClientError> {
        self.call_simple(
            "request_status",
            json!({
                "requestId": request_id,
                "waitMs": wait_ms,
            }),
        )
        .await
    }

    /// Wraps a completed `HttpOpenResult` (returned via `request_status`) into an `HttpHandle`.
    pub fn adopt_http_handle(&self, opened: HttpOpenResult) -> HttpHandle {
        HttpHandle {
            client: self.clone(),
            opened,
            closed: false,
        }
    }

    /// Opens a Class B runner HTTP broker handle (supports streaming & inline WYSIWYS step-up).
    pub async fn http(
        &self,
        grant: &str,
        reason: &str,
        duration_sec: Option<u32>,
    ) -> Result<HttpHandle, ClientError> {
        let val = self
            .call_simple(
                "http_open",
                json!({
                    "grant": grant,
                    "reason": reason,
                    "durationSec": duration_sec,
                    "wait": true,
                }),
            )
            .await?;
        let opened: HttpOpenResult = serde_json::from_value(val)
            .map_err(|e| ClientError::Protocol(format!("invalid http_open result: {e}")))?;
        Ok(HttpHandle {
            client: self.clone(),
            opened,
            closed: false,
        })
    }

    /// Executes an action-bound WYSIWYS one-shot HTTP call (`http_once`): runner hashes request,
    /// obtains phone approval bound to `action_digest`, executes once, and wipes secret immediately.
    #[allow(clippy::too_many_arguments)]
    pub async fn http_once(
        &self,
        grant: &str,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        idempotency_key: Option<&str>,
        reason: &str,
    ) -> Result<BrokerHttpResponse, ClientError> {
        let id = self.alloc_id();
        let mut guard = self.inner.stream.lock().await;
        let body_stream_id = if body.is_empty() {
            None
        } else {
            Some(self.alloc_stream_id())
        };
        write_frame(
            &mut *guard,
            &IpcFrame::Control(ControlMessage::Request(IpcRequest {
                v: 1,
                id: id.clone(),
                method: "http_once".into(),
                params: json!({
                    "grant": grant,
                    "method": method,
                    "url": url,
                    "headers": headers,
                    "bodyStreamId": body_stream_id,
                    "idempotencyKey": idempotency_key,
                    "reason": reason,
                    "wait": true,
                }),
            })),
        )
        .await?;
        if let Some(sid) = body_stream_id {
            send_binary_stream(&mut guard, sid, body).await?;
        }
        read_streaming_http_response(&mut guard, &id).await
    }

    /// Runs a phone-pinned CLI profile with schema-validated arguments.
    pub async fn run_profile(
        &self,
        profile: &str,
        args: BTreeMap<String, Value>,
        cwd: Option<&str>,
        reason: &str,
    ) -> Result<(ProfileRunResult, Vec<u8>, Vec<u8>), ClientError> {
        let id = self.alloc_id();
        let mut guard = self.inner.stream.lock().await;
        write_frame(
            &mut *guard,
            &IpcFrame::Control(ControlMessage::Request(IpcRequest {
                v: 1,
                id: id.clone(),
                method: "profile_run".into(),
                params: json!({
                    "profile": profile,
                    "args": args,
                    "cwd": cwd,
                    "reason": reason,
                    "wait": true,
                }),
            })),
        )
        .await?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut stdout_stream: Option<u32> = None;
        let mut stderr_stream: Option<u32> = None;
        loop {
            let Some(frame) = read_frame(&mut *guard).await? else {
                return Err(ClientError::Protocol("EOF waiting for profile_run".into()));
            };
            match frame {
                IpcFrame::Control(ControlMessage::Event(ev)) if ev.ref_id == id => {
                    if ev.event == "stdout" {
                        stdout_stream = ev.data.get("streamId").and_then(Value::as_u64).map(|v| v as u32);
                    } else if ev.event == "stderr" {
                        stderr_stream = ev.data.get("streamId").and_then(Value::as_u64).map(|v| v as u32);
                    }
                }
                IpcFrame::BinaryChunk { stream_id, data, .. } => {
                    if Some(stream_id) == stdout_stream {
                        stdout.extend_from_slice(&data);
                    } else if Some(stream_id) == stderr_stream {
                        stderr.extend_from_slice(&data);
                    }
                }
                IpcFrame::Control(ControlMessage::Reply(rep)) if rep.id == id => {
                    if !rep.ok {
                        return Err(ClientError::Broker(rep.error.unwrap_or(IpcErrorBody {
                            code: ErrorCode::Failed,
                            message: "profile_run failed".into(),
                            retryable: false,
                            retry_after_sec: None,
                        })));
                    }
                    let res: ProfileRunResult =
                        serde_json::from_value(rep.result.unwrap_or(Value::Null))
                            .map_err(|e| ClientError::Protocol(format!("invalid profile_run: {e}")))?;
                    return Ok((res, stdout, stderr));
                }
                _ => {}
            }
        }
    }

    /// Starts a clean-room browser sign-in session.
    pub async fn sign_in(
        &self,
        grant: &str,
        reason: &str,
        raw_cdp: bool,
    ) -> Result<BrowserHandle, ClientError> {
        let val = self
            .call_simple(
                "browser_sign_in",
                json!({
                    "grant": grant,
                    "reason": reason,
                    "rawCdp": raw_cdp,
                    "wait": true,
                }),
            )
            .await?;
        let info: BrowserSignInResult = serde_json::from_value(val)
            .map_err(|e| ClientError::Protocol(format!("invalid browser_sign_in: {e}")))?;
        Ok(BrowserHandle {
            client: self.clone(),
            info,
            closed: false,
        })
    }

    /// Immediately stops one handle or all active sessions locally (returning stopped count).
    pub async fn stop_count(&self, handle_id: Option<&str>) -> Result<usize, ClientError> {
        let val = self
            .call_simple("stop", json!({ "handleId": handle_id }))
            .await?;
        Ok(val
            .get("stoppedCount")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(0))
    }

    /// Immediately stops one handle or all active sessions for this agent locally (no server).
    pub async fn stop(&self, handle_id: Option<&str>) -> Result<(), ClientError> {
        let _ = self.stop_count(handle_id).await?;
        Ok(())
    }

    /// Provisions (idempotently) a daemon-verified per-agent sandbox Unix socket via `admin.sock`
    /// (`KA-M09`), returning the host path to bind-mount into a sandbox.
    pub async fn prepare_sandbox_socket(&self, agent: &str) -> Result<PathBuf, ClientError> {
        let val = self
            .call_simple("prepare_sandbox_socket", json!({ "agent": agent }))
            .await?;
        let path_str = val
            .get("socketPath")
            .and_then(Value::as_str)
            .ok_or_else(|| ClientError::Protocol("missing socketPath".into()))?;
        Ok(PathBuf::from(path_str))
    }
}

/// Active Class B HTTP broker session handle. Automatically closes & wipes secrets on `close()`.
#[derive(Debug)]
pub struct HttpHandle {
    client: KlavidorClient,
    opened: HttpOpenResult,
    closed: bool,
}

impl HttpHandle {
    pub fn handle_id(&self) -> &str {
        &self.opened.handle_id
    }

    pub fn effective_scope(&self) -> &NarrowedScope {
        &self.opened.effective_scope
    }

    pub const fn placeholder_key(&self) -> &'static str {
        PLACEHOLDER_KEY
    }

    /// Executes an HTTP call through the runner broker using streaming `0x02` binary frames.
    pub async fn fetch(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<BrokerHttpResponse, ClientError> {
        let id = self.client.alloc_id();
        let mut guard = self.client.inner.stream.lock().await;
        let body_stream_id = if body.is_empty() {
            None
        } else {
            Some(self.client.alloc_stream_id())
        };
        write_frame(
            &mut *guard,
            &IpcFrame::Control(ControlMessage::Request(IpcRequest {
                v: 1,
                id: id.clone(),
                method: "http_request".into(),
                params: json!({
                    "handleId": self.opened.handle_id,
                    "method": method,
                    "url": url,
                    "headers": headers,
                    "bodyStreamId": body_stream_id,
                }),
            })),
        )
        .await?;
        if let Some(sid) = body_stream_id {
            send_binary_stream(&mut guard, sid, body).await?;
        }
        read_streaming_http_response(&mut guard, &id).await
    }

    /// Explicitly closes this handle so the runner zeroizes its secret immediately.
    pub async fn close(mut self) -> Result<(), ClientError> {
        self.closed = true;
        let _ = self
            .client
            .call_simple("handle_close", json!({ "handleId": self.opened.handle_id }))
            .await?;
        Ok(())
    }
}

impl Drop for HttpHandle {
    fn drop(&mut self) {
        if !self.closed {
            let client = self.client.clone();
            let hid = self.opened.handle_id.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = client.call_simple("handle_close", json!({ "handleId": hid })).await;
                });
            }
        }
    }
}

/// Active clean-room browser session handle.
#[derive(Debug)]
pub struct BrowserHandle {
    client: KlavidorClient,
    info: BrowserSignInResult,
    closed: bool,
}

impl BrowserHandle {
    pub fn handle_id(&self) -> &str {
        &self.info.handle_id
    }

    pub fn current_url(&self) -> &str {
        &self.info.current_url
    }

    pub async fn snapshot(&self) -> Result<BrowserActionResult, ClientError> {
        self.action("snapshot", json!({})).await
    }

    pub async fn goto(&self, url: &str) -> Result<BrowserActionResult, ClientError> {
        self.action("goto", json!({ "url": url })).await
    }

    pub async fn click(&self, ref_id: &str) -> Result<BrowserActionResult, ClientError> {
        self.action("click", json!({ "refId": ref_id })).await
    }

    pub async fn type_text(&self, ref_id: &str, text: &str) -> Result<BrowserActionResult, ClientError> {
        self.action("type", json!({ "refId": ref_id, "text": text })).await
    }

    async fn action(&self, kind: &str, mut extra: Value) -> Result<BrowserActionResult, ClientError> {
        if let Some(obj) = extra.as_object_mut() {
            obj.insert("handleId".into(), json!(self.info.handle_id));
            obj.insert("action".into(), json!(kind));
        }
        let val = self.client.call_simple("browser_action", extra).await?;
        serde_json::from_value(val)
            .map_err(|e| ClientError::Protocol(format!("invalid browser_action: {e}")))
    }

    pub async fn close(mut self) -> Result<(), ClientError> {
        self.closed = true;
        let _ = self
            .client
            .call_simple("handle_close", json!({ "handleId": self.info.handle_id }))
            .await?;
        Ok(())
    }
}

impl Drop for BrowserHandle {
    fn drop(&mut self) {
        if !self.closed {
            let client = self.client.clone();
            let hid = self.info.handle_id.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = client.call_simple("handle_close", json!({ "handleId": hid })).await;
                });
            }
        }
    }
}

async fn send_binary_stream(
    stream: &mut UnixStream,
    stream_id: u32,
    body: &[u8],
) -> Result<(), WireError> {
    let mut chunks = body.chunks(MAX_BINARY_CHUNK_DATA).peekable();
    while let Some(chunk) = chunks.next() {
        let fin = chunks.peek().is_none();
        write_frame(
            stream,
            &IpcFrame::BinaryChunk {
                stream_id,
                fin,
                data: chunk.to_vec(),
            },
        )
        .await?;
    }
    Ok(())
}

async fn read_reply_value(stream: &mut UnixStream, expected_id: &str) -> Result<Value, ClientError> {
    loop {
        let Some(frame) = read_frame(stream).await? else {
            return Err(ClientError::Protocol("connection closed waiting for reply".into()));
        };
        if let IpcFrame::Control(ControlMessage::Reply(rep)) = frame
            && rep.id == expected_id
        {
            if rep.ok {
                return Ok(rep.result.unwrap_or(Value::Null));
            }
            return Err(ClientError::Broker(rep.error.unwrap_or(IpcErrorBody {
                code: ErrorCode::Failed,
                message: "unknown runner error".into(),
                retryable: false,
                retry_after_sec: None,
            })));
        }
    }
}

async fn read_streaming_http_response(
    stream: &mut UnixStream,
    expected_id: &str,
) -> Result<BrokerHttpResponse, ClientError> {
    let mut head: Option<HttpResponseHead> = None;
    let mut body = Vec::new();
    let mut end_meta: Option<HttpResponseEnd> = None;

    loop {
        let Some(frame) = read_frame(stream).await? else {
            return Err(ClientError::Protocol("EOF during streaming http response".into()));
        };
        match frame {
            IpcFrame::Control(ControlMessage::Event(ev)) if ev.ref_id == expected_id => {
                if ev.event == "http_response_head" {
                    head = Some(
                        serde_json::from_value(ev.data)
                            .map_err(|e| ClientError::Protocol(format!("bad head: {e}")))?,
                    );
                } else if ev.event == "http_response_end" {
                    end_meta = Some(
                        serde_json::from_value(ev.data)
                            .map_err(|e| ClientError::Protocol(format!("bad end: {e}")))?,
                    );
                }
            }
            IpcFrame::BinaryChunk { stream_id, data, .. } => {
                if head.as_ref().is_some_and(|h| h.stream_id == stream_id) {
                    body.extend_from_slice(&data);
                }
            }
            IpcFrame::Control(ControlMessage::Reply(rep)) if rep.id == expected_id => {
                if !rep.ok {
                    return Err(ClientError::Broker(rep.error.unwrap_or(IpcErrorBody {
                        code: ErrorCode::Failed,
                        message: "http request failed".into(),
                        retryable: false,
                        retry_after_sec: None,
                    })));
                }
                let h = head.ok_or_else(|| ClientError::Protocol("missing http_response_head".into()))?;
                let e = end_meta.unwrap_or(HttpResponseEnd {
                    truncated: false,
                    budget_remaining: Default::default(),
                });
                return Ok(BrokerHttpResponse {
                    status: h.status,
                    headers: h.headers,
                    body,
                    truncated: e.truncated,
                    budget_remaining: e.budget_remaining,
                });
            }
            _ => {}
        }
    }
}

/// Resolves the `klavidor-agentd` Unix socket path using the process's real effective UID from
/// `/proc/self/status` (never trusting unexported `UID` shell vars).
pub fn resolve_socket_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_path) = std::env::var(ENV_AGENT_SOCK)
        && !env_path.is_empty()
    {
        return PathBuf::from(env_path);
    }
    if Path::new("/run/klavidor-agent/sandbox.sock").exists() {
        return PathBuf::from("/run/klavidor-agent/sandbox.sock");
    }
    let uid = read_effective_uid().unwrap_or(1000);
    PathBuf::from(format!("/run/klavidor-agent/users/{uid}/agent.sock"))
}

/// Resolves the operator-only `klavidor-agentd` admin Unix socket path (`KA-H09`).
pub fn resolve_admin_socket_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_path) = std::env::var("KLAVIDOR_ADMIN_SOCK")
        && !env_path.is_empty()
    {
        return PathBuf::from(env_path);
    }
    let agent_sock = resolve_socket_path(None);
    agent_sock
        .parent()
        .map(|p| p.join("admin.sock"))
        .unwrap_or_else(|| PathBuf::from("/run/klavidor-agent/admin.sock"))
}

fn read_effective_uid() -> Option<u32> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            // Format: Real Effective Saved Filesystem
            let mut cols = rest.split_whitespace();
            let _real = cols.next()?;
            let eff = cols.next()?;
            return eff.parse::<u32>().ok();
        }
    }
    None
}
