//! Streaming binary `ipc1` wire framing and protocol types (`docs/agent-access.md` §8).
//!
//! Frame layout:
//! ```text
//! Frame = u8(frame_type) ‖ u32be(payload_len) ‖ payload_bytes
//! ```
//! - `0x01`: UTF-8 JSON control frame (max `4 MiB`).
//! - `0x02`: Raw binary stream chunk (`u32be(stream_id) ‖ u8(flags: bit0 = FIN) ‖ bytes`, max `64 KiB` chunk data).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use klavidor_agent_policy::{ApprovalMode, NarrowedScope, SecurityClass, SessionBudgets};

/// Protocol version identifier reported in `hello`.
pub const IPC_PROTOCOL: &str = "ipc1";
/// Environment variable overriding the Unix socket path (for `dev-mock` and containers).
pub const ENV_AGENT_SOCK: &str = "KLAVIDOR_AGENT_SOCK";
/// Default non-secret dummy placeholder for third-party SDK constructors (`new Stripe()`, etc.).
pub const PLACEHOLDER_KEY: &str = "klavidor_broker_injected_do_not_use";

/// Frame type byte: JSON control message.
pub const FRAME_TYPE_JSON: u8 = 0x01;
/// Frame type byte: raw binary stream chunk (`u32be(stream_id) ‖ u8(flags) ‖ data`).
pub const FRAME_TYPE_BINARY_CHUNK: u8 = 0x02;

/// Binary chunk flag bit 0: end-of-stream (`FIN`).
pub const CHUNK_FLAG_FIN: u8 = 0x01;

/// Maximum JSON control frame payload size (`4 MiB`).
pub const MAX_CONTROL_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Maximum raw bytes carried in one `0x02` stream chunk (`64 KiB`).
pub const MAX_BINARY_CHUNK_DATA: usize = 64 * 1024;
/// Maximum total payload bytes of a `0x02` frame (`4 + 1 + 64 KiB`).
pub const MAX_BINARY_FRAME_BYTES: usize = 5 + MAX_BINARY_CHUNK_DATA;

/// Fixed error vocabulary exposed over `ipc1`, all SDKs, and MCP (§8.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Denied,
    NotAvailable,
    Busy,
    Paused,
    LeaseExpired,
    RunnerOffline,
    TimedOut,
    Cancelled,
    PolicyBlocked,
    BudgetExceeded,
    HumanTakeoverUnavailable,
    Failed,
}

/// Structured error returned on failed `ipc1` replies (never echoes any secret).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("{code:?}: {message}")]
pub struct IpcErrorBody {
    pub code: ErrorCode,
    pub message: String,
    #[serde(default)]
    pub retryable: bool,
    #[serde(default)]
    pub retry_after_sec: Option<u64>,
}

/// Wire-level framing / transport error.
#[derive(Debug, Error)]
pub enum WireError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unknown ipc1 frame type 0x{0:02x}")]
    UnknownFrameType(u8),
    #[error("frame length {0} exceeds maximum")]
    FrameTooLarge(usize),
    #[error("malformed binary chunk frame")]
    MalformedChunk,
    #[error("JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
}

/// A decoded `ipc1` frame.
#[derive(Clone, Debug, PartialEq)]
pub enum IpcFrame {
    Control(ControlMessage),
    BinaryChunk {
        stream_id: u32,
        fin: bool,
        data: Vec<u8>,
    },
}

/// JSON control messages carried inside `0x01` frames (§8.2).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ControlMessage {
    Request(IpcRequest),
    Event(IpcEvent),
    Reply(IpcReply),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IpcRequest {
    pub v: u8,
    pub id: String,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IpcEvent {
    pub v: u8,
    pub event: String,
    #[serde(rename = "ref")]
    pub ref_id: String,
    #[serde(default)]
    pub data: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IpcReply {
    pub v: u8,
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<IpcErrorBody>,
}

impl IpcReply {
    pub fn ok(id: impl Into<String>, result: Value) -> Self {
        IpcReply {
            v: 1,
            id: id.into(),
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: impl Into<String>, error: IpcErrorBody) -> Self {
        IpcReply {
            v: 1,
            id: id.into(),
            ok: false,
            result: None,
            error: Some(error),
        }
    }
}

/// Machine-readable descriptor returned by `list_allowed` / `describe_grant` (§7.2, §8.3).
/// Contains ZERO secrets and ONLY grants explicitly assigned to the calling `agent_id`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GrantDescriptor {
    pub handle: String,
    pub label: String,
    pub kind: String,
    pub class: SecurityClass,
    pub hosts: Vec<String>,
    pub approval_mode: ApprovalMode,
    #[serde(default)]
    pub preset_summary: String,
    #[serde(default)]
    pub allowed_methods: Vec<String>,
    #[serde(default)]
    pub path_templates: Vec<String>,
    #[serde(default)]
    pub graphql_mode: Option<String>,
    #[serde(default)]
    pub graphql_allowed_mutations: Vec<String>,
    #[serde(default)]
    pub body_constraint_summary: Vec<String>,
}

/// Result returned by `hello`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloResult {
    pub protocol: String,
    pub runner_version: String,
    pub agent_id: String,
    pub sandbox_verified: bool,
}

/// Result returned by `http_open` (includes full `effective_scope` so SDKs adapt to narrowing!).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HttpOpenResult {
    pub handle_id: String,
    pub request_id: String,
    pub expires_at: i64,
    pub effective_scope: NarrowedScope,
    #[serde(default)]
    pub downgraded_to_once: bool,
    #[serde(default)]
    pub downgraded_to_read_only: bool,
}

/// Metadata emitted in `http_response_head` before streaming `0x02` body chunks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponseHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub stream_id: u32,
}

/// Metadata emitted in `http_response_end` after the `FIN` chunk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponseEnd {
    pub truncated: bool,
    pub budget_remaining: SessionBudgets,
}

/// Result returned by `profile_run`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRunResult {
    pub exit_code: i32,
    pub timed_out: bool,
    pub duration_ms: u64,
}

/// Result returned by `browser_sign_in`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSignInResult {
    pub handle_id: String,
    pub current_url: String,
    pub mode: String,
    #[serde(default)]
    pub cdp_ws_path: Option<String>,
}

/// Safe semantic accessibility snapshot node returned by `browser_action(snapshot)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessibilityNode {
    pub ref_id: String,
    pub role: String,
    pub name: String,
    #[serde(default)]
    pub redacted: bool,
}

/// Result returned by `browser_action` — always marks `untrusted_content: true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserActionResult {
    pub url: String,
    pub title: String,
    #[serde(default)]
    pub snapshot: Option<Vec<AccessibilityNode>>,
    pub untrusted_content: bool,
}

/// Pending status object returned when `wait: false` or MCP wait window hands off.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRequestResult {
    pub status: String,
    pub request_id: String,
    pub poll_wait_ms: u64,
}

/// Helper for `profile_run` parameters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProfileRunParams {
    pub profile: String,
    #[serde(default)]
    pub args: BTreeMap<String, Value>,
    #[serde(default)]
    pub cwd: Option<String>,
    pub reason: String,
    #[serde(default = "default_true")]
    pub wait: bool,
}

fn default_true() -> bool {
    true
}

/// Writes one `IpcFrame` to an async stream (`u8(type) ‖ u32be(len) ‖ payload`).
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &IpcFrame,
) -> Result<(), WireError> {
    match frame {
        IpcFrame::Control(msg) => {
            let json = serde_json::to_vec(msg)?;
            if json.len() > MAX_CONTROL_FRAME_BYTES {
                return Err(WireError::FrameTooLarge(json.len()));
            }
            let len = u32::try_from(json.len()).map_err(|_| WireError::FrameTooLarge(json.len()))?;
            let mut hdr = [0u8; 5];
            hdr[0] = FRAME_TYPE_JSON;
            hdr[1..5].copy_from_slice(&len.to_be_bytes());
            writer.write_all(&hdr).await?;
            writer.write_all(&json).await?;
            writer.flush().await?;
            Ok(())
        }
        IpcFrame::BinaryChunk {
            stream_id,
            fin,
            data,
        } => {
            if data.len() > MAX_BINARY_CHUNK_DATA {
                return Err(WireError::FrameTooLarge(data.len()));
            }
            let total_len = 5 + data.len();
            let len = u32::try_from(total_len).map_err(|_| WireError::FrameTooLarge(total_len))?;
            let mut hdr = [0u8; 10];
            hdr[0] = FRAME_TYPE_BINARY_CHUNK;
            hdr[1..5].copy_from_slice(&len.to_be_bytes());
            hdr[5..9].copy_from_slice(&stream_id.to_be_bytes());
            hdr[9] = if *fin { CHUNK_FLAG_FIN } else { 0 };
            writer.write_all(&hdr).await?;
            if !data.is_empty() {
                writer.write_all(data).await?;
            }
            writer.flush().await?;
            Ok(())
        }
    }
}

/// Reads one `IpcFrame` from an async stream, returning `Ok(None)` cleanly on EOF.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<IpcFrame>, WireError> {
    let mut hdr = [0u8; 5];
    match reader.read_exact(&mut hdr[..1]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(WireError::Io(e)),
    }
    reader.read_exact(&mut hdr[1..5]).await?;
    let frame_type = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    match frame_type {
        FRAME_TYPE_JSON => {
            if len == 0 || len > MAX_CONTROL_FRAME_BYTES {
                return Err(WireError::FrameTooLarge(len));
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await?;
            let msg: ControlMessage = serde_json::from_slice(&buf)?;
            Ok(Some(IpcFrame::Control(msg)))
        }
        FRAME_TYPE_BINARY_CHUNK => {
            if !(5..=MAX_BINARY_FRAME_BYTES).contains(&len) {
                return Err(WireError::FrameTooLarge(len));
            }
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).await?;
            let stream_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
            let flags = buf[4];
            if flags & !CHUNK_FLAG_FIN != 0 {
                return Err(WireError::MalformedChunk);
            }
            Ok(Some(IpcFrame::BinaryChunk {
                stream_id,
                fin: (flags & CHUNK_FLAG_FIN) != 0,
                data: buf[5..].to_vec(),
            }))
        }
        other => Err(WireError::UnknownFrameType(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn streaming_control_and_binary_frames_round_trip() {
        let (mut a, mut b) = tokio::io::duplex(256 * 1024);

        let req = IpcFrame::Control(ControlMessage::Request(IpcRequest {
            v: 1,
            id: "r1".into(),
            method: "hello".into(),
            params: json!({"agent": "release-bot"}),
        }));
        let chunk = IpcFrame::BinaryChunk {
            stream_id: 42,
            fin: true,
            data: b"streaming sse payload".to_vec(),
        };

        write_frame(&mut a, &req).await.expect("write req");
        write_frame(&mut a, &chunk).await.expect("write chunk");
        drop(a);

        assert_eq!(read_frame(&mut b).await.expect("read1"), Some(req));
        assert_eq!(read_frame(&mut b).await.expect("read2"), Some(chunk));
        assert_eq!(read_frame(&mut b).await.expect("eof"), None);
    }

    #[tokio::test]
    async fn oversized_frames_are_rejected_before_allocation() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let huge = ((MAX_CONTROL_FRAME_BYTES as u32) + 1).to_be_bytes();
        a.write_all(&[FRAME_TYPE_JSON, huge[0], huge[1], huge[2], huge[3]])
            .await
            .expect("hdr");
        let err = read_frame(&mut b).await.expect_err("must reject");
        assert!(matches!(err, WireError::FrameTooLarge(_)));
    }
}
