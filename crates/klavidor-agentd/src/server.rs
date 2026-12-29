//! Core `ipc1` Unix socket server (`AgentRunnerServer`), `ApprovalBackend` (`DevMockApprover` +
//! `RemoteKlavidorApprover`), per-handle non-blocking concurrency + instant cancellation,
//! `0600` socket + `SO_PEERCRED` UID authorization + 32-connection cap, background idle/expiry
//! reaper, real `wait: false` + `request_status(waitMs)` long-poll, inline WYSIWYS step-up with
//! full `path?query` binding and narrowing enforcement, hash-chained bounded audit log, and
//! connection-scoped local Stop (`docs/agent-access.md` §§8–10).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify, Semaphore, broadcast, oneshot};

use klavidor_agent_ipc::{
    BrowserActionResult, BrowserSignInResult, ControlMessage, ErrorCode, GrantDescriptor,
    HelloResult, HttpOpenResult, HttpResponseEnd, HttpResponseHead, IPC_PROTOCOL, IpcErrorBody,
    IpcEvent, IpcFrame, IpcReply, IpcRequest, MAX_BINARY_CHUNK_DATA, PendingRequestResult,
    read_frame, write_frame,
};
use klavidor_agent_policy::{
    BudgetTracker, GrantPolicy, NarrowedScope, SecurityClass, profile::AgentProfile,
};

use crate::{
    broker::{BrokerSecret, HttpBrokerSession},
    browser::{CleanRoomManager, sanitize_accessibility_snapshot, validate_browser_goto},
    cgroup::{
        DesktopPillStatus, PillSessionSummary, WorkerCgroup, discover_self_cgroup,
        publish_pill_status, verify_unix_peer,
    },
    class_a::build_git_sshsig_signing_data,
    profile_exec::{
        execute_profile, hash_workspace_tree, validate_profile_relpath_args, verify_working_dir,
    },
    proxy::generate_standin_token,
    remote::agent_wire_id,
    scrubber::SecretScrubber,
    slab::{DEFAULT_SLAB_BYTES, SecretSlab, SlabSecret},
};

/// Maximum concurrent queued requests per `agent_id` (§8.3).
pub const MAX_AGENT_QUEUE_DEPTH: usize = 4;
/// Maximum concurrent `ipc1` Unix socket connections per daemon (§8.1).
pub const MAX_CONCURRENT_CONNECTIONS: usize = 32;
/// Maximum concurrent `ipc1` Unix socket connections from a single peer PID (`KA-M07`).
pub const MAX_CONNS_PER_PID: usize = 8;
/// Maximum detached `http_open(wait: false)` pending requests per connection (`KA-H10`).
pub const MAX_PENDING_PER_CONNECTION: usize = 8;
/// Anti-enumeration pacing on `not_available` (150ms ±20ms jitter, §8.4).
pub const NOT_AVAILABLE_PACING_MS: u64 = 150;
/// Maximum retained audit records in memory ring buffer.
const MAX_AUDIT_RECORDS: usize = 2_000;
/// Idle timeout waiting for the next IPC control frame on a connection (`KA-M07`).
const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// Per-chunk timeout while reading a `bodyStreamId` binary upload stream (`KA-M07`).
const STREAM_CHUNK_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// How often the runner looks for a phone's Stop while there is something to stop, or a pause to lift.
const PHONE_POLL_BUSY: Duration = Duration::from_secs(3);
/// How often it looks otherwise: for approver updates and lease refreshes.
const PHONE_POLL_IDLE: Duration = Duration::from_secs(30);

/// Request passed from the runner server to an [`ApprovalBackend`].
#[derive(Clone, Debug)]
pub struct ApprovalQuery {
    pub request_id: String,
    pub connection_id: String,
    pub agent_id: String,
    pub grant_handle: String,
    pub action_kind: String,
    pub target_host: String,
    pub reason: String,
    pub duration_sec: Option<u32>,
    pub raw_cdp_requested: bool,
    pub inline_wysiwys_stepup: bool,
    pub profile_or_policy_hash: [u8; 32],
    pub action_digest: Option<[u8; 32]>,
    pub summary_fields: Vec<(String, String)>,
    pub sandbox_verified: bool,
    pub action_payload_kind: u8,
    pub action_payload_bytes: Vec<u8>,
}

/// What a phone's command is about. The ids are the ones the runner put in its signed requests
/// (`AgentRequestBody`), so a phone can only name an agent or a request it has seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandTarget {
    Everything,
    Agent([u8; 16]),
    Request([u8; 16]),
}

impl CommandTarget {
    fn covers(self, agent: &[u8; 16], request: &[u8; 16]) -> bool {
        match self {
            CommandTarget::Everything => true,
            CommandTarget::Agent(id) => id == *agent,
            CommandTarget::Request(id) => id == *request,
        }
    }
}

/// A verified `RunnerControl` the server has to act on (Section 5.5). `LeaseRefresh` is not here:
/// the backend keeps the lease itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhoneCommand {
    Stop(CommandTarget),
    Unpause(CommandTarget),
}

/// Decision returned by an [`ApprovalBackend`].
pub struct ApprovalOutcome {
    pub approved: bool,
    pub pause_10m: bool,
    pub expires_at: i64,
    pub narrowed_scope: Option<NarrowedScope>,
    pub downgraded_to_once: bool,
    pub downgraded_to_read_only: bool,
    pub raw_cdp_granted: bool,
    pub pinned_local_allowed: bool,
    pub secret_primary: Option<SlabSecret>,
    pub secret_secondary: Option<SlabSecret>,
}

impl core::fmt::Debug for ApprovalOutcome {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ApprovalOutcome")
            .field("approved", &self.approved)
            .field("pause_10m", &self.pause_10m)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Pluggable approval backend (`DevMockApprover` for Phase 3 local dev/CI, or real `agent1`
/// phone approval via Klavidor Server).
pub trait ApprovalBackend: Send + Sync + core::fmt::Debug {
    fn list_grants_for_agent(&self, agent_slug: &str) -> Vec<GrantDescriptor>;
    fn get_grant(&self, agent_slug: &str, handle: &str) -> Option<GrantPolicy>;
    fn get_profile(&self, profile_id: &str) -> Option<AgentProfile>;
    fn is_lease_expired(&self) -> bool;
    fn approve(
        &self,
        slab: &Arc<SecretSlab>,
        query: ApprovalQuery,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ApprovalOutcome, IpcErrorBody>> + Send + '_>,
    >;

    /// Fetches and verifies what the phones sent since the last call, in the order to act on it.
    /// A backend that has no phone behind it has nothing to say.
    fn poll_phone_commands(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<PhoneCommand>, IpcErrorBody>> + Send + '_>,
    > {
        Box::pin(async { Ok(Vec::new()) })
    }
}

pub use ApprovalBackend as RunnerApprovalBackend;

/// Behavior mode for [`DevMockApprover`] (Phase 3 local dev & CI testkit).
#[derive(Clone, Debug)]
pub enum MockDecisionMode {
    ApproveAll,
    ApproveDowngradedOnce,
    ApproveReadOnly,
    Deny,
    DenyAndPause10m,
    LeaseExpired,
    DelayMs(u64),
}

struct MockGrantEntry {
    policy: GrantPolicy,
    secret: Vec<u8>,
    secondary: Option<Vec<u8>>,
    allowed_agents: Option<Vec<String>>,
}

impl core::fmt::Debug for MockGrantEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MockGrantEntry")
            .field("handle", &self.policy.handle)
            .finish_non_exhaustive()
    }
}

/// In-memory Phase 3 mock approver holding strictly fake fixture credentials (never touches any
/// real vault). Uses `std::sync::RwLock` so sync reads/writes never silently fail under contention.
#[derive(Debug)]
pub struct DevMockApprover {
    grants: RwLock<HashMap<String, MockGrantEntry>>,
    profiles: RwLock<HashMap<String, AgentProfile>>,
    mode: RwLock<MockDecisionMode>,
    phone_commands: StdMutex<Vec<PhoneCommand>>,
}

impl DevMockApprover {
    pub fn new() -> Arc<Self> {
        Arc::new(DevMockApprover {
            grants: RwLock::new(HashMap::new()),
            profiles: RwLock::new(HashMap::new()),
            mode: RwLock::new(MockDecisionMode::ApproveAll),
            phone_commands: StdMutex::new(Vec::new()),
        })
    }

    pub fn add_grant_sync(
        &self,
        policy: GrantPolicy,
        secret: Vec<u8>,
        secondary: Option<Vec<u8>>,
    ) {
        self.add_grant_for_agents_sync(policy, secret, secondary, None);
    }

    pub fn add_grant_for_agents_sync(
        &self,
        policy: GrantPolicy,
        secret: Vec<u8>,
        secondary: Option<Vec<u8>>,
        allowed_agents: Option<Vec<String>>,
    ) {
        let mut g = self.grants.write().unwrap_or_else(|e| e.into_inner());
        g.insert(
            policy.handle.clone(),
            MockGrantEntry {
                policy,
                secret,
                secondary,
                allowed_agents,
            },
        );
    }

    pub fn add_profile_sync(&self, profile: AgentProfile) {
        let mut p = self.profiles.write().unwrap_or_else(|e| e.into_inner());
        p.insert(profile.profile_id.clone(), profile);
    }

    /// Queues a command as if a phone had sent it.
    pub fn send_phone_command_sync(&self, command: PhoneCommand) {
        self.phone_commands
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(command);
    }

    pub fn set_mode_sync(&self, mode: MockDecisionMode) {
        let mut m = self.mode.write().unwrap_or_else(|e| e.into_inner());
        *m = mode;
    }
}

impl ApprovalBackend for DevMockApprover {
    fn list_grants_for_agent(&self, agent_slug: &str) -> Vec<GrantDescriptor> {
        let guard = self.grants.read().unwrap_or_else(|e| e.into_inner());
        guard
            .values()
            .filter(|e| {
                e.allowed_agents
                    .as_ref()
                    .is_none_or(|list| list.iter().any(|a| a == agent_slug))
            })
            .map(|e| grant_to_descriptor(&e.policy))
            .collect()
    }

    fn get_grant(&self, agent_slug: &str, handle: &str) -> Option<GrantPolicy> {
        let guard = self.grants.read().unwrap_or_else(|e| e.into_inner());
        let entry = guard.get(handle)?;
        if let Some(allowed) = &entry.allowed_agents
            && !allowed.iter().any(|a| a == agent_slug)
        {
            return None;
        }
        Some(entry.policy.clone())
    }

    fn get_profile(&self, profile_id: &str) -> Option<AgentProfile> {
        let guard = self.profiles.read().unwrap_or_else(|e| e.into_inner());
        guard.get(profile_id).cloned()
    }

    fn is_lease_expired(&self) -> bool {
        let guard = self.mode.read().unwrap_or_else(|e| e.into_inner());
        matches!(*guard, MockDecisionMode::LeaseExpired)
    }

    fn poll_phone_commands(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<PhoneCommand>, IpcErrorBody>> + Send + '_>,
    > {
        let commands =
            std::mem::take(&mut *self.phone_commands.lock().unwrap_or_else(|e| e.into_inner()));
        Box::pin(async move { Ok(commands) })
    }

    fn approve(
        &self,
        slab: &Arc<SecretSlab>,
        query: ApprovalQuery,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ApprovalOutcome, IpcErrorBody>> + Send + '_>,
    > {
        let slab = Arc::clone(slab);
        Box::pin(async move {
            let mode = self.mode.read().unwrap_or_else(|e| e.into_inner()).clone();
            if let MockDecisionMode::DelayMs(ms) = mode {
                tokio::time::sleep(Duration::from_millis(ms)).await;
            }
            if matches!(mode, MockDecisionMode::LeaseExpired) {
                return Err(IpcErrorBody {
                    code: ErrorCode::LeaseExpired,
                    message: "7-day phone check-in expired — open Klavidor on your phone to refresh"
                        .into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            }
            if matches!(mode, MockDecisionMode::Deny) {
                return Ok(ApprovalOutcome {
                    approved: false,
                    pause_10m: false,
                    expires_at: 0,
                    narrowed_scope: None,
                    downgraded_to_once: false,
                    downgraded_to_read_only: false,
                    raw_cdp_granted: false,
                    pinned_local_allowed: false,
                    secret_primary: None,
                    secret_secondary: None,
                });
            }
            if matches!(mode, MockDecisionMode::DenyAndPause10m) {
                return Ok(ApprovalOutcome {
                    approved: false,
                    pause_10m: true,
                    expires_at: 0,
                    narrowed_scope: None,
                    downgraded_to_once: false,
                    downgraded_to_read_only: false,
                    raw_cdp_granted: false,
                    pinned_local_allowed: false,
                    secret_primary: None,
                    secret_secondary: None,
                });
            }

            let (policy, secret_bytes, secondary_bytes) = {
                let guard = self.grants.read().unwrap_or_else(|e| e.into_inner());
                let Some(entry) = guard.get(&query.grant_handle) else {
                    return Err(IpcErrorBody {
                        code: ErrorCode::NotAvailable,
                        message: "requested capability is not available".into(),
                        retryable: false,
                        retry_after_sec: None,
                    });
                };
                if let Some(allowed) = &entry.allowed_agents
                    && !allowed.iter().any(|a| a == &query.agent_id)
                {
                    return Err(IpcErrorBody {
                        code: ErrorCode::NotAvailable,
                        message: "requested capability is not available".into(),
                        retryable: false,
                        retry_after_sec: None,
                    });
                }
                (
                    entry.policy.clone(),
                    entry.secret.clone(),
                    entry.secondary.clone(),
                )
            };

            let mut scope = NarrowedScope {
                budgets: policy.budgets.clone(),
                idle_timeout_sec: policy.idle_timeout_sec,
                http: policy.http.clone(),
                browser: policy.browser.clone(),
            };
            let downgraded_to_once = matches!(mode, MockDecisionMode::ApproveDowngradedOnce);
            let downgraded_to_read_only = matches!(mode, MockDecisionMode::ApproveReadOnly);
            scope.apply_narrowing_flags(downgraded_to_once, downgraded_to_read_only);

            let primary = slab.store(&secret_bytes).map_err(|_| IpcErrorBody {
                code: ErrorCode::Failed,
                message: "secret slab exhausted".into(),
                retryable: false,
                retry_after_sec: None,
            })?;
            let secondary = match &secondary_bytes {
                Some(sec) => Some(slab.store(sec).map_err(|_| IpcErrorBody {
                    code: ErrorCode::Failed,
                    message: "secret slab exhausted".into(),
                    retryable: false,
                    retry_after_sec: None,
                })?),
                None => None,
            };
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            let dur = i64::from(query.duration_sec.unwrap_or(policy.max_duration_sec).min(3600));
            let raw_cdp_granted = query.raw_cdp_requested
                && scope.browser.as_ref().is_some_and(|b| b.allow_raw_cdp);
            let pinned_local_allowed = scope.http.as_ref().is_some_and(|h| h.pinned_local.is_some());
            Ok(ApprovalOutcome {
                approved: true,
                pause_10m: false,
                expires_at: now + dur,
                narrowed_scope: Some(scope),
                downgraded_to_once,
                downgraded_to_read_only,
                raw_cdp_granted,
                pinned_local_allowed,
                secret_primary: Some(primary),
                secret_secondary: secondary,
            })
        })
    }
}

/// Local tamper-evident audit entry persisted by `klavidor-agentd` (exportable as JSONL / OCSF).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LocalAuditRecord {
    pub seq: u64,
    pub prev_hash: String,
    pub record_hash: String,
    pub timestamp: i64,
    pub agent_id: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub calls_made: u32,
    pub writes_made: u32,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
}

/// Non-secret human diagnostic record returned by `klavidor-agent doctor` / `debug-last`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiagnosticEntry {
    pub timestamp: i64,
    pub agent_id: String,
    pub method: String,
    pub code: ErrorCode,
    pub detail: String,
}

struct ActiveBrowserState {
    policy: klavidor_agent_policy::BrowserPolicy,
    current_url: String,
    _permit: tokio::sync::OwnedSemaphorePermit,
    actions_taken: u32,
}

enum SessionHandleState {
    Http(Box<HttpBrokerSession>),
    Browser(ActiveBrowserState),
}

/// Per-handle wrapper holding immutable metadata, lock-free cancellation & idle timestamp, and
/// a **per-handle** async mutex so an in-flight HTTP call NEVER blocks other handles or `stop`!
struct ActiveHandle {
    connection_id: String,
    agent_id: String,
    /// The approval request that opened it, as a phone names it in a Stop.
    request_id: [u8; 16],
    grant_handle: String,
    target_host: String,
    class: SecurityClass,
    expires_at: i64,
    idle_timeout_sec: i64,
    last_used_at: AtomicI64,
    cancelled: AtomicBool,
    cancel_notify: Notify,
    state: Mutex<SessionHandleState>,
}

impl ActiveHandle {
    fn is_expired_or_idle(&self, now: i64) -> bool {
        if now >= self.expires_at {
            return true;
        }
        let last = self.last_used_at.load(Ordering::Relaxed);
        self.idle_timeout_sec > 0 && now.saturating_sub(last) >= self.idle_timeout_sec
    }

    fn touch(&self, now: i64) {
        self.last_used_at.store(now, Ordering::Relaxed);
    }

    fn trigger_cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.cancel_notify.notify_waiters();
    }
}

/// Tracks a non-blocking `wait: false` approval request so `request_status(requestId, waitMs)`
/// can long-poll cleanly without cancelling or fabricating fake IDs!
struct PendingRequestEntry {
    connection_id: String,
    notify: Notify,
    outcome: Mutex<Option<Result<Value, IpcErrorBody>>>,
}

/// A pause, and the agent whose denial brought it: the gate of its UID is paused with it, and both
/// open again when the phone unpauses that agent.
struct GatePause {
    until: i64,
    agent: [u8; 16],
}

/// Follows the Stops of the phones from the moment a request is made until its work is done, so that
/// none is missed between the approval and the session it opens.
struct StopWatch {
    stops: broadcast::Receiver<CommandTarget>,
    agent: [u8; 16],
    request: [u8; 16],
    stopped: bool,
}

impl StopWatch {
    /// Resolves when a phone stops this request, its agent or everything.
    async fn stopped(&mut self) {
        while !self.stopped {
            match self.stops.recv().await {
                Ok(target) => self.stopped = target.covers(&self.agent, &self.request),
                // Too many at once to know them all: one of them may have meant this
                Err(broadcast::error::RecvError::Lagged(_)) => self.stopped = true,
                Err(broadcast::error::RecvError::Closed) => std::future::pending().await,
            }
        }
    }

    fn was_stopped(&mut self) -> bool {
        while !self.stopped {
            match self.stops.try_recv() {
                Ok(target) => self.stopped = target.covers(&self.agent, &self.request),
                Err(broadcast::error::TryRecvError::Lagged(_)) => self.stopped = true,
                Err(_) => break,
            }
        }
        self.stopped
    }

    fn check(&mut self) -> Result<(), IpcErrorBody> {
        if self.was_stopped() {
            Err(stopped_from_phone())
        } else {
            Ok(())
        }
    }

    /// `work`, given up as soon as it is stopped.
    async fn unless_stopped<T>(&mut self, work: impl Future<Output = T>) -> Result<T, IpcErrorBody> {
        tokio::select! {
            biased;
            () = self.stopped() => Err(stopped_from_phone()),
            done = work => Ok(done),
        }
    }
}

fn stopped_from_phone() -> IpcErrorBody {
    IpcErrorBody {
        code: ErrorCode::Cancelled,
        message: "stopped from the phone".into(),
        retryable: false,
        retry_after_sec: None,
    }
}

struct AgentGate {
    phone_prompt_lock: Arc<Mutex<()>>,
    queue_slots: Arc<Semaphore>,
    paused: Mutex<Option<GatePause>>,
    rapid_denials: Mutex<Vec<i64>>,
}

impl AgentGate {
    fn new() -> Arc<Self> {
        Arc::new(AgentGate {
            phone_prompt_lock: Arc::new(Mutex::new(())),
            queue_slots: Arc::new(Semaphore::new(MAX_AGENT_QUEUE_DEPTH)),
            paused: Mutex::new(None),
            rapid_denials: Mutex::new(Vec::new()),
        })
    }
}

/// Per-connection liveness tracker so detached `wait: false` approval tasks cancel on EOF
/// and never orphan live `SlabSecret` handles (`KA-H10`).
struct ConnLifecycle {
    alive: AtomicBool,
    cancel_notify: Notify,
}

impl ConnLifecycle {
    fn new() -> Arc<Self> {
        Arc::new(ConnLifecycle {
            alive: AtomicBool::new(true),
            cancel_notify: Notify::new(),
        })
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    fn cancel(&self) {
        self.alive.store(false, Ordering::SeqCst);
        self.cancel_notify.notify_waiters();
    }
}

/// RAII guard tracking concurrent connections per peer PID (`KA-M07`).
#[derive(Debug)]
struct PidConnGuard {
    pid: u32,
    counts: Arc<StdMutex<HashMap<u32, usize>>>,
}

impl PidConnGuard {
    fn try_acquire(counts: &Arc<StdMutex<HashMap<u32, usize>>>, pid: u32) -> Option<Self> {
        let mut map = counts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(pid).or_insert(0);
        if *entry >= MAX_CONNS_PER_PID {
            return None;
        }
        *entry += 1;
        Some(PidConnGuard {
            pid,
            counts: Arc::clone(counts),
        })
    }
}

impl Drop for PidConnGuard {
    fn drop(&mut self) {
        let mut map = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&self.pid) {
            if *count <= 1 {
                map.remove(&self.pid);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Core runner `ipc1` Unix socket server.
pub struct AgentRunnerServer {
    slab: Arc<SecretSlab>,
    approver: Arc<dyn ApprovalBackend>,
    browser_mgr: CleanRoomManager,
    conn_slots: Arc<Semaphore>,
    pid_conn_counts: Arc<StdMutex<HashMap<u32, usize>>>,
    sandbox_dir: RwLock<Option<PathBuf>>,
    sandbox_listeners: Mutex<HashMap<String, (PathBuf, oneshot::Sender<()>)>>,
    active_connections: RwLock<HashMap<String, Arc<ConnLifecycle>>>,
    handles: RwLock<HashMap<String, Arc<ActiveHandle>>>,
    pending_requests: Mutex<HashMap<String, Arc<PendingRequestEntry>>>,
    agent_gates: Mutex<HashMap<String, Arc<AgentGate>>>,
    stops: broadcast::Sender<CommandTarget>,
    audit_log: Mutex<VecDeque<LocalAuditRecord>>,
    audit_seq: AtomicU32,
    diagnostics: Mutex<Vec<DiagnosticEntry>>,
    pill_path: Option<PathBuf>,
    authorized_uid: Option<u32>,
    allow_test_loopback: bool,
    pinned_test_addr: Option<SocketAddr>,
    next_stream_id: AtomicU32,
    pacing_ms: u64,
}

impl core::fmt::Debug for AgentRunnerServer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AgentRunnerServer")
            .field("slab", &self.slab)
            .finish_non_exhaustive()
    }
}

impl AgentRunnerServer {
    pub fn new(approver: Arc<dyn ApprovalBackend>, strict_mlock: bool) -> std::io::Result<Arc<Self>> {
        let slab = SecretSlab::new(DEFAULT_SLAB_BYTES, strict_mlock)?;
        Ok(Arc::new(AgentRunnerServer {
            slab,
            approver,
            browser_mgr: CleanRoomManager::default(),
            conn_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
            pid_conn_counts: Arc::new(StdMutex::new(HashMap::new())),
            sandbox_dir: RwLock::new(None),
            sandbox_listeners: Mutex::new(HashMap::new()),
            active_connections: RwLock::new(HashMap::new()),
            handles: RwLock::new(HashMap::new()),
            pending_requests: Mutex::new(HashMap::new()),
            agent_gates: Mutex::new(HashMap::new()),
            stops: broadcast::Sender::new(64),
            audit_log: Mutex::new(VecDeque::with_capacity(256)),
            audit_seq: AtomicU32::new(0),
            diagnostics: Mutex::new(Vec::new()),
            pill_path: None,
            authorized_uid: Some(current_effective_uid()),
            allow_test_loopback: false,
            pinned_test_addr: None,
            next_stream_id: AtomicU32::new(100),
            pacing_ms: NOT_AVAILABLE_PACING_MS,
        }))
    }

    pub fn with_test_options(
        mut self,
        allow_loopback: bool,
        pinned_addr: Option<SocketAddr>,
        pacing_ms: u64,
    ) -> Self {
        self.allow_test_loopback = allow_loopback;
        self.pinned_test_addr = pinned_addr;
        self.pacing_ms = pacing_ms;
        self
    }

    pub fn with_pill_path(mut self, path: PathBuf) -> Self {
        self.pill_path = Some(path);
        self
    }

    pub fn with_authorized_uid(mut self, uid: Option<u32>) -> Self {
        self.authorized_uid = uid;
        self
    }

    pub fn with_sandbox_dir(self, dir: PathBuf) -> Self {
        *self.sandbox_dir.write().unwrap_or_else(|e| e.into_inner()) = Some(dir);
        self
    }

    pub fn available_connection_slots(&self) -> usize {
        self.conn_slots.available_permits()
    }

    pub async fn audit_records(&self) -> Vec<LocalAuditRecord> {
        self.audit_log.lock().await.iter().cloned().collect()
    }

    pub async fn recent_diagnostics(&self) -> Vec<DiagnosticEntry> {
        self.diagnostics.lock().await.clone()
    }

    /// Asks the backend what the phones sent, and does it.
    pub async fn poll_phone(&self) -> Result<(), IpcErrorBody> {
        let lease_was_expired = self.approver.is_lease_expired();
        for command in self.approver.poll_phone_commands().await? {
            match command {
                PhoneCommand::Stop(target) => {
                    // First whoever waits for an approval or is at work, then the open sessions: a
                    // session that opens in between looks once more at the first (`StopWatch`)
                    let _ = self.stops.send(target);
                    let sessions = self
                        .stop_handles_where("stopped_remote", |_, h| {
                            target.covers(&agent_wire_id(&h.agent_id), &h.request_id)
                        })
                        .await;
                    tracing::info!(sessions, "stopped from the phone");
                }
                PhoneCommand::Unpause(target) => self.unpause(target).await,
            }
        }
        if lease_was_expired != self.approver.is_lease_expired() {
            self.refresh_pill().await;
        }
        Ok(())
    }

    async fn unpause(&self, target: CommandTarget) {
        let gates: Vec<_> = self.agent_gates.lock().await.values().cloned().collect();
        for gate in gates {
            let mut paused = gate.paused.lock().await;
            if paused.as_ref().is_some_and(|p| match target {
                CommandTarget::Everything => true,
                CommandTarget::Agent(id) => id == p.agent,
                CommandTarget::Request(_) => false,
            }) {
                *paused = None;
            }
        }
    }

    /// Whether a command from a phone would change anything right now.
    async fn waits_for_phone(&self) -> bool {
        // Every request keeps a `StopWatch` from its approval until its work is done
        if self.stops.receiver_count() > 0
            || !self.handles.read().unwrap_or_else(|e| e.into_inner()).is_empty()
        {
            return true;
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let gates: Vec<_> = self.agent_gates.lock().await.values().cloned().collect();
        for gate in gates {
            if gate.paused.lock().await.as_ref().is_some_and(|p| now < p.until) {
                return true;
            }
        }
        false
    }

    /// Looks for the phones' commands for as long as the runner serves: often while there is work,
    /// seldom otherwise, and ever more seldom while the server can't be reached.
    async fn follow_phone(&self) {
        let mut look = tokio::time::interval(PHONE_POLL_BUSY);
        look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut next = tokio::time::Instant::now();
        let mut failures = 0u32;
        loop {
            look.tick().await;
            if tokio::time::Instant::now() < next
                && (failures > 0 || !self.waits_for_phone().await)
            {
                continue;
            }
            let wait = match self.poll_phone().await {
                Ok(()) => {
                    failures = 0;
                    PHONE_POLL_IDLE
                }
                Err(e) => {
                    if failures == 0 {
                        tracing::warn!(error = %e, "cannot look for the phone's commands");
                    }
                    failures = failures.saturating_add(1);
                    (PHONE_POLL_BUSY * 2u32.saturating_pow(failures.min(4))).min(PHONE_POLL_IDLE)
                }
            };
            next = tokio::time::Instant::now() + wait;
        }
    }

    /// Serves `ipc1` connections on `socket_path` (hardened `0600`, `SO_PEERCRED` UID check,
    /// max 32 connections, per-PID cap, and 5s background handle reaper) until `shutdown` fires.
    pub async fn serve_unix(
        self: Arc<Self>,
        socket_path: &Path,
        sandbox_bound_agent: Option<String>,
        shutdown: oneshot::Receiver<()>,
    ) -> std::io::Result<()> {
        if sandbox_bound_agent.is_none() {
            let mut sb = self.sandbox_dir.write().unwrap_or_else(|e| e.into_inner());
            if sb.is_none() {
                *sb = Some(
                    socket_path
                        .parent()
                        .map(|p| p.join("sandboxes"))
                        .unwrap_or_else(|| PathBuf::from("/run/klavidor-agent/sandboxes")),
                );
            }
        }
        if socket_path.exists() {
            let _ = std::fs::remove_file(socket_path);
        }
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
            // Restrict newly created runner socket directory (skip /tmp itself).
            if parent != Path::new("/tmp") && parent != Path::new("/var/tmp") {
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let listener = UnixListener::bind(socket_path)?;
        // Immediately lock Unix socket permissions to owner-only (`0600`)!
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
        self.serve_unix_listener(
            listener,
            socket_path.to_path_buf(),
            sandbox_bound_agent,
            shutdown,
        )
        .await
    }

    /// Serves `ipc1` connections on a per-agent daemon-verified sandbox socket (`KA-M09`).
    pub async fn serve_unix_bound(
        self: Arc<Self>,
        socket_path: &Path,
        agent: String,
        shutdown: oneshot::Receiver<()>,
    ) -> std::io::Result<()> {
        self.serve_unix(socket_path, Some(agent), shutdown).await
    }

    async fn serve_unix_listener(
        self: Arc<Self>,
        listener: UnixListener,
        socket_path: PathBuf,
        sandbox_bound_agent: Option<String>,
        mut shutdown: oneshot::Receiver<()>,
    ) -> std::io::Result<()> {
        // Background handle expiry & idle-timeout reaper (runs every 5s on main listener only).
        let reaper_handle = if sandbox_bound_agent.is_none() {
            let reaper_srv = Arc::clone(&self);
            Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(5));
                loop {
                    interval.tick().await;
                    reaper_srv.reap_expired_handles().await;
                }
            }))
        } else {
            None
        };
        let phone_handle = if sandbox_bound_agent.is_none() {
            let phone_srv = Arc::clone(&self);
            Some(tokio::spawn(async move { phone_srv.follow_phone().await }))
        } else {
            None
        };

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    for h in [reaper_handle, phone_handle].into_iter().flatten() {
                        h.abort();
                    }
                    if sandbox_bound_agent.is_none() {
                        let drained: Vec<_> = {
                            let mut guard = self.sandbox_listeners.lock().await;
                            guard.drain().collect()
                        };
                        for (_, (path, tx)) in drained {
                            let _ = tx.send(());
                            let _ = std::fs::remove_file(path);
                        }
                        let _ = self.stop_handles_matching(None, None).await;
                    }
                    let _ = std::fs::remove_file(&socket_path);
                    return Ok(());
                }
                accept_res = listener.accept() => {
                    let (stream, _) = accept_res?;
                    let Ok(permit) = Arc::clone(&self.conn_slots).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let srv = Arc::clone(&self);
                    let bound = sandbox_bound_agent.clone();
                    tokio::spawn(async move {
                        let _conn_permit = permit;
                        let _ = srv.handle_connection(stream, bound).await;
                    });
                }
            }
        }
    }

    /// Idempotently creates a `0700` `sandboxes/` directory beside `agent.sock`, binds
    /// `sandboxes/<agent>.sock` (`0600`), and spawns a daemon-verified per-agent listener (`KA-M09`).
    pub async fn prepare_sandbox_socket(
        self: &Arc<Self>,
        agent: &str,
    ) -> Result<PathBuf, IpcErrorBody> {
        validate_agent_slug(agent)?;
        let mut listeners = self.sandbox_listeners.lock().await;
        if let Some((existing_path, _)) = listeners.get(agent)
            && existing_path.exists()
        {
            return Ok(existing_path.clone());
        }

        let dir = {
            let guard = self.sandbox_dir.read().unwrap_or_else(|e| e.into_inner());
            guard.clone()
        }
        .unwrap_or_else(|| PathBuf::from("/run/klavidor-agent/sandboxes"));

        std::fs::create_dir_all(&dir).map_err(|_| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "failed creating sandboxes directory".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        let dmeta = std::fs::symlink_metadata(&dir).map_err(|_| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "failed stating sandboxes directory".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
            return Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "sandboxes path must be a real directory".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).map_err(|_| {
            IpcErrorBody {
                code: ErrorCode::Failed,
                message: "failed setting 0700 permissions on sandboxes directory".into(),
                retryable: false,
                retry_after_sec: None,
            }
        })?;

        let sock_path = dir.join(format!("{agent}.sock"));
        if let Ok(smeta) = std::fs::symlink_metadata(&sock_path) {
            if smeta.is_dir() {
                return Err(IpcErrorBody {
                    code: ErrorCode::PolicyBlocked,
                    message: "sandbox socket path collides with directory".into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            }
            let _ = std::fs::remove_file(&sock_path);
        }
        let listener = UnixListener::bind(&sock_path).map_err(|_| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "failed binding per-agent sandbox socket".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).map_err(
            |_| {
                let _ = std::fs::remove_file(&sock_path);
                IpcErrorBody {
                    code: ErrorCode::Failed,
                    message: "failed setting 0600 permissions on sandbox socket".into(),
                    retryable: false,
                    retry_after_sec: None,
                }
            },
        )?;

        let (tx, rx) = oneshot::channel();
        let srv = Arc::clone(self);
        let sock_for_task = sock_path.clone();
        let agent_owned = agent.to_owned();
        tokio::spawn(async move {
            let _ = srv
                .serve_unix_listener(listener, sock_for_task, Some(agent_owned), rx)
                .await;
        });

        listeners.insert(agent.to_owned(), (sock_path.clone(), tx));
        Ok(sock_path)
    }

    /// Serves the operator-only `0600` admin Unix socket (`KA-H09`, `KA-M09`) whose `stop` command
    /// terminates active sessions across ALL connections and whose `prepare_sandbox_socket`
    /// provisions per-agent daemon-verified sandbox sockets.
    pub async fn serve_admin_unix(
        self: Arc<Self>,
        admin_socket_path: &Path,
        mut shutdown: oneshot::Receiver<()>,
    ) -> std::io::Result<()> {
        {
            let mut sb = self.sandbox_dir.write().unwrap_or_else(|e| e.into_inner());
            if sb.is_none() {
                *sb = Some(
                    admin_socket_path
                        .parent()
                        .map(|p| p.join("sandboxes"))
                        .unwrap_or_else(|| PathBuf::from("/run/klavidor-agent/sandboxes")),
                );
            }
        }
        if admin_socket_path.exists() {
            let _ = std::fs::remove_file(admin_socket_path);
        }
        if let Some(parent) = admin_socket_path.parent() {
            std::fs::create_dir_all(parent)?;
            if parent != Path::new("/tmp") && parent != Path::new("/var/tmp") {
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
        }
        let listener = UnixListener::bind(admin_socket_path)?;
        std::fs::set_permissions(admin_socket_path, std::fs::Permissions::from_mode(0o600))?;

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    let _ = std::fs::remove_file(admin_socket_path);
                    return Ok(());
                }
                accept_res = listener.accept() => {
                    let (stream, _) = accept_res?;
                    let srv = Arc::clone(&self);
                    tokio::spawn(async move {
                        let _ = srv.handle_admin_connection(stream).await;
                    });
                }
            }
        }
    }

    async fn handle_admin_connection(self: Arc<Self>, mut stream: UnixStream) -> Result<(), ()> {
        let peer = verify_unix_peer(&stream, None).map_err(|_| ())?;
        if let Some(expected_uid) = self.authorized_uid
            && peer.uid != expected_uid
        {
            tracing::warn!(
                peer_uid = peer.uid,
                expected_uid,
                "rejected unauthorized admin Unix peer UID"
            );
            return Err(());
        }

        loop {
            let frame = match tokio::time::timeout(Duration::from_secs(30), read_frame(&mut stream)).await {
                Ok(Ok(Some(f))) => f,
                _ => break,
            };
            let IpcFrame::Control(ControlMessage::Request(req)) = frame else {
                continue;
            };
            let reply = match req.method.as_str() {
                "hello" => IpcReply::ok(
                    req.id,
                    json!(HelloResult {
                        protocol: IPC_PROTOCOL.into(),
                        runner_version: env!("CARGO_PKG_VERSION").into(),
                        agent_id: format!("admin-uid-{}", peer.uid),
                        sandbox_verified: false,
                    }),
                ),
                "stop" => {
                    let hid = req.params.get("handleId").and_then(Value::as_str);
                    let stopped_count = self.stop_handles_matching(None, hid).await;
                    IpcReply::ok(
                        req.id,
                        json!({ "stopped": true, "stoppedCount": stopped_count }),
                    )
                }
                "prepare_sandbox_socket" => {
                    let agent = req.params.get("agent").and_then(Value::as_str).unwrap_or("");
                    match self.prepare_sandbox_socket(agent).await {
                        Ok(sock_path) => IpcReply::ok(
                            req.id,
                            json!({ "socketPath": sock_path.to_string_lossy() }),
                        ),
                        Err(err) => IpcReply::err(req.id, err),
                    }
                }
                other => IpcReply::err(
                    req.id,
                    IpcErrorBody {
                        code: ErrorCode::PolicyBlocked,
                        message: format!("method '{other}' is not allowed on admin socket"),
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

    async fn reap_expired_handles(&self) {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let evicted: Vec<Arc<ActiveHandle>> = {
            let mut map = self.handles.write().unwrap_or_else(|e| e.into_inner());
            let expired_ids: Vec<String> = map
                .iter()
                .filter(|(_, h)| h.is_expired_or_idle(now))
                .map(|(id, _)| id.clone())
                .collect();
            let mut out = Vec::with_capacity(expired_ids.len());
            for id in expired_ids {
                if let Some(h) = map.remove(&id) {
                    h.trigger_cancel();
                    out.push(h);
                }
            }
            out
        };
        if !evicted.is_empty() {
            for h in evicted {
                self.record_handle_close_audit(&h, "expired").await;
            }
            self.refresh_pill().await;
        }
    }

    async fn handle_connection(
        self: Arc<Self>,
        mut stream: UnixStream,
        sandbox_bound_agent: Option<String>,
    ) -> Result<(), ()> {
        let peer = verify_unix_peer(&stream, sandbox_bound_agent).map_err(|_| ())?;
        // Enforce `SO_PEERCRED` UID check on non-sandboxed sockets!
        if !peer.sandbox_verified
            && let Some(expected_uid) = self.authorized_uid
            && peer.uid != expected_uid
        {
            tracing::warn!(
                peer_uid = peer.uid,
                expected_uid,
                "rejected unauthorized Unix peer UID"
            );
            return Err(());
        }
        // KA-M07: Enforce per-PID connection cap so one peer PID cannot starve all 32 slots.
        let peer_pid = u32::try_from(peer.pid).unwrap_or(0);
        let Some(_pid_guard) = PidConnGuard::try_acquire(&self.pid_conn_counts, peer_pid) else {
            tracing::warn!(
                peer_pid,
                max_per_pid = MAX_CONNS_PER_PID,
                "rejected excess concurrent Unix connections from single PID"
            );
            return Err(());
        };

        let conn_id = uuid::Uuid::new_v4().to_string();
        let lifecycle = ConnLifecycle::new();
        self.active_connections
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(conn_id.clone(), Arc::clone(&lifecycle));
        let mut agent_slug: Option<String> = peer.bound_agent_id.clone();
        let mut hello_completed = false;

        loop {
            let frame = match tokio::time::timeout(CONNECTION_IDLE_TIMEOUT, read_frame(&mut stream)).await {
                Ok(Ok(Some(f))) => f,
                _ => break,
            };
            let IpcFrame::Control(ControlMessage::Request(req)) = frame else {
                continue;
            };
            let reply = self
                .dispatch_request(
                    &mut stream,
                    &conn_id,
                    &lifecycle,
                    &peer,
                    &mut agent_slug,
                    &mut hello_completed,
                    req,
                )
                .await;
            if write_frame(&mut stream, &IpcFrame::Control(ControlMessage::Reply(reply)))
                .await
                .is_err()
            {
                break;
            }
        }

        // Connection EOF: mark dead & notify detached tasks FIRST, then evict & zeroize ALL
        // handles owned by this socket (`KA-H10`)!
        lifecycle.cancel();
        self.active_connections
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&conn_id);
        let _ = self.stop_handles_matching(Some(&conn_id), None).await;
        self.pending_requests
            .lock()
            .await
            .retain(|_, p| p.connection_id != conn_id);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_request(
        self: &Arc<Self>,
        stream: &mut UnixStream,
        conn_id: &str,
        lifecycle: &Arc<ConnLifecycle>,
        peer: &crate::cgroup::VerifiedPeer,
        agent_slug: &mut Option<String>,
        hello_completed: &mut bool,
        req: IpcRequest,
    ) -> IpcReply {
        let req_id = req.id.clone();
        if req.method == "hello" {
            if *hello_completed {
                return IpcReply::err(
                    req_id,
                    IpcErrorBody {
                        code: ErrorCode::PolicyBlocked,
                        message: "hello may only be sent once per connection".into(),
                        retryable: false,
                        retry_after_sec: None,
                    },
                );
            }
            let requested = req
                .params
                .get("agent")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            if let Some(ref slug) = requested
                && let Err(err) = validate_agent_slug(slug)
            {
                return IpcReply::err(req_id, err);
            }
            if let Some(ref bound) = peer.bound_agent_id
                && let Some(ref req_slug) = requested
                && req_slug != bound
            {
                return IpcReply::err(
                    req_id,
                    IpcErrorBody {
                        code: ErrorCode::PolicyBlocked,
                        message: format!(
                            "sandbox-bound socket for agent '{bound}' refuses hello for '{req_slug}'"
                        ),
                        retryable: false,
                        retry_after_sec: None,
                    },
                );
            }
            let effective = peer
                .bound_agent_id
                .clone()
                .or(requested)
                .unwrap_or_else(|| format!("uid-{}", peer.uid));
            *agent_slug = Some(effective.clone());
            *hello_completed = true;
            return IpcReply::ok(
                req_id,
                json!(HelloResult {
                    protocol: IPC_PROTOCOL.into(),
                    runner_version: env!("CARGO_PKG_VERSION").into(),
                    agent_id: effective,
                    sandbox_verified: peer.sandbox_verified,
                }),
            );
        }

        let agent = agent_slug
            .clone()
            .unwrap_or_else(|| format!("uid-{}", peer.uid));

        // Read optional binary body stream ONLY AFTER pre-validating lease + handle/grant (`KA-M07`)
        // with per-chunk read timeouts and 64 MiB hard cap!
        let mut incoming_body = Vec::new();
        if matches!(req.method.as_str(), "http_request" | "http_once")
            && let Some(sid_val) = req.params.get("bodyStreamId").and_then(Value::as_u64)
        {
            if self.approver.is_lease_expired() {
                return IpcReply::err(
                    req_id,
                    IpcErrorBody {
                        code: ErrorCode::LeaseExpired,
                        message:
                            "7-day phone check-in expired — open Klavidor on your phone to refresh"
                                .into(),
                        retryable: false,
                        retry_after_sec: None,
                    },
                );
            }
            if req.method == "http_request" {
                let hid = req
                    .params
                    .get("handleId")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let now = time::OffsetDateTime::now_utc().unix_timestamp();
                let valid_handle = {
                    let map = self.handles.read().unwrap_or_else(|e| e.into_inner());
                    map.get(hid).is_some_and(|h| {
                        h.connection_id == conn_id
                            && !h.is_expired_or_idle(now)
                            && !h.cancelled.load(Ordering::SeqCst)
                    })
                };
                if !valid_handle {
                    return IpcReply::err(
                        req_id,
                        IpcErrorBody {
                            code: ErrorCode::PolicyBlocked,
                            message: "unknown, expired, or unauthorized handleId".into(),
                            retryable: false,
                            retry_after_sec: None,
                        },
                    );
                }
            } else {
                let gh = req
                    .params
                    .get("grant")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if self
                    .approver
                    .get_grant(&agent, gh)
                    .and_then(|g| g.http)
                    .is_none()
                {
                    let err = self
                        .not_available(&agent, "http_once", "unknown grant before body read")
                        .await;
                    return IpcReply::err(req_id, err);
                }
            }

            let Ok(target_sid) = u32::try_from(sid_val) else {
                return IpcReply::err(
                    req_id,
                    IpcErrorBody {
                        code: ErrorCode::PolicyBlocked,
                        message: "bodyStreamId out of u32 range".into(),
                        retryable: false,
                        retry_after_sec: None,
                    },
                );
            };
            loop {
                match tokio::time::timeout(STREAM_CHUNK_READ_TIMEOUT, read_frame(stream)).await {
                    Ok(Ok(Some(IpcFrame::BinaryChunk {
                        stream_id,
                        fin,
                        data,
                    }))) if stream_id == target_sid => {
                        if incoming_body.len().saturating_add(data.len()) > 64 * 1024 * 1024 {
                            return IpcReply::err(
                                req_id,
                                IpcErrorBody {
                                    code: ErrorCode::BudgetExceeded,
                                    message: "request upload stream exceeded 64 MiB hard cap".into(),
                                    retryable: false,
                                    retry_after_sec: None,
                                },
                            );
                        }
                        incoming_body.extend_from_slice(&data);
                        if fin {
                            break;
                        }
                    }
                    Err(_) => {
                        return IpcReply::err(
                            req_id,
                            IpcErrorBody {
                                code: ErrorCode::TimedOut,
                                message: "timed out reading binary request body stream".into(),
                                retryable: true,
                                retry_after_sec: Some(2),
                            },
                        );
                    }
                    _ => {
                        return IpcReply::err(
                            req_id,
                            IpcErrorBody {
                                code: ErrorCode::Failed,
                                message: "incomplete binary request body stream".into(),
                                retryable: false,
                                retry_after_sec: None,
                            },
                        );
                    }
                }
            }
        }

        let result = match req.method.as_str() {
            "list_allowed" => {
                let grants = self.approver.list_grants_for_agent(&agent);
                Ok(json!({ "grants": grants }))
            }
            "describe_grant" => {
                let handle = req
                    .params
                    .get("handle")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                match self.approver.get_grant(&agent, handle) {
                    Some(g) => Ok(json!({ "grant": grant_to_descriptor(&g) })),
                    None => Err(self
                        .not_available(&agent, "describe_grant", "unknown grant handle")
                        .await),
                }
            }
            "http_open" => {
                self.handle_http_open(stream, conn_id, lifecycle, peer, &agent, &req.id, &req.params)
                    .await
            }
            "http_request" => {
                self.handle_http_request(
                    stream,
                    conn_id,
                    peer,
                    &agent,
                    &req.id,
                    &req.params,
                    &incoming_body,
                )
                .await
            }
            "http_once" => {
                self.handle_http_once(
                    stream,
                    conn_id,
                    peer,
                    &agent,
                    &req.id,
                    &req.params,
                    &incoming_body,
                )
                .await
            }
            "profile_run" => {
                self.handle_profile_run(stream, conn_id, peer, &agent, &req.id, &req.params)
                    .await
            }
            "browser_sign_in" => {
                self.handle_browser_sign_in(stream, conn_id, peer, &agent, &req.id, &req.params)
                    .await
            }
            "browser_action" => self.handle_browser_action(conn_id, &req.params).await,
            "git_sign" => {
                self.handle_git_sign(stream, conn_id, peer, &agent, &req.id, &req.params)
                    .await
            }
            "handle_close" => {
                let hid = req.params.get("handleId").and_then(Value::as_str);
                let _ = self.stop_handles_matching(Some(conn_id), hid).await;
                Ok(json!({ "closed": true }))
            }
            // Agent-socket `stop` is strictly scoped to THIS connection so untrusted agents CANNOT
            // kill sibling agents' sessions!
            "stop" => {
                let hid = req.params.get("handleId").and_then(Value::as_str);
                let stopped_count = self.stop_handles_matching(Some(conn_id), hid).await;
                Ok(json!({ "stopped": true, "stoppedCount": stopped_count }))
            }
            "request_status" => self.handle_request_status(conn_id, &req.params).await,
            _ => Err(IpcErrorBody {
                code: ErrorCode::Failed,
                message: format!("unknown method '{}'", req.method),
                retryable: false,
                retry_after_sec: None,
            }),
        };

        match result {
            Ok(val) => IpcReply::ok(req_id, val),
            Err(err) => {
                self.record_diagnostic(&agent, &req.method, err.code, &err.message)
                    .await;
                IpcReply::err(req_id, err)
            }
        }
    }

    async fn handle_request_status(
        &self,
        conn_id: &str,
        params: &Value,
    ) -> Result<Value, IpcErrorBody> {
        let request_id = params
            .get("requestId")
            .and_then(Value::as_str)
            .unwrap_or("");
        let wait_ms = params
            .get("waitMs")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(25_000);

        let entry = {
            let map = self.pending_requests.lock().await;
            map.get(request_id).cloned()
        };
        let Some(slot) = entry else {
            return Err(IpcErrorBody {
                code: ErrorCode::NotAvailable,
                message: "unknown or already collected requestId".into(),
                retryable: false,
                retry_after_sec: None,
            });
        };
        if slot.connection_id != conn_id {
            return Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "requestId belongs to another connection".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }

        // Wait up to `wait_ms` for background approval to complete.
        if slot.outcome.lock().await.is_none() && wait_ms > 0 {
            let notified = slot.notify.notified();
            if slot.outcome.lock().await.is_none() {
                let _ = tokio::time::timeout(Duration::from_millis(wait_ms), notified).await;
            }
        }

        let maybe_done = slot.outcome.lock().await.take();
        match maybe_done {
            Some(Ok(result)) => {
                self.pending_requests.lock().await.remove(request_id);
                Ok(json!({
                    "requestId": request_id,
                    "status": "completed",
                    "result": result,
                }))
            }
            Some(Err(err)) => {
                self.pending_requests.lock().await.remove(request_id);
                Err(err)
            }
            None => Ok(json!({
                "requestId": request_id,
                "status": "pending",
                "pollWaitMs": 5_000,
            })),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_http_open(
        self: &Arc<Self>,
        stream: &mut UnixStream,
        conn_id: &str,
        lifecycle: &Arc<ConnLifecycle>,
        peer: &crate::cgroup::VerifiedPeer,
        agent: &str,
        ref_id: &str,
        params: &Value,
    ) -> Result<Value, IpcErrorBody> {
        let grant_handle = params.get("grant").and_then(Value::as_str).unwrap_or("");
        let reason = params.get("reason").and_then(Value::as_str).unwrap_or("");
        let duration_sec = match params.get("durationSec").and_then(Value::as_u64) {
            Some(v) => Some(u32::try_from(v).map_err(|_| IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "durationSec out of range".into(),
                retryable: false,
                retry_after_sec: None,
            })?),
            None => None,
        };
        let wait = params.get("wait").and_then(Value::as_bool).unwrap_or(true);

        if self.approver.is_lease_expired() {
            return Err(IpcErrorBody {
                code: ErrorCode::LeaseExpired,
                message: "7-day phone check-in expired — open Klavidor on your phone to refresh"
                    .into(),
                retryable: false,
                retry_after_sec: None,
            });
        }

        let Some(policy) = self.approver.get_grant(agent, grant_handle) else {
            return Err(self
                .not_available(agent, "http_open", "unknown or ungranted handle")
                .await);
        };
        let Some(http_pol) = &policy.http else {
            return Err(self
                .not_available(agent, "http_open", "grant has no http policy")
                .await);
        };

        let request_id = uuid::Uuid::new_v4().to_string();
        let target_host = http_pol.hosts.first().cloned().unwrap_or_default();
        let query = ApprovalQuery {
            request_id: request_id.clone(),
            connection_id: conn_id.to_owned(),
            agent_id: agent.to_owned(),
            grant_handle: grant_handle.to_owned(),
            action_kind: "http_task".into(),
            target_host: target_host.clone(),
            reason: reason.chars().take(120).collect(),
            duration_sec,
            raw_cdp_requested: false,
            inline_wysiwys_stepup: false,
            profile_or_policy_hash: [0u8; 32],
            action_digest: None,
            summary_fields: vec![],
            sandbox_verified: peer.sandbox_verified,
            action_payload_kind: 0,
            action_payload_bytes: Vec::new(),
        };

        if !wait {
            let slot = Arc::new(PendingRequestEntry {
                connection_id: conn_id.to_owned(),
                notify: Notify::new(),
                outcome: Mutex::new(None),
            });
            {
                let mut pending = self.pending_requests.lock().await;
                let conn_count = pending
                    .values()
                    .filter(|p| p.connection_id == conn_id)
                    .count();
                if conn_count >= MAX_PENDING_PER_CONNECTION {
                    return Err(IpcErrorBody {
                        code: ErrorCode::Busy,
                        message: "too many pending async requests on this connection".into(),
                        retryable: true,
                        retry_after_sec: Some(5),
                    });
                }
                pending.insert(request_id.clone(), Arc::clone(&slot));
            }

            let srv = Arc::clone(self);
            let conn_owned = conn_id.to_owned();
            let life = Arc::clone(lifecycle);
            let peer_uid = peer.uid;
            let sandbox_verified = peer.sandbox_verified;
            let agent_owned = agent.to_owned();
            let grant_owned = grant_handle.to_owned();
            let target_owned = target_host.clone();
            let req_id_owned = request_id.clone();
            let class = policy.class;
            tokio::spawn(async move {
                let approval_res = tokio::select! {
                    _ = life.cancel_notify.notified() => {
                        return;
                    }
                    r = srv.run_gated_approval_detached(peer_uid, sandbox_verified, &agent_owned, query) => r,
                };
                if !life.is_alive() {
                    return;
                }
                let res = match approval_res {
                    Ok((outcome, stop)) => srv
                        .register_approved_http_handle(
                            &conn_owned,
                            &agent_owned,
                            &grant_owned,
                            &target_owned,
                            class,
                            &req_id_owned,
                            outcome,
                            stop,
                        )
                        .await
                        .map(|opened| json!(opened)),
                    Err(e) => Err(e),
                };
                *slot.outcome.lock().await = Some(res);
                slot.notify.notify_waiters();
            });

            return Ok(json!(PendingRequestResult {
                status: "pending".into(),
                request_id,
                poll_wait_ms: 5_000,
            }));
        }

        let (outcome, stop) = self.run_gated_approval(stream, ref_id, peer, agent, query).await?;
        let ev_state = if outcome.downgraded_to_once || outcome.downgraded_to_read_only {
            "narrowed"
        } else {
            "approved"
        };
        let opened = self
            .register_approved_http_handle(
                conn_id,
                agent,
                grant_handle,
                &target_host,
                policy.class,
                &request_id,
                outcome,
                stop,
            )
            .await?;
        let _ = emit_event(stream, ref_id, "status", json!({ "state": ev_state })).await;
        Ok(json!(opened))
    }

    #[allow(clippy::too_many_arguments)]
    async fn register_approved_http_handle(
        &self,
        conn_id: &str,
        agent: &str,
        grant_handle: &str,
        target_host: &str,
        class: SecurityClass,
        request_id: &str,
        outcome: ApprovalOutcome,
        mut stop: StopWatch,
    ) -> Result<HttpOpenResult, IpcErrorBody> {
        let is_conn_alive = {
            let conns = self
                .active_connections
                .read()
                .unwrap_or_else(|e| e.into_inner());
            conns.get(conn_id).is_some_and(|c| c.is_alive())
        };
        if !is_conn_alive {
            return Err(IpcErrorBody {
                code: ErrorCode::Cancelled,
                message: "connection closed before handle activation".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if now >= outcome.expires_at {
            return Err(IpcErrorBody {
                code: ErrorCode::TimedOut,
                message: "approval already expired before handle activation".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let scope = outcome.narrowed_scope.ok_or_else(|| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "missing narrowed scope".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        let mut effective_http = scope.http.clone().ok_or_else(|| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: "http policy stripped by narrowing".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        if !outcome.pinned_local_allowed {
            effective_http.pinned_local = None;
        }
        let primary = outcome.secret_primary.ok_or_else(|| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "missing released secret".into(),
            retryable: false,
            retry_after_sec: None,
        })?;

        let mut session = HttpBrokerSession::new(
            effective_http,
            BudgetTracker::new(scope.budgets.clone()),
            BrokerSecret {
                primary,
                secondary: outcome.secret_secondary,
                minted_token: None,
            },
        )?;
        session.allow_test_loopback = self.allow_test_loopback;
        session.pinned_test_addr = self.pinned_test_addr;

        let handle_id = format!("hdl_{}", uuid::Uuid::new_v4().simple());
        let active = Arc::new(ActiveHandle {
            connection_id: conn_id.to_owned(),
            agent_id: agent.to_owned(),
            request_id: stop.request,
            grant_handle: grant_handle.to_owned(),
            target_host: target_host.to_owned(),
            class,
            expires_at: outcome.expires_at,
            idle_timeout_sec: i64::from(scope.idle_timeout_sec),
            last_used_at: AtomicI64::new(now),
            cancelled: AtomicBool::new(false),
            cancel_notify: Notify::new(),
            state: Mutex::new(SessionHandleState::Http(Box::new(session))),
        });

        // Re-check connection liveness atomically with handle insertion so EOF cannot race!
        {
            let conns = self
                .active_connections
                .read()
                .unwrap_or_else(|e| e.into_inner());
            if !conns.get(conn_id).is_some_and(|c| c.is_alive()) {
                return Err(IpcErrorBody {
                    code: ErrorCode::Cancelled,
                    message: "connection closed before handle activation".into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            }
            self.handles
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .insert(handle_id.clone(), active);
        }
        if stop.was_stopped() {
            self.evict_single_handle(&handle_id, "stopped_remote").await;
            return Err(stopped_from_phone());
        }
        self.refresh_pill().await;

        Ok(HttpOpenResult {
            handle_id,
            request_id: request_id.to_owned(),
            expires_at: outcome.expires_at,
            effective_scope: scope,
            downgraded_to_once: outcome.downgraded_to_once,
            downgraded_to_read_only: outcome.downgraded_to_read_only,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_http_request(
        &self,
        stream: &mut UnixStream,
        conn_id: &str,
        peer: &crate::cgroup::VerifiedPeer,
        agent: &str,
        ref_id: &str,
        params: &Value,
        raw_body: &[u8],
    ) -> Result<Value, IpcErrorBody> {
        let handle_id = params.get("handleId").and_then(Value::as_str).unwrap_or("");
        let method = params.get("method").and_then(Value::as_str).unwrap_or("GET");
        let url = params.get("url").and_then(Value::as_str).unwrap_or("");
        let headers = parse_headers_param(params.get("headers"));

        if self.approver.is_lease_expired() {
            self.evict_single_handle(handle_id, "lease_expired").await;
            return Err(IpcErrorBody {
                code: ErrorCode::LeaseExpired,
                message: "7-day phone check-in expired — open Klavidor on your phone to refresh"
                    .into(),
                retryable: false,
                retry_after_sec: None,
            });
        }

        // 1. Lookup `Arc<ActiveHandle>` with a nanosecond read lock — NEVER hold map lock across `.await`!
        let active = {
            let map = self.handles.read().unwrap_or_else(|e| e.into_inner());
            map.get(handle_id).cloned()
        }
        .ok_or_else(|| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: "unknown or closed handleId".into(),
            retryable: false,
            retry_after_sec: None,
        })?;

        if active.connection_id != conn_id {
            return Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "handle belongs to another connection".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if active.is_expired_or_idle(now) || active.cancelled.load(Ordering::SeqCst) {
            self.evict_single_handle(handle_id, "expired").await;
            return Err(IpcErrorBody {
                code: ErrorCode::TimedOut,
                message: "handle expired or idle-timed out".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }

        // 2. Evaluate policy ONCE under per-handle mutable lock so policy denials charge the
        //    consecutive-error circuit breaker (`KA-M04`)!
        let eval_res = {
            let mut state = active.state.lock().await;
            let SessionHandleState::Http(sess) = &mut *state else {
                return Err(IpcErrorBody {
                    code: ErrorCode::PolicyBlocked,
                    message: "handle is not an HTTP handle".into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            };
            match sess.evaluate_only(method, url, &headers, raw_body) {
                Ok((parsed, eval)) => {
                    let stepup = if eval.require_wysiwys {
                        let actual_host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
                        let path_and_query =
                            format_path_and_query(&eval.normalized_path, parsed.query());
                        let digest = kemlock_crypto::agent1::exec::wysiwys_http_digest(
                            method,
                            &actual_host,
                            parsed.port_or_known_default().unwrap_or(443),
                            &path_and_query,
                            &headers,
                            Some(&sess.policy.auth_injection.target_header_lower()),
                            &eval.canonical_body,
                        )
                        .map_err(|_| IpcErrorBody {
                            code: ErrorCode::PolicyBlocked,
                            message: "failed computing canonical WYSIWYS digest".into(),
                            retryable: false,
                            retry_after_sec: None,
                        })?;
                        let canonical_target = format!(
                            "{} {actual_host}{path_and_query}",
                            method.to_ascii_uppercase()
                        );
                        let mut summary_fields = Vec::with_capacity(eval.summary_fields.len() + 1);
                        summary_fields.push((
                            "request".into(),
                            sanitize_summary_str(&canonical_target, 128),
                        ));
                        for (k, v) in &eval.summary_fields {
                            if summary_fields.len() < 8 {
                                summary_fields.push((k.clone(), v.clone()));
                            }
                        }
                        Some(ApprovalQuery {
                            request_id: uuid::Uuid::new_v4().to_string(),
                            connection_id: conn_id.to_owned(),
                            agent_id: agent.to_owned(),
                            grant_handle: active.grant_handle.clone(),
                            action_kind: "http_once".into(),
                            target_host: sanitize_summary_str(&canonical_target, 255),
                            reason: sanitize_summary_str(
                                &format!(
                                    "WYSIWYS step-up for {} {path_and_query}",
                                    method.to_ascii_uppercase()
                                ),
                                120,
                            ),
                            duration_sec: Some(60),
                            raw_cdp_requested: false,
                            inline_wysiwys_stepup: true,
                            profile_or_policy_hash: [0u8; 32],
                            action_digest: Some(digest),
                            summary_fields,
                            sandbox_verified: peer.sandbox_verified,
                            action_payload_kind: 0,
                            action_payload_bytes: Vec::new(),
                        })
                    } else {
                        None
                    };
                    Ok((parsed, eval, stepup))
                }
                Err(err) => {
                    let tripped = sess.budgets.record_error_event().is_err();
                    Err((err, tripped))
                }
            }
        };

        let (parsed, mut eval, stepup_query) = match eval_res {
            Ok(v) => v,
            Err((err, tripped)) => {
                if tripped {
                    self.evict_single_handle(handle_id, "circuit_breaker").await;
                    return Err(IpcErrorBody {
                        code: ErrorCode::BudgetExceeded,
                        message: "circuit breaker tripped after consecutive policy/auth errors"
                            .into(),
                        retryable: false,
                        retry_after_sec: None,
                    });
                }
                return Err(err);
            }
        };

        let needs_wysiwys = stepup_query.is_some();
        let mut step_pinned_local_check: Option<(
            Option<klavidor_agent_policy::ip::PinnedLocalPolicy>,
            bool,
        )> = None;
        if let Some(q) = stepup_query {
            let _ = emit_event(
                stream,
                ref_id,
                "status",
                json!({ "state": "pending_approval", "wysiwys": true }),
            )
            .await;
            let (step_outcome, mut stop) =
                self.run_gated_approval(stream, ref_id, peer, agent, q).await?;
            stop.check()?;
            let now2 = time::OffsetDateTime::now_utc().unix_timestamp();
            if now2 >= step_outcome.expires_at
                || active.is_expired_or_idle(now2)
                || active.cancelled.load(Ordering::SeqCst)
            {
                return Err(IpcErrorBody {
                    code: ErrorCode::TimedOut,
                    message: "handle or step-up approval expired before execution".into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            }
            // Unconditionally enforce phone-narrowed scope on inline WYSIWYS step-up (`KA-H08`)!
            let step_scope = step_outcome.narrowed_scope.ok_or_else(|| IpcErrorBody {
                code: ErrorCode::Failed,
                message: "step-up approval missing narrowed scope".into(),
                retryable: false,
                retry_after_sec: None,
            })?;
            let mut step_http = step_scope.http.ok_or_else(|| IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "step-up approval stripped http policy".into(),
                retryable: false,
                retry_after_sec: None,
            })?;
            if !step_outcome.pinned_local_allowed {
                step_http.pinned_local = None;
            }
            let actual_host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
            let actual_port = parsed.port_or_known_default().unwrap_or(443);
            if let Some(local) = &step_http.pinned_local {
                if !actual_host.eq_ignore_ascii_case(&local.host) || actual_port != local.port {
                    return Err(IpcErrorBody {
                        code: ErrorCode::PolicyBlocked,
                        message: "step-up pinnedLocal host/port mismatch".into(),
                        retryable: false,
                        retry_after_sec: None,
                    });
                }
            } else if actual_port != 443 {
                return Err(IpcErrorBody {
                    code: ErrorCode::PolicyBlocked,
                    message: "step-up public HTTP grants require port 443".into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            }
            eval = klavidor_agent_policy::evaluate_http_request(
                &step_http,
                method,
                &actual_host,
                parsed.path(),
                parsed.query(),
                &headers,
                raw_body,
            )
            .map_err(|e| IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: e.to_string(),
                retryable: false,
                retry_after_sec: None,
            })?;
            if step_outcome.downgraded_to_read_only && eval.write_cost > 0 {
                return Err(IpcErrorBody {
                    code: ErrorCode::PolicyBlocked,
                    message: "step-up approval narrowed to read-only; write refused".into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            }
            step_pinned_local_check = Some((
                step_http.pinned_local.clone(),
                step_outcome.pinned_local_allowed,
            ));
        }

        // 3. Execute pre-evaluated call under per-handle lock with instant `stop` cancellation!
        let exec_res = {
            let mut state = active.state.lock().await;
            // Listens before it looks, or a Stop between the two would be missed
            let cancelled = active.cancel_notify.notified();
            if active.cancelled.load(Ordering::SeqCst) {
                return Err(IpcErrorBody {
                    code: ErrorCode::Cancelled,
                    message: "handle stopped before execution".into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            }
            let SessionHandleState::Http(sess) = &mut *state else {
                return Err(IpcErrorBody {
                    code: ErrorCode::PolicyBlocked,
                    message: "not an HTTP handle".into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            };
            // KA-H08: Fail closed if inline WYSIWYS step-up revoked or narrowed `pinnedLocal`
            // (including on port 443 where the port check alone would pass!).
            if let Some((expected_pinned_local, pinned_local_allowed)) = step_pinned_local_check
                && (sess.policy.pinned_local != expected_pinned_local
                    || (sess.policy.pinned_local.is_some() && !pinned_local_allowed))
            {
                return Err(IpcErrorBody {
                    code: ErrorCode::PolicyBlocked,
                    message: "step-up approval revoked or narrowed pinnedLocal policy".into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            }
            tokio::select! {
                _ = cancelled => {
                    return Err(IpcErrorBody {
                        code: ErrorCode::Cancelled,
                        message: "request cancelled by stop".into(),
                        retryable: false,
                        retry_after_sec: None,
                    });
                }
                res = sess.execute_evaluated(method, parsed, eval, &headers, needs_wysiwys) => {
                    match res {
                        Ok(ok) => Ok(ok),
                        Err(e) => {
                            let tripped = if e.code == ErrorCode::PolicyBlocked {
                                sess.budgets.record_error_event().is_err()
                            } else {
                                e.code == ErrorCode::BudgetExceeded
                                    && e.message.contains("circuit breaker")
                            };
                            Err((e, tripped))
                        }
                    }
                }
            }
        };

        let executed = match exec_res {
            Ok(v) => v,
            Err((e, tripped)) => {
                if tripped {
                    self.evict_single_handle(handle_id, "circuit_breaker").await;
                    return Err(IpcErrorBody {
                        code: ErrorCode::BudgetExceeded,
                        message: "circuit breaker tripped after consecutive errors".into(),
                        retryable: false,
                        retry_after_sec: None,
                    });
                }
                return Err(e);
            }
        };

        active.touch(time::OffsetDateTime::now_utc().unix_timestamp());
        self.stream_http_response(stream, ref_id, executed).await?;
        Ok(json!({ "streamed": true }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_http_once(
        &self,
        stream: &mut UnixStream,
        conn_id: &str,
        peer: &crate::cgroup::VerifiedPeer,
        agent: &str,
        ref_id: &str,
        params: &Value,
        raw_body: &[u8],
    ) -> Result<Value, IpcErrorBody> {
        let grant_handle = params.get("grant").and_then(Value::as_str).unwrap_or("");
        let method = params.get("method").and_then(Value::as_str).unwrap_or("POST");
        let url = params.get("url").and_then(Value::as_str).unwrap_or("");
        let reason = params.get("reason").and_then(Value::as_str).unwrap_or("");
        let headers = parse_headers_param(params.get("headers"));

        if self.approver.is_lease_expired() {
            return Err(IpcErrorBody {
                code: ErrorCode::LeaseExpired,
                message: "7-day phone check-in expired — open Klavidor on your phone to refresh"
                    .into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let Some(policy) = self.approver.get_grant(agent, grant_handle) else {
            return Err(self
                .not_available(agent, "http_once", "unknown grant")
                .await);
        };
        let Some(http_pol) = policy.http.clone() else {
            return Err(self
                .not_available(agent, "http_once", "grant has no http policy")
                .await);
        };

        // Pre-validate HTTPS/userinfo/port + policy and compute exact `path?query` WYSIWYS digest!
        let parsed = url::Url::parse(url).map_err(|_| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: "malformed URL".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        if parsed.scheme() != "https" {
            return Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "HTTPS scheme required".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "URL credentials (userinfo) are forbidden".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let port = parsed.port_or_known_default().unwrap_or(443);
        if let Some(local) = &http_pol.pinned_local {
            if !host.eq_ignore_ascii_case(&local.host) || port != local.port {
                return Err(IpcErrorBody {
                    code: ErrorCode::PolicyBlocked,
                    message: "host/port mismatch for pinnedLocal".into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            }
        } else if port != 443 {
            return Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "public HTTP grants require port 443".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }

        let eval = klavidor_agent_policy::evaluate_http_request(
            &http_pol,
            method,
            &host,
            parsed.path(),
            parsed.query(),
            &headers,
            raw_body,
        )
        .map_err(|e| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: e.to_string(),
            retryable: false,
            retry_after_sec: None,
        })?;

        let path_and_query = format_path_and_query(&eval.normalized_path, parsed.query());
        let digest = kemlock_crypto::agent1::exec::wysiwys_http_digest(
            method,
            &host,
            port,
            &path_and_query,
            &headers,
            Some(&http_pol.auth_injection.target_header_lower()),
            &eval.canonical_body,
        )
        .map_err(|_| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: "failed computing canonical WYSIWYS digest".into(),
            retryable: false,
            retry_after_sec: None,
        })?;

        let canonical_target = format!("{} {host}{path_and_query}", method.to_ascii_uppercase());
        let mut summary_fields = Vec::with_capacity(eval.summary_fields.len() + 1);
        summary_fields.push((
            "request".into(),
            sanitize_summary_str(&canonical_target, 128),
        ));
        for (k, v) in &eval.summary_fields {
            if summary_fields.len() < 8 {
                summary_fields.push((k.clone(), v.clone()));
            }
        }

        let (outcome, mut stop) = self
            .run_gated_approval(
                stream,
                ref_id,
                peer,
                agent,
                ApprovalQuery {
                    request_id: uuid::Uuid::new_v4().to_string(),
                    connection_id: conn_id.to_owned(),
                    agent_id: agent.to_owned(),
                    grant_handle: grant_handle.to_owned(),
                    action_kind: "http_once".into(),
                    target_host: sanitize_summary_str(&canonical_target, 255),
                    reason: reason.chars().take(120).collect(),
                    duration_sec: Some(60),
                    raw_cdp_requested: false,
                    inline_wysiwys_stepup: false,
                    profile_or_policy_hash: [0u8; 32],
                    action_digest: Some(digest),
                    summary_fields,
                    sandbox_verified: peer.sandbox_verified,
                    action_payload_kind: 0,
                    action_payload_bytes: Vec::new(),
                },
            )
            .await?;

        let now2 = time::OffsetDateTime::now_utc().unix_timestamp();
        if now2 >= outcome.expires_at {
            return Err(IpcErrorBody {
                code: ErrorCode::TimedOut,
                message: "approval expired before one-shot execution".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }

        // Unconditionally enforce phone-narrowed scope, pinned_local, and re-evaluated request (`KA-H08`)!
        let scope = outcome.narrowed_scope.ok_or_else(|| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "missing narrowed scope".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        let mut effective_http = scope.http.ok_or_else(|| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: "http policy stripped by phone narrowing".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        if !outcome.pinned_local_allowed {
            effective_http.pinned_local = None;
        }
        if let Some(local) = &effective_http.pinned_local {
            if !host.eq_ignore_ascii_case(&local.host) || port != local.port {
                return Err(IpcErrorBody {
                    code: ErrorCode::PolicyBlocked,
                    message: "host/port mismatch for narrowed pinnedLocal".into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            }
        } else if port != 443 {
            return Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "public HTTP grants require port 443".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let fresh_eval = klavidor_agent_policy::evaluate_http_request(
            &effective_http,
            method,
            &host,
            parsed.path(),
            parsed.query(),
            &headers,
            raw_body,
        )
        .map_err(|e| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: e.to_string(),
            retryable: false,
            retry_after_sec: None,
        })?;

        let primary = outcome.secret_primary.ok_or_else(|| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "missing secret".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        let mut session = HttpBrokerSession::new(
            effective_http,
            BudgetTracker::new(scope.budgets),
            BrokerSecret {
                primary,
                secondary: outcome.secret_secondary,
                minted_token: None,
            },
        )?;
        session.allow_test_loopback = self.allow_test_loopback;
        session.pinned_test_addr = self.pinned_test_addr;

        let executed = stop
            .unless_stopped(session.execute_evaluated(method, parsed, fresh_eval, &headers, true))
            .await??;
        let (calls, writes, up, down) = session.budgets.stats();
        // Immediately drop `session` (wiping SlabSecret!) BEFORE streaming reply completes.
        drop(session);

        self.append_audit(agent, "http_once", &host, "done", calls, writes, up, down)
            .await;
        self.stream_http_response(stream, ref_id, executed).await?;
        Ok(json!({ "streamed": true }))
    }

    async fn handle_profile_run(
        &self,
        stream: &mut UnixStream,
        conn_id: &str,
        peer: &crate::cgroup::VerifiedPeer,
        agent: &str,
        ref_id: &str,
        params: &Value,
    ) -> Result<Value, IpcErrorBody> {
        if self.approver.is_lease_expired() {
            return Err(IpcErrorBody {
                code: ErrorCode::LeaseExpired,
                message: "7-day phone check-in expired — open Klavidor on your phone to refresh"
                    .into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let profile_id = params.get("profile").and_then(Value::as_str).unwrap_or("");
        let reason = params.get("reason").and_then(Value::as_str).unwrap_or("");
        let cwd_str = params.get("cwd").and_then(Value::as_str).unwrap_or(".");
        let args: BTreeMap<String, Value> = params
            .get("args")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();

        let Some(profile) = self.approver.get_profile(profile_id) else {
            return Err(self
                .not_available(agent, "profile_run", "unknown profile")
                .await);
        };
        // KA-H05: Authorize every secret slot (or profile_id fallback grant) for this agent!
        if profile.secret_slots.is_empty() {
            if self.approver.get_grant(agent, profile_id).is_none() {
                return Err(self
                    .not_available(agent, "profile_run", "profile not granted to agent")
                    .await);
            }
        } else {
            for slot in &profile.secret_slots {
                if self.approver.get_grant(agent, &slot.grant_handle).is_none() {
                    return Err(self
                        .not_available(agent, "profile_run", "profile secret slot not granted")
                        .await);
                }
            }
        }
        // Pre-validate args & working_dir BEFORE waking phone (prevents directory probing / spam)!
        let _ = profile.build_argv(&args).map_err(|e| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: e.to_string(),
            retryable: false,
            retry_after_sec: None,
        })?;
        let manifest_hash = profile.manifest_hash().map_err(|e| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: e.to_string(),
            retryable: false,
            retry_after_sec: None,
        })?;

        let cwd_path = PathBuf::from(cwd_str);
        let allowed_roots = profile.working_dir.allowed_roots.clone();
        let forbid_writable =
            profile.working_dir.forbid_agent_writable || profile.class == SecurityClass::C;
        let peer_uid = peer.uid;
        let snapshot_ws = profile.snapshot_workspace;
        let prof_for_rel = profile.clone();
        let args_for_rel = args.clone();

        let (verified_cwd, ws_hash) = tokio::task::spawn_blocking(move || {
            let vc = verify_working_dir(&cwd_path, &allowed_roots, forbid_writable, peer_uid)?;
            validate_profile_relpath_args(&prof_for_rel, &args_for_rel, &vc)?;
            let h = if snapshot_ws {
                hash_workspace_tree(&vc)?
            } else {
                [0u8; 32]
            };
            Ok::<_, IpcErrorBody>((vc, h))
        })
        .await
        .map_err(|_| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "blocking profile verification failed".into(),
            retryable: false,
            retry_after_sec: None,
        })??;

        let canonical_args = serde_json::to_vec(&args).map_err(|_| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: "failed serializing profile args".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        let digest = kemlock_crypto::agent1::exec::wysiwys_profile_run_digest(
            &manifest_hash,
            &canonical_args,
            &verified_cwd.to_string_lossy(),
            &ws_hash,
        )
        .map_err(|_| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: "failed computing profile WYSIWYS digest".into(),
            retryable: false,
            retry_after_sec: None,
        })?;

        let grant_handle = profile
            .secret_slots
            .first()
            .map(|s| s.grant_handle.clone())
            .unwrap_or_else(|| profile_id.to_owned());

        let (outcome, mut stop) = self
            .run_gated_approval(
                stream,
                ref_id,
                peer,
                agent,
                ApprovalQuery {
                    request_id: uuid::Uuid::new_v4().to_string(),
                    connection_id: conn_id.to_owned(),
                    agent_id: agent.to_owned(),
                    grant_handle,
                    action_kind: "profile_run".into(),
                    target_host: profile_id.to_owned(),
                    reason: reason.chars().take(120).collect(),
                    duration_sec: Some(profile.timeout_sec),
                    raw_cdp_requested: false,
                    inline_wysiwys_stepup: false,
                    profile_or_policy_hash: manifest_hash,
                    action_digest: Some(digest),
                    summary_fields: vec![("profile".into(), profile_id.to_owned())],
                    sandbox_verified: peer.sandbox_verified,
                    action_payload_kind: 0,
                    action_payload_bytes: Vec::new(),
                },
            )
            .await?;

        // KA-H08: Enforce approval expiry & downgraded_to_read_only in handle_profile_run!
        let now_after = time::OffsetDateTime::now_utc().unix_timestamp();
        if now_after >= outcome.expires_at {
            return Err(IpcErrorBody {
                code: ErrorCode::TimedOut,
                message: "profile_run approval expired before execution".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        if outcome.downgraded_to_read_only {
            return Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "profile_run refused because approval was downgraded to read-only".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }

        let mut standins = BTreeMap::new();
        for slot in &profile.secret_slots {
            standins.insert(slot.slot.clone(), generate_standin_token());
        }
        let scrubber = match &outcome.secret_primary {
            Some(sec) => SecretScrubber::from_secrets(&[sec.as_bytes()]),
            None => SecretScrubber::from_secrets::<&[u8]>(&[]),
        }
        .map_err(|_| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "failed compiling profile scrubber".into(),
            retryable: false,
            retry_after_sec: None,
        })?;

        let short_prof: String = profile_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(15)
            .collect();
        let cgroup_session_id = format!("{short_prof}-{}", uuid::Uuid::new_v4().simple());
        let parent_cg = discover_self_cgroup();
        let cgroup = WorkerCgroup::create(
            parent_cg.as_deref(),
            &cgroup_session_id,
            1024 * 1024 * 1024,
            128,
        );
        let expected_ws = if profile.snapshot_workspace {
            Some(ws_hash)
        } else {
            None
        };
        let (run_res, stdout, stderr) = execute_profile(
            &profile,
            &args,
            &verified_cwd,
            peer.uid,
            expected_ws,
            &standins,
            &scrubber,
            &cgroup,
            stop.stopped(),
        )
        .await?;

        let out_sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let err_sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        let _ = emit_event(stream, ref_id, "stdout", json!({ "streamId": out_sid })).await;
        send_chunks(stream, out_sid, &stdout).await?;
        let _ = emit_event(stream, ref_id, "stderr", json!({ "streamId": err_sid })).await;
        send_chunks(stream, err_sid, &stderr).await?;

        self.append_audit(
            agent,
            "profile_run",
            profile_id,
            "done",
            1,
            1,
            0,
            (stdout.len() + stderr.len()) as u64,
        )
        .await;
        Ok(json!(run_res))
    }

    async fn handle_browser_sign_in(
        &self,
        stream: &mut UnixStream,
        conn_id: &str,
        peer: &crate::cgroup::VerifiedPeer,
        agent: &str,
        ref_id: &str,
        params: &Value,
    ) -> Result<Value, IpcErrorBody> {
        if self.approver.is_lease_expired() {
            return Err(IpcErrorBody {
                code: ErrorCode::LeaseExpired,
                message: "7-day phone check-in expired — open Klavidor on your phone to refresh"
                    .into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let grant_handle = params.get("grant").and_then(Value::as_str).unwrap_or("");
        let reason = params.get("reason").and_then(Value::as_str).unwrap_or("");
        let raw_cdp = params.get("rawCdp").and_then(Value::as_bool).unwrap_or(false);

        let Some(policy) = self.approver.get_grant(agent, grant_handle) else {
            return Err(self
                .not_available(agent, "browser_sign_in", "unknown grant")
                .await);
        };
        let Some(bpol) = policy.browser.clone() else {
            return Err(self
                .not_available(agent, "browser_sign_in", "grant has no browser policy")
                .await);
        };
        if raw_cdp && !bpol.allow_raw_cdp {
            return Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "raw CDP is disabled for this grant".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let target = bpol.sign_in_hosts.first().cloned().unwrap_or_default();
        let (outcome, mut stop) = self
            .run_gated_approval(
                stream,
                ref_id,
                peer,
                agent,
                ApprovalQuery {
                    request_id: uuid::Uuid::new_v4().to_string(),
                    connection_id: conn_id.to_owned(),
                    agent_id: agent.to_owned(),
                    grant_handle: grant_handle.to_owned(),
                    action_kind: "browser_sign_in".into(),
                    target_host: target.clone(),
                    reason: reason.chars().take(120).collect(),
                    duration_sec: Some(policy.max_duration_sec),
                    raw_cdp_requested: raw_cdp,
                    inline_wysiwys_stepup: false,
                    profile_or_policy_hash: [0u8; 32],
                    action_digest: None,
                    summary_fields: vec![],
                    sandbox_verified: peer.sandbox_verified,
                    action_payload_kind: 0,
                    action_payload_bytes: Vec::new(),
                },
            )
            .await?;

        drop(outcome.secret_primary);
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if now >= outcome.expires_at {
            return Err(IpcErrorBody {
                code: ErrorCode::TimedOut,
                message: "browser_sign_in approval expired before activation".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        // KA-H08: Apply phone-narrowed browser scope, idle_timeout_sec, and raw_cdp_granted!
        let scope = outcome.narrowed_scope.ok_or_else(|| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "browser_sign_in missing narrowed scope".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        let mut effective_bpol = scope.browser.ok_or_else(|| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: "browser policy stripped by phone narrowing".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        let cdp_effective = raw_cdp && outcome.raw_cdp_granted && effective_bpol.allow_raw_cdp;
        effective_bpol.allow_raw_cdp = cdp_effective;
        let effective_idle = scope.idle_timeout_sec.min(policy.idle_timeout_sec);

        // KA-M07: Acquire CleanRoomManager permit ONLY AFTER phone approval succeeds!
        let permit = self.browser_mgr.try_acquire()?;
        let post_host = effective_bpol
            .post_login_hosts
            .first()
            .cloned()
            .unwrap_or_else(|| target.clone());
        let post_url = format!("https://{post_host}/");
        let handle_id = format!("brw_{}", uuid::Uuid::new_v4().simple());

        let active = Arc::new(ActiveHandle {
            connection_id: conn_id.to_owned(),
            agent_id: agent.to_owned(),
            request_id: stop.request,
            grant_handle: grant_handle.to_owned(),
            target_host: post_host,
            class: SecurityClass::B,
            expires_at: outcome.expires_at,
            idle_timeout_sec: i64::from(effective_idle),
            last_used_at: AtomicI64::new(now),
            cancelled: AtomicBool::new(false),
            cancel_notify: Notify::new(),
            state: Mutex::new(SessionHandleState::Browser(ActiveBrowserState {
                policy: effective_bpol,
                current_url: post_url.clone(),
                _permit: permit,
                actions_taken: 0,
            })),
        });
        self.handles
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(handle_id.clone(), active);
        if stop.was_stopped() {
            self.evict_single_handle(&handle_id, "stopped_remote").await;
            return Err(stopped_from_phone());
        }
        self.refresh_pill().await;

        Ok(json!(BrowserSignInResult {
            handle_id,
            current_url: post_url,
            mode: if cdp_effective { "cdp".into() } else { "actions".into() },
            cdp_ws_path: None,
        }))
    }

    async fn handle_browser_action(
        &self,
        conn_id: &str,
        params: &Value,
    ) -> Result<Value, IpcErrorBody> {
        let handle_id = params.get("handleId").and_then(Value::as_str).unwrap_or("");
        let action = params.get("action").and_then(Value::as_str).unwrap_or("");
        if self.approver.is_lease_expired() {
            self.evict_single_handle(handle_id, "lease_expired").await;
            return Err(IpcErrorBody {
                code: ErrorCode::LeaseExpired,
                message: "7-day phone check-in expired — open Klavidor on your phone to refresh"
                    .into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let active = {
            let map = self.handles.read().unwrap_or_else(|e| e.into_inner());
            map.get(handle_id).cloned()
        }
        .ok_or_else(|| IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: "unknown or closed browser handle".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        if active.connection_id != conn_id {
            return Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "browser handle belongs to another connection".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if active.is_expired_or_idle(now) || active.cancelled.load(Ordering::SeqCst) {
            self.evict_single_handle(handle_id, "expired").await;
            return Err(IpcErrorBody {
                code: ErrorCode::TimedOut,
                message: "browser session expired".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        active.touch(now);

        let mut state = active.state.lock().await;
        let SessionHandleState::Browser(br) = &mut *state else {
            return Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "not a browser handle".into(),
                retryable: false,
                retry_after_sec: None,
            });
        };
        if br.actions_taken >= br.policy.max_actions {
            return Err(IpcErrorBody {
                code: ErrorCode::BudgetExceeded,
                message: "browser max_actions budget reached".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        br.actions_taken += 1;

        match action {
            "goto" => {
                let target = params.get("url").and_then(Value::as_str).unwrap_or("");
                let validated = validate_browser_goto(&br.policy, target)?;
                br.current_url = validated.to_string();
                Ok(json!(BrowserActionResult {
                    url: br.current_url.clone(),
                    title: "Clean-Room Page".into(),
                    snapshot: None,
                    untrusted_content: true,
                }))
            }
            "snapshot" => {
                let nodes = sanitize_accessibility_snapshot(
                    vec![
                        ("e1".into(), "heading".into(), "Authenticated Dashboard".into(), None),
                        ("e2".into(), "link".into(), "Billing".into(), None),
                    ],
                    None,
                );
                Ok(json!(BrowserActionResult {
                    url: br.current_url.clone(),
                    title: "Clean-Room Page".into(),
                    snapshot: Some(nodes),
                    untrusted_content: true,
                }))
            }
            "click" | "type" | "select" | "press" | "waitFor" => Ok(json!(BrowserActionResult {
                url: br.current_url.clone(),
                title: "Clean-Room Page".into(),
                snapshot: None,
                untrusted_content: true,
            })),
            _ => Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: format!("unsupported browser action '{action}'"),
                retryable: false,
                retry_after_sec: None,
            }),
        }
    }

    async fn handle_git_sign(
        &self,
        stream: &mut UnixStream,
        conn_id: &str,
        peer: &crate::cgroup::VerifiedPeer,
        agent: &str,
        ref_id: &str,
        params: &Value,
    ) -> Result<Value, IpcErrorBody> {
        if self.approver.is_lease_expired() {
            return Err(IpcErrorBody {
                code: ErrorCode::LeaseExpired,
                message: "7-day phone check-in expired — open Klavidor on your phone to refresh"
                    .into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let grant_handle = params.get("grant").and_then(Value::as_str).unwrap_or("");
        let reason = params.get("reason").and_then(Value::as_str).unwrap_or("");
        let object_type = params.get("objectType").and_then(Value::as_str).unwrap_or("");
        let payload = params.get("payloadUtf8").and_then(Value::as_str).unwrap_or("");

        let Some(grant) = self.approver.get_grant(agent, grant_handle) else {
            return Err(self
                .not_available(agent, "git_sign", "unknown git_sign grant")
                .await);
        };
        // KA-H03: Require strictly Class A signing grant with no HTTP or Browser policies!
        if grant.class != SecurityClass::A || grant.http.is_some() || grant.browser.is_some() {
            return Err(IpcErrorBody {
                code: ErrorCode::PolicyBlocked,
                message: "git_sign requires a dedicated Class A signing grant".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let (sshsig_data, summary) =
            build_git_sshsig_signing_data(object_type, payload.as_bytes())?;
        let digest =
            kemlock_crypto::agent1::exec::wysiwys_git_sign_digest(object_type, payload.as_bytes())
                .map_err(|_| IpcErrorBody {
                    code: ErrorCode::PolicyBlocked,
                    message: "failed computing git_sign WYSIWYS digest".into(),
                    retryable: false,
                    retry_after_sec: None,
                })?;

        let (outcome, mut stop) = self
            .run_gated_approval(
                stream,
                ref_id,
                peer,
                agent,
                ApprovalQuery {
                    request_id: uuid::Uuid::new_v4().to_string(),
                    connection_id: conn_id.to_owned(),
                    agent_id: agent.to_owned(),
                    grant_handle: grant_handle.to_owned(),
                    action_kind: "git_sign".into(),
                    target_host: summary.clone(),
                    reason: reason.chars().take(120).collect(),
                    duration_sec: Some(60),
                    raw_cdp_requested: false,
                    inline_wysiwys_stepup: false,
                    profile_or_policy_hash: [0u8; 32],
                    action_digest: Some(digest),
                    summary_fields: vec![("git".into(), summary.clone())],
                    sandbox_verified: peer.sandbox_verified,
                    action_payload_kind: 1,
                    action_payload_bytes: sshsig_data,
                },
            )
            .await?;
        stop.check()?;

        // Fail closed unless phone returned valid OpenSSH SSHSIG ASCII armor (`KA-H03`)!
        let sig_secret = outcome.secret_primary.ok_or_else(|| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "phone release missing Class A git signature payload".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
        let armored = core::str::from_utf8(sig_secret.as_bytes())
            .map_err(|_| IpcErrorBody {
                code: ErrorCode::Failed,
                message: "invalid UTF-8 signature payload".into(),
                retryable: false,
                retry_after_sec: None,
            })?
            .trim()
            .to_owned();
        drop(sig_secret);
        if !armored.starts_with("-----BEGIN SSH SIGNATURE-----")
            || !armored.ends_with("-----END SSH SIGNATURE-----")
        {
            return Err(IpcErrorBody {
                code: ErrorCode::Failed,
                message: "phone release payload is not valid OpenSSH SSHSIG ASCII armor".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }

        self.append_audit(agent, "git_sign", &summary, "done", 1, 1, 0, 0)
            .await;
        Ok(json!({
            "armoredSignature": armored,
            "namespace": "git",
            "summary": summary
        }))
    }

    async fn get_or_create_gates(
        &self,
        peer_uid: u32,
        sandbox_verified: bool,
        agent: &str,
    ) -> (Arc<AgentGate>, Option<Arc<AgentGate>>) {
        let uid_key = format!("uid-{peer_uid}");
        let mut map = self.agent_gates.lock().await;
        if map.len() >= 64 {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            let mut evictable = Vec::new();
            for (k, g) in map.iter() {
                if Arc::strong_count(g) == 1
                    && g.paused
                        .try_lock()
                        .is_ok_and(|p| p.as_ref().is_none_or(|p| now >= p.until))
                    && g.rapid_denials
                        .try_lock()
                        .is_ok_and(|d| d.iter().all(|&ts| now - ts > 120))
                {
                    evictable.push(k.clone());
                }
            }
            for k in evictable {
                map.remove(&k);
            }
        }
        // KA-H11: For non-sandboxed peers, ALWAYS enforce pause/lockout/serialization at the
        // `uid-{peer.uid}` level in addition to the per-agent gate (acquired in deterministic order).
        if !sandbox_verified && agent != uid_key {
            let uid_gate = Arc::clone(map.entry(uid_key).or_insert_with(AgentGate::new));
            let agent_gate = Arc::clone(map.entry(agent.to_owned()).or_insert_with(AgentGate::new));
            (uid_gate, Some(agent_gate))
        } else {
            let gate = Arc::clone(map.entry(agent.to_owned()).or_insert_with(AgentGate::new));
            (gate, None)
        }
    }

    async fn check_gate_paused(gate: &AgentGate, now: i64) -> Result<(), IpcErrorBody> {
        if let Some(GatePause { until, .. }) = *gate.paused.lock().await
            && now < until
        {
            return Err(IpcErrorBody {
                code: ErrorCode::Paused,
                message: "agent is paused after denials — approve Unpause on phone or wait".into(),
                retryable: true,
                retry_after_sec: Some((until - now) as u64),
            });
        }
        Ok(())
    }

    /// Follows the phones' Stops for the request `query` makes, from now on.
    fn watch_stops(&self, query: &ApprovalQuery) -> StopWatch {
        StopWatch {
            stops: self.stops.subscribe(),
            agent: agent_wire_id(&query.agent_id),
            request: request_wire_id(&query.request_id),
            stopped: false,
        }
    }

    async fn run_gated_approval(
        &self,
        stream: &mut UnixStream,
        ref_id: &str,
        peer: &crate::cgroup::VerifiedPeer,
        agent: &str,
        query: ApprovalQuery,
    ) -> Result<(ApprovalOutcome, StopWatch), IpcErrorBody> {
        let mut stop = self.watch_stops(&query);
        let (primary_gate, secondary_gate) =
            self.get_or_create_gates(peer.uid, peer.sandbox_verified, agent).await;

        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        Self::check_gate_paused(&primary_gate, now).await?;
        if let Some(sec) = &secondary_gate {
            Self::check_gate_paused(sec, now).await?;
        }

        let Ok(_queue_permit_1) = primary_gate.queue_slots.try_acquire() else {
            return Err(IpcErrorBody {
                code: ErrorCode::Busy,
                message: "agent request queue is full (max 4)".into(),
                retryable: true,
                retry_after_sec: Some(5),
            });
        };
        let _queue_permit_2 = if let Some(sec) = &secondary_gate {
            let Ok(p) = sec.queue_slots.try_acquire() else {
                return Err(IpcErrorBody {
                    code: ErrorCode::Busy,
                    message: "agent request queue is full (max 4)".into(),
                    retryable: true,
                    retry_after_sec: Some(5),
                });
            };
            Some(p)
        } else {
            None
        };

        if primary_gate.phone_prompt_lock.try_lock().is_err()
            || secondary_gate
                .as_ref()
                .is_some_and(|s| s.phone_prompt_lock.try_lock().is_err())
        {
            let _ = emit_event(stream, ref_id, "status", json!({ "state": "queued" })).await;
        }
        let _active_prompt_1 = stop
            .unless_stopped(primary_gate.phone_prompt_lock.lock())
            .await?;
        let _active_prompt_2 = match &secondary_gate {
            Some(sec) => Some(stop.unless_stopped(sec.phone_prompt_lock.lock()).await?),
            None => None,
        };
        // Re-check pause state after acquiring prompt lock (a previous queued prompt may have tripped pause!).
        let now_locked = time::OffsetDateTime::now_utc().unix_timestamp();
        Self::check_gate_paused(&primary_gate, now_locked).await?;
        if let Some(sec) = &secondary_gate {
            Self::check_gate_paused(sec, now_locked).await?;
        }

        let _ = emit_event(
            stream,
            ref_id,
            "status",
            json!({ "state": "pending_approval", "requestId": query.request_id }),
        )
        .await;

        let outcome = self
            .finish_gate_approval(&primary_gate, secondary_gate.as_deref(), query, &mut stop)
            .await?;
        Ok((outcome, stop))
    }

    async fn run_gated_approval_detached(
        &self,
        peer_uid: u32,
        sandbox_verified: bool,
        agent: &str,
        query: ApprovalQuery,
    ) -> Result<(ApprovalOutcome, StopWatch), IpcErrorBody> {
        let mut stop = self.watch_stops(&query);
        let (primary_gate, secondary_gate) =
            self.get_or_create_gates(peer_uid, sandbox_verified, agent).await;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        Self::check_gate_paused(&primary_gate, now).await?;
        if let Some(sec) = &secondary_gate {
            Self::check_gate_paused(sec, now).await?;
        }
        let Ok(_queue_permit_1) = primary_gate.queue_slots.try_acquire() else {
            return Err(IpcErrorBody {
                code: ErrorCode::Busy,
                message: "agent request queue is full (max 4)".into(),
                retryable: true,
                retry_after_sec: Some(5),
            });
        };
        let _queue_permit_2 = if let Some(sec) = &secondary_gate {
            let Ok(p) = sec.queue_slots.try_acquire() else {
                return Err(IpcErrorBody {
                    code: ErrorCode::Busy,
                    message: "agent request queue is full (max 4)".into(),
                    retryable: true,
                    retry_after_sec: Some(5),
                });
            };
            Some(p)
        } else {
            None
        };
        let _active_prompt_1 = stop
            .unless_stopped(primary_gate.phone_prompt_lock.lock())
            .await?;
        let _active_prompt_2 = match &secondary_gate {
            Some(sec) => Some(stop.unless_stopped(sec.phone_prompt_lock.lock()).await?),
            None => None,
        };
        let now_locked = time::OffsetDateTime::now_utc().unix_timestamp();
        Self::check_gate_paused(&primary_gate, now_locked).await?;
        if let Some(sec) = &secondary_gate {
            Self::check_gate_paused(sec, now_locked).await?;
        }
        let outcome = self
            .finish_gate_approval(&primary_gate, secondary_gate.as_deref(), query, &mut stop)
            .await?;
        Ok((outcome, stop))
    }

    async fn finish_gate_approval(
        &self,
        primary_gate: &AgentGate,
        secondary_gate: Option<&AgentGate>,
        query: ApprovalQuery,
        stop: &mut StopWatch,
    ) -> Result<ApprovalOutcome, IpcErrorBody> {
        let agent = agent_wire_id(&query.agent_id);
        let outcome = stop
            .unless_stopped(self.approver.approve(&self.slab, query))
            .await??;
        if !outcome.approved {
            let now2 = time::OffsetDateTime::now_utc().unix_timestamp();
            for gate in std::iter::once(primary_gate).chain(secondary_gate) {
                let pause = GatePause { until: now2 + 600, agent };
                if outcome.pause_10m {
                    *gate.paused.lock().await = Some(pause);
                } else {
                    let mut denials = gate.rapid_denials.lock().await;
                    denials.retain(|&ts| now2 - ts <= 120);
                    denials.push(now2);
                    if denials.len() >= 3 {
                        *gate.paused.lock().await = Some(pause);
                        denials.clear();
                    }
                }
            }
            return Err(IpcErrorBody {
                code: ErrorCode::Denied,
                message: "request denied on enrolled phone".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        primary_gate.rapid_denials.lock().await.clear();
        if let Some(sec) = secondary_gate {
            sec.rapid_denials.lock().await.clear();
        }
        Ok(outcome)
    }

    async fn stream_http_response(
        &self,
        stream: &mut UnixStream,
        ref_id: &str,
        executed: crate::broker::ExecutedHttpResponse,
    ) -> Result<(), IpcErrorBody> {
        let sid = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        emit_event(
            stream,
            ref_id,
            "http_response_head",
            json!(HttpResponseHead {
                status: executed.status,
                headers: executed.headers,
                stream_id: sid,
            }),
        )
        .await?;
        send_chunks(stream, sid, &executed.body).await?;
        emit_event(
            stream,
            ref_id,
            "http_response_end",
            json!(HttpResponseEnd {
                truncated: executed.truncated,
                budget_remaining: executed.budget_remaining,
            }),
        )
        .await?;
        Ok(())
    }

    async fn not_available(&self, agent: &str, method: &str, internal_reason: &str) -> IpcErrorBody {
        if self.pacing_ms > 0 {
            // Add ±20ms deterministic jitter around pacing_ms (Spec §8.4).
            let jitter_byte = uuid::Uuid::new_v4().as_bytes()[0];
            let jitter = (u64::from(jitter_byte) % 41) as i64 - 20;
            let delay = (self.pacing_ms as i64 + jitter).max(1) as u64;
            tokio::time::sleep(Duration::from_millis(delay)).await;
        }
        self.record_diagnostic(agent, method, ErrorCode::NotAvailable, internal_reason)
            .await;
        IpcErrorBody {
            code: ErrorCode::NotAvailable,
            message: "requested capability is not available".into(),
            retryable: false,
            retry_after_sec: None,
        }
    }

    async fn evict_single_handle(&self, handle_id: &str, outcome: &str) {
        let removed = {
            let mut map = self.handles.write().unwrap_or_else(|e| e.into_inner());
            map.remove(handle_id)
        };
        if let Some(h) = removed {
            h.trigger_cancel();
            self.record_handle_close_audit(&h, outcome).await;
            self.refresh_pill().await;
        }
    }

    async fn stop_handles_matching(
        &self,
        conn_filter: Option<&str>,
        handle_filter: Option<&str>,
    ) -> usize {
        self.stop_handles_where("stopped", |hid, active| {
            conn_filter.is_none_or(|c| active.connection_id == c)
                && handle_filter.is_none_or(|h| hid == h)
        })
        .await
    }

    async fn stop_handles_where(
        &self,
        outcome: &str,
        matches: impl Fn(&str, &ActiveHandle) -> bool,
    ) -> usize {
        let removed: Vec<Arc<ActiveHandle>> = {
            let mut map = self.handles.write().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<String> = map
                .iter()
                .filter(|(hid, active)| matches(hid, active))
                .map(|(k, _)| k.clone())
                .collect();
            let mut out = Vec::with_capacity(keys.len());
            for k in keys {
                if let Some(h) = map.remove(&k) {
                    h.trigger_cancel();
                    out.push(h);
                }
            }
            out
        };
        let count = removed.len();
        for h in removed {
            self.record_handle_close_audit(&h, outcome).await;
        }
        self.refresh_pill().await;
        count
    }

    async fn record_handle_close_audit(&self, h: &ActiveHandle, outcome: &str) {
        let (calls, writes, up, down) = if let Ok(st) = h.state.try_lock() {
            match &*st {
                SessionHandleState::Http(sess) => sess.budgets.stats(),
                SessionHandleState::Browser(br) => (br.actions_taken, 0, 0, 0),
            }
        } else {
            (0, 0, 0, 0)
        };
        self.append_audit(
            &h.agent_id,
            "session_close",
            &h.target_host,
            outcome,
            calls,
            writes,
            up,
            down,
        )
        .await;
    }

    async fn refresh_pill(&self) {
        let Some(path) = self.pill_path.clone() else {
            return;
        };
        // Snapshot under fast read lock, then offload synchronous disk write to `spawn_blocking`!
        let active_sessions: Vec<PillSessionSummary> = {
            let map = self.handles.read().unwrap_or_else(|e| e.into_inner());
            map.iter()
                .map(|(hid, a)| PillSessionSummary {
                    handle_id: hid.clone(),
                    agent_name: a.agent_id.clone(),
                    target_host: a.target_host.clone(),
                    class: format!("{:?}", a.class),
                    expires_at: a.expires_at,
                })
                .collect()
        };
        let lease_warning = if self.approver.is_lease_expired() {
            Some("7-day phone check-in expired — open Klavidor on your phone".into())
        } else {
            None
        };
        let status = DesktopPillStatus {
            active_sessions,
            lease_warning,
        };
        let _ = tokio::task::spawn_blocking(move || {
            publish_pill_status(&path, &status);
        })
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn append_audit(
        &self,
        agent_id: &str,
        action: &str,
        target: &str,
        outcome: &str,
        calls_made: u32,
        writes_made: u32,
        bytes_uploaded: u64,
        bytes_downloaded: u64,
    ) {
        let mut log = self.audit_log.lock().await;
        let seq = u64::from(self.audit_seq.fetch_add(1, Ordering::Relaxed)) + 1;
        let prev_hash = log
            .back()
            .map(|r| r.record_hash.clone())
            .unwrap_or_else(|| "0".repeat(64));
        let timestamp = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut hasher = Sha256::new();
        hasher.update(b"klavidor/v1/local-audit");
        hasher.update(seq.to_be_bytes());
        update_lp_str(&mut hasher, &prev_hash);
        hasher.update(timestamp.to_be_bytes());
        update_lp_str(&mut hasher, agent_id);
        update_lp_str(&mut hasher, action);
        update_lp_str(&mut hasher, target);
        update_lp_str(&mut hasher, outcome);
        hasher.update(calls_made.to_be_bytes());
        hasher.update(writes_made.to_be_bytes());
        hasher.update(bytes_uploaded.to_be_bytes());
        hasher.update(bytes_downloaded.to_be_bytes());
        let record_hash = hex::encode(hasher.finalize());
        if log.len() >= MAX_AUDIT_RECORDS {
            log.pop_front();
        }
        log.push_back(LocalAuditRecord {
            seq,
            prev_hash,
            record_hash,
            timestamp,
            agent_id: agent_id.to_owned(),
            action: action.to_owned(),
            target: target.to_owned(),
            outcome: outcome.to_owned(),
            calls_made,
            writes_made,
            bytes_uploaded,
            bytes_downloaded,
        });
    }

    async fn record_diagnostic(&self, agent: &str, method: &str, code: ErrorCode, detail: &str) {
        let mut diag = self.diagnostics.lock().await;
        if diag.len() >= 100 {
            diag.remove(0);
        }
        diag.push(DiagnosticEntry {
            timestamp: time::OffsetDateTime::now_utc().unix_timestamp(),
            agent_id: agent.to_owned(),
            method: method.to_owned(),
            code,
            detail: detail.to_owned(),
        });
    }
}

pub(crate) fn grant_to_descriptor(p: &GrantPolicy) -> GrantDescriptor {
    let mut hosts = Vec::new();
    let mut allowed_methods = Vec::new();
    let mut path_templates = Vec::new();
    let mut graphql_mode = None;
    let mut graphql_allowed_mutations = Vec::new();
    let mut body_constraint_summary = Vec::new();
    let kind = if let Some(http) = &p.http {
        hosts = http.hosts.clone();
        for r in &http.rest_rules {
            for m in &r.methods {
                if !allowed_methods.contains(m) {
                    allowed_methods.push(m.clone());
                }
            }
            path_templates.push(r.path_template.clone());
            if let Some(bc) = &r.body_constraints {
                for rule in &bc.rules {
                    body_constraint_summary.push(format!(
                        "{}: {} {:?} {}",
                        r.path_template, rule.pointer, rule.op, rule.value
                    ));
                }
            }
        }
        if let Some(gql) = &http.graphql {
            graphql_mode = Some(format!("{:?}", gql.mode).to_ascii_lowercase());
            graphql_allowed_mutations = gql.allowed_mutations.clone();
        }
        "http".to_owned()
    } else if let Some(br) = &p.browser {
        hosts = br.post_login_hosts.clone();
        "browser".to_owned()
    } else {
        "other".to_owned()
    };

    GrantDescriptor {
        handle: p.handle.clone(),
        label: p.preset_id.clone().unwrap_or_else(|| p.handle.clone()),
        kind,
        class: p.class,
        hosts,
        approval_mode: p.approval_mode,
        preset_summary: p.preset_id.clone().unwrap_or_default(),
        allowed_methods,
        path_templates,
        graphql_mode,
        graphql_allowed_mutations,
        body_constraint_summary,
    }
}

fn update_lp_str(hasher: &mut Sha256, s: &str) {
    hasher.update((s.len() as u32).to_be_bytes());
    hasher.update(s.as_bytes());
}

fn is_valid_agent_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Validates an agent slug (`1..=64` ASCII `[a-z0-9_-]`) for IPC `hello` and sandbox sockets.
pub fn validate_agent_slug(slug: &str) -> Result<(), IpcErrorBody> {
    if is_valid_agent_slug(slug) {
        Ok(())
    } else {
        Err(IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: "invalid agent slug (must be 1..=64 ASCII [a-z0-9_-])".into(),
            retryable: false,
            retry_after_sec: None,
        })
    }
}

fn sanitize_summary_str(s: &str, max_bytes: usize) -> String {
    let clean: String = s.chars().filter(|c| !c.is_control()).collect();
    if clean.len() <= max_bytes {
        return clean;
    }
    let mut end = max_bytes;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean[..end].to_owned()
}

fn format_path_and_query(path: &str, query: Option<&str>) -> String {
    match query {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_owned(),
    }
}

fn current_effective_uid() -> u32 {
    // SAFETY: `geteuid()` is always safe to call and never fails.
    unsafe { libc::geteuid() }
}

fn parse_headers_param(v: Option<&Value>) -> Vec<(String, String)> {
    let Some(arr) = v.and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| {
            let pair = item.as_array()?;
            if pair.len() != 2 {
                return None;
            }
            Some((pair[0].as_str()?.to_owned(), pair[1].as_str()?.to_owned()))
        })
        .collect()
}

/// A request's id as the phones see it. Every request the runner makes carries a UUID.
fn request_wire_id(request_id: &str) -> [u8; 16] {
    uuid::Uuid::parse_str(request_id)
        .map(|id| *id.as_bytes())
        .unwrap_or_default()
}

async fn emit_event(
    stream: &mut UnixStream,
    ref_id: &str,
    event: &str,
    data: Value,
) -> Result<(), IpcErrorBody> {
    write_frame(
        stream,
        &IpcFrame::Control(ControlMessage::Event(IpcEvent {
            v: 1,
            event: event.into(),
            ref_id: ref_id.into(),
            data,
        })),
    )
    .await
    .map_err(|_| IpcErrorBody {
        code: ErrorCode::Failed,
        message: "failed writing ipc1 event".into(),
        retryable: false,
        retry_after_sec: None,
    })
}

async fn send_chunks(
    stream: &mut UnixStream,
    stream_id: u32,
    data: &[u8],
) -> Result<(), IpcErrorBody> {
    if data.is_empty() {
        return write_frame(
            stream,
            &IpcFrame::BinaryChunk {
                stream_id,
                fin: true,
                data: Vec::new(),
            },
        )
        .await
        .map_err(|_| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "failed writing empty FIN chunk".into(),
            retryable: false,
            retry_after_sec: None,
        });
    }
    let mut chunks = data.chunks(MAX_BINARY_CHUNK_DATA).peekable();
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
        .await
        .map_err(|_| IpcErrorBody {
            code: ErrorCode::Failed,
            message: "failed writing binary stream chunk".into(),
            retryable: false,
            retry_after_sec: None,
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ka_l05_audit_record_hash_length_prefixes_strings_and_binds_counters() {
        let srv1 = AgentRunnerServer::new(DevMockApprover::new(), false).expect("srv1");
        let srv2 = AgentRunnerServer::new(DevMockApprover::new(), false).expect("srv2");
        srv1.append_audit("ab", "c", "target", "done", 1, 0, 10, 20)
            .await;
        srv2.append_audit("a", "bc", "target", "done", 1, 0, 10, 20)
            .await;
        let r1 = srv1.audit_records().await;
        let r2 = srv2.audit_records().await;
        assert_ne!(
            r1[0].record_hash, r2[0].record_hash,
            "length-prefixed strings must not collide across field boundaries"
        );

        let srv3 = AgentRunnerServer::new(DevMockApprover::new(), false).expect("srv3");
        let srv4 = AgentRunnerServer::new(DevMockApprover::new(), false).expect("srv4");
        srv3.append_audit("bot", "http_once", "api.example.com", "done", 1, 1, 100, 200)
            .await;
        srv4.append_audit("bot", "http_once", "api.example.com", "done", 1, 2, 100, 200)
            .await;
        let r3 = srv3.audit_records().await;
        let r4 = srv4.audit_records().await;
        assert_ne!(
            r3[0].record_hash, r4[0].record_hash,
            "numeric counters must be bound into record_hash"
        );
    }

    #[derive(Debug)]
    struct RevokePinnedLocalStepUpApprover {
        policy: GrantPolicy,
    }

    impl ApprovalBackend for RevokePinnedLocalStepUpApprover {
        fn list_grants_for_agent(&self, _agent_slug: &str) -> Vec<GrantDescriptor> {
            vec![grant_to_descriptor(&self.policy)]
        }

        fn get_grant(&self, _agent_slug: &str, handle: &str) -> Option<GrantPolicy> {
            (handle == self.policy.handle).then(|| self.policy.clone())
        }

        fn get_profile(&self, _profile_id: &str) -> Option<AgentProfile> {
            None
        }

        fn is_lease_expired(&self) -> bool {
            false
        }

        fn approve(
            &self,
            slab: &Arc<SecretSlab>,
            query: ApprovalQuery,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<ApprovalOutcome, IpcErrorBody>> + Send + '_>,
        > {
            let slab = Arc::clone(slab);
            let policy = self.policy.clone();
            Box::pin(async move {
                let primary = slab.store(b"pinned_local_secret_token").map_err(|_| IpcErrorBody {
                    code: ErrorCode::Failed,
                    message: "slab failed".into(),
                    retryable: false,
                    retry_after_sec: None,
                })?;
                let now = time::OffsetDateTime::now_utc().unix_timestamp();
                // Initial `http_open` allows `pinnedLocal`; inline WYSIWYS step-up revokes it!
                let pinned_local_allowed = !query.inline_wysiwys_stepup;
                Ok(ApprovalOutcome {
                    approved: true,
                    pause_10m: false,
                    expires_at: now + 300,
                    narrowed_scope: Some(NarrowedScope {
                        budgets: policy.budgets.clone(),
                        idle_timeout_sec: policy.idle_timeout_sec,
                        http: policy.http.clone(),
                        browser: None,
                    }),
                    downgraded_to_once: false,
                    downgraded_to_read_only: false,
                    raw_cdp_granted: false,
                    pinned_local_allowed,
                    secret_primary: Some(primary),
                    secret_secondary: None,
                })
            })
        }
    }

    #[tokio::test]
    async fn ka_h08_inline_wysiwys_stepup_revoking_port_443_pinned_local_fails_closed() {
        use klavidor_agent_policy::{
            ApprovalMode, AuthInjection, HttpPolicy, RestRule, SessionBudgets,
            ip::PinnedLocalPolicy,
        };

        let policy = GrantPolicy {
            schema: "policy1".into(),
            version: 1,
            handle: "local-ha".into(),
            class: SecurityClass::B,
            approval_mode: ApprovalMode::Task,
            request_ttl_sec: 300,
            max_duration_sec: 600,
            idle_timeout_sec: 300,
            wipe_on_lock: true,
            preset_id: None,
            budgets: SessionBudgets::default(),
            http: Some(HttpPolicy {
                hosts: vec!["ha.example.lan".into()],
                follow_unauthenticated_redirects: vec![],
                pinned_local: Some(PinnedLocalPolicy {
                    host: "ha.example.lan".into(),
                    port: 443,
                    allowed_cidrs: vec!["192.168.1.50/32".into()],
                    tls_pins: vec![
                        "spki-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
                    ],
                    require_home_zone: false,
                }),
                auth_injection: AuthInjection::Bearer {
                    header: "authorization".into(),
                    prefix: "Bearer ".into(),
                },
                rest_rules: vec![RestRule {
                    methods: vec!["POST".into()],
                    path_template: "/api/unlock".into(),
                    max_body_bytes: 1024,
                    require_wysiwys: true,
                    summary_fields: vec![],
                    body_constraints: None,
                    allow_query_params: false,
                }],
                blocked_paths: vec![],
                graphql: None,
            }),
            browser: None,
        };

        let approver = Arc::new(RevokePinnedLocalStepUpApprover { policy });
        let server = AgentRunnerServer::new(approver, false).expect("server");
        let sock_dir = std::env::temp_dir().join(format!(
            "klv-ka-h08-stepup-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&sock_dir).expect("mkdir");
        let sock = sock_dir.join("agent.sock");

        let (tx, rx) = oneshot::channel();
        let srv = Arc::clone(&server);
        let sock_clone = sock.clone();
        tokio::spawn(async move {
            let _ = srv.serve_unix(&sock_clone, None, rx).await;
        });
        for _ in 0..50 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let mut stream = UnixStream::connect(&sock).await.expect("connect");
        let send = |id: &str, method: &str, params: Value| {
            IpcFrame::Control(ControlMessage::Request(IpcRequest {
                v: 1,
                id: id.into(),
                method: method.into(),
                params,
            }))
        };
        write_frame(&mut stream, &send("h", "hello", json!({ "agent": "ha-bot" })))
            .await
            .expect("hello");
        let _ = read_frame(&mut stream).await.expect("hello reply");

        write_frame(
            &mut stream,
            &send(
                "open",
                "http_open",
                json!({ "grant": "local-ha", "reason": "open", "wait": true }),
            ),
        )
        .await
        .expect("open");
        let handle_id = loop {
            match read_frame(&mut stream).await.expect("read") {
                Some(IpcFrame::Control(ControlMessage::Reply(rep))) if rep.id == "open" => {
                    assert!(rep.ok, "initial http_open should succeed");
                    break rep
                        .result
                        .expect("res")
                        .get("handle_id")
                        .and_then(Value::as_str)
                        .expect("handle_id")
                        .to_owned();
                }
                Some(_) => continue,
                None => panic!("unexpected EOF"),
            }
        };

        write_frame(
            &mut stream,
            &send(
                "req1",
                "http_request",
                json!({
                    "handleId": handle_id,
                    "method": "POST",
                    "url": "https://ha.example.lan/api/unlock",
                    "headers": [],
                }),
            ),
        )
        .await
        .expect("http_request");
        let reply = loop {
            match read_frame(&mut stream).await.expect("read") {
                Some(IpcFrame::Control(ControlMessage::Reply(rep))) if rep.id == "req1" => {
                    break rep;
                }
                Some(_) => continue,
                None => panic!("unexpected EOF"),
            }
        };
        assert!(!reply.ok, "step-up revoking port-443 pinnedLocal must fail closed");
        let err = reply.error.expect("err body");
        assert_eq!(err.code, ErrorCode::PolicyBlocked);
        assert!(
            err.message.contains("pinnedLocal"),
            "unexpected error message: {}",
            err.message
        );

        let _ = tx.send(());
        let _ = std::fs::remove_dir_all(&sock_dir);
    }
}
