//! Remote Klavidor Server `agent1` approval backend (`RemoteKlavidorApprover`), DPoP RFC 9449
//! Ed25519 authentication with normalized `htu` + `DPoP-Nonce` + `ath` + auto token refresh,
//! binary `application/octet-stream` framing matching `kemlock-api-kem`, persistent `0600` state
//! with replay-protection sets, and Spec §4.2 QR URI compatibility with Dart `PairingQrUri`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64U};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex as AsyncMutex;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use kemlock_crypto::{
    agent1::{
        KEY_BOX_LEN, KxSuite, NOTICE_BODY_CT_LEN, RELEASE_BOX_LEN, REQUEST_BODY_CT_LEN,
        approver::{
            ApproverSetBody, CapabilityManifestBody, open_approver_set_box,
            verify_initial_approver_set, verify_next_approver_set,
        },
        exec::{
            ActionKind, AgentNoticeBody, AgentReleaseBody, AgentRequestBody, ControlKind,
            Decision, NoticeKind, PayloadKind, RunnerControlBody, SummaryField, release_flags,
            request_flags,
        },
        pairing::{
            PairingKeys, PhonePairInitBody, RunnerPairCommitBody, runner_pk_hash, sas_phone_commit,
            sas_word_indexes,
        },
    },
    kx1,
    sig::{PRIVATE_KEY_LEN as SIG_PRIVATE_KEY_LEN, SigPublicKey, SigSigningKey, SigSuite},
};
use klavidor_agent_ipc::{ErrorCode, GrantDescriptor, IpcErrorBody};
use klavidor_agent_policy::{GrantPolicy, NarrowedScope, profile::AgentProfile};

use crate::{
    second_key::{self, SecondKey},
    server::{
        ApprovalBackend, ApprovalOutcome, ApprovalQuery, CommandTarget, PhoneCommand,
        grant_to_descriptor,
    },
    slab::SecretSlab,
};

const UPLOAD_FRAME_VERSION: u8 = 1;
const MAX_REPLAY_IDS: usize = 2_048;
const MAX_REFRESH_RESPONSE_BYTES: usize = 16 * 1024;
const MAX_CONFIG_RESPONSE_BYTES: usize = 64 * 1024;
/// What starts a runner's refresh token; the rest is base64url of the bytes the second key signs.
const REFRESH_TOKEN_PREFIX: &str = "klv_rr_";
const REPLAY_TTL_SECS: i64 = 600;
/// Hard cap on one inbox answer: far above what the server keeps for a runner.
const MAX_INBOX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// How long one sign of life from a phone keeps the runner going (Section 3.3).
const LEASE_SECS: i64 = 7 * 86_400;
const INBOX_PATH: &str = "/kem/v1/agents/runner/inbox";

/// Generates a fresh `kx1::PrivateKey` using `aws-lc-rs` CSPRNG (zeroized on drop).
pub fn generate_kx1_keypair() -> Result<kx1::PrivateKey, String> {
    let mut seed = Zeroizing::new([0u8; kx1::PRIVATE_KEY_LEN]);
    aws_lc_rs::rand::fill(seed.as_mut()).map_err(|_| "csprng failed".to_owned())?;
    Ok(kx1::PrivateKey::from_bytes(&seed))
}

/// Persisted non-vault runner identity, `ApproverSet`, rotated tokens, and replay state (`0600`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct RunnerStateFile {
    #[zeroize(skip)]
    pub server_origin: String,
    #[zeroize(skip)]
    pub account_id_hex: String,
    #[zeroize(skip)]
    pub runner_id_hex: String,
    #[zeroize(skip)]
    pub runner_label: String,
    #[zeroize(skip)]
    pub sig_suite_byte: u8,
    pub runner_sig_sk_b64u: String,
    pub runner_kx_sk_b64u: String,
    pub dpop_pkcs8_b64u: String,
    pub access_token: String,
    pub refresh_token: String,
    #[zeroize(skip)]
    pub approver_set_signed_b64u: String,
    #[zeroize(skip)]
    pub lease_expires_at: i64,
    #[serde(default)]
    #[zeroize(skip)]
    pub last_control_ts_by_approver: BTreeMap<String, i64>,
    #[serde(default)]
    #[zeroize(skip)]
    pub consumed_control_ids: Vec<String>,
    #[serde(default)]
    #[zeroize(skip)]
    pub consumed_request_ids: Vec<String>,
    #[serde(default)]
    #[zeroize(skip)]
    pub agent_grant_map: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    #[zeroize(skip)]
    pub grants: Vec<GrantPolicy>,
    #[serde(default)]
    #[zeroize(skip)]
    pub profiles: Vec<AgentProfile>,
    /// The hash of the second key the server last answered tokens to (`second_key.rs`); absent while this runner is
    /// not enrolled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub second_key_hash: Option<String>,
}

impl core::fmt::Debug for RunnerStateFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RunnerStateFile")
            .field("server_origin", &self.server_origin)
            .field("runner_id_hex", &self.runner_id_hex)
            .field("runner_label", &self.runner_label)
            .field("lease_expires_at", &self.lease_expires_at)
            .finish_non_exhaustive()
    }
}

/// Ed25519 DPoP proof signer (`RFC 9449`) with RFC 7638 `jkt`, normalized full-path `htu`,
/// `ath = b64u(sha256(access_token))`, and `DPoP-Nonce` support.
pub struct DpopSigner {
    keypair: Ed25519KeyPair,
    pkcs8_der: Zeroizing<Vec<u8>>,
    pub_b64u: String,
    jkt: String,
    last_nonce: RwLock<Option<String>>,
}

impl core::fmt::Debug for DpopSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DpopSigner")
            .field("jkt", &self.jkt)
            .finish_non_exhaustive()
    }
}

impl DpopSigner {
    pub fn generate() -> Result<Self, String> {
        let doc = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new())
            .map_err(|_| "ed25519 keygen failed".to_owned())?;
        Self::from_pkcs8(doc.as_ref())
    }

    pub fn from_pkcs8(der: &[u8]) -> Result<Self, String> {
        let keypair =
            Ed25519KeyPair::from_pkcs8(der).map_err(|_| "invalid Ed25519 PKCS#8 key".to_owned())?;
        let pub_b64u = B64U.encode(keypair.public_key().as_ref());
        let canonical_jwk = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{pub_b64u}"}}"#);
        let digest = Sha256::digest(canonical_jwk.as_bytes());
        let jkt = B64U.encode(digest);
        Ok(DpopSigner {
            keypair,
            pkcs8_der: Zeroizing::new(der.to_vec()),
            pub_b64u,
            jkt,
            last_nonce: RwLock::new(None),
        })
    }

    pub fn pkcs8_der(&self) -> &[u8] {
        &self.pkcs8_der
    }

    pub fn jkt(&self) -> &str {
        &self.jkt
    }

    pub fn jwk_json(&self) -> Value {
        json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": self.pub_b64u,
        })
    }

    pub fn set_nonce(&self, nonce: String) {
        if let Ok(mut g) = self.last_nonce.write() {
            *g = Some(nonce);
        }
    }

    /// Builds a signed `dpop+jwt` compact JWS with RFC 9449 §4.2 normalized `htu` (lowercase
    /// scheme/host, default port dropped, query & fragment stripped).
    pub fn sign_proof(
        &self,
        htm: &str,
        raw_url: &str,
        access_token: Option<&str>,
    ) -> Result<String, String> {
        let htu = normalize_dpop_htu(raw_url)?;
        let nonce = self.last_nonce.read().ok().and_then(|g| g.clone());
        let header = json!({
            "typ": "dpop+jwt",
            "alg": "EdDSA",
            "jwk": self.jwk_json(),
        });
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut claims = json!({
            "jti": uuid::Uuid::new_v4().to_string(),
            "htm": htm.to_ascii_uppercase(),
            "htu": htu,
            "iat": now,
        });
        if let Some(obj) = claims.as_object_mut() {
            if let Some(tok) = access_token {
                let ath = B64U.encode(Sha256::digest(tok.as_bytes()));
                obj.insert("ath".into(), json!(ath));
            }
            if let Some(n) = nonce {
                obj.insert("nonce".into(), json!(n));
            }
        }
        let h_b64 = B64U.encode(serde_json::to_vec(&header).map_err(|e| e.to_string())?);
        let p_b64 = B64U.encode(serde_json::to_vec(&claims).map_err(|e| e.to_string())?);
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = self.keypair.sign(signing_input.as_bytes());
        let s_b64 = B64U.encode(sig.as_ref());
        Ok(format!("{signing_input}.{s_b64}"))
    }
}

/// Normalizes `htu` per RFC 9449 §4.2: lowercase scheme & host, omit default port, strip query/fragment.
pub fn normalize_dpop_htu(raw_url: &str) -> Result<String, String> {
    let parsed = Url::parse(raw_url).map_err(|_| "invalid DPoP htu URL".to_owned())?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = parsed
        .host_str()
        .ok_or_else(|| "DPoP htu missing host".to_owned())?
        .to_ascii_lowercase();
    let port_part = match (scheme.as_str(), parsed.port()) {
        ("https", Some(443)) | ("http", Some(80)) | (_, None) => String::new(),
        (_, Some(p)) => format!(":{p}"),
    };
    Ok(format!("{scheme}://{host}{port_part}{}", parsed.path()))
}

/// Answer of `GET /kem/v1/agents/runner/inbox`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunnerInbox {
    #[serde(default)]
    controls: Vec<InboxControl>,
    #[serde(default)]
    approver_updates: Vec<InboxApproverUpdate>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InboxControl {
    control_id: uuid::Uuid,
    control_box: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InboxApproverUpdate {
    approver_epoch: u64,
    #[serde(rename = "box")]
    box_b64u: String,
}

/// What one inbox answer came to: what the server has to do, and what can leave the inbox.
#[derive(Debug, Default)]
struct InboxOutcome {
    commands: Vec<PhoneCommand>,
    finished_controls: Vec<uuid::Uuid>,
    finished_epochs: Vec<u64>,
}

struct MutableRemoteState {
    runner_label: String,
    access_token: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
    approver_set: Arc<ApproverSetBody>,
    approver_set_hash: [u8; 32],
    approver_set_signed: Vec<u8>,
    last_control_ts_by_approver: BTreeMap<String, i64>,
    consumed_control_ids: HashMap<String, i64>,
    consumed_request_ids: HashMap<String, i64>,
    lease_expires_at: i64,
    agent_grant_map: BTreeMap<String, Vec<String>>,
    grants: HashMap<String, GrantPolicy>,
    profiles: HashMap<String, AgentProfile>,
    second_key_hash: Option<String>,
}

/// Production `ApprovalBackend` speaking real `agent1` binary `application/octet-stream` envelopes
/// over DPoP-bound HTTPS to `/kem/v1/agents/runner/*` on the user's Klavidor home server.
pub struct RemoteKlavidorApprover {
    state_path: PathBuf,
    server_origin: String,
    account_id: [u8; 16],
    runner_id: [u8; 16],
    runner_sig: SigSigningKey,
    runner_kx: kx1::PrivateKey,
    dpop: DpopSigner,
    http: reqwest::Client,
    refresh_lock: AsyncMutex<()>,
    persist_lock: StdMutex<()>,
    /// Whether the server's config listed the second key's feature, once it was read since the daemon started.
    takes_second_key: AtomicBool,
    inner: RwLock<MutableRemoteState>,
}

impl core::fmt::Debug for RemoteKlavidorApprover {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RemoteKlavidorApprover")
            .field("server_origin", &self.server_origin)
            .field("runner_id", &hex::encode(self.runner_id))
            .finish_non_exhaustive()
    }
}

impl RemoteKlavidorApprover {
    /// Loads a paired runner state file from disk and verifies the persisted `ApproverSet`.
    pub fn load(state_path: &Path) -> Result<Arc<Self>, String> {
        let raw = Zeroizing::new(
            fs::read_to_string(state_path).map_err(|e| format!("read state: {e}"))?,
        );
        let file: RunnerStateFile =
            serde_json::from_str(&raw).map_err(|e| format!("parse state: {e}"))?;

        let account_id: [u8; 16] = hex::decode(&file.account_id_hex)
            .map_err(|_| "bad account_id_hex")?
            .try_into()
            .map_err(|_| "account_id must be 16 bytes")?;
        let runner_id: [u8; 16] = hex::decode(&file.runner_id_hex)
            .map_err(|_| "bad runner_id_hex")?
            .try_into()
            .map_err(|_| "runner_id must be 16 bytes")?;
        let suite = SigSuite::from_wire_byte(file.sig_suite_byte)
            .map_err(|_| "unsupported sig_suite_byte")?;
        let sig_vec = Zeroizing::new(
            B64U.decode(&file.runner_sig_sk_b64u)
                .map_err(|_| "bad runner_sig_sk")?,
        );
        let sig_arr: [u8; SIG_PRIVATE_KEY_LEN] = sig_vec
            .as_slice()
            .try_into()
            .map_err(|_| "runner_sig_sk wrong length")?;
        let runner_sig = SigSigningKey::from_bytes(suite, &sig_arr);

        let kx_vec = Zeroizing::new(
            B64U.decode(&file.runner_kx_sk_b64u)
                .map_err(|_| "bad runner_kx_sk")?,
        );
        let kx_arr: [u8; kx1::PRIVATE_KEY_LEN] = kx_vec
            .as_slice()
            .try_into()
            .map_err(|_| "runner_kx_sk wrong length")?;
        let runner_kx = kx1::PrivateKey::from_bytes(&kx_arr);

        let dpop_der = Zeroizing::new(
            B64U.decode(&file.dpop_pkcs8_b64u)
                .map_err(|_| "bad dpop_pkcs8")?,
        );
        let dpop = DpopSigner::from_pkcs8(&dpop_der)?;

        let approver_set_signed = B64U
            .decode(&file.approver_set_signed_b64u)
            .map_err(|_| "bad approver_set_signed")?;
        let (approver_set, approver_set_hash) = verify_initial_approver_set(&approver_set_signed)
            .map_err(|_| "persisted ApproverSet signature invalid")?;

        let mut grants = HashMap::new();
        for g in file.grants.clone() {
            grants.insert(g.handle.clone(), g);
        }
        let mut profiles = HashMap::new();
        for p in file.profiles.clone() {
            profiles.insert(p.profile_id.clone(), p);
        }

        let http = relay_client_builder()
            .build()
            .map_err(|e| format!("http client: {e}"))?;

        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let consumed_control_ids: HashMap<String, i64> = file
            .consumed_control_ids
            .iter()
            .cloned()
            .map(|id| (id, now))
            .collect();
        let consumed_request_ids: HashMap<String, i64> = file
            .consumed_request_ids
            .iter()
            .cloned()
            .map(|id| (id, now))
            .collect();

        Ok(Arc::new(RemoteKlavidorApprover {
            state_path: state_path.to_path_buf(),
            server_origin: file.server_origin.trim_end_matches('/').to_owned(),
            account_id,
            runner_id,
            runner_sig,
            runner_kx,
            dpop,
            http,
            refresh_lock: AsyncMutex::new(()),
            persist_lock: StdMutex::new(()),
            takes_second_key: AtomicBool::new(false),
            inner: RwLock::new(MutableRemoteState {
                runner_label: file.runner_label.clone(),
                access_token: Zeroizing::new(file.access_token.clone()),
                refresh_token: Zeroizing::new(file.refresh_token.clone()),
                approver_set: Arc::new(approver_set),
                approver_set_hash,
                approver_set_signed,
                last_control_ts_by_approver: file.last_control_ts_by_approver.clone(),
                consumed_control_ids,
                consumed_request_ids,
                lease_expires_at: file.lease_expires_at,
                agent_grant_map: file.agent_grant_map.clone(),
                grants,
                profiles,
                second_key_hash: file.second_key_hash.clone(),
            }),
        }))
    }

    /// Saves a `RunnerStateFile` atomically (`0700` parent dir, unique `create_new` + `0600` +
    /// `O_NOFOLLOW` temp file, `sync_all()` on file and parent dir, then `rename`) so power loss,
    /// symlink races, or concurrent writers NEVER expose or rollback state!
    pub fn save_state_file(path: &Path, state: &RunnerStateFile) -> Result<(), String> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
            if parent != Path::new("/tmp") && parent != Path::new("/var/tmp") {
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("chmod parent 0700: {e}"))?;
            }
        }
        if let Ok(tmeta) = fs::symlink_metadata(path)
            && tmeta.file_type().is_symlink()
        {
            return Err("refusing to overwrite symlink state file".into());
        }
        let stem = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("runner-state");
        let tmp = parent.join(format!(
            ".{stem}.{}.{}.tmp",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let bytes = Zeroizing::new(
            serde_json::to_vec_pretty(state).map_err(|e| format!("encode state: {e}"))?,
        );
        let write_res = (|| -> Result<(), String> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .map_err(|e| format!("create tmp state: {e}"))?;
            f.write_all(&bytes)
                .map_err(|e| format!("write tmp state: {e}"))?;
            f.sync_all().map_err(|e| format!("fsync tmp state: {e}"))?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("rename state: {e}"));
        }
        if let Ok(dir_f) = File::open(parent) {
            let _ = dir_f.sync_all();
        }
        Ok(())
    }

    /// Snapshots current in-memory state and persists it atomically under `persist_lock`.
    fn persist_current_state(&self) -> Result<(), String> {
        let _persist_guard = self
            .persist_lock
            .lock()
            .map_err(|_| "persist lock poisoned".to_owned())?;
        let snapshot = {
            let guard = self
                .inner
                .read()
                .map_err(|_| "state lock poisoned".to_owned())?;
            RunnerStateFile {
                server_origin: self.server_origin.clone(),
                account_id_hex: hex::encode(self.account_id),
                runner_id_hex: hex::encode(self.runner_id),
                runner_label: guard.runner_label.clone(),
                sig_suite_byte: self.runner_sig.suite().to_wire_byte(),
                runner_sig_sk_b64u: B64U.encode(self.runner_sig.as_bytes()),
                runner_kx_sk_b64u: B64U.encode(self.runner_kx.as_bytes()),
                dpop_pkcs8_b64u: B64U.encode(self.dpop.pkcs8_der()),
                access_token: guard.access_token.as_str().to_owned(),
                refresh_token: guard.refresh_token.as_str().to_owned(),
                approver_set_signed_b64u: B64U.encode(&guard.approver_set_signed),
                lease_expires_at: guard.lease_expires_at,
                last_control_ts_by_approver: guard.last_control_ts_by_approver.clone(),
                consumed_control_ids: newest_replay_ids(&guard.consumed_control_ids, MAX_REPLAY_IDS),
                consumed_request_ids: newest_replay_ids(&guard.consumed_request_ids, MAX_REPLAY_IDS),
                agent_grant_map: guard.agent_grant_map.clone(),
                grants: guard.grants.values().cloned().collect(),
                profiles: guard.profiles.values().cloned().collect(),
                second_key_hash: guard.second_key_hash.clone(),
            }
        };
        Self::save_state_file(&self.state_path, &snapshot)
    }

    /// Verifies, applies (with CAS on `approver_set_hash`), and persists a hash-chained
    /// `ApproverSet` update (§3.2).
    pub async fn apply_approver_set_update(&self, next_signed: &[u8]) -> Result<u64, String> {
        let (prev_set, prev_hash) = {
            let g = self.inner.read().map_err(|_| "lock poisoned")?;
            (Arc::clone(&g.approver_set), g.approver_set_hash)
        };
        // Perform PQ verification unlocked!
        let (verified, next_hash) =
            verify_next_approver_set(&prev_set, &prev_hash, next_signed).map_err(|_| {
                "ApproverSet chain verification failed (rollback or unauthorized signer)"
            })?;
        let epoch = verified.approver_epoch;
        // A set signed by an enrolled phone is a sign of life too (Section 3.3)
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let refreshed = verified.issued_at.min(now).saturating_add(LEASE_SECS);
        {
            let mut g = self.inner.write().map_err(|_| "lock poisoned")?;
            if g.approver_set_hash != prev_hash {
                return Err("ApproverSet changed concurrently (CAS failed)".into());
            }
            g.approver_set = Arc::new(verified);
            g.approver_set_hash = next_hash;
            g.approver_set_signed = next_signed.to_vec();
            g.lease_expires_at = g.lease_expires_at.max(refreshed);
        }
        self.persist_current_state()?;
        Ok(epoch)
    }

    /// Opens, verifies, replay-checks (time-ordered eviction), re-checks approver liveness under
    /// lock, and persists an incoming `RunnerControl` (`9,821 B`), enforcing per-`approver_id`
    /// monotonic timestamps and `approver_sig` vs `lease_sig` rules.
    pub async fn open_control_box(
        &self,
        control_id: &[u8; 16],
        control_box: &[u8],
    ) -> Result<RunnerControlBody, String> {
        let cid_hex = hex::encode(control_id);
        let approver_set = {
            let g = self.inner.read().map_err(|_| "lock poisoned")?;
            if g.consumed_control_ids.contains_key(&cid_hex) {
                return Err("RunnerControl replay detected (consumed control_id)".into());
            }
            Arc::clone(&g.approver_set)
        };

        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        // Decrypt & verify PQ signature unlocked; check per-approver monotonic ts & revocation below!
        let ctrl = RunnerControlBody::open_and_verify(
            &self.runner_kx,
            &approver_set,
            &self.runner_id,
            control_id,
            now,
            None,
            control_box,
        )
        .map_err(|_| "RunnerControl verification failed".to_owned())?;

        let aid_hex = hex::encode(ctrl.approver_id);
        {
            let mut g = self.inner.write().map_err(|_| "lock poisoned")?;
            if g.approver_set.find_active(&ctrl.approver_id).is_none() {
                return Err("RunnerControl approver is no longer active in ApproverSet".into());
            }
            if g.consumed_control_ids.contains_key(&cid_hex) {
                return Err("RunnerControl replay detected".into());
            }
            if let Some(&prev_ts) = g.last_control_ts_by_approver.get(&aid_hex)
                && ctrl.issued_at < prev_ts
            {
                return Err("RunnerControl timestamp rollback for approver".into());
            }
            g.last_control_ts_by_approver.insert(aid_hex, ctrl.issued_at);
            record_replay_id(&mut g.consumed_control_ids, cid_hex, now);

            if ctrl.control_kind == ControlKind::LeaseRefresh {
                let refreshed = ctrl.issued_at.saturating_add(LEASE_SECS);
                if refreshed > g.lease_expires_at {
                    g.lease_expires_at = refreshed;
                }
            }
        }
        if let Err(e) = self.persist_current_state() {
            // A Stop works even when the disk doesn't: doing one twice after a restart harms nothing
            if ctrl.control_kind != ControlKind::AgentStop {
                return Err(e);
            }
            tracing::error!(error = %e, "could not save that a phone's Stop was done");
        }
        Ok(ctrl)
    }

    /// Works through one inbox answer: applies the approver updates in order and opens the controls.
    ///
    /// A control names the approver epoch it was signed in, and the runner takes only the epoch it is
    /// at. So the controls are tried before the first update and again after each one: a Stop sent
    /// just before the phones changed counts as much as one sent just after.
    async fn process_inbox(&self, inbox: RunnerInbox) -> InboxOutcome {
        let mut out = InboxOutcome::default();
        let mut waiting = Vec::new();
        for control in inbox.controls {
            let id = control.control_id;
            let known = self.inner.read().is_ok_and(|g| {
                g.consumed_control_ids.contains_key(&hex::encode(id.as_bytes()))
            });
            match B64U.decode(&control.control_box) {
                Ok(sealed) if !known => waiting.push((id, sealed)),
                _ => out.finished_controls.push(id),
            }
        }
        self.open_waiting(&mut waiting, &mut out.commands).await;

        let mut updates = inbox.approver_updates;
        updates.sort_by_key(|u| u.approver_epoch);
        for update in updates {
            if update.approver_epoch <= self.approver_epoch() {
                // Applied before: it leaves the inbox only once it is surely on disk, or a restart
                // would miss a link of the chain
                if self.persist_current_state().is_ok() {
                    out.finished_epochs.push(update.approver_epoch);
                }
                continue;
            }
            if let Err(e) = self.apply_approver_update(&update).await {
                tracing::warn!(epoch = update.approver_epoch, error = %e, "approver update not applied");
                // What the next phone signed can't be judged yet: it stays in the inbox
                return out;
            }
            self.open_waiting(&mut waiting, &mut out.commands).await;
        }
        for (id, _) in waiting {
            tracing::warn!(control = %id, "dropped a control that no enrolled phone signed for now");
            out.finished_controls.push(id);
        }
        out
    }

    /// Opens every control of `waiting` that verifies now, and leaves the others there.
    async fn open_waiting(
        &self,
        waiting: &mut Vec<(uuid::Uuid, Vec<u8>)>,
        commands: &mut Vec<PhoneCommand>,
    ) {
        for (id, sealed) in std::mem::take(waiting) {
            match self.open_control_box(id.as_bytes(), &sealed).await {
                Ok(control) => commands.extend(command_of(&control)),
                Err(_) => waiting.push((id, sealed)),
            }
        }
    }

    fn approver_epoch(&self) -> u64 {
        self.inner
            .read()
            .map(|g| g.approver_set.approver_epoch)
            .unwrap_or(0)
    }

    async fn apply_approver_update(&self, update: &InboxApproverUpdate) -> Result<(), String> {
        let sealed = B64U
            .decode(&update.box_b64u)
            .map_err(|_| "not base64url".to_owned())?;
        let signed = open_approver_set_box(
            &self.runner_kx,
            &self.account_id,
            &self.runner_id,
            update.approver_epoch,
            &sealed,
        )
        .map_err(|_| "the box does not open".to_owned())?;
        let epoch = self.approver_epoch();
        match self.apply_approver_set_update(&signed).await {
            // In use, though not on disk yet: the next look at the inbox saves it
            Err(e) if self.approver_epoch() > epoch => {
                tracing::error!(error = %e, "could not save an approver update");
                Ok(())
            }
            other => other.map(|_| ()),
        }
    }

    /// Takes what is done out of the server's inbox. What fails is listed, and dropped, next time.
    async fn empty_inbox(&self, out: &InboxOutcome) {
        let controls = out
            .finished_controls
            .iter()
            .map(|id| format!("{INBOX_PATH}/controls/{id}"));
        let epochs = out
            .finished_epochs
            .iter()
            .map(|epoch| format!("{INBOX_PATH}/approvers/{epoch}"));
        for path in controls.chain(epochs) {
            let sent = self
                .dpop_bytes_request(reqwest::Method::DELETE, &path, None)
                .await;
            if sent.is_err() {
                return;
            }
        }
    }

    /// Sends a constant-size binary `AgentNoticeUploadFrame` (`application/octet-stream`) to
    /// `/kem/v1/agents/runner/requests/{requestId}/cancel` or `/result` matching `kemlock-api-kem`.
    pub async fn send_notice(&self, notice: &AgentNoticeBody) -> Result<(), IpcErrorBody> {
        let approver_set = {
            let g = self
                .inner
                .read()
                .map_err(|_| internal_err("state lock poisoned"))?;
            Arc::clone(&g.approver_set)
        };
        let env = notice
            .seal(&self.runner_sig, &approver_set)
            .map_err(|_| internal_err("failed sealing AgentNotice"))?;
        let frame = encode_notice_upload_frame(&env.body_ct, &env.key_boxes)
            .map_err(|_| internal_err("failed encoding AgentNoticeUploadFrame"))?;
        let req_uuid = uuid::Uuid::from_bytes(notice.request_id);
        let suffix = match notice.notice_kind {
            NoticeKind::Cancel => "cancel",
            NoticeKind::Result | NoticeKind::HumanRequired => "result",
        };
        let path = format!("/kem/v1/agents/runner/requests/{req_uuid}/{suffix}");
        let resp = self
            .dpop_bytes_request(reqwest::Method::POST, &path, Some(frame))
            .await?;
        if !resp.status().is_success() {
            return Err(offline_err("server rejected AgentNotice"));
        }
        Ok(())
    }

    /// Rotates runner access/refresh tokens via `/kem/v1/agents/runner/token/refresh`, handling
    /// `DPoP-Nonce` challenge retries and persisting the rotated tokens atomically to `0600` disk!
    ///
    /// A server that lists `device-proof-2` is sent the second key's proof too (`second_key.rs`), and each of its
    /// answers about it is followed once. A runner whose enrolled key is gone, or that the server holds another key
    /// for, has to be paired again.
    pub async fn refresh_tokens(&self) -> Result<(), IpcErrorBody> {
        let _guard = self.refresh_lock.lock().await;
        let (refresh, enrolled) = {
            let g = self
                .inner
                .read()
                .map_err(|_| internal_err("state lock poisoned"))?;
            (g.refresh_token.clone(), g.second_key_hash.clone())
        };
        let url = format!("{}/kem/v1/agents/runner/token/refresh", self.server_origin);
        let subject = refresh
            .strip_prefix(REFRESH_TOKEN_PREFIX)
            .and_then(|token| B64U.decode(token).ok())
            .map(Zeroizing::new);
        let listed = subject.is_some() && self.server_takes_second_key(false).await;
        let mut key = if listed {
            self.second_key_to_refresh_with(enrolled.as_deref())?
        } else {
            None
        };
        // Each at most once, so that no answer starts another round
        let mut nonce_retried = false;
        let mut changed_mind = false;
        let mut signed_again = false;
        let mut sent_again = false;
        loop {
            let proof = self
                .dpop
                .sign_proof("POST", &url, None)
                .map_err(|e| internal_err(&e))?;
            let mut request = json!({ "refreshToken": refresh.as_str() });
            let mut sent = None;
            if let (Some(key), Some(subject)) = (&key, &subject) {
                // A refresh is never sent without a proof because the signing failed
                let signature = key
                    .sign_refresh(&proof, subject)
                    .ok_or_else(|| offline_err("the second device key could not sign"))?;
                request["deviceProof"] = json!({
                    "publicKey": B64U.encode(key.public_key()),
                    "signature": B64U.encode(signature),
                });
                sent = Some(key.hash());
            }
            let answer = self
                .http
                .post(&url)
                .header("DPoP", proof)
                .json(&request)
                .send()
                .await;
            let resp = match answer {
                Ok(resp) => resp,
                // The answer may be all that was lost: the server takes the token again from the same keys
                Err(_) if !sent_again => {
                    sent_again = true;
                    continue;
                }
                Err(_) => {
                    return Err(offline_err(
                        "cannot reach Klavidor server for token refresh",
                    ));
                }
            };
            let had_nonce = if let Some(nonce) = resp
                .headers()
                .get("DPoP-Nonce")
                .and_then(|v| v.to_str().ok())
            {
                self.dpop.set_nonce(nonce.to_owned());
                true
            } else {
                false
            };
            let wants_dpop_nonce = resp
                .headers()
                .get_all("www-authenticate")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|s| s.to_ascii_lowercase().contains("use_dpop_nonce"));
            let status = resp.status().as_u16();
            if status == 401 && !nonce_retried && had_nonce && wants_dpop_nonce {
                nonce_retried = true;
                continue;
            }
            if status >= 500 && !sent_again {
                sent_again = true;
                continue;
            }
            if !resp.status().is_success() {
                let slug = problem_slug(resp).await;
                // The server asks for a proof that wasn't sent: its config is read again
                let asked_for = status == 401
                    && slug == "device-proof-required"
                    && sent.is_none()
                    && !changed_mind
                    && subject.is_some()
                    && self.server_takes_second_key(true).await;
                match (status, slug.as_str()) {
                    // A server that doesn't know the member, such as one put back to an older version
                    (400, "invalid-request") if sent.is_some() && !changed_mind => {
                        changed_mind = true;
                        self.server_takes_second_key(true).await;
                        key = None;
                        continue;
                    }
                    (401, "device-proof-required") if asked_for => {
                        changed_mind = true;
                        // The server has a key: any new one would be refused
                        key = match second_key::read(
                            &second_key::path_for(&self.state_path),
                            self.dpop.jkt(),
                        ) {
                            Ok(Some(held)) => Some(held),
                            Ok(None) => return Err(pair_again()),
                            Err(_) => {
                                return Err(offline_err("the second device key cannot be read"));
                            }
                        };
                        continue;
                    }
                    (401, "device-proof-invalid") if sent.is_some() && !signed_again => {
                        signed_again = true;
                        continue;
                    }
                    (401, "device-proof-mismatch") => {
                        // Another daemon over the same state file may have renewed meanwhile
                        return if self.take_newer_tokens(&refresh)? {
                            Ok(())
                        } else {
                            Err(pair_again())
                        };
                    }
                    (401, "device-proof-required" | "device-proof-invalid") => {
                        return Err(offline_err("the server refused the second device key"));
                    }
                    _ => return Err(offline_err("runner token refresh rejected")),
                }
            }
            let raw_body =
                Zeroizing::new(read_bounded_reqwest_body(resp, MAX_REFRESH_RESPONSE_BYTES).await?);
            let body: Value = serde_json::from_slice(&raw_body)
                .map_err(|_| internal_err("malformed refresh response"))?;
            let new_access = body
                .get("accessToken")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| internal_err("refresh response missing accessToken"))?;
            let new_refresh = body
                .get("refreshToken")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| internal_err("refresh response missing refreshToken"))?;
            {
                let mut g = self
                    .inner
                    .write()
                    .map_err(|_| internal_err("state lock poisoned"))?;
                g.access_token = Zeroizing::new(new_access.to_owned());
                g.refresh_token = Zeroizing::new(new_refresh.to_owned());
                if sent.is_some() {
                    g.second_key_hash = sent;
                }
            }
            self.persist_current_state()
                .map_err(|e| internal_err(&e))?;
            return Ok(());
        }
    }

    /// Renews the tokens at once when the server holds no second key for this runner yet: a claim sends no proof, so the
    /// first renewal is what enrolls it. One that fails is made again by the next request that needs a new token.
    pub async fn enroll_second_key(&self) {
        let enrolled = self
            .inner
            .read()
            .is_ok_and(|g| g.second_key_hash.is_some());
        if !enrolled && let Err(e) = self.refresh_tokens().await {
            tracing::warn!(error = %e, "could not renew the tokens to enroll the second device key");
        }
    }

    /// Whether the server's config lists the second key's feature. Read at each renewal until it does, so that a server
    /// that was updated is noticed, and `again` when an answer says it may have changed; a config that can't be read lists
    /// nothing.
    async fn server_takes_second_key(&self, again: bool) -> bool {
        if !again && self.takes_second_key.load(Ordering::Relaxed) {
            return true;
        }
        let url = format!("{}/kem/v1/config", self.server_origin);
        let Ok(resp) = self.http.get(&url).send().await else {
            return false;
        };
        if !resp.status().is_success() {
            return false;
        }
        let Ok(raw) = read_bounded_reqwest_body(resp, MAX_CONFIG_RESPONSE_BYTES).await else {
            return false;
        };
        let Ok(config) = serde_json::from_slice::<Value>(&raw) else {
            return false;
        };
        let listed = config
            .get("features")
            .and_then(Value::as_array)
            .is_some_and(|features| {
                features
                    .iter()
                    .any(|f| f.as_str() == Some(second_key::FEATURE))
            });
        self.takes_second_key.store(listed, Ordering::Relaxed);
        listed
    }

    /// The second key to renew with. An enrolled runner signs with the key it enrolled and no other; one that isn't
    /// makes its key, and goes without where it can't be saved.
    fn second_key_to_refresh_with(
        &self,
        enrolled: Option<&str>,
    ) -> Result<Option<SecondKey>, IpcErrorBody> {
        let path = second_key::path_for(&self.state_path);
        let Some(enrolled) = enrolled else {
            return Ok(second_key::read_or_make(&path, self.dpop.jkt()).ok());
        };
        match second_key::read(&path, self.dpop.jkt()) {
            Ok(Some(key)) if key.hash() == enrolled => Ok(Some(key)),
            Ok(_) => Err(pair_again()),
            Err(_) => Err(offline_err("the second device key cannot be read")),
        }
    }

    /// Takes the tokens the state file holds, when they are no longer `used`.
    fn take_newer_tokens(&self, used: &str) -> Result<bool, IpcErrorBody> {
        let raw = Zeroizing::new(
            fs::read_to_string(&self.state_path)
                .map_err(|_| internal_err("state file cannot be read"))?,
        );
        let file: RunnerStateFile =
            serde_json::from_str(&raw).map_err(|_| internal_err("state file cannot be parsed"))?;
        if file.refresh_token == used {
            return Ok(false);
        }
        let mut g = self
            .inner
            .write()
            .map_err(|_| internal_err("state lock poisoned"))?;
        g.access_token = Zeroizing::new(file.access_token.clone());
        g.refresh_token = Zeroizing::new(file.refresh_token.clone());
        g.second_key_hash.clone_from(&file.second_key_hash);
        Ok(true)
    }

    /// Sends a DPoP-authenticated binary (`application/octet-stream`) or GET request, retrying
    /// automatically on BOTH `DPoP-Nonce` challenges (`WWW-Authenticate: ... use_dpop_nonce`)
    /// AND expired access-token `401` responses!
    async fn dpop_bytes_request(
        &self,
        method: reqwest::Method,
        path: &str,
        octet_body: Option<Vec<u8>>,
    ) -> Result<reqwest::Response, IpcErrorBody> {
        let url = format!("{}{path}", self.server_origin);
        let mut refreshed_once = false;
        let mut nonce_retries = 0u8;
        for attempt in 0..4 {
            let access = {
                let g = self
                    .inner
                    .read()
                    .map_err(|_| internal_err("state lock poisoned"))?;
                g.access_token.clone()
            };
            let proof = self
                .dpop
                .sign_proof(method.as_str(), &url, Some(&access))
                .map_err(|e| internal_err(&e))?;
            let mut req = self
                .http
                .request(method.clone(), &url)
                .header("Authorization", format!("DPoP {}", access.as_str()))
                .header("DPoP", proof);
            if let Some(bytes) = &octet_body {
                req = req
                    .header("Content-Type", "application/octet-stream")
                    .body(bytes.clone());
            }
            let resp = req
                .send()
                .await
                .map_err(|_| offline_err("Klavidor server unreachable"))?;
            let had_nonce = if let Some(nonce) = resp
                .headers()
                .get("DPoP-Nonce")
                .and_then(|v| v.to_str().ok())
            {
                self.dpop.set_nonce(nonce.to_owned());
                true
            } else {
                false
            };
            let wants_dpop_nonce = resp
                .headers()
                .get_all("www-authenticate")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|s| s.to_ascii_lowercase().contains("use_dpop_nonce"));
            if resp.status().as_u16() == 401 && attempt < 3 {
                if wants_dpop_nonce && had_nonce && nonce_retries < 2 {
                    nonce_retries += 1;
                    continue;
                }
                if !refreshed_once {
                    refreshed_once = true;
                    self.refresh_tokens().await?;
                    continue;
                }
            }
            return Ok(resp);
        }
        Err(offline_err("DPoP request retries exhausted"))
    }

    pub fn state_path(&self) -> &Path {
        &self.state_path
    }
}

impl ApprovalBackend for RemoteKlavidorApprover {
    fn list_grants_for_agent(&self, agent_slug: &str) -> Vec<GrantDescriptor> {
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        let Some(allowed_handles) = guard
            .agent_grant_map
            .get(agent_slug)
            .or_else(|| guard.agent_grant_map.get("*"))
        else {
            return Vec::new();
        };
        guard
            .grants
            .values()
            .filter(|p| allowed_handles.iter().any(|h| h == &p.handle))
            .map(grant_to_descriptor)
            .collect()
    }

    fn get_grant(&self, agent_slug: &str, handle: &str) -> Option<GrantPolicy> {
        let guard = self.inner.read().ok()?;
        let allowed = guard
            .agent_grant_map
            .get(agent_slug)
            .or_else(|| guard.agent_grant_map.get("*"))?;
        if !allowed.iter().any(|h| h == handle) {
            return None;
        }
        guard.grants.get(handle).cloned()
    }

    fn get_profile(&self, profile_id: &str) -> Option<AgentProfile> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.profiles.get(profile_id).cloned())
    }

    fn is_lease_expired(&self) -> bool {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        self.inner
            .read()
            .map(|g| now >= g.lease_expires_at)
            .unwrap_or(true) // Fail CLOSED if lock poisoned!
    }

    fn poll_phone_commands(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<PhoneCommand>, IpcErrorBody>> + Send + '_>,
    > {
        Box::pin(async move {
            let resp = self
                .dpop_bytes_request(reqwest::Method::GET, INBOX_PATH, None)
                .await?;
            if !resp.status().is_success() {
                return Err(offline_err("server refused the runner's inbox"));
            }
            let raw = read_bounded_reqwest_body(resp, MAX_INBOX_RESPONSE_BYTES).await?;
            let inbox: RunnerInbox =
                serde_json::from_slice(&raw).map_err(|_| internal_err("malformed runner inbox"))?;
            let out = self.process_inbox(inbox).await;
            // A Stop is acted on before anything is said back: the server lists it once more, and
            // it leaves the inbox then
            if out.commands.is_empty() {
                self.empty_inbox(&out).await;
            }
            Ok(out.commands)
        })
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
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            let req_uuid = uuid::Uuid::parse_str(&query.request_id)
                .unwrap_or_else(|_| uuid::Uuid::new_v4());
            let request_id_bytes = *req_uuid.as_bytes();
            let req_id_hex = hex::encode(request_id_bytes);

            let (approver_set_snapshot, lease_expires_at, request_ttl_sec) = {
                let g = self
                    .inner
                    .read()
                    .map_err(|_| internal_err("state lock poisoned"))?;
                if g.consumed_request_ids.contains_key(&req_id_hex) {
                    return Err(internal_err("duplicate request_id rejected"));
                }
                let ttl = g
                    .grants
                    .get(&query.grant_handle)
                    .map(|p| i64::from(p.request_ttl_sec.clamp(30, 900)))
                    .unwrap_or(300);
                (Arc::clone(&g.approver_set), g.lease_expires_at, ttl)
            };

            if now >= lease_expires_at {
                return Err(IpcErrorBody {
                    code: ErrorCode::LeaseExpired,
                    message:
                        "7-day phone check-in expired — open Klavidor on your phone to refresh"
                            .into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            }

            let one_time_kx_sk =
                generate_kx1_keypair().map_err(|_| internal_err("one-time kx1 keygen failed"))?;
            let one_time_kx_pk = one_time_kx_sk
                .public_key()
                .map_err(|_| internal_err("one-time kx1 pk failed"))?;

            let mut flags = 0u8;
            if query.sandbox_verified {
                flags |= request_flags::SANDBOX_VERIFIED;
            }
            if query.raw_cdp_requested {
                flags |= request_flags::RAW_CDP_REQUESTED;
            }
            if query.inline_wysiwys_stepup {
                flags |= request_flags::INLINE_WYSIWYS_STEPUP;
            }
            let action_digest = match query.action_digest {
                Some(d) => {
                    flags |= request_flags::WYSIWYS_PRESENT;
                    d
                }
                None => [0u8; 32],
            };

            let action_kind = match query.action_kind.as_str() {
                "http_once" => ActionKind::HttpOnce,
                "profile_run" => ActionKind::ProfileRun,
                "browser_sign_in" => ActionKind::BrowserSignIn,
                "totp_code" => ActionKind::TotpCode,
                "git_sign" => ActionKind::GitSign,
                _ => ActionKind::HttpTask,
            };

            let summary_fields: Vec<SummaryField> = query
                .summary_fields
                .into_iter()
                .take(8)
                .map(|(k, v)| SummaryField { key: k, value: v })
                .collect();

            // Deterministic 16-byte IDs derived from real agent & connection identifiers!
            let agent_id_bytes = agent_wire_id(&query.agent_id);
            let conn_id_bytes = uuid::Uuid::parse_str(&query.connection_id)
                .map(|u| *u.as_bytes())
                .unwrap_or_else(|_| deterministic_id(b"klavidor/v1/conn-id", &query.connection_id));

            let expires_at = now + request_ttl_sec;
            let request_body = AgentRequestBody {
                sig_suite: self.runner_sig.suite(),
                server_origin: self.server_origin.clone(),
                account_id: self.account_id,
                runner_id: self.runner_id,
                agent_id: agent_id_bytes,
                connection_id: conn_id_bytes,
                request_id: request_id_bytes,
                runner_approver_epoch: approver_set_snapshot.approver_epoch,
                action_kind,
                flags,
                parent_request_id: [0u8; 16],
                grant_handle: query.grant_handle.clone(),
                verified_target: query.target_host.clone(),
                profile_or_policy_hash: query.profile_or_policy_hash,
                action_digest,
                summary_fields,
                requested_duration_sec: query.duration_sec.unwrap_or(900).min(3600),
                one_time_kx_suite: KxSuite::Kx1,
                one_time_kx1_public_key: one_time_kx_pk,
                created_at: now,
                expires_at,
                agent_reason: query.reason.clone(),
                self_reported_run_id: String::new(),
                action_payload_kind: query.action_payload_kind,
                action_payload_bytes: query.action_payload_bytes.clone(),
            };

            // Seal PQ envelope unlocked!
            let (env, request_body_hash) = request_body
                .seal(&self.runner_sig, &approver_set_snapshot)
                .map_err(|_| internal_err("failed sealing AgentRequest"))?;

            let upload_frame =
                encode_request_upload_frame(&request_id_bytes, expires_at, &env.body_ct, &env.key_boxes)
                    .map_err(|_| internal_err("failed encoding AgentRequestUploadFrame"))?;

            let submit_resp = self
                .dpop_bytes_request(
                    reqwest::Method::POST,
                    "/kem/v1/agents/runner/requests",
                    Some(upload_frame),
                )
                .await?;
            if !submit_resp.status().is_success() {
                return Err(offline_err("server rejected AgentRequest upload"));
            }

            // Poll `GET /kem/v1/agents/runner/requests/{id}` with progressive backoff & fast-fail on 410/404!
            let poll_path = format!("/kem/v1/agents/runner/requests/{req_uuid}");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(request_ttl_sec as u64);
            let mut delay_ms = 500u64;
            let release_box_bytes = loop {
                if tokio::time::Instant::now() >= deadline {
                    return Err(IpcErrorBody {
                        code: ErrorCode::TimedOut,
                        message: "approval request timed out waiting for phone".into(),
                        retryable: true,
                        retry_after_sec: Some(5),
                    });
                }
                let resp = self
                    .dpop_bytes_request(reqwest::Method::GET, &poll_path, None)
                    .await?;
                match resp.status().as_u16() {
                    200 => {
                        let bytes = read_bounded_reqwest_body(resp, RELEASE_BOX_LEN).await?;
                        if bytes.len() != RELEASE_BOX_LEN {
                            return Err(internal_err("release_box has unexpected length"));
                        }
                        break bytes;
                    }
                    202 => {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        delay_ms = (delay_ms + 250).min(2_000);
                    }
                    410 => {
                        return Err(IpcErrorBody {
                            code: ErrorCode::TimedOut,
                            message: "approval request expired on server".into(),
                            retryable: true,
                            retry_after_sec: Some(5),
                        });
                    }
                    404 => {
                        return Err(IpcErrorBody {
                            code: ErrorCode::Cancelled,
                            message: "approval request cancelled or not found".into(),
                            retryable: false,
                            retry_after_sec: None,
                        });
                    }
                    429 => {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            };

            let now_after = time::OffsetDateTime::now_utc().unix_timestamp();
            let rel = AgentReleaseBody::open_and_verify(
                one_time_kx_sk,
                &request_body,
                &request_body_hash,
                &approver_set_snapshot,
                now_after,
                &release_box_bytes,
            )
            .map_err(|_| internal_err("AgentRelease signature or digest verification failed"))?;

            // Re-verify approver is still active, record consumed request_id & refresh 7-day lease.
            {
                let mut g = self
                    .inner
                    .write()
                    .map_err(|_| internal_err("state lock poisoned"))?;
                if g.approver_set.find_active(&rel.approver_id).is_none() {
                    return Err(internal_err(
                        "AgentRelease approver was revoked during approval",
                    ));
                }
                if g.consumed_request_ids.contains_key(&req_id_hex) {
                    return Err(internal_err("duplicate request_id rejected"));
                }
                record_replay_id(&mut g.consumed_request_ids, req_id_hex, now_after);
                let refreshed = rel.issued_at.saturating_add(LEASE_SECS);
                if refreshed > g.lease_expires_at {
                    g.lease_expires_at = refreshed;
                }
            }
            self.persist_current_state()
                .map_err(|e| internal_err(&format!("failed persisting runner state: {e}")))?;

            match rel.decision {
                Decision::Deny => Ok(ApprovalOutcome {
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
                }),
                Decision::DenyAndPause10m => Ok(ApprovalOutcome {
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
                }),
                Decision::Approve => {
                    let mut narrowed: NarrowedScope = if !rel.narrowed_policy_json.is_empty() {
                        serde_json::from_slice(&rel.narrowed_policy_json)
                            .map_err(|_| internal_err("invalid narrowed_policy_json"))?
                    } else {
                        let base = self
                            .get_grant(&query.agent_id, &query.grant_handle)
                            .ok_or_else(|| {
                                internal_err("missing local grant policy for empty narrowed_policy_json")
                            })?;
                        NarrowedScope {
                            budgets: base.budgets,
                            idle_timeout_sec: base.idle_timeout_sec,
                            http: base.http,
                            browser: base.browser,
                        }
                    };
                    let downgraded_to_once =
                        (rel.narrowed_flags & release_flags::DOWNGRADED_TO_ONCE) != 0;
                    let downgraded_to_read_only =
                        (rel.narrowed_flags & release_flags::DOWNGRADED_TO_READ_ONLY) != 0;
                    let raw_cdp_granted =
                        (rel.narrowed_flags & release_flags::RAW_CDP_GRANTED) != 0;
                    let pinned_local_allowed =
                        (rel.narrowed_flags & release_flags::PINNED_LOCAL_ALLOWED) != 0;
                    narrowed.apply_narrowing_flags(downgraded_to_once, downgraded_to_read_only);
                    if !pinned_local_allowed
                        && let Some(http) = narrowed.http.as_mut()
                    {
                        http.pinned_local = None;
                    }
                    if !raw_cdp_granted
                        && let Some(br) = narrowed.browser.as_mut()
                    {
                        br.allow_raw_cdp = false;
                    }

                    let (primary, secondary) = if rel.payload_kind != PayloadKind::EmptyDeny
                        && !rel.payload_bytes.is_empty()
                    {
                        unpack_release_payload_into_slab(&slab, &rel.payload_bytes)?
                    } else {
                        (None, None)
                    };

                    Ok(ApprovalOutcome {
                        approved: true,
                        pause_10m: false,
                        expires_at: rel.expires_at,
                        narrowed_scope: Some(narrowed),
                        downgraded_to_once,
                        downgraded_to_read_only,
                        raw_cdp_granted,
                        pinned_local_allowed,
                        secret_primary: primary,
                        secret_secondary: secondary,
                    })
                }
            }
        })
    }
}

/// Encodes `AgentRequestUploadFrame` matching `kemlock-domain::agents::AgentRequestUploadFrame`:
/// `u8(1) ‖ request_id(16) ‖ i64be(expires_at) ‖ body_ct(16,412) ‖ u16be(N) ‖ N × (approver_id(16) ‖ key_box(1,661))`.
pub fn encode_request_upload_frame(
    request_id: &[u8; 16],
    expires_at: i64,
    body_ct: &[u8],
    key_boxes: &[kemlock_crypto::agent1::RecipientKeyBox],
) -> Result<Vec<u8>, &'static str> {
    if body_ct.len() != REQUEST_BODY_CT_LEN || key_boxes.is_empty() || key_boxes.len() > 8 {
        return Err("invalid request upload frame dimensions");
    }
    let count = u16::try_from(key_boxes.len()).map_err(|_| "too many key boxes")?;
    let mut out = Vec::with_capacity(1 + 16 + 8 + REQUEST_BODY_CT_LEN + 2 + key_boxes.len() * (16 + KEY_BOX_LEN));
    out.push(UPLOAD_FRAME_VERSION);
    out.extend_from_slice(request_id);
    out.extend_from_slice(&expires_at.to_be_bytes());
    out.extend_from_slice(body_ct);
    out.extend_from_slice(&count.to_be_bytes());
    for kb in key_boxes {
        if kb.key_box.len() != KEY_BOX_LEN {
            return Err("invalid key_box length");
        }
        out.extend_from_slice(&kb.approver_id);
        out.extend_from_slice(&kb.key_box);
    }
    Ok(out)
}

/// Encodes `AgentNoticeUploadFrame` matching `kemlock-domain::agents::AgentNoticeUploadFrame`:
/// `u8(1) ‖ body_ct(16,412) ‖ u16be(N) ‖ N × (approver_id(16) ‖ key_box(1,661))`.
pub fn encode_notice_upload_frame(
    body_ct: &[u8],
    key_boxes: &[kemlock_crypto::agent1::RecipientKeyBox],
) -> Result<Vec<u8>, &'static str> {
    if body_ct.len() != NOTICE_BODY_CT_LEN || key_boxes.is_empty() || key_boxes.len() > 8 {
        return Err("invalid notice upload frame dimensions");
    }
    let count = u16::try_from(key_boxes.len()).map_err(|_| "too many key boxes")?;
    let mut out = Vec::with_capacity(1 + NOTICE_BODY_CT_LEN + 2 + key_boxes.len() * (16 + KEY_BOX_LEN));
    out.push(UPLOAD_FRAME_VERSION);
    out.extend_from_slice(body_ct);
    out.extend_from_slice(&count.to_be_bytes());
    for kb in key_boxes {
        if kb.key_box.len() != KEY_BOX_LEN {
            return Err("invalid key_box length");
        }
        out.extend_from_slice(&kb.approver_id);
        out.extend_from_slice(&kb.key_box);
    }
    Ok(out)
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct ReleaseSecretPair {
    primary: String,
    #[serde(default)]
    secondary: Option<String>,
}

/// Unpacks released payload bytes into `SecretSlab` using a `ZeroizeOnDrop` struct so temporary
/// heap copies of JSON secret pairs are scrubbed immediately on drop (`KA-L03`).
fn unpack_release_payload_into_slab(
    slab: &Arc<SecretSlab>,
    payload: &[u8],
) -> Result<(Option<crate::slab::SlabSecret>, Option<crate::slab::SlabSecret>), IpcErrorBody> {
    if payload.starts_with(b"{")
        && let Ok(pair) = serde_json::from_slice::<ReleaseSecretPair>(payload)
    {
        let p = slab
            .store(pair.primary.as_bytes())
            .map_err(|_| internal_err("secret slab exhausted"))?;
        let s = match pair.secondary.as_deref() {
            Some(sec) if !sec.is_empty() => Some(
                slab.store(sec.as_bytes())
                    .map_err(|_| internal_err("secret slab exhausted"))?,
            ),
            _ => None,
        };
        return Ok((Some(p), s));
    }
    let p = slab
        .store(payload)
        .map_err(|_| internal_err("secret slab exhausted"))?;
    Ok((Some(p), None))
}

/// The HTTP client that talks to the Klavidor Server, before it is built, so that a test can add
/// a root of its own.
fn relay_client_builder() -> reqwest::ClientBuilder {
    crate::install_crypto_provider();
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(35))
        .redirect(reqwest::redirect::Policy::none())
}

/// The end of the `type` of a problem answer, such as `device-proof-required`; empty when it is none.
async fn problem_slug(resp: reqwest::Response) -> String {
    let Ok(raw) = read_bounded_reqwest_body(resp, MAX_REFRESH_RESPONSE_BYTES).await else {
        return String::new();
    };
    serde_json::from_slice::<Value>(&raw)
        .ok()
        .and_then(|problem| {
            problem
                .get("type")?
                .as_str()?
                .strip_prefix("urn:kemlock:problem:")
                .map(str::to_owned)
        })
        .unwrap_or_default()
}

/// The runner's enrolled keys no longer match what the server holds.
fn pair_again() -> IpcErrorBody {
    internal_err("this runner's device key is gone or not the one the server has: pair it again")
}

/// Streams a reqwest HTTP response body with a strict hard byte cap so untrusted `P4` relay
/// servers cannot OOM the runner daemon (`KA-M07`).
async fn read_bounded_reqwest_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, IpcErrorBody> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(internal_err("server response exceeded hard byte cap"));
    }
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| internal_err("failed reading server response chunk"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(internal_err("server response exceeded hard byte cap"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Records a replay ID with timestamp-ordered eviction (first pruning entries older than
/// `REPLAY_TTL_SECS`, then evicting the oldest timestamp rather than lexicographic IDs; `KA-M05`).
fn record_replay_id(map: &mut HashMap<String, i64>, id: String, now: i64) {
    let cutoff = now.saturating_sub(REPLAY_TTL_SECS);
    map.retain(|_, &mut ts| ts >= cutoff);
    while map.len() >= MAX_REPLAY_IDS {
        let Some(oldest_key) = map
            .iter()
            .min_by_key(|(_, ts)| **ts)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest_key);
    }
    map.insert(id, now);
}

fn newest_replay_ids(map: &HashMap<String, i64>, limit: usize) -> Vec<String> {
    let mut items: Vec<(&String, i64)> = map.iter().map(|(k, &ts)| (k, ts)).collect();
    items.sort_by_key(|a| std::cmp::Reverse(a.1));
    items.into_iter().take(limit).map(|(k, _)| k.clone()).collect()
}

/// What the server has to do for a verified control. A lease refresh is done by opening it.
fn command_of(control: &RunnerControlBody) -> Option<PhoneCommand> {
    let target = match control.target_scope {
        0x00 => CommandTarget::Everything,
        0x01 => CommandTarget::Agent(control.target_id),
        0x02 => CommandTarget::Request(control.target_id),
        _ => return None,
    };
    match control.control_kind {
        ControlKind::AgentStop => Some(PhoneCommand::Stop(target)),
        ControlKind::AgentUnpause => Some(PhoneCommand::Unpause(target)),
        ControlKind::LeaseRefresh => None,
    }
}

/// The `agent_id` of an agent slug in every signed request, and so in a phone's Stop and Unpause.
pub fn agent_wire_id(slug: &str) -> [u8; 16] {
    deterministic_id(b"klavidor/v1/agent-slug", slug)
}

fn deterministic_id(domain: &[u8], label: &str) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(label.as_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Generates runner pairing material (`sig2` + `kx1` + DPoP Ed25519 + 32B `pairing_secret` +
/// exact Spec §4.2 / Dart `PairingQrUri` URI) for `klavidor-agent pair`.
#[derive(Debug)]
pub struct PendingPairingBundle {
    pub runner_id: [u8; 16],
    pub pairing_secret: Zeroizing<[u8; 32]>,
    pub keys: PairingKeys,
    pub runner_pk_hash: [u8; 32],
    pub qr_uri: String,
    pub dpop_jkt: String,
}

pub fn prepare_qr_pairing(
    server_origin: &str,
    runner_sig_pk: &SigPublicKey,
    runner_kx_pk: &kx1::PublicKey,
    dpop_jkt: &str,
) -> Result<PendingPairingBundle, String> {
    let parsed_origin = Url::parse(server_origin).map_err(|_| "invalid server_origin URL")?;
    if parsed_origin.scheme() != "https"
        || !parsed_origin.username().is_empty()
        || parsed_origin.password().is_some()
    {
        return Err("server_origin must be clean https:// origin".into());
    }
    let origin_clean = server_origin.trim_end_matches('/');
    let runner_id = *uuid::Uuid::new_v4().as_bytes();
    let mut secret = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(secret.as_mut()).map_err(|_| "csprng failed")?;
    let keys = PairingKeys::derive(&secret).map_err(|_| "derive pairing keys failed")?;
    let pk_hash = runner_pk_hash(&runner_id, runner_sig_pk, runner_kx_pk, dpop_jkt)
        .map_err(|_| "runner_pk_hash failed")?;
    // Exact Spec §4.2 & Dart `PairingQrUri.parse` format:
    // `klavidor-agent://pair/v1?s=<origin>&i=<b64u(pairing_id)>&h=<b64u(runner_pk_hash)>&k=<b64u(pairing_secret)>`
    let qr_uri = format!(
        "klavidor-agent://pair/v1?s={}&i={}&h={}&k={}",
        urlencoding_minimal(origin_clean),
        B64U.encode(keys.pairing_id),
        B64U.encode(pk_hash),
        B64U.encode(secret.as_slice()),
    );
    Ok(PendingPairingBundle {
        runner_id,
        pairing_secret: secret,
        keys,
        runner_pk_hash: pk_hash,
        qr_uri,
        dpop_jkt: dpop_jkt.to_owned(),
    })
}

/// Computes the sequential 7-word Vaudenay SAS commitment and 7 EFF wordlist indexes (§4.4).
pub fn compute_sas_pair_words(
    phone_init_body: &[u8],
    phone_sig: &[u8],
    r_phone: &[u8; 32],
    r_runner: &[u8; 32],
    runner_commit_body: &[u8],
) -> Result<([u8; 32], [u16; 7]), String> {
    let commit = sas_phone_commit(phone_init_body, phone_sig, r_phone)
        .map_err(|_| "sas_phone_commit failed".to_owned())?;
    let words = sas_word_indexes(&commit, r_phone, r_runner, phone_init_body, runner_commit_body)
        .map_err(|_| "sas_word_indexes failed".to_owned())?;
    Ok((commit, words))
}

/// Verified pairing init + signed runner commit response returned by [`verify_phone_init_and_commit`].
#[derive(Debug)]
pub struct VerifiedPairingCommit {
    pub phone_init: PhonePairInitBody,
    pub approver_set: ApproverSetBody,
    pub commit_body: Vec<u8>,
    pub commit_sig: Vec<u8>,
    pub commit_mac: [u8; 32],
}

/// Verifies `PhonePairInit` and produces the signed + MACed `RunnerPairCommit` (§4.3).
#[allow(clippy::too_many_arguments)]
pub fn verify_phone_init_and_commit(
    keys: &PairingKeys,
    server_origin: &str,
    runner_id: &[u8; 16],
    runner_sig: &SigSigningKey,
    runner_kx_pk: &kx1::PublicKey,
    dpop_jwk_json: &str,
    dpop_jkt: &str,
    runner_hostname: &str,
    os_summary: &str,
    phone_init_body: &[u8],
    phone_sig: &[u8],
    phone_mac: &[u8; 32],
) -> Result<VerifiedPairingCommit, String> {
    let (init_body, approver_set, _set_hash) =
        PhonePairInitBody::verify_with_mac(phone_init_body, phone_sig, phone_mac, &keys.k_pair_phone)
            .map_err(|_| "PhonePairInit verification failed")?;
    if init_body.server_origin != server_origin {
        return Err("PhonePairInit server_origin mismatch".into());
    }
    if init_body.pairing_id != keys.pairing_id {
        return Err("PhonePairInit pairing_id mismatch".into());
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    if now >= init_body.expires_at {
        return Err("PhonePairInit has expired".into());
    }
    if init_body.issued_at > now.saturating_add(60) {
        return Err("PhonePairInit issued_at is in the future".into());
    }
    let runner_sig_pk = runner_sig
        .public_key()
        .map_err(|_| "runner_sig public_key failed")?;
    let expected_hash = runner_pk_hash(runner_id, &runner_sig_pk, runner_kx_pk, dpop_jkt)
        .map_err(|_| "runner_pk_hash failed")?;
    if init_body.runner_pk_hash != expected_hash {
        return Err("PhonePairInit runner_pk_hash mismatch".into());
    }
    let phone_binding_hash: [u8; 32] = Sha256::digest(phone_init_body).into();
    let commit = RunnerPairCommitBody {
        sig_suite: runner_sig.suite(),
        server_origin: server_origin.to_owned(),
        pairing_id: keys.pairing_id,
        account_id: init_body.account_id,
        runner_id: *runner_id,
        runner_sig_pk,
        kx_suite: KxSuite::Kx1,
        runner_kx_pk: runner_kx_pk.clone(),
        dpop_jwk_json: dpop_jwk_json.to_owned(),
        runner_hostname: runner_hostname.to_owned(),
        os_summary: os_summary.to_owned(),
        phone_binding_hash,
        issued_at: now,
    };
    let (commit_body, commit_sig, commit_mac) = commit
        .sign_and_mac(runner_sig, &keys.k_pair_runner)
        .map_err(|_| "RunnerPairCommit signing failed")?;
    Ok(VerifiedPairingCommit {
        phone_init: init_body,
        approver_set,
        commit_body,
        commit_sig,
        commit_mac,
    })
}

/// Parses a `CapabilityManifestBody` JSON payload into policy grants and profiles.
pub fn parse_manifest_grants(
    payload: &CapabilityManifestBody,
) -> Result<(Vec<GrantPolicy>, Vec<AgentProfile>), String> {
    let val: Value =
        serde_json::from_slice(&payload.manifest_json).map_err(|e| format!("manifest json: {e}"))?;
    let grants = val
        .get("grants")
        .cloned()
        .map(serde_json::from_value::<Vec<GrantPolicy>>)
        .transpose()
        .map_err(|e| format!("manifest grants: {e}"))?
        .unwrap_or_default();
    let profiles = val
        .get("profiles")
        .cloned()
        .map(serde_json::from_value::<Vec<AgentProfile>>)
        .transpose()
        .map_err(|e| format!("manifest profiles: {e}"))?
        .unwrap_or_default();
    Ok((grants, profiles))
}

fn urlencoding_minimal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn internal_err(msg: &str) -> IpcErrorBody {
    IpcErrorBody {
        code: ErrorCode::Failed,
        message: msg.to_owned(),
        retryable: false,
        retry_after_sec: None,
    }
}

fn offline_err(msg: &str) -> IpcErrorBody {
    IpcErrorBody {
        code: ErrorCode::RunnerOffline,
        message: msg.to_owned(),
        retryable: true,
        retry_after_sec: Some(5),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_crypto::agent1::exec::ControlSignerKey;
    use rustls::NamedGroup;
    use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
    use rustls::pki_types::PrivateKeyDer;
    use std::collections::VecDeque;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// The key exchange the relay's client agrees on with a server that accepts `kx_groups`, after
    /// one request and its answer. Nothing here installs a TLS provider: the client's builder does.
    async fn relay_group(kx_groups: Vec<&'static dyn SupportedKxGroup>) -> NamedGroup {
        let key = rcgen::KeyPair::generate().expect("a key");
        let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("parameters")
            .self_signed(&key)
            .expect("a certificate");
        let provider = CryptoProvider {
            kx_groups,
            ..aws_lc_rs::default_provider()
        };
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.der().clone()],
                PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .expect("a server configuration");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port");
        let address = listener.local_addr().expect("an address");
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("a connection");
            let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(stream)
                .await
                .expect("a TLS handshake");
            let group = stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .expect("a key exchange")
                .name();
            let mut request = [0u8; 4096];
            assert!(stream.read(&mut request).await.expect("a request") > 0);
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .expect("answered");
            stream.shutdown().await.ok();
            group
        });
        let root = reqwest::Certificate::from_der(certificate.der()).expect("a root");
        let answer = relay_client_builder()
            .add_root_certificate(root)
            .resolve("localhost", address)
            .build()
            .expect("a client")
            .get(format!("https://localhost:{}/", address.port()))
            .send()
            .await
            .expect("the server answers");
        assert_eq!(answer.status().as_u16(), 204);
        server.await.expect("the server ends")
    }

    #[tokio::test]
    async fn the_sign_in_provider_connection_prefers_post_quantum() {
        let groups = aws_lc_rs::default_provider().kx_groups;
        assert_eq!(relay_group(groups).await, NamedGroup::X25519MLKEM768);
    }

    #[tokio::test]
    async fn it_still_connects_to_a_provider_without_it() {
        let groups = vec![aws_lc_rs::kx_group::X25519];
        assert_eq!(relay_group(groups).await, NamedGroup::X25519);
    }

    #[test]
    fn dpop_signer_normalizes_htu_and_produces_valid_jkt_and_jwt() {
        let signer = DpopSigner::generate().expect("keygen");
        assert_eq!(signer.jkt().len(), 43);
        signer.set_nonce("server-nonce-123".into());
        let jwt = signer
            .sign_proof(
                "POST",
                "HTTPS://VAULT.EXAMPLE.COM:443/kem/v1/agents/runner/requests?foo=bar#frag",
                Some("tok-abc"),
            )
            .expect("sign");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims: Value =
            serde_json::from_slice(&B64U.decode(parts[1]).expect("b64")).expect("json");
        assert_eq!(claims["htm"], "POST");
        assert_eq!(
            claims["htu"],
            "https://vault.example.com/kem/v1/agents/runner/requests"
        );
        assert_eq!(claims["nonce"], "server-nonce-123");
        assert!(claims["ath"].as_str().is_some());
    }

    #[test]
    fn qr_pairing_uri_matches_spec_v2_and_dart_parser() {
        let sig = SigSigningKey::generate(SigSuite::Sig2);
        let kx = generate_kx1_keypair().expect("kx");
        let dpop = DpopSigner::generate().expect("dpop");
        let bundle = prepare_qr_pairing(
            "https://vault.example.com",
            &sig.public_key().expect("sig pk"),
            &kx.public_key().expect("kx pk"),
            dpop.jkt(),
        )
        .expect("qr");
        assert!(bundle.qr_uri.starts_with("klavidor-agent://pair/v1?s="));
        let parsed = Url::parse(&bundle.qr_uri).expect("parse uri");
        let params: HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(params.get("s").map(String::as_str), Some("https://vault.example.com"));
        assert!(params.contains_key("i"));
        assert!(params.contains_key("h"));
        assert!(params.contains_key("k"));
    }

    fn make_test_state_file(
        agent_grant_map: BTreeMap<String, Vec<String>>,
        grants: Vec<GrantPolicy>,
    ) -> RunnerStateFile {
        make_test_pairing(agent_grant_map, grants).state
    }

    /// A paired runner's state, with the phone's side of the pairing.
    struct TestPairing {
        state: RunnerStateFile,
        approver_set: ApproverSetBody,
        approver_sk: SigSigningKey,
        lease_sk: SigSigningKey,
        runner_kx_pk: kx1::PublicKey,
    }

    fn make_test_pairing(
        agent_grant_map: BTreeMap<String, Vec<String>>,
        grants: Vec<GrantPolicy>,
    ) -> TestPairing {
        use kemlock_crypto::agent1::approver::ApproverEntry;
        let phone_sk = SigSigningKey::generate(SigSuite::Sig2);
        let lease_sk = SigSigningKey::generate(SigSuite::Sig2);
        let phone_kx = generate_kx1_keypair().expect("kx");
        let runner_sk = SigSigningKey::generate(SigSuite::Sig2);
        let runner_kx = generate_kx1_keypair().expect("rkx");
        let dpop = DpopSigner::generate().expect("dpop");
        let approver_id = [0x11u8; 16];
        let account_id = [0x22u8; 16];
        let entry = ApproverEntry {
            approver_id,
            device_id: [0x33u8; 16],
            sig_suite: SigSuite::Sig2,
            approver_sig_pk: phone_sk.public_key().expect("pk"),
            lease_sig_pk: lease_sk.public_key().expect("lpk"),
            kx_suite: KxSuite::Kx1,
            approver_kx_pk: phone_kx.public_key().expect("kpk"),
            device_label: "TestPhone".into(),
            enrolled_at: 1_800_000_000,
        };
        let aset = ApproverSetBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            account_key_version: 1,
            approver_epoch: 1,
            prev_approver_set_hash: [0u8; 32],
            signer_approver_id: approver_id,
            active: vec![entry],
            revoked: vec![],
            issued_at: 1_800_000_000,
        };
        let aset_signed = aset.sign(&phone_sk).expect("sign aset");
        let runner_kx_pk = runner_kx.public_key().expect("rkpk");
        let state = RunnerStateFile {
            server_origin: "https://vault.example.com".into(),
            account_id_hex: hex::encode(account_id),
            runner_id_hex: hex::encode([0x44u8; 16]),
            runner_label: "test-runner".into(),
            sig_suite_byte: SigSuite::Sig2.to_wire_byte(),
            runner_sig_sk_b64u: B64U.encode(runner_sk.as_bytes()),
            runner_kx_sk_b64u: B64U.encode(runner_kx.as_bytes()),
            dpop_pkcs8_b64u: B64U.encode(dpop.pkcs8_der()),
            access_token: "acc_tok".into(),
            refresh_token: "ref_tok".into(),
            approver_set_signed_b64u: B64U.encode(&aset_signed),
            lease_expires_at: time::OffsetDateTime::now_utc().unix_timestamp() + 3600,
            last_control_ts_by_approver: BTreeMap::new(),
            consumed_control_ids: vec![],
            consumed_request_ids: vec![],
            agent_grant_map,
            grants,
            profiles: vec![],
            second_key_hash: None,
        };
        TestPairing {
            state,
            approver_set: aset,
            approver_sk: phone_sk,
            lease_sk,
            runner_kx_pk,
        }
    }

    #[test]
    fn ka_h05_and_h12_remote_grants_fail_closed_and_state_file_is_0600_no_symlink() {
        let dir = std::env::temp_dir().join(format!("klv-rem-test-{}", uuid::Uuid::new_v4().simple()));
        let sub = dir.join("nested");
        let state_path = sub.join("runner-state.json");
        let gh = klavidor_agent_policy::presets::builtin_preset("github-releases-v1", "github")
            .expect("preset");

        let mut map = BTreeMap::new();
        map.insert("allowed-agent".into(), vec!["github".into()]);
        let st = make_test_state_file(map, vec![gh.clone()]);
        RemoteKlavidorApprover::save_state_file(&state_path, &st).expect("save");

        // KA-H12: parent dir is 0700 and state file is 0600.
        assert_eq!(fs::metadata(&sub).expect("stat dir").permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&state_path).expect("stat file").permissions().mode() & 0o777, 0o600);

        // KA-H12: symlink target refused!
        let sym_path = sub.join("symlink-state.json");
        std::os::unix::fs::symlink(&state_path, &sym_path).expect("symlink");
        assert!(RemoteKlavidorApprover::save_state_file(&sym_path, &st).is_err());

        // KA-H05: unlisted agent gets ZERO grants (fail closed); listed agent gets its grant!
        let approver = RemoteKlavidorApprover::load(&state_path).expect("load");
        assert!(approver.list_grants_for_agent("unlisted-agent").is_empty());
        assert!(approver.get_grant("unlisted-agent", "github").is_none());
        assert_eq!(approver.list_grants_for_agent("allowed-agent").len(), 1);
        assert!(approver.get_grant("allowed-agent", "github").is_some());

        // Explicit `"*"` wildcard grants access when configured.
        let mut wild_map = BTreeMap::new();
        wild_map.insert("*".into(), vec!["github".into()]);
        let st_wild = make_test_state_file(wild_map, vec![gh]);
        let wild_path = sub.join("wild-state.json");
        RemoteKlavidorApprover::save_state_file(&wild_path, &st_wild).expect("save wild");
        let wild_approver = RemoteKlavidorApprover::load(&wild_path).expect("load wild");
        assert!(wild_approver.get_grant("any-agent", "github").is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    /// A loaded runner in its own folder, and the phone it is paired with.
    struct PairedRunner {
        dir: PathBuf,
        pairing: TestPairing,
        runner: Arc<RemoteKlavidorApprover>,
    }

    impl PairedRunner {
        fn with_origin(origin: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("klv-inbox-test-{}", uuid::Uuid::new_v4().simple()));
            let mut pairing = make_test_pairing(BTreeMap::new(), vec![]);
            pairing.state.server_origin = origin.into();
            let path = dir.join("runner-state.json");
            RemoteKlavidorApprover::save_state_file(&path, &pairing.state).expect("save");
            let runner = RemoteKlavidorApprover::load(&path).expect("load");
            PairedRunner { dir, pairing, runner }
        }

        fn new() -> Self {
            Self::with_origin("https://vault.example.com")
        }

        fn lease(&self) -> i64 {
            self.runner.inner.read().expect("state").lease_expires_at
        }

        /// A control as the phone seals it, signed by `key` in the approver set `set`.
        fn control(
            &self,
            set: &ApproverSetBody,
            kind: ControlKind,
            key: (ControlSignerKey, &SigSigningKey),
            target: (u8, [u8; 16]),
        ) -> InboxControl {
            let id = uuid::Uuid::new_v4();
            let body = RunnerControlBody {
                sig_suite: SigSuite::Sig2,
                account_id: set.account_id,
                runner_id: [0x44u8; 16],
                approver_id: set.signer_approver_id,
                approver_epoch: set.approver_epoch,
                control_id: *id.as_bytes(),
                control_kind: kind,
                signer_key_kind: key.0,
                target_scope: target.0,
                target_id: target.1,
                reason_code: 1,
                issued_at: time::OffsetDateTime::now_utc().unix_timestamp(),
            };
            let sealed = body.seal(key.1, &self.pairing.runner_kx_pk).expect("seal");
            InboxControl { control_id: id, control_box: B64U.encode(sealed) }
        }

        fn stop(&self, target: (u8, [u8; 16])) -> InboxControl {
            self.control(
                &self.pairing.approver_set,
                ControlKind::AgentStop,
                (ControlSignerKey::LeaseSig, &self.pairing.lease_sk),
                target,
            )
        }

        /// The next approver set of the chain, and the update the server queues for it.
        fn next_set(&self) -> (ApproverSetBody, InboxApproverUpdate) {
            let mut next = self.pairing.approver_set.clone();
            next.approver_epoch += 1;
            next.prev_approver_set_hash = self.pairing.approver_set.body_hash().expect("hash");
            next.issued_at = time::OffsetDateTime::now_utc().unix_timestamp();
            let signed = next.sign(&self.pairing.approver_sk).expect("sign");
            let boxed = kemlock_crypto::agent1::approver::seal_approver_set_box(
                &self.pairing.runner_kx_pk,
                &next.account_id,
                &[0x44u8; 16],
                next.approver_epoch,
                &signed,
            )
            .expect("seal set");
            let update = InboxApproverUpdate {
                approver_epoch: next.approver_epoch,
                box_b64u: B64U.encode(boxed),
            };
            (next, update)
        }
    }

    impl Drop for PairedRunner {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn inbox(controls: Vec<InboxControl>, approver_updates: Vec<InboxApproverUpdate>) -> RunnerInbox {
        RunnerInbox { controls, approver_updates }
    }

    #[tokio::test]
    async fn a_phones_stop_and_unpause_become_commands_in_order() {
        let p = PairedRunner::new();
        let agent = agent_wire_id("release-bot");
        let request = [0x77u8; 16];
        let unpause = p.control(
            &p.pairing.approver_set,
            ControlKind::AgentUnpause,
            (ControlSignerKey::ApproverSig, &p.pairing.approver_sk),
            (1, agent),
        );
        let out = p
            .runner
            .process_inbox(inbox(
                vec![p.stop((0, [0; 16])), p.stop((1, agent)), p.stop((2, request)), unpause],
                vec![],
            ))
            .await;
        assert_eq!(
            out.commands,
            vec![
                PhoneCommand::Stop(CommandTarget::Everything),
                PhoneCommand::Stop(CommandTarget::Agent(agent)),
                PhoneCommand::Stop(CommandTarget::Request(request)),
                PhoneCommand::Unpause(CommandTarget::Agent(agent)),
            ]
        );
    }

    #[tokio::test]
    async fn a_control_is_done_once_even_after_a_restart() {
        let p = PairedRunner::new();
        let stop = p.stop((0, [0; 16]));
        let again = InboxControl { control_id: stop.control_id, control_box: stop.control_box.clone() };
        let after = InboxControl { control_id: stop.control_id, control_box: stop.control_box.clone() };
        let id = stop.control_id;
        let first = p.runner.process_inbox(inbox(vec![stop], vec![])).await;
        assert_eq!(first.commands.len(), 1);
        let second = p.runner.process_inbox(inbox(vec![again], vec![])).await;
        assert!(second.commands.is_empty(), "a control the server lists again is not new");
        assert_eq!(second.finished_controls, vec![id], "and it can leave the inbox");

        let restarted = RemoteKlavidorApprover::load(p.runner.state_path()).expect("reload");
        assert!(restarted.process_inbox(inbox(vec![after], vec![])).await.commands.is_empty());
    }

    #[tokio::test]
    async fn a_control_no_phone_signed_does_nothing_and_leaves_the_inbox() {
        let p = PairedRunner::new();
        let stranger = SigSigningKey::generate(SigSuite::Sig2);
        let forged = p.control(
            &p.pairing.approver_set,
            ControlKind::AgentStop,
            (ControlSignerKey::LeaseSig, &stranger),
            (0, [0; 16]),
        );
        let id = forged.control_id;
        let out = p.runner.process_inbox(inbox(vec![forged], vec![])).await;
        assert!(out.commands.is_empty());
        assert_eq!(out.finished_controls, vec![id]);
    }

    #[tokio::test]
    async fn a_lease_refresh_extends_the_lease_and_stops_nothing() {
        let p = PairedRunner::new();
        let before = p.lease();
        let refresh = p.control(
            &p.pairing.approver_set,
            ControlKind::LeaseRefresh,
            (ControlSignerKey::LeaseSig, &p.pairing.lease_sk),
            (0, [0; 16]),
        );
        let out = p.runner.process_inbox(inbox(vec![refresh], vec![])).await;
        assert!(out.commands.is_empty());
        assert!(p.lease() >= before + 6 * 86_400, "seven days from now, not one hour");
    }

    #[tokio::test]
    async fn stops_signed_before_and_after_an_approver_change_both_count() {
        let p = PairedRunner::new();
        let (next, update) = p.next_set();
        let old = p.stop((1, [1; 16]));
        let new = p.control(
            &next,
            ControlKind::AgentStop,
            (ControlSignerKey::LeaseSig, &p.pairing.lease_sk),
            (1, [2; 16]),
        );
        let out = p.runner.process_inbox(inbox(vec![new, old], vec![update])).await;
        assert_eq!(
            out.commands,
            vec![
                PhoneCommand::Stop(CommandTarget::Agent([1; 16])),
                PhoneCommand::Stop(CommandTarget::Agent([2; 16])),
            ]
        );
        assert!(p.lease() > time::OffsetDateTime::now_utc().unix_timestamp() + 6 * 86_400);

        // The update stays in the inbox until it is on disk, then it can go
        let (_, seen_again) = p.next_set();
        let later = p.runner.process_inbox(inbox(vec![], vec![seen_again])).await;
        assert_eq!(later.finished_epochs, vec![2]);
        let restarted = RemoteKlavidorApprover::load(p.runner.state_path()).expect("reload");
        assert_eq!(restarted.inner.read().expect("state").approver_set.approver_epoch, 2);
    }

    #[tokio::test]
    async fn an_approver_update_that_skips_an_epoch_changes_nothing() {
        let p = PairedRunner::new();
        let (_, mut update) = p.next_set();
        update.approver_epoch = 3;
        let out = p.runner.process_inbox(inbox(vec![], vec![update])).await;
        assert!(out.finished_epochs.is_empty());
        assert_eq!(p.runner.inner.read().expect("state").approver_set.approver_epoch, 1);
    }

    #[tokio::test]
    async fn the_inbox_is_fetched_acted_on_and_emptied_over_http() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let origin = format!("http://{}", listener.local_addr().expect("addr"));
        let p = PairedRunner::with_origin(&origin);
        let stop = p.stop((0, [0; 16]));
        let id = stop.control_id;
        let answer = json!({
            "controls": [{
                "controlId": id, "controlBox": stop.control_box, "createdAt": 1_800_000_000
            }],
            "approverUpdates": [],
        })
        .to_string();
        let seen = Arc::new(StdMutex::new(Vec::<String>::new()));
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && sock.read(&mut byte).await.unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                let line = String::from_utf8_lossy(&head).lines().next().unwrap_or("").to_owned();
                let reply = if line.starts_with("GET ") {
                    format!(
                        "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{answer}",
                        answer.len()
                    )
                } else {
                    "HTTP/1.1 204 No Content\r\nconnection: close\r\n\r\n".into()
                };
                log.lock().expect("log").push(line);
                let _ = sock.write_all(reply.as_bytes()).await;
            }
        });

        let first = p.runner.poll_phone_commands().await.expect("poll");
        assert_eq!(first, vec![PhoneCommand::Stop(CommandTarget::Everything)]);
        assert_eq!(seen.lock().expect("log").len(), 1, "the Stop is not held up by its receipt");
        assert!(p.runner.poll_phone_commands().await.expect("poll").is_empty());
        assert_eq!(
            *seen.lock().expect("log"),
            vec![
                "GET /kem/v1/agents/runner/inbox HTTP/1.1".to_owned(),
                "GET /kem/v1/agents/runner/inbox HTTP/1.1".to_owned(),
                format!("DELETE /kem/v1/agents/runner/inbox/controls/{id} HTTP/1.1"),
            ]
        );
    }

    /// What a renewal server was sent: the request line, the `DPoP` header and the body.
    type Seen = Arc<StdMutex<Vec<(String, String, String)>>>;

    /// A server whose config lists `features` and which answers every renewal with new tokens.
    async fn renewal_server(features: Value) -> (String, Seen) {
        scripted_server(vec![features], vec![]).await
    }

    /// A server that answers each config read with the next of `configs`, keeping the last, and refuses the first
    /// renewals with `refusals`, each a status and a problem's slug, before it answers new tokens.
    async fn scripted_server(
        configs: Vec<Value>,
        refusals: Vec<(u16, &'static str)>,
    ) -> (String, Seen) {
        let mut configs = VecDeque::from(configs);
        let mut refusals = VecDeque::from(refusals);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let origin = format!("http://{}", listener.local_addr().expect("addr"));
        let seen = Seen::default();
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut count = 0u8;
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && sock.read(&mut byte).await.unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let header = |name: &str| {
                    head.lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(n, _)| n.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.trim().to_owned())
                };
                let length = header("content-length").and_then(|v| v.parse().ok());
                let mut body = vec![0u8; length.unwrap_or(0)];
                sock.read_exact(&mut body).await.expect("body");
                let line = head.lines().next().unwrap_or("").to_owned();
                let (status, answer) = if line.starts_with("GET ") {
                    let features = if configs.len() > 1 {
                        configs.pop_front()
                    } else {
                        configs.front().cloned()
                    };
                    (200, json!({ "features": features }).to_string())
                } else if let Some((status, slug)) = refusals.pop_front() {
                    let problem = format!("urn:kemlock:problem:{slug}");
                    (status, json!({ "type": problem }).to_string())
                } else {
                    count += 1;
                    let tokens = json!({
                        "accessToken": format!("klv_ra_{count}"),
                        "refreshToken": format!("klv_rr_{}", B64U.encode([count; 32])),
                    });
                    (200, tokens.to_string())
                };
                log.lock().expect("log").push((
                    line,
                    header("dpop").unwrap_or_default(),
                    String::from_utf8_lossy(&body).into_owned(),
                ));
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{answer}",
                    answer.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            }
        });
        (origin, seen)
    }

    /// A paired runner of `origin` whose refresh token is one the server could have made.
    fn enrollable(origin: &str) -> (PairedRunner, PathBuf) {
        let mut p = PairedRunner::with_origin(origin);
        p.pairing.state.refresh_token = format!("klv_rr_{}", B64U.encode([9u8; 32]));
        let path = p.dir.join("runner-state.json");
        RemoteKlavidorApprover::save_state_file(&path, &p.pairing.state).expect("save");
        p.runner = RemoteKlavidorApprover::load(&path).expect("load");
        (p, path)
    }

    fn renewals(seen: &Seen) -> Vec<(String, String, String)> {
        let log = seen.lock().expect("log");
        log.iter()
            .filter(|(line, ..)| line.starts_with("POST "))
            .cloned()
            .collect()
    }

    #[tokio::test]
    async fn a_renewal_signs_with_the_second_key_and_a_restart_keeps_it() {
        use kemlock_crypto::device_proof::{Purpose, verify};
        let (origin, seen) = renewal_server(json!(["device-proof-2"])).await;
        let (p, path) = enrollable(&origin);
        p.runner.refresh_tokens().await.expect("refresh");
        let restarted = RemoteKlavidorApprover::load(&path).expect("load");
        restarted.refresh_tokens().await.expect("refresh again");

        let renewals = renewals(&seen);
        assert_eq!(renewals.len(), 2);
        let mut keys = Vec::new();
        for ((_, dpop, body), subject) in renewals.iter().zip([[9u8; 32], [1u8; 32]]) {
            let body: Value = serde_json::from_str(body).expect("json");
            let part = |name: &str| {
                let text = body["deviceProof"][name].as_str().expect("member");
                B64U.decode(text).expect("base64url")
            };
            let (public_key, signature) = (part("publicKey"), part("signature"));
            verify(&public_key, Purpose::Refresh, dpop, &subject, &signature).expect("signature");
            keys.push(public_key);
        }
        assert_eq!(keys[0], keys[1]);
        let file = fs::metadata(second_key::path_for(&path)).expect("key file");
        assert_eq!(file.permissions().mode() & 0o777, 0o600);
        assert_eq!(restarted.dpop.jkt(), p.runner.dpop.jkt());
    }

    #[tokio::test]
    async fn a_lost_second_key_asks_for_pairing_and_sends_nothing() {
        let (origin, seen) = renewal_server(json!(["device-proof-2"])).await;
        let (p, path) = enrollable(&origin);
        p.runner.refresh_tokens().await.expect("refresh");
        fs::remove_file(second_key::path_for(&path)).expect("lose the key");

        let refused = p.runner.refresh_tokens().await.expect_err("no key");

        assert!(refused.message.contains("pair it again"));
        assert!(!refused.retryable);
        assert_eq!(renewals(&seen).len(), 1);
        assert!(
            !second_key::path_for(&path).exists(),
            "no new key takes its place"
        );
    }

    #[tokio::test]
    async fn a_server_without_the_feature_gets_no_second_proof() {
        let (origin, seen) = renewal_server(json!(["agent-access"])).await;
        let (p, path) = enrollable(&origin);
        p.runner.refresh_tokens().await.expect("refresh");

        assert!(!renewals(&seen)[0].2.contains("deviceProof"));
        assert!(!second_key::path_for(&path).exists());
    }

    #[tokio::test]
    async fn a_claimed_runner_renews_at_once_and_only_until_it_is_enrolled() {
        let (origin, seen) = renewal_server(json!(["device-proof-2"])).await;
        let (p, _) = enrollable(&origin);
        p.runner.enroll_second_key().await;
        p.runner.enroll_second_key().await;

        let renewals = renewals(&seen);
        assert_eq!(renewals.len(), 1);
        assert!(renewals[0].2.contains("deviceProof"));
    }

    #[tokio::test]
    async fn a_config_that_listed_nothing_is_read_again() {
        let listed = json!(["device-proof-2"]);
        let (origin, seen) = scripted_server(vec![json!([]), listed], vec![]).await;
        let (p, _) = enrollable(&origin);
        p.runner.refresh_tokens().await.expect("refresh");
        p.runner.refresh_tokens().await.expect("refresh again");

        let renewals = renewals(&seen);
        assert!(!renewals[0].2.contains("deviceProof"));
        assert!(renewals[1].2.contains("deviceProof"));
    }

    /// Whether each renewal the server was sent carried a second proof.
    fn proven(seen: &Seen) -> Vec<bool> {
        renewals(seen)
            .iter()
            .map(|(_, _, body)| body.contains("deviceProof"))
            .collect()
    }

    #[tokio::test]
    async fn a_400_sends_the_renewal_once_more_without_the_proof() {
        let listed = vec![json!(["device-proof-2"])];
        let (origin, seen) = scripted_server(listed, vec![(400, "invalid-request")]).await;
        let (p, _) = enrollable(&origin);
        p.runner.refresh_tokens().await.expect("refresh");

        assert_eq!(proven(&seen), [true, false]);
    }

    #[tokio::test]
    async fn a_server_that_asks_for_the_proof_gets_the_key_the_runner_holds() {
        let configs = vec![json!([]), json!(["device-proof-2"])];
        let refusals = vec![(401, "device-proof-required")];
        let (origin, seen) = scripted_server(configs, refusals).await;
        let (p, path) = enrollable(&origin);
        second_key::read_or_make(&second_key::path_for(&path), p.runner.dpop.jkt()).expect("key");
        p.runner.refresh_tokens().await.expect("refresh");

        assert_eq!(proven(&seen), [false, true]);
    }

    #[tokio::test]
    async fn a_refused_signature_is_made_again_once_and_the_tokens_stay() {
        let listed = vec![json!(["device-proof-2"])];
        let refusals = vec![(401, "device-proof-invalid"); 2];
        let (origin, seen) = scripted_server(listed, refusals).await;
        let (p, path) = enrollable(&origin);
        let before = fs::read_to_string(&path).expect("state");

        let refused = p.runner.refresh_tokens().await.expect_err("refused");

        assert!(refused.message.contains("refused the second device key"));
        assert!(refused.retryable);
        assert_eq!(proven(&seen), [true, true]);
        assert_eq!(fs::read_to_string(&path).expect("state"), before);
    }

    #[tokio::test]
    async fn another_key_at_the_server_asks_for_pairing_unless_the_state_has_other_tokens() {
        let listed = vec![json!(["device-proof-2"])];
        let refusals = vec![(401, "device-proof-mismatch"); 2];
        let (origin, seen) = scripted_server(listed, refusals).await;
        let (mut p, path) = enrollable(&origin);

        let refused = p.runner.refresh_tokens().await.expect_err("mismatch");
        assert!(refused.message.contains("pair it again"));

        // Another daemon over the same state file renewed meanwhile
        p.pairing.state.refresh_token = format!("klv_rr_{}", B64U.encode([7u8; 32]));
        RemoteKlavidorApprover::save_state_file(&path, &p.pairing.state).expect("save");
        p.runner.refresh_tokens().await.expect("its tokens are taken");
        assert_eq!(renewals(&seen).len(), 2);
    }

    #[test]
    fn a_second_key_of_another_dpop_key_is_deleted_and_never_used() {
        let dir = std::env::temp_dir().join(format!("klv-key-test-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).expect("dir");
        let path = second_key::path_for(&dir.join("runner-state.json"));
        let made = second_key::read_or_make(&path, "one").expect("make");
        let kept = second_key::read_or_make(&path, "one").expect("read");
        assert_eq!(made.hash(), kept.hash());

        assert!(second_key::read(&path, "another").expect("read").is_none());
        assert!(!path.exists());
        fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn ka_m05_replay_eviction_is_timestamp_ordered_not_lexicographic() {
        let mut map = HashMap::new();
        let now = 10_000i64;
        // Fill map with MAX_REPLAY_IDS entries having timestamps 9_900..
        for i in 0..(MAX_REPLAY_IDS - 1) {
            map.insert(format!("ff_{i:04}"), now - 100);
        }
        // Insert a brand-new `0000...` ID at `now` AND an older `zzzz...` ID at `now - 200`.
        map.insert("zzzz_oldest".into(), now - 200);
        record_replay_id(&mut map, "0000_newest".into(), now);
        assert!(
            map.contains_key("0000_newest"),
            "newest 0000... id must NOT be evicted lexicographically"
        );
        assert!(
            !map.contains_key("zzzz_oldest"),
            "oldest timestamp entry must be evicted first"
        );
    }

    #[test]
    fn ka_m06_verify_phone_init_rejects_expired_and_mismatched_pairing_id() {
        use kemlock_crypto::agent1::approver::ApproverEntry;
        let phone_sk = SigSigningKey::generate(SigSuite::Sig2);
        let lease_sk = SigSigningKey::generate(SigSuite::Sig2);
        let phone_kx = generate_kx1_keypair().expect("kx");
        let runner_sk = SigSigningKey::generate(SigSuite::Sig2);
        let runner_kx = generate_kx1_keypair().expect("rkx");
        let dpop = DpopSigner::generate().expect("dpop");
        let runner_id = [0x44u8; 16];
        let account_id = [0x22u8; 16];
        let approver_id = [0x11u8; 16];
        let bundle = prepare_qr_pairing(
            "https://vault.example.com",
            &runner_sk.public_key().expect("pk"),
            &runner_kx.public_key().expect("kpk"),
            dpop.jkt(),
        )
        .expect("bundle");

        let entry = ApproverEntry {
            approver_id,
            device_id: [0x33u8; 16],
            sig_suite: SigSuite::Sig2,
            approver_sig_pk: phone_sk.public_key().expect("pk"),
            lease_sig_pk: lease_sk.public_key().expect("lpk"),
            kx_suite: KxSuite::Kx1,
            approver_kx_pk: phone_kx.public_key().expect("kpk"),
            device_label: "TestPhone".into(),
            enrolled_at: 1_800_000_000,
        };
        let aset = ApproverSetBody {
            sig_suite: SigSuite::Sig2,
            account_id,
            account_key_version: 1,
            approver_epoch: 1,
            prev_approver_set_hash: [0u8; 32],
            signer_approver_id: approver_id,
            active: vec![entry],
            revoked: vec![],
            issued_at: 1_800_000_000,
        };
        let aset_signed = aset.sign(&phone_sk).expect("sign aset");
        let r_hash = runner_pk_hash(
            &runner_id,
            &runner_sk.public_key().expect("rpk"),
            &runner_kx.public_key().expect("rkpk"),
            dpop.jkt(),
        )
        .expect("hash");

        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        // 1. Expired PhonePairInit must fail!
        let expired = PhonePairInitBody {
            sig_suite: SigSuite::Sig2,
            server_origin: "https://vault.example.com".into(),
            pairing_id: bundle.keys.pairing_id,
            account_id,
            account_key_version: 1,
            account_bundle_fingerprint: [0x55u8; 64],
            enrolling_approver_id: approver_id,
            runner_pk_hash: r_hash,
            approver_set_signed: aset_signed.clone(),
            account_display_name: "Alice".into(),
            phone_display_name: "Phone".into(),
            issued_at: now - 300,
            expires_at: now - 10,
        };
        let (eb, esig, emac) = expired
            .sign_and_mac(&phone_sk, &bundle.keys.k_pair_phone)
            .expect("sign");
        assert!(
            verify_phone_init_and_commit(
                &bundle.keys,
                "https://vault.example.com",
                &runner_id,
                &runner_sk,
                &runner_kx.public_key().expect("rkpk"),
                &dpop.jwk_json().to_string(),
                dpop.jkt(),
                "host",
                "Linux",
                &eb,
                &esig,
                &emac,
            )
            .is_err()
        );

        // 2. Wrong pairing_id must fail!
        let wrong_pid = PhonePairInitBody {
            pairing_id: [0xAAu8; 32],
            issued_at: now - 5,
            expires_at: now + 120,
            ..expired
        };
        let (wb, wsig, wmac) = wrong_pid
            .sign_and_mac(&phone_sk, &bundle.keys.k_pair_phone)
            .expect("sign");
        assert!(
            verify_phone_init_and_commit(
                &bundle.keys,
                "https://vault.example.com",
                &runner_id,
                &runner_sk,
                &runner_kx.public_key().expect("rkpk"),
                &dpop.jwk_json().to_string(),
                dpop.jkt(),
                "host",
                "Linux",
                &wb,
                &wsig,
                &wmac,
            )
            .is_err()
        );
    }

    #[test]
    fn ka_l03_unpack_release_payload_handles_json_pair_and_raw() {
        let slab = SecretSlab::new(crate::slab::DEFAULT_SLAB_BYTES, false).expect("slab");
        let (p, s) = unpack_release_payload_into_slab(
            &slab,
            br#"{"primary":"user_key","secondary":"secret_val"}"#,
        )
        .expect("pair");
        assert_eq!(p.expect("p").as_bytes(), b"user_key");
        assert_eq!(s.expect("s").as_bytes(), b"secret_val");
    }
}
