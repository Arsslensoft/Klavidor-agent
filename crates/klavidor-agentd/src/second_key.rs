//! The runner's second device key (`docs/crypto.md` of Klavidor Server, "Device proofs: DPoP and the second device
//! key"): an ML-DSA-87 key that signs beside the DPoP proof when the runner renews its tokens, for a server that lists
//! `device-proof-2`.
//!
//! Its seed is in a `0600` file of its own beside the state file, which an older agent leaves alone. The file names the
//! thumbprint of the DPoP key it was made for: one that names another is deleted and never used.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64U};
use kemlock_crypto::device_proof;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// The server feature.
pub(crate) const FEATURE: &str = "device-proof-2";

/// Far more than the file holds.
const MAX_FILE_BYTES: u64 = 4096;

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct StoredKey {
    dpop_jkt: String,
    seed_b64u: String,
}

pub(crate) struct SecondKey {
    seed: Zeroizing<[u8; device_proof::SEED_LEN]>,
    public_key: Vec<u8>,
}

impl SecondKey {
    fn from_seed(seed: Zeroizing<[u8; device_proof::SEED_LEN]>) -> Option<Self> {
        let public_key = device_proof::public_key(&seed).ok()?;
        Some(SecondKey { seed, public_key })
    }

    pub(crate) fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// What the server keeps of it, and what the state file remembers: base64url SHA3-256.
    pub(crate) fn hash(&self) -> String {
        B64U.encode(device_proof::key_hash(&self.public_key))
    }

    /// The signature of a renewal: over the DPoP proof as sent and the refresh token's bytes.
    pub(crate) fn sign_refresh(&self, dpop_proof: &str, subject: &[u8]) -> Option<Vec<u8>> {
        device_proof::sign(
            &self.seed,
            device_proof::Purpose::Refresh,
            dpop_proof,
            subject,
        )
        .ok()
    }
}

/// Where the second key of the runner at `state_path` is kept.
pub(crate) fn path_for(state_path: &Path) -> PathBuf {
    let mut name = state_path.as_os_str().to_owned();
    name.push(".second-key");
    PathBuf::from(name)
}

/// The key of the DPoP key `jkt`; `None` when there is none, or it is gone for good. An error is a file that can't be
/// read just now.
pub(crate) fn read(path: &Path, jkt: &str) -> io::Result<Option<SecondKey>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut raw = Zeroizing::new(Vec::new());
    file.take(MAX_FILE_BYTES).read_to_end(&mut raw)?;

    let key = serde_json::from_slice::<StoredKey>(&raw)
        .ok()
        .filter(|stored| stored.dpop_jkt == jkt)
        .and_then(|stored| {
            let bytes = Zeroizing::new(B64U.decode(&stored.seed_b64u).ok()?);
            let mut seed = Zeroizing::new([0u8; device_proof::SEED_LEN]);
            if bytes.len() != seed.len() {
                return None;
            }
            seed.copy_from_slice(&bytes);
            SecondKey::from_seed(seed)
        });
    if key.is_none() {
        // Of another DPoP key, or not a key: it can never be used
        fs::remove_file(path)?;
    }
    Ok(key)
}

/// The key of the DPoP key `jkt`, made and saved first when there is none: the first one saved wins, and what is
/// answered is what the file holds.
pub(crate) fn read_or_make(path: &Path, jkt: &str) -> io::Result<SecondKey> {
    if let Some(key) = read(path, jkt)? {
        return Ok(key);
    }
    let mut seed = Zeroizing::new([0u8; device_proof::SEED_LEN]);
    aws_lc_rs::rand::fill(&mut seed[..]).map_err(|_| io::Error::other("no randomness"))?;
    let stored = StoredKey {
        dpop_jkt: jkt.to_owned(),
        seed_b64u: B64U.encode(&seed[..]),
    };
    let bytes = Zeroizing::new(serde_json::to_vec(&stored).map_err(io::Error::other)?);

    // Written whole beside it and then linked into place, which fails where a key already is
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let tmp = PathBuf::from(tmp);
    let written = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()
    })();
    let linked = written.and_then(|()| fs::hard_link(&tmp, path));
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    read(path, jkt)?.ok_or_else(|| io::Error::other("the second key was not kept"))
}
