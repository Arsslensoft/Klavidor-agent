//! Class A (`phone_only`) runner-side validators for SSH, Git `SSHSIG`, and mTLS (§4.5, §5.2):
//! - **SSH:** Runner verifies server's pinned host key itself and NEVER exposes `SSH_AUTH_SOCK`.
//! - **Git signing:** Parses commit/tag object strictly and constructs the RFC `SSHSIG` pre-hash
//!   message strictly in namespace `"git"` (SHA-512), NEVER signing raw SSH userauth blobs.
//! - **mTLS:** Validates peer leaf certificate hash against pinned expectations before requesting
//!   a Class A TLS 1.3 `CertificateVerify` signature from the phone.

use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq as _;

use klavidor_agent_ipc::{ErrorCode, IpcErrorBody};

/// Verifies that a remote SSH server's presented host key blob matches one of the pinned host key
/// blobs stored on the vault SSH item (constant-time equality).
pub fn verify_pinned_ssh_host_key(
    presented_host_key_blob: &[u8],
    pinned_host_key_blobs: &[Vec<u8>],
) -> Result<(), IpcErrorBody> {
    if presented_host_key_blob.is_empty() || pinned_host_key_blobs.is_empty() {
        return Err(blocked("SSH requires an explicitly pinned server host key"));
    }
    let matched = pinned_host_key_blobs.iter().any(|pinned| {
        pinned.len() == presented_host_key_blob.len()
            && bool::from(pinned.as_slice().ct_eq(presented_host_key_blob))
    });
    if !matched {
        return Err(blocked("SSH server host key does not match pinned vault host key"));
    }
    Ok(())
}

/// Validates a Git commit or annotated tag payload strictly by parsing headers before `\n\n`
/// (validating 40/64-char hex OIDs and rejecting embedded `gpgsig` headers) and constructs the
/// exact RFC `SSHSIG` signed data blob strictly in namespace `"git"` (`SSHSIG` magic + `"git"` +
/// `"sha512"` + `SHA-512(obj)`).
pub fn build_git_sshsig_signing_data(
    object_type: &str,
    git_object_bytes: &[u8],
) -> Result<(Vec<u8>, String), IpcErrorBody> {
    let text = core::str::from_utf8(git_object_bytes)
        .map_err(|_| blocked("Git object to sign must be valid UTF-8"))?;
    let (header_block, message) = text
        .split_once("\n\n")
        .ok_or_else(|| blocked("Git object missing header/message separator"))?;
    let headers = parse_git_headers(header_block)?;

    let subject = extract_git_subject(message);
    let summary = match object_type {
        "commit" => {
            let mut tree_oid: Option<&str> = None;
            let mut author: Option<&str> = None;
            let mut committer_seen = false;
            for (idx, (k, v)) in headers.iter().enumerate() {
                match k.as_str() {
                    "tree" => {
                        if idx != 0 || tree_oid.is_some() || !is_valid_git_oid(v) {
                            return Err(blocked("invalid or duplicate Git commit tree header"));
                        }
                        tree_oid = Some(v.as_str());
                    }
                    "parent" => {
                        if !is_valid_git_oid(v) {
                            return Err(blocked("invalid Git commit parent OID"));
                        }
                    }
                    "author" => {
                        if author.is_some() || v.trim().is_empty() {
                            return Err(blocked("invalid or duplicate Git commit author header"));
                        }
                        author = Some(v.as_str());
                    }
                    "committer" => {
                        if committer_seen || v.trim().is_empty() {
                            return Err(blocked("invalid or duplicate Git commit committer header"));
                        }
                        committer_seen = true;
                    }
                    "gpgsig" | "gpgsig-sha256" => {
                        return Err(blocked("Git object already contains embedded signature header"));
                    }
                    _ => {}
                }
            }
            let tree = tree_oid.ok_or_else(|| blocked("Git commit missing tree header"))?;
            let auth = author.ok_or_else(|| blocked("Git commit missing author header"))?;
            if !committer_seen {
                return Err(blocked("Git commit missing committer header"));
            }
            let short_tree = &tree[..12.min(tree.len())];
            let auth_short = extract_identity_name(auth);
            format_git_summary(&format!("commit {short_tree} by {auth_short}: {subject}"))
        }
        "tag" => {
            let mut obj_oid: Option<&str> = None;
            let mut obj_kind: Option<&str> = None;
            let mut tag_name: Option<&str> = None;
            let mut tagger: Option<&str> = None;
            for (idx, (k, v)) in headers.iter().enumerate() {
                match k.as_str() {
                    "object" => {
                        if idx != 0 || obj_oid.is_some() || !is_valid_git_oid(v) {
                            return Err(blocked("invalid or duplicate Git tag object header"));
                        }
                        obj_oid = Some(v.as_str());
                    }
                    "type" => {
                        if obj_kind.is_some()
                            || !matches!(v.as_str(), "commit" | "tree" | "blob" | "tag")
                        {
                            return Err(blocked("invalid Git tag type header"));
                        }
                        obj_kind = Some(v.as_str());
                    }
                    "tag" => {
                        if tag_name.is_some()
                            || v.is_empty()
                            || v.bytes().any(|b| b <= 0x20 || b == 0x7f)
                        {
                            return Err(blocked("invalid Git tag name header"));
                        }
                        tag_name = Some(v.as_str());
                    }
                    "tagger" => {
                        if tagger.is_some() || v.trim().is_empty() {
                            return Err(blocked("invalid Git tagger header"));
                        }
                        tagger = Some(v.as_str());
                    }
                    "gpgsig" | "gpgsig-sha256" => {
                        return Err(blocked("Git tag contains embedded signature header"));
                    }
                    _ => {}
                }
            }
            let oid = obj_oid.ok_or_else(|| blocked("Git tag missing object header"))?;
            let _ = obj_kind.ok_or_else(|| blocked("Git tag missing type header"))?;
            let tag = tag_name.ok_or_else(|| blocked("Git tag missing tag header"))?;
            if message.contains("-----BEGIN SSH SIGNATURE-----")
                || message.contains("-----BEGIN PGP SIGNATURE-----")
            {
                return Err(blocked("Git tag message already contains signature armor"));
            }
            let short_oid = &oid[..12.min(oid.len())];
            let by = tagger
                .map(|t| format!(" by {}", extract_identity_name(t)))
                .unwrap_or_default();
            format_git_summary(&format!("tag {tag} -> {short_oid}{by}: {subject}"))
        }
        _ => return Err(blocked("git_sign supports only 'commit' or 'tag' objects")),
    };

    let digest = Sha512::digest(git_object_bytes);
    // Standard SSHSIG pre-hash structure (OpenSSH PROTOCOL.sshsig):
    // "SSHSIG" ‖ lp("git") ‖ lp("") ‖ lp("sha512") ‖ lp(SHA-512(message))
    let mut out = Vec::with_capacity(6 + 4 + 3 + 4 + 4 + 6 + 4 + 64);
    out.extend_from_slice(b"SSHSIG");
    push_ssh_lp(&mut out, b"git");
    push_ssh_lp(&mut out, b"");
    push_ssh_lp(&mut out, b"sha512");
    push_ssh_lp(&mut out, &digest);
    Ok((out, summary))
}

fn parse_git_headers(header_block: &str) -> Result<Vec<(String, String)>, IpcErrorBody> {
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in header_block.split('\n') {
        if line.is_empty()
            || line.contains('\r')
            || line
                .bytes()
                .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(blocked("malformed Git header line"));
        }
        if let Some(cont) = line.strip_prefix(' ') {
            let Some((last_k, last_v)) = headers.last_mut() else {
                return Err(blocked("unexpected continuation in Git headers"));
            };
            if last_k == "gpgsig" || last_k == "gpgsig-sha256" {
                return Err(blocked("Git object contains embedded signature header"));
            }
            last_v.push('\n');
            last_v.push_str(cont);
            continue;
        }
        let Some((k, v)) = line.split_once(' ') else {
            return Err(blocked("Git header line missing key/value separator"));
        };
        if k.is_empty()
            || !k
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(blocked("invalid Git header key"));
        }
        if k == "gpgsig" || k == "gpgsig-sha256" {
            return Err(blocked("Git object already contains embedded signature header"));
        }
        headers.push((k.to_owned(), v.to_owned()));
    }
    if headers.is_empty() {
        return Err(blocked("empty Git header block"));
    }
    Ok(headers)
}

fn is_valid_git_oid(oid: &str) -> bool {
    (oid.len() == 40 || oid.len() == 64)
        && oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn extract_identity_name(ident: &str) -> String {
    let trimmed = ident.split('<').next().unwrap_or(ident).trim();
    trimmed.chars().take(32).collect()
}

fn format_git_summary(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if clean.len() <= 128 {
        return clean;
    }
    let mut end = 128;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    clean[..end].to_owned()
}

/// Verifies a peer leaf certificate DER digest against `expected_cert_sha256` before forwarding
/// a TLS 1.3 `CertificateVerify` transcript hash to the phone for Class A signing.
pub fn verify_mtls_peer_cert(
    peer_leaf_cert_der: &[u8],
    expected_cert_sha256: &[u8; 32],
) -> Result<(), IpcErrorBody> {
    let actual: [u8; 32] = Sha256::digest(peer_leaf_cert_der).into();
    if !bool::from(actual.ct_eq(expected_cert_sha256)) {
        return Err(blocked("mTLS peer certificate fingerprint mismatch"));
    }
    Ok(())
}

fn push_ssh_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn extract_git_subject(message: &str) -> String {
    message
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(64)
        .collect()
}

fn blocked(msg: &str) -> IpcErrorBody {
    IpcErrorBody {
        code: ErrorCode::PolicyBlocked,
        message: msg.to_owned(),
        retryable: false,
        retry_after_sec: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn git_sshsig_rejects_raw_ssh_userauth_blob_and_formats_commit_in_git_namespace() {
        let valid_commit = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Alice <a@ex> 1800000000 +0000\ncommitter Alice <a@ex> 1800000000 +0000\n\nRelease v2.1.0\n";
        let (blob, summary) = build_git_sshsig_signing_data("commit", valid_commit).expect("commit ok");
        assert!(blob.starts_with(b"SSHSIG\x00\x00\x00\x03git"));
        assert!(summary.contains("4b825dc642cb"));
        assert!(summary.contains("Alice"));
        assert!(summary.contains("Release v2.1.0"));

        // Trying to pass an SSH userauth challenge fails strict Git commit validation!
        assert!(build_git_sshsig_signing_data("commit", b"ssh-userauth-session-blob").is_err());

        // KA-M12: reject headers smuggled inside body, invalid OIDs, and embedded gpgsig!
        let smuggled_in_body = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\n\nauthor Alice\ncommitter Alice\n";
        assert!(build_git_sshsig_signing_data("commit", smuggled_in_body).is_err());

        let bad_oid = b"tree not-a-hex-oid\nauthor Alice <a@ex> 1800000000 +0000\ncommitter Alice <a@ex> 1800000000 +0000\n\nMsg\n";
        assert!(build_git_sshsig_signing_data("commit", bad_oid).is_err());

        let embedded_gpgsig = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Alice <a@ex> 1800000000 +0000\ncommitter Alice <a@ex> 1800000000 +0000\ngpgsig -----BEGIN SSH SIGNATURE-----\n fake\n\nMsg\n";
        assert!(build_git_sshsig_signing_data("commit", embedded_gpgsig).is_err());

        // Valid tag surfaces tag name and object OID.
        let valid_tag = b"object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v2.1.0\ntagger Alice <a@ex> 1800000000 +0000\n\nTag release\n";
        let (_, tag_summary) = build_git_sshsig_signing_data("tag", valid_tag).expect("tag ok");
        assert!(tag_summary.contains("v2.1.0"));
        assert!(tag_summary.contains("4b825dc642cb"));

        // Pinned SSH host key check
        assert!(verify_pinned_ssh_host_key(b"good-key", &[b"good-key".to_vec()]).is_ok());
        assert!(verify_pinned_ssh_host_key(b"evil-key", &[b"good-key".to_vec()]).is_err());
    }
}
