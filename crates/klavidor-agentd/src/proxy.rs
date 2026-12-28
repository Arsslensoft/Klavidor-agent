//! MITM Stand-In HTTPS Proxy invariants (`docs/agent-access.md` §9.3):
//! - Per-run `klv_standin_<32_hex>` placeholder generator.
//! - Ephemeral ECDSA P-256 session CA with RFC 5280 `NameConstraints` (`dNSName` + `iPAddress`)
//!   and per-host leaf certificate caching.
//! - Complete Fedora/Amethystora + Debian/Ubuntu CA bundle mount targets.
//! - Strict HTTP/1.1 & HTTP/2 authority equality (`CONNECT == SNI == :authority == Host`) parsed
//!   via `http::uri::Authority` (handling IPv6 literals and exact port equality), duplicate
//!   `Content-Length`/`Transfer-Encoding`/`FORBIDDEN_OVERRIDE_HEADERS`/CRLF rejection, multi-encoding
//!   stand-in leak trap via `SecretScrubber`, and exact full-header stand-in substitution.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

use http::header::{HeaderName, HeaderValue};
use http::uri::Authority;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, GeneralSubtree, IsCa, KeyPair, NameConstraints,
};

use klavidor_agent_policy::{ip::validate_host_ascii, path::is_forbidden_override_header};

use crate::scrubber::SecretScrubber;

/// System CA bundle paths bind-mounted inside the sandbox mount namespace (covers Fedora/Amethystora
/// AND Debian/Ubuntu/Alpine so Go, Rust, Python, Node, curl and Git all trust the session CA).
pub const SYSTEM_CA_MOUNT_TARGETS: &[&str] = &[
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/certs/ca-certificates.crt",
];

/// Generates a fresh per-run stand-in token `klv_standin_<32_hex>` (128 bits random).
pub fn generate_standin_token() -> String {
    let id = uuid::Uuid::new_v4();
    format!("klv_standin_{}", id.simple())
}

/// Ephemeral session Certificate Authority strictly Name-Constrained to approved hosts/IPs,
/// caching issued leaf certs per approved host for the session's lifetime.
pub struct EphemeralSessionCa {
    pub cert_pem: String,
    cert: rcgen::Certificate,
    key_pair: KeyPair,
    permitted_hosts: Vec<String>,
    leaf_cache: Mutex<HashMap<String, (String, String)>>,
}

impl core::fmt::Debug for EphemeralSessionCa {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EphemeralSessionCa")
            .field("permitted_hosts", &self.permitted_hosts)
            .finish_non_exhaustive()
    }
}

impl EphemeralSessionCa {
    /// Generates an ECDSA P-256 CA restricted by RFC 5280 `NameConstraints` to `allowed_hosts`
    /// (and optional `allowed_ips` for `pinnedLocal` IP literals).
    pub fn generate(
        allowed_hosts: &[String],
        allowed_ips: &[IpAddr],
        ttl_secs: i64,
    ) -> Result<Self, String> {
        if allowed_hosts.is_empty() && allowed_ips.is_empty() {
            return Err("session CA requires at least one permitted host or IP".into());
        }
        let mut permitted = Vec::new();
        for host in allowed_hosts {
            validate_host_ascii(host).map_err(|e| e.to_string())?;
            permitted.push(GeneralSubtree::DnsName(host.to_ascii_lowercase()));
        }
        for &ip in allowed_ips {
            let cidr = match ip {
                IpAddr::V4(v4) => rcgen::CidrSubnet::V4(v4.octets(), [255, 255, 255, 255]),
                IpAddr::V6(v6) => rcgen::CidrSubnet::V6(v6.octets(), [0xff; 16]),
            };
            permitted.push(GeneralSubtree::IpAddress(cidr));
        }

        let mut excluded = Vec::new();
        if allowed_ips.is_empty() {
            excluded.push(GeneralSubtree::IpAddress(rcgen::CidrSubnet::V4(
                [0, 0, 0, 0],
                [0, 0, 0, 0],
            )));
            excluded.push(GeneralSubtree::IpAddress(rcgen::CidrSubnet::V6(
                [0; 16],
                [0; 16],
            )));
        }

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params
            .distinguished_name
            .push(DnType::CommonName, "Klavidor Ephemeral Session CA");
        params.name_constraints = Some(NameConstraints {
            permitted_subtrees: permitted,
            excluded_subtrees: excluded,
        });
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::seconds(60);
        params.not_after = now + time::Duration::seconds(ttl_secs.clamp(60, 3660));

        let key_pair = KeyPair::generate().map_err(|e| format!("CA keygen: {e}"))?;
        let cert = params
            .self_signed(&key_pair)
            .map_err(|e| format!("CA self-sign: {e}"))?;
        let cert_pem = cert.pem();
        Ok(EphemeralSessionCa {
            cert_pem,
            cert,
            key_pair,
            permitted_hosts: allowed_hosts.to_vec(),
            leaf_cache: Mutex::new(HashMap::new()),
        })
    }

    /// Issues (or returns cached) ephemeral leaf certificate for an approved `host`.
    pub fn issue_leaf(&self, host: &str) -> Result<(String, String), String> {
        let host_lower = host.to_ascii_lowercase();
        if !self
            .permitted_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host_lower))
        {
            return Err(format!("host '{host_lower}' not permitted by session CA"));
        }
        if let Some(cached) = self
            .leaf_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&host_lower)
            .cloned()
        {
            return Ok(cached);
        }
        let mut params = CertificateParams::new(vec![host_lower.clone()])
            .map_err(|e| format!("leaf params: {e}"))?;
        params.is_ca = IsCa::NoCa;
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::seconds(60);
        params.not_after = now + time::Duration::seconds(3660);

        let leaf_key = KeyPair::generate().map_err(|e| format!("leaf keygen: {e}"))?;
        let leaf_cert = params
            .signed_by(&leaf_key, &self.cert, &self.key_pair)
            .map_err(|e| format!("leaf sign: {e}"))?;
        let pair = (leaf_cert.pem(), leaf_key.serialize_pem());
        self.leaf_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(host_lower, pair.clone());
        Ok(pair)
    }
}

/// Outcome of inspecting and reconstructing a proxied HTTP request carrying a stand-in token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StandInCheckError {
    AuthorityMismatch,
    ForbiddenMethodOrUpgrade,
    SmugglingOrTrailerRejected,
    /// The stand-in appeared in the URL, query, body, or a non-auth header — MUST kill session!
    LeakAttemptDetected(&'static str),
}

fn parse_authority_host_port(raw: &str) -> Result<(String, u16), StandInCheckError> {
    if raw.contains('@') {
        return Err(StandInCheckError::AuthorityMismatch);
    }
    let auth: Authority = raw
        .parse()
        .map_err(|_| StandInCheckError::AuthorityMismatch)?;
    let port = auth.port_u16().unwrap_or(443);
    Ok((auth.host().to_ascii_lowercase(), port))
}

/// Validates strict authority equality (`CONNECT == SNI == :authority == Host == approved`),
/// rejects framing/CL.CL/TE.TE/trailer/override/CRLF smuggling, checks ALL request surfaces for
/// raw OR encoded stand-in exfiltration BEFORE substitution, and replaces the stand-in ONLY on
/// exact full-header match inside `auth_header_lower`.
#[allow(clippy::too_many_arguments)]
pub fn reconstruct_and_substitute(
    approved_host: &str,
    connect_host: &str,
    sni_host: &str,
    authority_header: Option<&str>,
    method: &str,
    request_target: &str,
    headers: &[(String, String)],
    body: &[u8],
    standin_token: &str,
    auth_header_lower: &str,
    real_header_value: &str,
) -> Result<Vec<(String, String)>, StandInCheckError> {
    if standin_token.is_empty() {
        return Err(StandInCheckError::SmugglingOrTrailerRejected);
    }

    // 1. Strict authority equality (host AND port) across CONNECT, SNI, :authority, and Host.
    let (approved_h, approved_p) = parse_authority_host_port(approved_host)?;
    let (connect_h, connect_p) = parse_authority_host_port(connect_host)?;
    if connect_h != approved_h || connect_p != approved_p || !sni_host.eq_ignore_ascii_case(&approved_h) {
        return Err(StandInCheckError::AuthorityMismatch);
    }
    if let Some(auth) = authority_header {
        let (ah, ap) = parse_authority_host_port(auth)?;
        if ah != approved_h || ap != approved_p {
            return Err(StandInCheckError::AuthorityMismatch);
        }
    }

    // 2. Validate method token syntax, reject TRACE/CONNECT, absolute-form targets, and CRLF.
    if method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
        || method.eq_ignore_ascii_case("TRACE")
        || method.eq_ignore_ascii_case("CONNECT")
    {
        return Err(StandInCheckError::ForbiddenMethodOrUpgrade);
    }
    if !request_target.starts_with('/')
        || request_target.contains("//")
        || request_target
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(StandInCheckError::SmugglingOrTrailerRejected);
    }

    // 3. Validate all header names/values strictly, reject framing conflicts (`CL.CL`, `TE`,
    //    `Connection`, `Upgrade`, `Trailer`, override headers), and verify `Content-Length == body.len()`.
    let mut host_count = 0usize;
    let mut cl_count = 0usize;
    let mut auth_count = 0usize;
    for (k, v) in headers {
        if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
            return Err(StandInCheckError::SmugglingOrTrailerRejected);
        }
        let Ok(hn) = HeaderName::from_bytes(k.as_bytes()) else {
            return Err(StandInCheckError::SmugglingOrTrailerRejected);
        };
        if HeaderValue::from_str(v).is_err() {
            return Err(StandInCheckError::SmugglingOrTrailerRejected);
        }
        let kl = hn.as_str();
        if is_forbidden_override_header(kl) {
            return Err(StandInCheckError::SmugglingOrTrailerRejected);
        }
        if kl == "upgrade" {
            return Err(StandInCheckError::ForbiddenMethodOrUpgrade);
        }
        if matches!(
            kl,
            "trailer" | "te" | "transfer-encoding" | "connection" | "keep-alive" | "proxy-connection"
        ) {
            return Err(StandInCheckError::SmugglingOrTrailerRejected);
        }
        if kl == "content-length" {
            cl_count += 1;
            let trimmed = v.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(StandInCheckError::SmugglingOrTrailerRejected);
            }
            let Ok(declared_len) = trimmed.parse::<usize>() else {
                return Err(StandInCheckError::SmugglingOrTrailerRejected);
            };
            if declared_len != body.len() {
                return Err(StandInCheckError::SmugglingOrTrailerRejected);
            }
        }
        if kl == auth_header_lower {
            auth_count += 1;
        }
        if kl == "host" {
            host_count += 1;
            let (hh, hp) = parse_authority_host_port(v)?;
            if hh != approved_h || hp != approved_p {
                return Err(StandInCheckError::AuthorityMismatch);
            }
        }
    }
    if host_count > 1 || cl_count > 1 || auth_count > 1 {
        return Err(StandInCheckError::SmugglingOrTrailerRejected);
    }

    // 4. Multi-encoding leak trap BEFORE substitution (catches raw, base64, hex, URL-encoded!).
    let trap = SecretScrubber::from_secrets(&[standin_token.as_bytes()])
        .map_err(|_| StandInCheckError::SmugglingOrTrailerRejected)?;
    if trap.scrub_all(request_target.as_bytes()).1 {
        return Err(StandInCheckError::LeakAttemptDetected("request target / query"));
    }
    if trap.scrub_all(body).1 {
        return Err(StandInCheckError::LeakAttemptDetected("request body"));
    }

    let expected_bearer = format!("Bearer {standin_token}");
    let mut rebuilt = Vec::with_capacity(headers.len() + 1);
    for (k, v) in headers {
        let kl = k.to_ascii_lowercase();
        if kl == "host" {
            continue;
        }
        if kl == auth_header_lower {
            let trimmed = v.trim();
            if trimmed == standin_token {
                rebuilt.push((kl, real_header_value.to_owned()));
            } else if trimmed == expected_bearer {
                rebuilt.push((kl, format!("Bearer {real_header_value}")));
            } else if trap.scrub_all(v.as_bytes()).1 {
                // Reject partial/crafted embedding of the stand-in inside the auth header!
                return Err(StandInCheckError::LeakAttemptDetected("crafted auth header"));
            } else {
                rebuilt.push((kl, v.clone()));
            }
        } else {
            if trap.scrub_all(v.as_bytes()).1 || trap.scrub_all(k.as_bytes()).1 {
                return Err(StandInCheckError::LeakAttemptDetected("non-auth header"));
            }
            rebuilt.push((kl, v.clone()));
        }
    }
    let host_val = if approved_p == 443 {
        approved_h
    } else {
        format!("{approved_h}:{approved_p}")
    };
    rebuilt.push(("host".to_owned(), host_val));
    Ok(rebuilt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64_STD};

    #[test]
    fn ephemeral_session_ca_generates_name_constrained_cert_and_caches_leaf() {
        let ca = EphemeralSessionCa::generate(&["registry.npmjs.org".into()], &[], 600).expect("ca");
        assert!(ca.cert_pem.contains("BEGIN CERTIFICATE"));
        let (leaf1, key1) = ca.issue_leaf("registry.npmjs.org").expect("leaf1");
        let (leaf2, key2) = ca.issue_leaf("registry.npmjs.org").expect("leaf2");
        assert_eq!(leaf1, leaf2);
        assert_eq!(key1, key2);
        assert!(ca.issue_leaf("evil.example").is_err());
    }

    #[test]
    fn standin_leak_trap_catches_smuggling_encoded_body_crafted_auth_and_cl_cl() {
        let standin = generate_standin_token();
        // Exact `Bearer <standin>` swaps cleanly.
        let ok = reconstruct_and_substitute(
            "registry.npmjs.org",
            "registry.npmjs.org",
            "registry.npmjs.org",
            Some("registry.npmjs.org"),
            "PUT",
            "/@acme/app",
            &[
                ("Host".into(), "registry.npmjs.org".into()),
                ("Authorization".into(), format!("Bearer {standin}")),
            ],
            b"{}",
            &standin,
            "authorization",
            "npm_REAL_TOKEN",
        )
        .expect("ok");
        assert!(ok.iter().any(|(k, v)| k == "authorization" && v == "Bearer npm_REAL_TOKEN"));

        // Crafted partial embedding inside Authorization header MUST be rejected!
        assert_eq!(
            reconstruct_and_substitute(
                "registry.npmjs.org",
                "registry.npmjs.org",
                "registry.npmjs.org",
                None,
                "POST",
                "/pkg",
                &[
                    ("Host".into(), "registry.npmjs.org".into()),
                    ("Authorization".into(), format!("Custom {standin}; leak=1")),
                ],
                b"",
                &standin,
                "authorization",
                "npm_REAL_TOKEN",
            ),
            Err(StandInCheckError::LeakAttemptDetected("crafted auth header"))
        );

        // Base64-encoded stand-in smuggled into body -> LeakAttemptDetected!
        let b64_standin = B64_STD.encode(standin.as_bytes());
        assert_eq!(
            reconstruct_and_substitute(
                "registry.npmjs.org",
                "registry.npmjs.org",
                "registry.npmjs.org",
                None,
                "POST",
                "/comment",
                &[("Host".into(), "registry.npmjs.org".into())],
                format!(r#"{{"body":"{b64_standin}"}}"#).as_bytes(),
                &standin,
                "authorization",
                "npm_REAL_TOKEN",
            ),
            Err(StandInCheckError::LeakAttemptDetected("request body"))
        );

        // Duplicate Content-Length (CL.CL smuggling) rejected!
        assert_eq!(
            reconstruct_and_substitute(
                "registry.npmjs.org",
                "registry.npmjs.org",
                "registry.npmjs.org",
                None,
                "POST",
                "/pkg",
                &[
                    ("Host".into(), "registry.npmjs.org".into()),
                    ("Content-Length".into(), "2".into()),
                    ("Content-Length".into(), "2".into()),
                ],
                b"{}",
                &standin,
                "authorization",
                "npm_REAL_TOKEN",
            ),
            Err(StandInCheckError::SmugglingOrTrailerRejected)
        );

        // KA-M11: invalid header name, Connection, Transfer-Encoding, mismatched Content-Length,
        // and spaces or `//` in request_target must all be rejected!
        assert_eq!(
            reconstruct_and_substitute(
                "registry.npmjs.org",
                "registry.npmjs.org",
                "registry.npmjs.org",
                None,
                "POST",
                "/pkg",
                &[
                    ("Host".into(), "registry.npmjs.org".into()),
                    ("Content-Length ".into(), "2".into()),
                ],
                b"{}",
                &standin,
                "authorization",
                "npm_REAL_TOKEN",
            ),
            Err(StandInCheckError::SmugglingOrTrailerRejected)
        );
        assert_eq!(
            reconstruct_and_substitute(
                "registry.npmjs.org",
                "registry.npmjs.org",
                "registry.npmjs.org",
                None,
                "POST",
                "/pkg",
                &[
                    ("Host".into(), "registry.npmjs.org".into()),
                    ("Content-Length".into(), "99".into()),
                ],
                b"{}",
                &standin,
                "authorization",
                "npm_REAL_TOKEN",
            ),
            Err(StandInCheckError::SmugglingOrTrailerRejected)
        );
        assert_eq!(
            reconstruct_and_substitute(
                "registry.npmjs.org",
                "registry.npmjs.org",
                "registry.npmjs.org",
                None,
                "POST",
                "/pkg",
                &[
                    ("Host".into(), "registry.npmjs.org".into()),
                    ("Transfer-Encoding".into(), "chunked".into()),
                ],
                b"{}",
                &standin,
                "authorization",
                "npm_REAL_TOKEN",
            ),
            Err(StandInCheckError::SmugglingOrTrailerRejected)
        );
        assert_eq!(
            reconstruct_and_substitute(
                "registry.npmjs.org",
                "registry.npmjs.org",
                "registry.npmjs.org",
                None,
                "POST",
                "/pkg",
                &[
                    ("Host".into(), "registry.npmjs.org".into()),
                    ("Connection".into(), "keep-alive".into()),
                ],
                b"{}",
                &standin,
                "authorization",
                "npm_REAL_TOKEN",
            ),
            Err(StandInCheckError::SmugglingOrTrailerRejected)
        );
        assert_eq!(
            reconstruct_and_substitute(
                "registry.npmjs.org",
                "registry.npmjs.org",
                "registry.npmjs.org",
                None,
                "GET",
                "/pkg HTTP/1.1",
                &[("Host".into(), "registry.npmjs.org".into())],
                b"",
                &standin,
                "authorization",
                "npm_REAL_TOKEN",
            ),
            Err(StandInCheckError::SmugglingOrTrailerRejected)
        );
        assert_eq!(
            reconstruct_and_substitute(
                "registry.npmjs.org",
                "registry.npmjs.org",
                "registry.npmjs.org",
                None,
                "GET",
                "//evil.com/pkg",
                &[("Host".into(), "registry.npmjs.org".into())],
                b"",
                &standin,
                "authorization",
                "npm_REAL_TOKEN",
            ),
            Err(StandInCheckError::SmugglingOrTrailerRejected)
        );
    }
}
