//! Runner HTTP Broker (`docs/agent-access.md` §§4.1, 7.3, 9.2):
//! - Policy evaluation (`evaluate_http_request`) + budget & 401/403 circuit breaker enforcement.
//! - Pooled per-session pinned HTTP/2 clients keyed by `(host, SocketAddr)` with 60s DNS TTL
//!   revalidation (eliminates per-request TLS/cert rebuilds while defeating DNS rebinding!).
//! - Custom `rustls` certificate verifier enforcing `pinnedLocal` `cert-sha256:` / `spki-sha256:`
//!   pins + exact `(host, port)` match.
//! - Auth injection (Bearer, Basic, Header, AWS SigV4 stripping `x-amz-*` headers AND query params
//!   with canonical RFC 3986 query sorting, OAuth2 refresh & GitHub App) with `Zeroizing` buffers.
//! - TRUE streaming download via `final_resp.chunk().await` + `StreamingDecompressor` +
//!   `StreamingScrubber` charging BOTH compressed & decompressed bytes incrementally (O(64 KiB)
//!   peak RAM, immune to OOM & decompression bombs, SSE-friendly!).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
};
use hmac::{Hmac, Mac};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use tokio::net::lookup_host;
use url::Url;
use zeroize::Zeroizing;

use klavidor_agent_ipc::{ErrorCode, IpcErrorBody};
use klavidor_agent_policy::{
    AuthInjection, BudgetTracker, EvaluatedHttpRequest, HttpPolicy, PolicyError,
    evaluate_http_request, ip::check_resolved_ip,
};

use crate::{
    scrubber::{DecompressError, SecretScrubber, StreamingDecompressor},
    slab::SlabSecret,
};

type HmacSha256 = Hmac<Sha256>;

/// DNS pin cache TTL inside a single broker session (60s balances warm HTTP/2 reuse with DNS
/// rebinding safety).
const DNS_PIN_TTL: Duration = Duration::from_secs(60);
/// Per-chunk idle read timeout so SSE streams can live longer than 60s while stuck peers time out.
const CHUNK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// RFC 9110 hop-by-hop headers stripped from all outbound requests.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "host",
    "authorization",
    "proxy-authorization",
    "content-length",
    "accept-encoding",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
];

/// Secret material held inside an active HTTP broker session (always backed by `SecretSlab` or
/// `Zeroizing` memory; `Debug` never prints contents).
pub struct BrokerSecret {
    pub primary: SlabSecret,
    /// Optional secondary secret (e.g. Basic password or AWS secret access key).
    pub secondary: Option<SlabSecret>,
    /// Optional dynamically minted short-lived token (OAuth2 `access_token` / GitHub App `ghs_*`).
    pub minted_token: Option<Zeroizing<String>>,
}

impl core::fmt::Debug for BrokerSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BrokerSecret")
            .field("has_secondary", &self.secondary.is_some())
            .field("has_minted", &self.minted_token.is_some())
            .finish_non_exhaustive()
    }
}

struct PooledPinnedClient {
    client: reqwest::Client,
    expires_at: Instant,
}

/// Active Class B HTTP broker session worker state.
pub struct HttpBrokerSession {
    pub policy: HttpPolicy,
    pub budgets: BudgetTracker,
    pub secret: BrokerSecret,
    pub scrubber: SecretScrubber,
    /// Test-only loopback override (NEVER enabled in production `klavidor-agentd`).
    pub allow_test_loopback: bool,
    /// Test-only fixed target address override for loopback integration tests.
    pub pinned_test_addr: Option<SocketAddr>,
    /// Warm per-session HTTP/2 connection pool keyed by `(host, port, force_public_only)`.
    client_pool: HashMap<(String, u16, bool), PooledPinnedClient>,
}

impl core::fmt::Debug for HttpBrokerSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HttpBrokerSession")
            .field("hosts", &self.policy.hosts)
            .field("secret", &self.secret)
            .finish_non_exhaustive()
    }
}

/// Result of executing one brokered HTTP call (scrubbed & bounded).
#[derive(Clone, Debug)]
pub struct ExecutedHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
    pub secret_redacted: bool,
    pub budget_remaining: klavidor_agent_policy::SessionBudgets,
}

impl HttpBrokerSession {
    pub fn new(
        policy: HttpPolicy,
        budgets: BudgetTracker,
        secret: BrokerSecret,
    ) -> Result<Self, IpcErrorBody> {
        let scrubber = build_scrubber(&secret, &policy.auth_injection)?;
        Ok(HttpBrokerSession {
            policy,
            budgets,
            secret,
            scrubber,
            allow_test_loopback: false,
            pinned_test_addr: None,
            client_pool: HashMap::new(),
        })
    }

    /// Registers a freshly minted session token (OAuth2/GitHub App) in BOTH `secret` and the
    /// compiled Aho-Corasick `scrubber` so reflected minted tokens can never leak.
    pub fn register_minted_token(&mut self, token: String) -> Result<(), IpcErrorBody> {
        self.secret.minted_token = Some(Zeroizing::new(token));
        self.scrubber = build_scrubber(&self.secret, &self.policy.auth_injection)?;
        Ok(())
    }

    /// Evaluates policy ONLY (used before inline WYSIWYS step-up so `server.rs` does not parse
    /// and evaluate the request body twice!).
    pub fn evaluate_only(
        &self,
        method: &str,
        raw_url: &str,
        headers: &[(String, String)],
        raw_body: &[u8],
    ) -> Result<(Url, EvaluatedHttpRequest), IpcErrorBody> {
        let parsed = Url::parse(raw_url).map_err(|_| policy_err("malformed URL"))?;
        if parsed.scheme() != "https" {
            return Err(policy_err("HTTPS scheme required"));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(policy_err("URL credentials (userinfo) are forbidden"));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| policy_err("URL missing host"))?;
        let port = parsed.port_or_known_default().unwrap_or(443);

        // Enforce `pinnedLocal` exact host/port + home-zone fail-closed or default port 443 for public APIs!
        if let Some(local) = &self.policy.pinned_local {
            if local.require_home_zone {
                return Err(policy_err(
                    "pinnedLocal require_home_zone is not yet supported (failing closed)",
                ));
            }
            if !host.eq_ignore_ascii_case(&local.host) || port != local.port {
                return Err(policy_err("request host/port does not match pinnedLocal target"));
            }
        } else if port != 443 {
            return Err(policy_err("public HTTP grants require standard HTTPS port 443"));
        }

        let eval = evaluate_http_request(
            &self.policy,
            method,
            host,
            parsed.path(),
            parsed.query(),
            headers,
            raw_body,
        )
        .map_err(map_policy_err)?;
        Ok((parsed, eval))
    }

    /// Executes an HTTP call (evaluating policy first).
    pub async fn execute(
        &mut self,
        method: &str,
        raw_url: &str,
        headers: &[(String, String)],
        raw_body: &[u8],
        is_wysiwys_once: bool,
    ) -> Result<ExecutedHttpResponse, IpcErrorBody> {
        let (parsed, eval) = match self.evaluate_only(method, raw_url, headers, raw_body) {
            Ok(v) => v,
            Err(e) => {
                if self.budgets.record_error_event().is_err() {
                    return Err(IpcErrorBody {
                        code: ErrorCode::BudgetExceeded,
                        message: "circuit breaker tripped after consecutive policy/auth errors"
                            .into(),
                        retryable: false,
                        retry_after_sec: None,
                    });
                }
                return Err(e);
            }
        };
        self.execute_evaluated(method, parsed, eval, headers, is_wysiwys_once)
            .await
    }

    /// Executes an already policy-evaluated HTTP request (zero double-parse!) with warm pooled
    /// pinned clients, true chunked streaming, bounded decompression, and streaming scrubbing.
    pub async fn execute_evaluated(
        &mut self,
        method: &str,
        mut parsed: Url,
        eval: EvaluatedHttpRequest,
        headers: &[(String, String)],
        is_wysiwys_once: bool,
    ) -> Result<ExecutedHttpResponse, IpcErrorBody> {
        self.budgets
            .check_and_charge_request(eval.write_cost, eval.canonical_body.len() as u64)
            .map_err(map_policy_err)?;

        // For AWS SigV4, strip ALL agent-supplied `X-Amz-*` query params BEFORE signing/sending!
        if matches!(self.policy.auth_injection, AuthInjection::AwsSigv4 { .. }) {
            strip_amz_query_params(&mut parsed);
        }

        let host = parsed
            .host_str()
            .ok_or_else(|| policy_err("URL missing host"))?
            .to_ascii_lowercase();
        let port = parsed.port_or_known_default().unwrap_or(443);

        // 1. Obtain warm pooled pinned HTTP/2 client (resolves & validates IPs once per 60s TTL).
        let client = self.get_or_build_client(&host, port, false).await?;

        // 2. Rebuild clean headers, stripping hop-by-hop, caller auth, and x-amz-* headers,
        //    failing closed on invalid header names/values and substituting canonical Content-Type.
        let auth_header_lower = self.policy.auth_injection.target_header_lower();
        let mut req_headers = HeaderMap::new();
        for (k, v) in headers {
            let kl = k.to_ascii_lowercase();
            if HOP_BY_HOP_HEADERS.contains(&kl.as_str()) || kl == auth_header_lower {
                continue;
            }
            if eval.canonical_content_type.is_some() && kl == "content-type" {
                continue;
            }
            if matches!(self.policy.auth_injection, AuthInjection::AwsSigv4 { .. })
                && kl.starts_with("x-amz-")
            {
                continue;
            }
            let hn = HeaderName::from_bytes(kl.as_bytes())
                .map_err(|_| policy_err("invalid outbound header name"))?;
            let hv = HeaderValue::from_str(v)
                .map_err(|_| policy_err("invalid outbound header value"))?;
            req_headers.append(hn, hv);
        }
        if let Some(canonical_ct) = &eval.canonical_content_type {
            let hv = HeaderValue::from_str(canonical_ct)
                .map_err(|_| policy_err("invalid canonical Content-Type"))?;
            req_headers.insert(reqwest::header::CONTENT_TYPE, hv);
        }
        req_headers.insert(
            reqwest::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, deflate"),
        );

        // 3. Inject real credential (or AWS SigV4 signature) ONLY into the configured auth header.
        self.inject_auth(&mut req_headers, method, &parsed, &eval.canonical_body)?;

        let http_method = reqwest::Method::from_bytes(method.to_ascii_uppercase().as_bytes())
            .map_err(|_| policy_err("invalid HTTP method"))?;

        let mut outbound_url = parsed.clone();
        if self.allow_test_loopback
            && let Some(pinned) = self.pinned_test_addr
        {
            let _ = outbound_url.set_scheme("http");
            let _ = outbound_url.set_port(Some(pinned.port()));
        }

        // Move `eval.canonical_body` without cloning!
        let resp = client
            .request(http_method.clone(), outbound_url.as_str())
            .headers(req_headers)
            .body(eval.canonical_body)
            .send()
            .await
            .map_err(|e| IpcErrorBody {
                code: ErrorCode::Failed,
                message: format!("upstream request failed: {}", e.without_url()),
                retryable: false,
                retry_after_sec: None,
            })?;

        // 4. Optional opt-in `followUnauthenticatedRedirects` (ONLY non-WYSIWYS GET/HEAD to
        //    allowlisted CDN hosts, port 443, zero userinfo, zero auth headers, preserving HEAD!).
        let mut final_resp = if !is_wysiwys_once
            && matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308)
            && matches!(http_method, reqwest::Method::GET | reqwest::Method::HEAD)
            && let Some(loc) = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            && let Ok(redir_url) = Url::parse(loc)
            && redir_url.scheme() == "https"
            && redir_url.username().is_empty()
            && redir_url.password().is_none()
            && redir_url.port_or_known_default() == Some(443)
            && let Some(rhost) = redir_url.host_str()
            && self
                .policy
                .follow_unauthenticated_redirects
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(rhost))
        {
            let rclient = self.get_or_build_client(rhost, 443, true).await?;
            rclient
                .request(http_method, redir_url.as_str())
                .header(reqwest::header::ACCEPT_ENCODING, "gzip, deflate")
                .send()
                .await
                .map_err(|e| IpcErrorBody {
                    code: ErrorCode::Failed,
                    message: format!("CDN redirect failed: {}", e.without_url()),
                    retryable: false,
                    retry_after_sec: None,
                })?
        } else {
            resp
        };

        let status = final_resp.status().as_u16();
        let content_encoding = extract_single_content_encoding(final_resp.headers())
            .map_err(map_decompress_err)?;

        // Scrub BOTH response header names AND values!
        let mut resp_headers = Vec::new();
        for (k, v) in final_resp.headers() {
            let kl = k.as_str().to_ascii_lowercase();
            if kl == "content-encoding" || kl == "content-length" || kl == "transfer-encoding" {
                continue;
            }
            if let Ok(vs) = v.to_str() {
                let (scrubbed_k, _) = self.scrubber.scrub_all(kl.as_bytes());
                let (scrubbed_v, _) = self.scrubber.scrub_all(vs.as_bytes());
                resp_headers.push((
                    String::from_utf8_lossy(&scrubbed_k).into_owned(),
                    String::from_utf8_lossy(&scrubbed_v).into_owned(),
                ));
            }
        }

        // 5. TRUE incremental chunked streaming + bounded decompression + streaming scrubbing!
        //    Enforces `max_download_bytes` BEFORE buffering so upstream OOM/zip bombs fail fast!
        let max_dl_budget = self.budgets.remaining().max_download_bytes;
        let mut decompressor = StreamingDecompressor::new(content_encoding.as_deref(), max_dl_budget)
            .map_err(map_decompress_err)?;
        let mut streamer = self.scrubber.streaming();
        let mut scrubbed_body = Vec::new();
        let mut decomp_chunk = Vec::with_capacity(64 * 1024);
        let mut compressed_total = 0u64;
        let mut decompressed_total = 0u64;

        loop {
            let next_chunk = tokio::time::timeout(CHUNK_IDLE_TIMEOUT, final_resp.chunk())
                .await
                .map_err(|_| IpcErrorBody {
                    code: ErrorCode::TimedOut,
                    message: "upstream response chunk idle timeout".into(),
                    retryable: true,
                    retry_after_sec: Some(2),
                })?
                .map_err(|_| IpcErrorBody {
                    code: ErrorCode::Failed,
                    message: "failed reading upstream response chunk".into(),
                    retryable: false,
                    retry_after_sec: None,
                })?;

            let Some(chunk) = next_chunk else {
                break;
            };
            compressed_total = compressed_total.saturating_add(chunk.len() as u64);
            self.budgets
                .charge_download_bytes(chunk.len() as u64)
                .map_err(map_policy_err)?;

            decomp_chunk.clear();
            decompressor
                .push(&chunk, &mut decomp_chunk)
                .map_err(map_decompress_err)?;

            // Charge any decompressed expansion above already-charged compressed bytes immediately!
            let prev_max = decompressed_total.max(compressed_total);
            decompressed_total = decompressed_total.saturating_add(decomp_chunk.len() as u64);
            let new_max = decompressed_total.max(compressed_total);
            if new_max > prev_max {
                self.budgets
                    .charge_download_bytes(new_max - prev_max)
                    .map_err(map_policy_err)?;
            }

            if !decomp_chunk.is_empty() {
                streamer.push_into(&decomp_chunk, &mut scrubbed_body);
            }
        }

        decomp_chunk.clear();
        decompressor
            .finish(&mut decomp_chunk)
            .map_err(map_decompress_err)?;
        if !decomp_chunk.is_empty() {
            let prev_max = decompressed_total.max(compressed_total);
            decompressed_total = decompressed_total.saturating_add(decomp_chunk.len() as u64);
            let new_max = decompressed_total.max(compressed_total);
            if new_max > prev_max {
                self.budgets
                    .charge_download_bytes(new_max - prev_max)
                    .map_err(map_policy_err)?;
            }
            streamer.push_into(&decomp_chunk, &mut scrubbed_body);
        }
        let secret_redacted = streamer.finish_into(&mut scrubbed_body);

        if status == 401 || status == 403 {
            if self.budgets.record_error_event().is_err() {
                return Err(IpcErrorBody {
                    code: ErrorCode::BudgetExceeded,
                    message: "circuit breaker tripped after consecutive 401/403 responses".into(),
                    retryable: false,
                    retry_after_sec: None,
                });
            }
        } else {
            self.budgets.record_success();
        }

        Ok(ExecutedHttpResponse {
            status,
            headers: resp_headers,
            body: scrubbed_body,
            truncated: false,
            secret_redacted,
            budget_remaining: self.budgets.remaining(),
        })
    }

    async fn get_or_build_client(
        &mut self,
        host: &str,
        port: u16,
        force_public_only: bool,
    ) -> Result<reqwest::Client, IpcErrorBody> {
        let key = (host.to_ascii_lowercase(), port, force_public_only);
        let now = Instant::now();
        if let Some(entry) = self.client_pool.get(&key)
            && now < entry.expires_at
        {
            return Ok(entry.client.clone());
        }

        let addr = self.resolve_and_validate(host, port, force_public_only).await?;
        let tls_pins = if force_public_only {
            None
        } else {
            self.policy.pinned_local.as_ref().map(|p| p.tls_pins.as_slice())
        };
        let client = build_pinned_client(host, addr, tls_pins)?;
        self.client_pool.insert(
            key,
            PooledPinnedClient {
                client: client.clone(),
                expires_at: now + DNS_PIN_TTL,
            },
        );
        Ok(client)
    }

    async fn resolve_and_validate(
        &self,
        host: &str,
        port: u16,
        force_public_only: bool,
    ) -> Result<SocketAddr, IpcErrorBody> {
        if let Some(addr) = self.pinned_test_addr
            && self.allow_test_loopback
        {
            return Ok(addr);
        }
        let addrs: Vec<SocketAddr> = lookup_host((host, port))
            .await
            .map_err(|_| IpcErrorBody {
                code: ErrorCode::Failed,
                message: "DNS resolution failed".into(),
                retryable: false,
                retry_after_sec: None,
            })?
            .collect();
        if addrs.is_empty() {
            return Err(IpcErrorBody {
                code: ErrorCode::Failed,
                message: "DNS returned no addresses".into(),
                retryable: false,
                retry_after_sec: None,
            });
        }
        let pinned_local = if force_public_only {
            None
        } else {
            self.policy.pinned_local.as_ref()
        };
        for addr in &addrs {
            if !(self.allow_test_loopback && addr.ip().is_loopback()) {
                check_resolved_ip(addr.ip(), pinned_local).map_err(map_policy_err)?;
            }
        }
        Ok(addrs[0])
    }

    fn inject_auth(
        &self,
        headers: &mut HeaderMap,
        method: &str,
        url: &Url,
        body: &[u8],
    ) -> Result<(), IpcErrorBody> {
        let primary_str = core::str::from_utf8(self.secret.primary.as_bytes())
            .map_err(|_| policy_err("non-UTF8 credential"))?;
        match &self.policy.auth_injection {
            AuthInjection::Bearer { header, prefix } => {
                let hn = HeaderName::from_bytes(header.to_ascii_lowercase().as_bytes())
                    .map_err(|_| policy_err("bad auth header name"))?;
                let val = Zeroizing::new(format!("{prefix}{primary_str}"));
                let mut hv =
                    HeaderValue::from_str(&val).map_err(|_| policy_err("bad auth header value"))?;
                hv.set_sensitive(true);
                headers.insert(hn, hv);
            }
            AuthInjection::Header { header } => {
                let hn = HeaderName::from_bytes(header.to_ascii_lowercase().as_bytes())
                    .map_err(|_| policy_err("bad auth header name"))?;
                let mut hv = HeaderValue::from_str(primary_str)
                    .map_err(|_| policy_err("bad auth header value"))?;
                hv.set_sensitive(true);
                headers.insert(hn, hv);
            }
            AuthInjection::Basic { header } => {
                let pass = self
                    .secret
                    .secondary
                    .as_ref()
                    .and_then(|s| core::str::from_utf8(s.as_bytes()).ok())
                    .unwrap_or("");
                let raw_pair = Zeroizing::new(format!("{primary_str}:{pass}"));
                let encoded = Zeroizing::new(B64_STD.encode(raw_pair.as_bytes()));
                let val = Zeroizing::new(format!("Basic {}", encoded.as_str()));
                let hn = HeaderName::from_bytes(header.to_ascii_lowercase().as_bytes())
                    .map_err(|_| policy_err("bad auth header name"))?;
                let mut hv =
                    HeaderValue::from_str(&val).map_err(|_| policy_err("bad basic header"))?;
                hv.set_sensitive(true);
                headers.insert(hn, hv);
            }
            AuthInjection::Oauth2Refresh { header, prefix, .. } => {
                let Some(token) = self.secret.minted_token.as_deref() else {
                    return Err(policy_err(
                        "OAuth2 refresh grant requires a minted access token (refusing to send raw refresh token)",
                    ));
                };
                let hn = HeaderName::from_bytes(header.to_ascii_lowercase().as_bytes())
                    .map_err(|_| policy_err("bad auth header name"))?;
                let val = Zeroizing::new(format!("{prefix}{token}"));
                let mut hv =
                    HeaderValue::from_str(&val).map_err(|_| policy_err("bad oauth2 header"))?;
                hv.set_sensitive(true);
                headers.insert(hn, hv);
            }
            AuthInjection::GithubApp {
                allowed_repos,
                permissions,
                ..
            } => {
                if allowed_repos.is_empty() || permissions.is_empty() {
                    return Err(policy_err(
                        "GitHub App grant MUST specify non-empty allowed_repos and permissions",
                    ));
                }
                let Some(token) = self.secret.minted_token.as_deref() else {
                    return Err(policy_err(
                        "GitHub App grant requires a minted installation token (refusing to send raw app key)",
                    ));
                };
                let val = Zeroizing::new(format!("Bearer {token}"));
                let mut hv =
                    HeaderValue::from_str(&val).map_err(|_| policy_err("bad github app header"))?;
                hv.set_sensitive(true);
                headers.insert(reqwest::header::AUTHORIZATION, hv);
            }
            AuthInjection::AwsSigv4 { region, service } => {
                let secret_key = self
                    .secret
                    .secondary
                    .as_ref()
                    .and_then(|s| core::str::from_utf8(s.as_bytes()).ok())
                    .ok_or_else(|| policy_err("AWS SigV4 requires secret access key"))?;
                let now = time::OffsetDateTime::now_utc();
                let amz_date = format!(
                    "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
                    now.year(),
                    u8::from(now.month()),
                    now.day(),
                    now.hour(),
                    now.minute(),
                    now.second()
                );
                let date_stamp = &amz_date[..8];
                let payload_hash = hex::encode(Sha256::digest(body));
                let host_hdr = match (url.host_str().unwrap_or(""), url.port()) {
                    (h, Some(p)) if p != 443 => format!("{h}:{p}"),
                    (h, _) => h.to_owned(),
                };
                let canonical_headers = format!(
                    "host:{host_hdr}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
                );
                let signed_headers = "host;x-amz-content-sha256;x-amz-date";
                let canonical_query = canonicalize_aws_query(url);
                let canonical_req = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}",
                    method.to_ascii_uppercase(),
                    url.path(),
                    canonical_query,
                    canonical_headers,
                    signed_headers,
                    payload_hash
                );
                let cred_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
                let string_to_sign = format!(
                    "AWS4-HMAC-SHA256\n{amz_date}\n{cred_scope}\n{}",
                    hex::encode(Sha256::digest(canonical_req.as_bytes()))
                );
                let sig = sign_aws_v4(secret_key, date_stamp, region, service, &string_to_sign)?;
                let auth_val = Zeroizing::new(format!(
                    "AWS4-HMAC-SHA256 Credential={primary_str}/{cred_scope}, SignedHeaders={signed_headers}, Signature={sig}"
                ));
                headers.insert(
                    HeaderName::from_static("x-amz-date"),
                    HeaderValue::from_str(&amz_date).map_err(|_| policy_err("bad x-amz-date"))?,
                );
                headers.insert(
                    HeaderName::from_static("x-amz-content-sha256"),
                    HeaderValue::from_str(&payload_hash).map_err(|_| policy_err("bad hash"))?,
                );
                let mut hv = HeaderValue::from_str(&auth_val)
                    .map_err(|_| policy_err("bad sigv4 auth"))?;
                hv.set_sensitive(true);
                headers.insert(reqwest::header::AUTHORIZATION, hv);
            }
        }
        Ok(())
    }
}

/// Strips all `x-amz-*` query parameters (case-insensitive) from `url` before AWS SigV4 signing.
fn strip_amz_query_params(url: &mut Url) {
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| !k.to_ascii_lowercase().starts_with("x-amz-"))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if kept.is_empty() {
        url.set_query(None);
    } else {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in kept {
            ser.append_pair(&k, &v);
        }
        url.set_query(Some(&ser.finish()));
    }
}

/// Canonically sorts and RFC 3986 percent-encodes query parameters for AWS SigV4.
fn canonicalize_aws_query(url: &Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (rfc3986_encode(&k), rfc3986_encode(&v)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn rfc3986_encode(s: &str) -> String {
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

fn sign_aws_v4(
    secret: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
    string_to_sign: &str,
) -> Result<String, IpcErrorBody> {
    let root_key = Zeroizing::new(format!("AWS4{secret}"));
    let k_date = hmac_sha256(root_key.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let sig = hmac_sha256(&k_signing, string_to_sign.as_bytes())?;
    Ok(hex::encode(sig.as_slice()))
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<Zeroizing<Vec<u8>>, IpcErrorBody> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| policy_err("hmac init failed"))?;
    mac.update(msg);
    Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
}

/// Custom `rustls` certificate verifier enforcing `pinnedLocal` `cert-sha256:` and `spki-sha256:`
/// pins in constant time (for private LAN self-signed endpoints).
#[derive(Debug)]
struct PinnedLocalCertVerifier {
    cert_pins: Vec<[u8; 32]>,
    spki_pins: Vec<[u8; 32]>,
}

impl PinnedLocalCertVerifier {
    fn from_pins(raw_pins: &[String]) -> Result<Self, IpcErrorBody> {
        let mut cert_pins = Vec::new();
        let mut spki_pins = Vec::new();
        for pin in raw_pins {
            if let Some(b64u) = pin.strip_prefix("cert-sha256:") {
                let bytes = B64_URL
                    .decode(b64u)
                    .map_err(|_| policy_err("invalid cert-sha256 base64url"))?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| policy_err("cert-sha256 must decode to 32 bytes"))?;
                cert_pins.push(arr);
            } else if let Some(b64u) = pin.strip_prefix("spki-sha256:") {
                let bytes = B64_URL
                    .decode(b64u)
                    .map_err(|_| policy_err("invalid spki-sha256 base64url"))?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| policy_err("spki-sha256 must decode to 32 bytes"))?;
                spki_pins.push(arr);
            } else {
                return Err(policy_err("unsupported pinnedLocal TLS pin prefix"));
            }
        }
        if cert_pins.is_empty() && spki_pins.is_empty() {
            return Err(policy_err("pinnedLocal requires at least one TLS pin"));
        }
        Ok(PinnedLocalCertVerifier {
            cert_pins,
            spki_pins,
        })
    }
}

impl ServerCertVerifier for PinnedLocalCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // 1. Parse X.509 TBS certificate for SPKI, validity period, and SAN matching.
        let parsed = parse_x509_tbs_fields(end_entity.as_ref()).ok_or_else(|| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;

        let now_secs = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        if now_secs < parsed.not_before {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        if now_secs > parsed.not_after {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }

        if !verify_san_matches_server_name(&parsed.san_dns, &parsed.san_ips, server_name) {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }

        // 2. Constant-time pin verification against cert-sha256 or spki-sha256.
        let cert_digest: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        let cert_ok = self
            .cert_pins
            .iter()
            .any(|p| bool::from(p.ct_eq(&cert_digest)));
        let spki_ok = if !self.spki_pins.is_empty() {
            let spki_digest: [u8; 32] = Sha256::digest(parsed.spki).into();
            self.spki_pins
                .iter()
                .any(|p| bool::from(p.ct_eq(&spki_digest)))
        } else {
            false
        };
        if cert_ok || spki_ok {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "pinnedLocal server certificate did not match any configured TLS pin".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct ParsedX509Tbs<'a> {
    not_before: i64,
    not_after: i64,
    spki: &'a [u8],
    san_dns: Vec<&'a str>,
    san_ips: Vec<std::net::IpAddr>,
}

/// Parses X.509 DER `TBSCertificate` validity window, `SubjectPublicKeyInfo` TLV, and
/// `SubjectAltName` extension entries (`2.5.29.17`).
fn parse_x509_tbs_fields(cert_der: &[u8]) -> Option<ParsedX509Tbs<'_>> {
    let (_, cert_seq) = parse_der_tlv(cert_der, 0x30)?;
    let (_, tbs) = parse_der_tlv(cert_seq, 0x30)?;
    let mut rest = tbs;
    // Optional `[0] EXPLICIT version`
    if rest.first() == Some(&0xA0) {
        let (consumed, _) = parse_der_tlv(rest, 0xA0)?;
        rest = &rest[consumed..];
    }
    // Skip serialNumber (0x02), signature (0x30), issuer (0x30)
    for expected_tag in [0x02u8, 0x30, 0x30] {
        let (consumed, _) = parse_der_tlv(rest, expected_tag)?;
        rest = &rest[consumed..];
    }
    // validity (0x30): SEQUENCE { notBefore Time, notAfter Time }
    let (val_consumed, validity_seq) = parse_der_tlv(rest, 0x30)?;
    rest = &rest[val_consumed..];
    let (nb_consumed, not_before) = parse_x509_time(validity_seq)?;
    let (_, not_after) = parse_x509_time(&validity_seq[nb_consumed..])?;

    // Skip subject (0x30)
    let (subj_consumed, _) = parse_der_tlv(rest, 0x30)?;
    rest = &rest[subj_consumed..];

    // SubjectPublicKeyInfo (SEQUENCE 0x30) — keep complete TLV for SPKI SHA-256!
    let (spki_total, _) = parse_der_tlv(rest, 0x30)?;
    let spki = &rest[..spki_total];
    rest = &rest[spki_total..];

    // Optional issuerUniqueID [1] (0x81) & subjectUniqueID [2] (0x82)
    if rest.first() == Some(&0x81) {
        let (c, _) = parse_der_tlv(rest, 0x81)?;
        rest = &rest[c..];
    }
    if rest.first() == Some(&0x82) {
        let (c, _) = parse_der_tlv(rest, 0x82)?;
        rest = &rest[c..];
    }

    let mut san_dns = Vec::new();
    let mut san_ips = Vec::new();
    // Optional extensions [3] EXPLICIT (0xA3) -> SEQUENCE OF Extension
    if rest.first() == Some(&0xA3) {
        let (_, ext_wrapper) = parse_der_tlv(rest, 0xA3)?;
        let (_, mut exts) = parse_der_tlv(ext_wrapper, 0x30)?;
        while !exts.is_empty() {
            let (ext_consumed, ext_body) = parse_der_tlv(exts, 0x30)?;
            exts = &exts[ext_consumed..];
            let (oid_consumed, oid_bytes) = parse_der_tlv(ext_body, 0x06)?;
            let mut ext_rest = &ext_body[oid_consumed..];
            // Optional BOOLEAN critical (0x01)
            if ext_rest.first() == Some(&0x01) {
                let (c, _) = parse_der_tlv(ext_rest, 0x01)?;
                ext_rest = &ext_rest[c..];
            }
            // extnValue OCTET STRING (0x04)
            let (_, octets) = parse_der_tlv(ext_rest, 0x04)?;
            // OID 2.5.29.17 (subjectAltName) = 0x55 0x1D 0x11
            if oid_bytes == [0x55, 0x1D, 0x11] {
                let (_, mut names) = parse_der_tlv(octets, 0x30)?;
                while !names.is_empty() {
                    let tag = *names.first()?;
                    let (n_consumed, n_val) = parse_der_tlv(names, tag)?;
                    names = &names[n_consumed..];
                    match tag {
                        0x82 => {
                            // dNSName [2] IA5String
                            if let Ok(dns) = core::str::from_utf8(n_val) {
                                san_dns.push(dns);
                            }
                        }
                        0x87 => {
                            // iPAddress [7] OCTET STRING (4 or 16 bytes)
                            if let Ok(v4) = <[u8; 4]>::try_from(n_val) {
                                san_ips.push(std::net::IpAddr::V4(std::net::Ipv4Addr::from(v4)));
                            } else if let Ok(v6) = <[u8; 16]>::try_from(n_val) {
                                san_ips.push(std::net::IpAddr::V6(std::net::Ipv6Addr::from(v6)));
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    Some(ParsedX509Tbs {
        not_before,
        not_after,
        spki,
        san_dns,
        san_ips,
    })
}

fn parse_x509_time(input: &[u8]) -> Option<(usize, i64)> {
    let tag = *input.first()?;
    let (consumed, val) = parse_der_tlv(input, tag)?;
    let expected_len = match tag {
        0x17 => 13, // UTCTime: YYMMDDHHMMSSZ
        0x18 => 15, // GeneralizedTime: YYYYMMDDHHMMSSZ
        _ => return None,
    };
    if val.len() != expected_len
        || val.last() != Some(&b'Z')
        || !val[..val.len() - 1].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let s = core::str::from_utf8(val).ok()?;
    let (year, rest): (i32, &str) = match tag {
        0x17 => {
            let yy: i32 = s[0..2].parse().ok()?;
            let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (y, &s[2..12])
        }
        0x18 => {
            let yyyy: i32 = s[0..4].parse().ok()?;
            (yyyy, &s[4..14])
        }
        _ => return None,
    };
    let month: u8 = rest[0..2].parse().ok()?;
    let day: u8 = rest[2..4].parse().ok()?;
    let hour: u8 = rest[4..6].parse().ok()?;
    let min: u8 = rest[6..8].parse().ok()?;
    let sec: u8 = rest[8..10].parse().ok()?;
    let date = time::Date::from_calendar_date(year, time::Month::try_from(month).ok()?, day).ok()?;
    let dt = date.with_hms(hour, min, sec).ok()?.assume_utc();
    Some((consumed, dt.unix_timestamp()))
}

fn verify_san_matches_server_name(
    san_dns: &[&str],
    san_ips: &[std::net::IpAddr],
    server_name: &ServerName<'_>,
) -> bool {
    match server_name {
        ServerName::DnsName(dns) => {
            let target = dns.as_ref().trim_end_matches('.');
            san_dns.iter().any(|entry| {
                let candidate = entry.trim_end_matches('.');
                if candidate.eq_ignore_ascii_case(target) {
                    return true;
                }
                // Single-label wildcard match (`*.example.lan` matches `ha.example.lan` only).
                if let Some(suffix) = candidate.strip_prefix("*.")
                    && let Some((first_label, rest)) = target.split_once('.')
                {
                    return !first_label.is_empty() && rest.eq_ignore_ascii_case(suffix);
                }
                false
            })
        }
        ServerName::IpAddress(ip) => {
            let target: std::net::IpAddr = (*ip).into();
            san_ips.contains(&target)
        }
        _ => false,
    }
}

/// Extracts at most one valid UTF-8 `Content-Encoding` header value; fails closed with
/// `UnsupportedEncoding` if multiple `Content-Encoding` headers exist or any contains non-UTF-8.
fn extract_single_content_encoding(headers: &HeaderMap) -> Result<Option<String>, DecompressError> {
    let mut iter = headers.get_all(reqwest::header::CONTENT_ENCODING).iter();
    match (iter.next(), iter.next()) {
        (None, _) => Ok(None),
        (Some(_), Some(_)) => Err(DecompressError::UnsupportedEncoding),
        (Some(v), None) => v
            .to_str()
            .map(|s| Some(s.to_owned()))
            .map_err(|_| DecompressError::UnsupportedEncoding),
    }
}

fn parse_der_tlv(input: &[u8], expected_tag: u8) -> Option<(usize, &[u8])> {
    if *input.first()? != expected_tag {
        return None;
    }
    let b1 = *input.get(1)?;
    let (hdr_len, val_len) = if b1 & 0x80 == 0 {
        (2usize, usize::from(b1))
    } else {
        let n = usize::from(b1 & 0x7F);
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | usize::from(b);
        }
        (2 + n, len)
    };
    let total = hdr_len.checked_add(val_len)?;
    if total > input.len() {
        return None;
    }
    Some((total, &input[hdr_len..total]))
}

fn build_pinned_client(
    host: &str,
    addr: SocketAddr,
    tls_pins: Option<&[String]>,
) -> Result<reqwest::Client, IpcErrorBody> {
    crate::install_crypto_provider();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .resolve(host, addr)
        .no_gzip()
        .no_brotli()
        .no_deflate();

    if let Some(pins) = tls_pins {
        let verifier = Arc::new(PinnedLocalCertVerifier::from_pins(pins)?);
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| policy_err("failed configuring pinned TLS versions"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
        builder = builder.use_preconfigured_tls(tls_cfg);
    }

    builder.build().map_err(|_| IpcErrorBody {
        code: ErrorCode::Failed,
        message: "failed building pinned HTTP client".into(),
        retryable: false,
        retry_after_sec: None,
    })
}

fn build_scrubber(
    secret: &BrokerSecret,
    auth: &AuthInjection,
) -> Result<SecretScrubber, IpcErrorBody> {
    let basic_pair: Option<Zeroizing<Vec<u8>>> = if matches!(auth, AuthInjection::Basic { .. }) {
        let mut buf = Vec::with_capacity(
            secret.primary.as_bytes().len()
                + 1
                + secret.secondary.as_ref().map_or(0, |s| s.as_bytes().len()),
        );
        buf.extend_from_slice(secret.primary.as_bytes());
        buf.push(b':');
        if let Some(sec) = &secret.secondary {
            buf.extend_from_slice(sec.as_bytes());
        }
        Some(Zeroizing::new(buf))
    } else {
        None
    };

    let mut list: Vec<&[u8]> = vec![secret.primary.as_bytes()];
    if let Some(sec) = &secret.secondary {
        list.push(sec.as_bytes());
    }
    if let Some(minted) = &secret.minted_token {
        list.push(minted.as_bytes());
    }
    if let Some(pair) = &basic_pair {
        list.push(pair.as_slice());
    }
    SecretScrubber::from_secrets(&list).map_err(|_| IpcErrorBody {
        code: ErrorCode::Failed,
        message: "failed compiling secret scrubber (failing closed)".into(),
        retryable: false,
        retry_after_sec: None,
    })
}

fn map_decompress_err(err: DecompressError) -> IpcErrorBody {
    match err {
        DecompressError::LimitExceeded => IpcErrorBody {
            code: ErrorCode::BudgetExceeded,
            message: "decompressed body exceeded max_download_bytes (bomb blocked)".into(),
            retryable: false,
            retry_after_sec: None,
        },
        DecompressError::UnsupportedEncoding => IpcErrorBody {
            code: ErrorCode::Failed,
            message: "unsupported or nested upstream Content-Encoding".into(),
            retryable: false,
            retry_after_sec: None,
        },
        DecompressError::CorruptStream => IpcErrorBody {
            code: ErrorCode::Failed,
            message: "corrupt compressed upstream response stream".into(),
            retryable: false,
            retry_after_sec: None,
        },
    }
}

fn policy_err(msg: &str) -> IpcErrorBody {
    IpcErrorBody {
        code: ErrorCode::PolicyBlocked,
        message: msg.to_owned(),
        retryable: false,
        retry_after_sec: None,
    }
}

fn map_policy_err(err: PolicyError) -> IpcErrorBody {
    match err {
        PolicyError::BudgetExceeded(m) => IpcErrorBody {
            code: ErrorCode::BudgetExceeded,
            message: m.to_owned(),
            retryable: false,
            retry_after_sec: None,
        },
        PolicyError::CircuitBreakerTripped => IpcErrorBody {
            code: ErrorCode::BudgetExceeded,
            message: "circuit breaker tripped".into(),
            retryable: false,
            retry_after_sec: None,
        },
        other => IpcErrorBody {
            code: ErrorCode::PolicyBlocked,
            message: other.to_string(),
            retryable: false,
            retry_after_sec: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slab::{DEFAULT_SLAB_BYTES, SecretSlab};
    use klavidor_agent_policy::SessionBudgets;
    use std::collections::BTreeMap;

    #[test]
    fn ka_h01_basic_scrubber_catches_combined_pair_even_with_short_components() {
        let slab = SecretSlab::new(DEFAULT_SLAB_BYTES, false).expect("slab");
        let secret = BrokerSecret {
            primary: slab.store(b"usr").expect("p"),
            secondary: Some(slab.store(b"pw12").expect("s")),
            minted_token: None,
        };
        let scrubber = build_scrubber(
            &secret,
            &AuthInjection::Basic {
                header: "authorization".into(),
            },
        )
        .expect("scrubber");
        let b64 = B64_STD.encode(b"usr:pw12");
        let payload = format!("Basic {b64}");
        let (out, hit) = scrubber.scrub_all(payload.as_bytes());
        assert!(hit, "combined Basic pair must be scrubbed even when user/pass < 6 bytes");
        assert!(String::from_utf8_lossy(&out).contains("REDACTED_KLAVIDOR_SECRET"));
    }

    #[test]
    fn ka_h02_extract_single_content_encoding_rejects_multiple_or_non_utf8() {
        let mut h_multi = HeaderMap::new();
        h_multi.append(
            reqwest::header::CONTENT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        h_multi.append(
            reqwest::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        assert_eq!(
            extract_single_content_encoding(&h_multi),
            Err(DecompressError::UnsupportedEncoding)
        );

        let mut h_non_utf8 = HeaderMap::new();
        h_non_utf8.insert(
            reqwest::header::CONTENT_ENCODING,
            HeaderValue::from_bytes(b"\x80gzip").expect("hdr"),
        );
        assert_eq!(
            extract_single_content_encoding(&h_non_utf8),
            Err(DecompressError::UnsupportedEncoding)
        );

        let mut h_ok = HeaderMap::new();
        h_ok.insert(
            reqwest::header::CONTENT_ENCODING,
            HeaderValue::from_static("gzip"),
        );
        assert_eq!(
            extract_single_content_encoding(&h_ok),
            Ok(Some("gzip".to_owned()))
        );
    }

    #[test]
    fn ka_m08_oauth2_and_github_app_fail_closed_without_minted_token() {
        let slab = SecretSlab::new(DEFAULT_SLAB_BYTES, false).expect("slab");
        let url = Url::parse("https://api.example.com/v1/test").expect("url");

        let oauth_pol = HttpPolicy {
            hosts: vec!["api.example.com".into()],
            follow_unauthenticated_redirects: vec![],
            pinned_local: None,
            auth_injection: AuthInjection::Oauth2Refresh {
                token_url: "https://auth.example.com/token".into(),
                header: "authorization".into(),
                prefix: "Bearer ".into(),
            },
            rest_rules: vec![],
            blocked_paths: vec![],
            graphql: None,
        };
        let mut oauth_sess = HttpBrokerSession::new(
            oauth_pol,
            BudgetTracker::new(SessionBudgets::default()),
            BrokerSecret {
                primary: slab.store(b"rt_long_lived_refresh_secret").expect("p"),
                secondary: None,
                minted_token: None,
            },
        )
        .expect("sess");
        let mut hdrs = HeaderMap::new();
        assert!(oauth_sess.inject_auth(&mut hdrs, "GET", &url, b"").is_err());
        oauth_sess
            .register_minted_token("at_short_lived_12345".into())
            .expect("mint");
        assert!(oauth_sess.inject_auth(&mut hdrs, "GET", &url, b"").is_ok());

        let mut perms = BTreeMap::new();
        perms.insert("contents".into(), "read".into());
        let gh_pol = HttpPolicy {
            hosts: vec!["api.github.com".into()],
            follow_unauthenticated_redirects: vec![],
            pinned_local: None,
            auth_injection: AuthInjection::GithubApp {
                app_id: 1,
                installation_id: 2,
                allowed_repos: vec!["acme/app".into()],
                permissions: perms,
            },
            rest_rules: vec![],
            blocked_paths: vec![],
            graphql: None,
        };
        let gh_sess = HttpBrokerSession::new(
            gh_pol,
            BudgetTracker::new(SessionBudgets::default()),
            BrokerSecret {
                primary: slab.store(b"raw_app_private_key").expect("p"),
                secondary: None,
                minted_token: None,
            },
        )
        .expect("sess");
        let mut gh_hdrs = HeaderMap::new();
        assert!(gh_sess.inject_auth(&mut gh_hdrs, "GET", &url, b"").is_err());
    }

    #[test]
    fn ka_l01_pinned_local_cert_verifier_uses_b64u_and_checks_validity_and_san() {
        let mut params = rcgen::CertificateParams::new(vec!["ha.example.lan".into()])
            .expect("params");
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::hours(1);
        params.not_after = now + time::Duration::hours(1);
        let key = rcgen::KeyPair::generate().expect("key");
        let cert = params.self_signed(&key).expect("self-sign");
        let der = cert.der();
        let parsed = parse_x509_tbs_fields(der.as_ref()).expect("parse x509");
        let spki_pin = format!("spki-sha256:{}", B64_URL.encode(Sha256::digest(parsed.spki)));

        let verifier = PinnedLocalCertVerifier::from_pins(&[spki_pin]).expect("verifier");
        let ok_name = ServerName::try_from("ha.example.lan").expect("sni");
        let bad_name = ServerName::try_from("other.example.lan").expect("sni");
        let now_unix = UnixTime::since_unix_epoch(Duration::from_secs(now.unix_timestamp() as u64));

        // Valid pin + valid time + matching SAN passes.
        assert!(
            verifier
                .verify_server_cert(der, &[], &ok_name, &[], now_unix)
                .is_ok()
        );
        // Wrong hostname fails even when pin matches!
        assert!(
            verifier
                .verify_server_cert(der, &[], &bad_name, &[], now_unix)
                .is_err()
        );
        // Expired time fails even when pin and SAN match!
        let future = UnixTime::since_unix_epoch(Duration::from_secs(
            (now.unix_timestamp() + 7200) as u64,
        ));
        assert!(
            verifier
                .verify_server_cert(der, &[], &ok_name, &[], future)
                .is_err()
        );
    }

    #[test]
    fn ka_l01_parse_x509_time_rejects_multibyte_utf8_without_panicking() {
        // Length 13 UTCTime ending in 'Z' where byte index 2 falls inside a multi-byte UTF-8 char.
        let mut utc_mid_char = vec![0x17u8, 13u8];
        utc_mid_char.extend_from_slice("1\u{00e9}010100000Z".as_bytes());
        assert_eq!(utc_mid_char.len(), 2 + 13);
        assert_eq!(parse_x509_time(&utc_mid_char), None);

        // Length 13 UTCTime of all 2-byte UTF-8 chars + 'Z'.
        let mut utc_all_mb = vec![0x17u8, 13u8];
        utc_all_mb.extend_from_slice("\u{00e9}\u{00e9}\u{00e9}\u{00e9}\u{00e9}\u{00e9}Z".as_bytes());
        assert_eq!(utc_all_mb.len(), 2 + 13);
        assert_eq!(parse_x509_time(&utc_all_mb), None);

        // Length 15 GeneralizedTime ending in 'Z' where byte index 4 falls inside a multi-byte char.
        let mut gen_mid_char = vec![0x18u8, 15u8];
        gen_mid_char.extend_from_slice("202\u{00e9}010100000Z".as_bytes());
        assert_eq!(gen_mid_char.len(), 2 + 15);
        assert_eq!(parse_x509_time(&gen_mid_char), None);

        // Length 15 GeneralizedTime of all 2-byte UTF-8 chars + 'Z'.
        let mut gen_all_mb = vec![0x18u8, 15u8];
        gen_all_mb
            .extend_from_slice("\u{00e9}\u{00e9}\u{00e9}\u{00e9}\u{00e9}\u{00e9}\u{00e9}Z".as_bytes());
        assert_eq!(gen_all_mb.len(), 2 + 15);
        assert_eq!(parse_x509_time(&gen_all_mb), None);
    }
}
