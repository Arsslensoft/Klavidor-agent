//! `policy1` declarative policy engine for Klavidor Agent Access (`docs/agent-access.md` §7).

#![forbid(unsafe_code)]

pub mod body;
pub mod graphql;
pub mod ip;
pub mod path;
pub mod presets;
pub mod profile;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    body::{BodyConstraints, validate_body},
    graphql::{GraphQlPolicy, validate_graphql_request},
    ip::{PinnedLocalPolicy, validate_host_ascii},
    path::{is_forbidden_override_header, path_matches, path_matches_ci, validate_request_path},
};

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum PolicyError {
    #[error("host '{0}' is not allowed by policy")]
    HostNotAllowed(String),
    #[error("path blocked or unmatched by policy: {0}")]
    PathBlocked(String),
    #[error("invalid path: {0}")]
    InvalidPath(&'static str),
    #[error("method '{0}' not allowed")]
    MethodNotAllowed(String),
    #[error("forbidden override header '{0}'")]
    ForbiddenHeader(String),
    #[error("request body exceeds max_body_bytes ({actual} > {limit})")]
    BodyTooLarge { actual: usize, limit: usize },
    #[error("body constraint failed: {0}")]
    BodyConstraint(String),
    #[error("GraphQL policy violation: {0}")]
    GraphQl(String),
    #[error("IP address '{0}' forbidden by SSRF/local policy")]
    ForbiddenIp(String),
    #[error("pinnedLocal invalid: {0}")]
    PinnedLocal(&'static str),
    #[error("session budget exceeded: {0}")]
    BudgetExceeded(&'static str),
    #[error("circuit breaker tripped after consecutive errors")]
    CircuitBreakerTripped,
    #[error("profile invalid: {0}")]
    ProfileInvalid(String),
    #[error("profile argument rejected: {0}")]
    ArgValidation(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityClass {
    A,
    B,
    C,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    #[default]
    Once,
    Wysiwys,
    Task,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthInjection {
    Bearer {
        header: String,
        prefix: String,
    },
    Basic {
        header: String,
    },
    Header {
        header: String,
    },
    AwsSigv4 {
        region: String,
        service: String,
    },
    Oauth2Refresh {
        token_url: String,
        header: String,
        prefix: String,
    },
    GithubApp {
        app_id: u64,
        installation_id: u64,
        allowed_repos: Vec<String>,
        permissions: std::collections::BTreeMap<String, String>,
    },
}

impl AuthInjection {
    /// Returns the lowercased HTTP header name into which the secret is injected (if any).
    pub fn target_header_lower(&self) -> String {
        match self {
            AuthInjection::Bearer { header, .. }
            | AuthInjection::Basic { header }
            | AuthInjection::Header { header }
            | AuthInjection::Oauth2Refresh { header, .. } => header.to_ascii_lowercase(),
            AuthInjection::AwsSigv4 { .. } | AuthInjection::GithubApp { .. } => {
                "authorization".to_owned()
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionBudgets {
    #[serde(alias = "maxCalls")]
    pub max_calls: u32,
    #[serde(alias = "maxWrites")]
    pub max_writes: u32,
    #[serde(alias = "maxUploadBytes")]
    pub max_upload_bytes: u64,
    #[serde(alias = "maxDownloadBytes")]
    pub max_download_bytes: u64,
    #[serde(alias = "circuitBreakerConsecutiveErrors")]
    pub circuit_breaker_consecutive_errors: u32,
}

impl Default for SessionBudgets {
    fn default() -> Self {
        SessionBudgets {
            max_calls: 50,
            max_writes: 10,
            max_upload_bytes: 5 * 1024 * 1024,
            max_download_bytes: 50 * 1024 * 1024,
            circuit_breaker_consecutive_errors: 5,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RestRule {
    pub methods: Vec<String>,
    #[serde(alias = "pathTemplate")]
    pub path_template: String,
    #[serde(default, alias = "maxBodyBytes")]
    pub max_body_bytes: usize,
    #[serde(default, alias = "requireWysiwys")]
    pub require_wysiwys: bool,
    #[serde(default, alias = "summaryFields")]
    pub summary_fields: Vec<String>,
    #[serde(default, alias = "bodyConstraints")]
    pub body_constraints: Option<BodyConstraints>,
    #[serde(default, alias = "allowQueryParams")]
    pub allow_query_params: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HttpPolicy {
    pub hosts: Vec<String>,
    #[serde(default, alias = "followUnauthenticatedRedirects")]
    pub follow_unauthenticated_redirects: Vec<String>,
    #[serde(default, alias = "pinnedLocal")]
    pub pinned_local: Option<PinnedLocalPolicy>,
    #[serde(alias = "authInjection")]
    pub auth_injection: AuthInjection,
    #[serde(default, alias = "restRules")]
    pub rest_rules: Vec<RestRule>,
    #[serde(default, alias = "blockedPaths")]
    pub blocked_paths: Vec<String>,
    #[serde(default)]
    pub graphql: Option<GraphQlPolicy>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserPolicy {
    #[serde(alias = "signInHosts")]
    pub sign_in_hosts: Vec<String>,
    #[serde(alias = "postLoginHosts")]
    pub post_login_hosts: Vec<String>,
    #[serde(default, alias = "postLoginUrlPatterns")]
    pub post_login_url_patterns: Vec<String>,
    #[serde(default, alias = "allowRawCdp")]
    pub allow_raw_cdp: bool,
    #[serde(default, alias = "allowDownloads")]
    pub allow_downloads: bool,
    #[serde(default, alias = "allowClipboard")]
    pub allow_clipboard: bool,
    #[serde(default = "default_true", alias = "blockCrossOriginForms")]
    pub block_cross_origin_forms: bool,
    #[serde(default = "default_max_actions", alias = "maxActions")]
    pub max_actions: u32,
}

fn default_true() -> bool {
    true
}
fn default_max_actions() -> u32 {
    200
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GrantPolicy {
    pub schema: String,
    pub version: u32,
    pub handle: String,
    pub class: SecurityClass,
    pub approval_mode: ApprovalMode,
    #[serde(default = "default_request_ttl")]
    pub request_ttl_sec: u32,
    #[serde(default = "default_max_dur")]
    pub max_duration_sec: u32,
    #[serde(default = "default_idle")]
    pub idle_timeout_sec: u32,
    #[serde(default = "default_true")]
    pub wipe_on_lock: bool,
    #[serde(default)]
    pub preset_id: Option<String>,
    #[serde(default)]
    pub budgets: SessionBudgets,
    #[serde(default)]
    pub http: Option<HttpPolicy>,
    #[serde(default)]
    pub browser: Option<BrowserPolicy>,
}

fn default_request_ttl() -> u32 {
    300
}
fn default_max_dur() -> u32 {
    3600
}
fn default_idle() -> u32 {
    1200
}

/// Phone-approved narrowed scope embedded inside `AgentReleaseBody` (§7.3 rule 8).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NarrowedScope {
    pub budgets: SessionBudgets,
    #[serde(alias = "idleTimeoutSec")]
    pub idle_timeout_sec: u32,
    #[serde(default)]
    pub http: Option<HttpPolicy>,
    #[serde(default)]
    pub browser: Option<BrowserPolicy>,
}

impl NarrowedScope {
    /// Applies phone-side "Approve & narrow" chips cleanly (`downgraded_to_once`,
    /// `downgraded_to_read_only`).
    pub fn apply_narrowing_flags(&mut self, downgraded_to_once: bool, downgraded_to_read_only: bool) {
        if downgraded_to_once {
            self.budgets.max_calls = self.budgets.max_calls.min(1);
        }
        if downgraded_to_read_only {
            self.budgets.max_writes = 0;
            if let Some(http) = &mut self.http {
                for rule in &mut http.rest_rules {
                    rule.methods
                        .retain(|m| m.eq_ignore_ascii_case("GET") || m.eq_ignore_ascii_case("HEAD"));
                }
                http.rest_rules.retain(|r| !r.methods.is_empty());
                if let Some(gql) = &mut http.graphql {
                    gql.mode = graphql::GraphQlMode::ReadOnly;
                    gql.allowed_mutations.clear();
                }
            }
        }
    }
}

/// Decision returned by `evaluate_http_request`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedHttpRequest {
    pub normalized_path: String,
    pub canonical_body: Vec<u8>,
    pub canonical_content_type: Option<String>,
    pub require_wysiwys: bool,
    pub summary_fields: Vec<(String, String)>,
    pub write_cost: u32,
}

/// Evaluates an outbound HTTP request against `HttpPolicy` (deny-by-default).
pub fn evaluate_http_request(
    policy: &HttpPolicy,
    method: &str,
    host: &str,
    raw_path: &str,
    query_string: Option<&str>,
    headers: &[(String, String)],
    raw_body: &[u8],
) -> Result<EvaluatedHttpRequest, PolicyError> {
    validate_host_ascii(host)?;
    let host_lower = host.to_ascii_lowercase();
    if !policy.hosts.iter().any(|h| h.eq_ignore_ascii_case(&host_lower)) {
        return Err(PolicyError::HostNotAllowed(host_lower));
    }

    for (k, _) in headers {
        if is_forbidden_override_header(k) {
            return Err(PolicyError::ForbiddenHeader(k.clone()));
        }
    }

    let normalized_path = validate_request_path(raw_path)?;
    for blocked in &policy.blocked_paths {
        if path_matches_ci(blocked, &normalized_path) {
            return Err(PolicyError::PathBlocked(normalized_path));
        }
    }

    // Reject duplicate `Content-Type` or `Content-Encoding` headers (header smuggling!).
    let mut content_type: Option<&str> = None;
    let mut content_encoding: Option<&str> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return Err(PolicyError::BodyConstraint(
                    "duplicate Content-Type header forbidden".into(),
                ));
            }
            content_type = Some(v.as_str());
        } else if k.eq_ignore_ascii_case("content-encoding") {
            if content_encoding.is_some() {
                return Err(PolicyError::BodyConstraint(
                    "duplicate Content-Encoding header forbidden".into(),
                ));
            }
            content_encoding = Some(v.as_str());
        }
    }

    // GraphQL endpoint takes dedicated AST evaluation (case-insensitive & trailing-slash aware
    // so `/GRAPHQL` or `/graphql/` can NEVER fall through to broad REST rules!).
    if let Some(gql) = &policy.graphql {
        let gql_base = gql.endpoint_path.trim_end_matches('/');
        let gql_glob = if gql_base.is_empty() {
            "/**".to_owned()
        } else {
            format!("{gql_base}/**")
        };
        if path_matches_ci(&gql_glob, &normalized_path) {
            let validated = validate_graphql_request(
                gql,
                method,
                query_string,
                content_type,
                content_encoding,
                raw_body,
            )?;
            return Ok(EvaluatedHttpRequest {
                normalized_path,
                canonical_body: validated.canonical_bytes,
                canonical_content_type: Some(validated.canonical_content_type),
                require_wysiwys: false,
                summary_fields: Vec::new(),
                write_cost: validated.root_mutation_count,
            });
        }
    }

    // Match REST rules in order (first matching method + pathTemplate).
    let method_upper = method.to_ascii_uppercase();
    let matched = policy
        .rest_rules
        .iter()
        .find(|r| {
            r.methods.iter().any(|m| m.eq_ignore_ascii_case(&method_upper))
                && path_matches(&r.path_template, &normalized_path)
        })
        .ok_or_else(|| PolicyError::PathBlocked(format!("{method_upper} {normalized_path}")))?;

    if matched.body_constraints.is_some()
        && !matched.allow_query_params
        && query_string.is_some_and(|q| !q.is_empty())
    {
        return Err(PolicyError::BodyConstraint(
            "query string forbidden on body-constrained REST endpoint".into(),
        ));
    }

    if raw_body.len() > matched.max_body_bytes {
        return Err(PolicyError::BodyTooLarge {
            actual: raw_body.len(),
            limit: matched.max_body_bytes,
        });
    }

    let vbody = validate_body(
        matched.body_constraints.as_ref(),
        &matched.summary_fields,
        content_type,
        content_encoding,
        raw_body,
    )?;

    let is_write = !matches!(method_upper.as_str(), "GET" | "HEAD" | "OPTIONS");
    Ok(EvaluatedHttpRequest {
        normalized_path,
        canonical_body: vbody.canonical_bytes,
        canonical_content_type: vbody.canonical_content_type,
        require_wysiwys: matched.require_wysiwys,
        summary_fields: vbody.summary_fields,
        write_cost: u32::from(is_write),
    })
}

/// Runtime session budget & consecutive-error circuit breaker tracker (§4.2 / §7.3).
#[derive(Clone, Debug)]
pub struct BudgetTracker {
    limits: SessionBudgets,
    calls_made: u32,
    writes_made: u32,
    bytes_uploaded: u64,
    bytes_downloaded: u64,
    consecutive_errors: u32,
}

impl BudgetTracker {
    pub fn new(limits: SessionBudgets) -> Self {
        BudgetTracker {
            limits,
            calls_made: 0,
            writes_made: 0,
            bytes_uploaded: 0,
            bytes_downloaded: 0,
            consecutive_errors: 0,
        }
    }

    /// Reserves call, write, and upload-byte budget BEFORE issuing an outbound request.
    pub fn check_and_charge_request(
        &mut self,
        write_cost: u32,
        upload_bytes: u64,
    ) -> Result<(), PolicyError> {
        if self.consecutive_errors >= self.limits.circuit_breaker_consecutive_errors
            && self.limits.circuit_breaker_consecutive_errors > 0
        {
            return Err(PolicyError::CircuitBreakerTripped);
        }
        if self.calls_made.saturating_add(1) > self.limits.max_calls {
            return Err(PolicyError::BudgetExceeded("max_calls reached"));
        }
        if self.writes_made.saturating_add(write_cost) > self.limits.max_writes {
            return Err(PolicyError::BudgetExceeded("max_writes reached"));
        }
        if self.bytes_uploaded.saturating_add(upload_bytes) > self.limits.max_upload_bytes {
            return Err(PolicyError::BudgetExceeded("max_upload_bytes reached"));
        }
        self.calls_made += 1;
        self.writes_made += write_cost;
        self.bytes_uploaded += upload_bytes;
        Ok(())
    }

    /// Charges download bytes (called incrementally on BOTH compressed and decompressed counts!).
    pub fn charge_download_bytes(&mut self, bytes: u64) -> Result<(), PolicyError> {
        if self.bytes_downloaded.saturating_add(bytes) > self.limits.max_download_bytes {
            return Err(PolicyError::BudgetExceeded("max_download_bytes reached"));
        }
        self.bytes_downloaded += bytes;
        Ok(())
    }

    /// Records an upstream status (`401`/`403`) or policy block error; trips breaker at threshold.
    pub fn record_error_event(&mut self) -> Result<(), PolicyError> {
        self.consecutive_errors = self.consecutive_errors.saturating_add(1);
        if self.limits.circuit_breaker_consecutive_errors > 0
            && self.consecutive_errors >= self.limits.circuit_breaker_consecutive_errors
        {
            return Err(PolicyError::CircuitBreakerTripped);
        }
        Ok(())
    }

    pub fn record_success(&mut self) {
        self.consecutive_errors = 0;
    }

    pub fn stats(&self) -> (u32, u32, u64, u64) {
        (
            self.calls_made,
            self.writes_made,
            self.bytes_uploaded,
            self.bytes_downloaded,
        )
    }

    pub fn remaining(&self) -> SessionBudgets {
        SessionBudgets {
            max_calls: self.limits.max_calls.saturating_sub(self.calls_made),
            max_writes: self.limits.max_writes.saturating_sub(self.writes_made),
            max_upload_bytes: self.limits.max_upload_bytes.saturating_sub(self.bytes_uploaded),
            max_download_bytes: self
                .limits
                .max_download_bytes
                .saturating_sub(self.bytes_downloaded),
            circuit_breaker_consecutive_errors: self
                .limits
                .circuit_breaker_consecutive_errors
                .saturating_sub(self.consecutive_errors),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presets::builtin_preset;

    #[test]
    fn github_preset_blocks_key_creation_and_enforces_wysiwys_release_rule() {
        let grant = builtin_preset("github-releases-v1", "github-release").expect("preset");
        let http = grant.http.as_ref().expect("http");

        // Blocked path `/user/keys` MUST be rejected even without trailing slash.
        assert!(evaluate_http_request(http, "POST", "api.github.com", "/user/keys", None, &[], b"{}").is_err());

        // Release creation requires WYSIWYS + target_commitish == "main".
        let headers = vec![("Content-Type".into(), "application/json; charset=utf-8".into())];
        let ok = evaluate_http_request(
            http,
            "POST",
            "api.github.com",
            "/repos/acme/app/releases",
            None,
            &headers,
            br#"{"tag_name":"v2.1.0","target_commitish":"main","draft":false}"#,
        )
        .expect("allowed release");
        assert!(ok.require_wysiwys);
        assert_eq!(ok.write_cost, 1);

        // Wrong branch rejected.
        assert!(evaluate_http_request(
            http,
            "POST",
            "api.github.com",
            "/repos/acme/app/releases",
            None,
            &headers,
            br#"{"tag_name":"v2.1.0","target_commitish":"evil"}"#,
        ).is_err());

        // Duplicate Content-Type / Content-Encoding header smuggling MUST be blocked!
        let dup_ct = vec![
            ("Content-Type".into(), "application/json".into()),
            ("content-type".into(), "text/plain".into()),
        ];
        assert!(evaluate_http_request(
            http,
            "POST",
            "api.github.com",
            "/repos/acme/app/releases",
            None,
            &dup_ct,
            br#"{"tag_name":"v2.1.0","target_commitish":"main"}"#,
        ).is_err());

        // Case-insensitive blocked_paths blocks `/USER/KEYS` too!
        assert!(
            evaluate_http_request(http, "POST", "api.github.com", "/USER/KEYS", None, &[], b"{}")
                .is_err()
        );

        // Trailing slash `/graphql/` and uppercase `/GRAPHQL` still go through GraphQL AST validation!
        let gql_evil = br#"{"query":"mutation { deleteRepository(id: 1) { ok } }"}"#;
        assert!(
            evaluate_http_request(http, "POST", "api.github.com", "/graphql/", None, &headers, gql_evil)
                .is_err()
        );
        assert!(
            evaluate_http_request(http, "POST", "api.github.com", "/GRAPHQL", None, &headers, gql_evil)
                .is_err()
        );

        // KA-H07: query string on body-constrained REST rule must be rejected by default!
        assert!(
            evaluate_http_request(
                http,
                "POST",
                "api.github.com",
                "/repos/acme/app/releases",
                Some("target_commitish=evil"),
                &headers,
                br#"{"tag_name":"v2.1.0","target_commitish":"main"}"#,
            )
            .is_err()
        );

        // KA-H04: percent-encoded blocked path on npm-publish-v1 must be rejected!
        let npm = builtin_preset("npm-publish-v1", "npm").expect("npm preset");
        let npm_http = npm.http.as_ref().expect("npm http");
        assert!(
            evaluate_http_request(
                npm_http,
                "PUT",
                "registry.npmjs.org",
                "/-/%75ser/org.couchdb.user:alice",
                None,
                &[],
                b"{}",
            )
            .is_err()
        );
    }

    #[test]
    fn circuit_breaker_trips_after_five_consecutive_errors() {
        let mut tracker = BudgetTracker::new(SessionBudgets::default());
        for _ in 0..4 {
            assert!(tracker.record_error_event().is_ok());
        }
        assert_eq!(tracker.record_error_event(), Err(PolicyError::CircuitBreakerTripped));
    }
}
