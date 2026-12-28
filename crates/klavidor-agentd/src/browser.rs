//! Clean-Room Browser Manager (`docs/agent-access.md` §9.5):
//! - Concurrency cap (default 3 sessions/runner) + 128 MiB `tmpfs` bound.
//! - Hardened Chromium command-line flags (`--proxy-bypass-list="<-loopback>"`, WebRTC UDP/QUIC
//!   disabled, `--disk-cache-size=1`, BFCache off, site isolation on, no extensions/autofill).
//! - Handover predicate evaluator (`postLoginUrlPatterns` OR human `[ Done — Hand Over ]`) so
//!   overlapping `signInHosts`/`postLoginHosts` never hand over during CAPTCHA/MFA/OAuth.
//! - Semantic accessibility tree redactor (strips password/cc/otp/script values, caps at 1,500
//!   nodes and 512 B/node, scrubs secrets, sets `untrusted_content: true`).
//! - `https://`-only, no-userinfo, port-443 `postLoginHosts` `goto` guard.
//! - Strict CDP allowlist + cookie/storage/eval prohibition when `allowRawCdp: true`.

use std::sync::Arc;

use regex::RegexBuilder;
use tokio::sync::Semaphore;
use url::Url;

use klavidor_agent_ipc::{AccessibilityNode, ErrorCode, IpcErrorBody};
use klavidor_agent_policy::BrowserPolicy;

use crate::scrubber::SecretScrubber;

/// Maximum concurrent clean-room browser sessions per runner (guards workstation RAM).
pub const MAX_CONCURRENT_BROWSERS: usize = 3;
/// Maximum accessibility nodes returned in one `snapshot` call.
pub const MAX_SNAPSHOT_NODES: usize = 1_500;
/// Maximum UTF-8 bytes per accessibility node label.
pub const MAX_NODE_NAME_BYTES: usize = 512;

/// Strict allowlist of safe CDP methods when `allowRawCdp: true` (`§9.5` rule 4).
/// Explicitly excludes `Browser.*`, `DOM.setFileInputFiles`, `DOM.describeNode`, `DOM.getDocument`,
/// `Page.captureScreenshot`, `Network.getAllCookies`, `Network.getCookies`, `Storage.*`,
/// `DOMStorage.*`, `IndexedDB.*`, `Runtime.evaluate`, `Target.createTarget`,
/// `Target.exposeDevToolsProtocol`, `Security.setIgnoreCertificateErrors`, and `WebAuthn.*`.
const ALLOWED_CDP_METHODS: &[&str] = &[
    "Accessibility.getFullAXTree",
    "DOM.querySelector",
    "DOM.querySelectorAll",
    "Input.dispatchKeyEvent",
    "Input.dispatchMouseEvent",
    "Input.insertText",
    "Page.getFrameTree",
    "Page.navigate",
    "Page.reload",
];

/// Manages clean-room browser concurrency and security invariants.
#[derive(Clone, Debug)]
pub struct CleanRoomManager {
    permits: Arc<Semaphore>,
}

impl Default for CleanRoomManager {
    fn default() -> Self {
        Self::new(MAX_CONCURRENT_BROWSERS)
    }
}

impl CleanRoomManager {
    pub fn new(max_concurrent: usize) -> Self {
        CleanRoomManager {
            permits: Arc::new(Semaphore::new(max_concurrent.max(1))),
        }
    }

    pub fn try_acquire(&self) -> Result<tokio::sync::OwnedSemaphorePermit, IpcErrorBody> {
        Arc::clone(&self.permits)
            .try_acquire_owned()
            .map_err(|_| IpcErrorBody {
                code: ErrorCode::Busy,
                message: "maximum concurrent clean-room browser sessions reached".into(),
                retryable: true,
                retry_after_sec: Some(10),
            })
    }

    /// Builds hardened Chromium arguments for a separate-UID clean-room profile (`§9.5`).
    pub fn hardened_chromium_args(user_data_dir: &str, proxy_endpoint: &str) -> Vec<String> {
        vec![
            format!("--user-data-dir={user_data_dir}"),
            format!("--proxy-server={proxy_endpoint}"),
            // Critical: prevent Chromium from bypassing proxy for localhost/127.0.0.1/[::1]!
            "--proxy-bypass-list=<-loopback>".into(),
            "--disk-cache-size=1".into(),
            "--media-cache-size=1".into(),
            "--disable-features=BackForwardCache,PasswordManagerOnboarding,AutofillServerCommunication".into(),
            "--site-per-process".into(),
            "--disable-extensions".into(),
            "--no-first-run".into(),
            "--disable-sync".into(),
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
            "--disable-quic".into(),
            "--disable-background-networking".into(),
        ]
    }
}

/// Validates a `browser_action(action: "goto")` target URL strictly against `https://`, port 443,
/// no userinfo credentials, and `policy.post_login_hosts`.
pub fn validate_browser_goto(policy: &BrowserPolicy, raw_url: &str) -> Result<Url, IpcErrorBody> {
    let url = Url::parse(raw_url).map_err(|_| blocked("malformed browser URL"))?;
    if url.scheme() != "https" {
        return Err(blocked(
            "browser goto requires https:// scheme (javascript:/file: blocked)",
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(blocked("browser URL credentials (userinfo) are forbidden"));
    }
    if url.port_or_known_default() != Some(443) {
        return Err(blocked("browser goto requires standard HTTPS port 443"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| blocked("browser URL missing host"))?
        .to_ascii_lowercase();
    if !policy
        .post_login_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&host))
    {
        return Err(blocked(&format!("host '{host}' not in postLoginHosts")));
    }
    Ok(url)
}

/// Evaluates whether a sign-in session is ready for handover to the agent without prematurely
/// handing over during a same-host CAPTCHA/2FA/OAuth screen.
pub fn is_ready_for_handover(
    policy: &BrowserPolicy,
    current_url: &str,
    human_confirmed_done: bool,
) -> bool {
    if human_confirmed_done {
        return validate_browser_goto(policy, current_url).is_ok();
    }
    let Ok(url) = validate_browser_goto(policy, current_url) else {
        return false;
    };
    if policy.post_login_url_patterns.is_empty() {
        let path_lower = url.path().to_ascii_lowercase();
        const AUTH_SEGMENTS: &[&str] = &[
            "/login",
            "/signin",
            "/sign-in",
            "/session",
            "/two-factor",
            "/2fa",
            "/mfa",
            "/otp",
            "/oauth",
            "/sso",
            "/verify",
            "/checkpoint",
            "/challenge",
            "/captcha",
        ];
        return !AUTH_SEGMENTS.iter().any(|s| path_lower.contains(s));
    }
    policy.post_login_url_patterns.iter().any(|pat| {
        RegexBuilder::new(pat)
            .size_limit(256 * 1024)
            .build()
            .map(|re| re.is_match(url.as_str()))
            .unwrap_or(false)
    })
}

/// Validates a Class A passkey WebAuthn request strictly against `policy.sign_in_hosts`:
/// exact HTTPS origin host match ONLY (no `rpId` suffix matching; `cross_origin` rejected!).
pub fn validate_passkey_origin(
    policy: &BrowserPolicy,
    origin: &str,
    cross_origin: bool,
) -> Result<(), IpcErrorBody> {
    if cross_origin {
        return Err(blocked("cross-origin/iframe passkey requests are forbidden"));
    }
    let url = Url::parse(origin).map_err(|_| blocked("invalid passkey origin"))?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port_or_known_default() != Some(443)
    {
        return Err(blocked("passkey origin must be canonical https://"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| blocked("passkey origin missing host"))?
        .to_ascii_lowercase();
    if !policy
        .sign_in_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&host))
    {
        return Err(blocked("passkey origin host does not exactly match signInHosts"));
    }
    Ok(())
}

/// Validates a cross-origin `<form action="...">` target during semantic page actions.
pub fn validate_form_action(policy: &BrowserPolicy, action_url: &str) -> Result<(), IpcErrorBody> {
    if !policy.block_cross_origin_forms {
        return Ok(());
    }
    validate_browser_goto(policy, action_url).map(|_| ())
}

/// Parameter-aware strict validation for raw CDP JSON-RPC calls when `allowRawCdp: true` (`§9.5`).
pub fn validate_cdp_call(
    policy: &BrowserPolicy,
    method: &str,
    params: &serde_json::Value,
) -> Result<(), IpcErrorBody> {
    if !policy.allow_raw_cdp {
        return Err(blocked("raw CDP is disabled by browser policy"));
    }
    if !ALLOWED_CDP_METHODS.contains(&method) {
        return Err(blocked(&format!("CDP method '{method}' is not allowlisted")));
    }
    if !params.is_object() && !params.is_null() {
        return Err(blocked("CDP params must be a JSON object or null"));
    }
    match method {
        "Page.navigate" => {
            let url = params
                .get("url")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| blocked("Page.navigate requires string 'url' parameter"))?;
            validate_browser_goto(policy, url)?;
        }
        "Page.reload" if params.get("scriptToEvaluateOnLoad").is_some() => {
            return Err(blocked(
                "Page.reload scriptToEvaluateOnLoad is forbidden",
            ));
        }
        _ => {}
    }
    Ok(())
}

/// Redacts sensitive inputs (`password`, `cc-*`, `one-time-code`, including multi-token WHATWG
/// `autocomplete` hints like `"billing cc-number"`), scrubs active secrets, caps each node's label
/// at 512 bytes, and truncates snapshots to `MAX_SNAPSHOT_NODES` (`§9.5`).
pub fn sanitize_accessibility_snapshot(
    raw_nodes: Vec<(String, String, String, Option<String>)>,
    scrubber: Option<&SecretScrubber>,
) -> Vec<AccessibilityNode> {
    raw_nodes
        .into_iter()
        .take(MAX_SNAPSHOT_NODES)
        .map(|(ref_id, role, name, input_hint)| {
            let hint_lower = input_hint.unwrap_or_default().to_ascii_lowercase();
            let role_lower = role.to_ascii_lowercase();
            let sensitive_hint = hint_lower.split_ascii_whitespace().any(|tok| {
                tok == "password"
                    || tok.starts_with("cc-")
                    || tok == "one-time-code"
                    || tok == "current-password"
                    || tok == "new-password"
            });
            let sensitive = role_lower == "password" || sensitive_hint;
            if sensitive {
                AccessibilityNode {
                    ref_id,
                    role,
                    name: "[REDACTED_SENSITIVE_INPUT]".into(),
                    redacted: true,
                }
            } else {
                let mut clean = if let Some(sc) = scrubber {
                    let (out, hit) = sc.scrub_all(name.as_bytes());
                    if hit {
                        String::from_utf8_lossy(&out).into_owned()
                    } else {
                        name
                    }
                } else {
                    name
                };
                if clean.len() > MAX_NODE_NAME_BYTES {
                    let mut end = MAX_NODE_NAME_BYTES;
                    while end > 0 && !clean.is_char_boundary(end) {
                        end -= 1;
                    }
                    clean.truncate(end);
                }
                AccessibilityNode {
                    ref_id,
                    role,
                    name: clean,
                    redacted: false,
                }
            }
        })
        .collect()
}

/// Checks whether a local Wayland display exists for isolated human CAPTCHA takeover; fails fast
/// with `human_takeover_unavailable` on headless/SSH hosts (`§9.5` rule 3).
pub fn check_takeover_display_available() -> Result<String, IpcErrorBody> {
    if let Ok(wd) = std::env::var("WAYLAND_DISPLAY")
        && !wd.is_empty()
    {
        return Ok(wd);
    }
    Err(IpcErrorBody {
        code: ErrorCode::HumanTakeoverUnavailable,
        message: "CAPTCHA/2FA human takeover requires a local Wayland display session".into(),
        retryable: false,
        retry_after_sec: None,
    })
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

    fn github_browser_policy() -> BrowserPolicy {
        BrowserPolicy {
            sign_in_hosts: vec!["github.com".into()],
            post_login_hosts: vec!["github.com".into(), "uploads.github.com".into()],
            post_login_url_patterns: vec![],
            allow_raw_cdp: false,
            allow_downloads: false,
            allow_clipboard: false,
            block_cross_origin_forms: true,
            max_actions: 200,
        }
    }

    #[test]
    fn blocks_javascript_goto_same_host_premature_handover_and_dangerous_cdp() {
        let pol = github_browser_policy();
        assert!(validate_browser_goto(&pol, "javascript:alert(document.cookie)").is_err());
        assert!(validate_browser_goto(&pol, "file:///var/lib/klavidor-agent/key").is_err());
        assert!(validate_browser_goto(&pol, "https://evil.com/phish").is_err());
        assert!(validate_browser_goto(&pol, "https://user:pass@github.com/acme").is_err());
        assert!(validate_browser_goto(&pol, "https://github.com:8443/acme").is_err());
        assert!(validate_browser_goto(&pol, "https://github.com/acme/app").is_ok());

        assert!(!is_ready_for_handover(&pol, "https://github.com/login", false));
        assert!(!is_ready_for_handover(&pol, "https://github.com/sessions/two-factor", false));
        assert!(!is_ready_for_handover(&pol, "https://github.com/oauth/authorize", false));
        assert!(is_ready_for_handover(&pol, "https://github.com/acme/app/releases", false));

        assert!(validate_passkey_origin(&pol, "https://github.com", false).is_ok());
        assert!(validate_passkey_origin(&pol, "https://sub.github.com", false).is_err());
        assert!(validate_passkey_origin(&pol, "https://github.com", true).is_err());

        let mut cdp_pol = pol.clone();
        cdp_pol.allow_raw_cdp = true;
        assert!(validate_cdp_call(&pol, "Page.navigate", &serde_json::json!({"url": "https://github.com/acme"})).is_err());
        assert!(validate_cdp_call(&cdp_pol, "DOM.setFileInputFiles", &serde_json::json!({})).is_err());
        assert!(validate_cdp_call(&cdp_pol, "DOM.describeNode", &serde_json::json!({})).is_err());
        assert!(validate_cdp_call(&cdp_pol, "DOM.getDocument", &serde_json::json!({})).is_err());
        assert!(validate_cdp_call(&cdp_pol, "Page.captureScreenshot", &serde_json::json!({})).is_err());
        assert!(validate_cdp_call(&cdp_pol, "Browser.getVersion", &serde_json::json!({})).is_err());
        assert!(validate_cdp_call(&cdp_pol, "Network.getAllCookies", &serde_json::json!({})).is_err());
        assert!(validate_cdp_call(&cdp_pol, "Runtime.evaluate", &serde_json::json!({})).is_err());
        assert!(validate_cdp_call(&cdp_pol, "WebAuthn.addVirtualAuthenticator", &serde_json::json!({})).is_err());
        // KA-M10: Page.navigate rejects javascript:, file:, evil hosts, and missing url!
        assert!(validate_cdp_call(&cdp_pol, "Page.navigate", &serde_json::json!({"url": "javascript:alert(1)"})).is_err());
        assert!(validate_cdp_call(&cdp_pol, "Page.navigate", &serde_json::json!({"url": "file:///etc/passwd"})).is_err());
        assert!(validate_cdp_call(&cdp_pol, "Page.navigate", &serde_json::json!({"url": "https://evil.com/"})).is_err());
        assert!(validate_cdp_call(&cdp_pol, "Page.navigate", &serde_json::json!({})).is_err());
        assert!(validate_cdp_call(&cdp_pol, "Page.navigate", &serde_json::json!({"url": "https://github.com/acme"})).is_ok());
        assert!(validate_cdp_call(&cdp_pol, "Page.reload", &serde_json::json!({"scriptToEvaluateOnLoad": "alert(1)"})).is_err());

        let nodes = sanitize_accessibility_snapshot(
            vec![
                (
                    "e1".into(),
                    "textbox".into(),
                    "secret123".into(),
                    Some("current-password".into()),
                ),
                ("e2".into(), "button".into(), "Sign in".into(), None),
                (
                    "e3".into(),
                    "textbox".into(),
                    "4111111111111111".into(),
                    Some("section-main billing cc-number".into()),
                ),
            ],
            None,
        );
        assert!(nodes[0].redacted);
        assert_eq!(nodes[0].name, "[REDACTED_SENSITIVE_INPUT]");
        assert!(!nodes[1].redacted);
        assert!(nodes[2].redacted);
        assert_eq!(nodes[2].name, "[REDACTED_SENSITIVE_INPUT]");
    }
}
