//! Path normalization, $O(T + P)$ `prefix/**` glob matching (case-sensitive for allowlists and
//! case-insensitive for `blocked_paths`), and method-override header filtering
//! (`docs/agent-access.md` §7.3 rules 1–2).

use crate::PolicyError;

/// Headers that can override HTTP method or routing target on upstream frameworks and MUST be
/// rejected or stripped unconditionally.
pub const FORBIDDEN_OVERRIDE_HEADERS: &[&str] = &[
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
];

/// Returns true if `name` (case-insensitive) is a method/URL override header.
pub fn is_forbidden_override_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    FORBIDDEN_OVERRIDE_HEADERS.contains(&lower.as_str())
}

/// Validates and normalizes an HTTP request path (without query string) at the segment level:
/// - Must start with `/` and be ASCII without control characters (`0x00..=0x20`, `0x7f`).
/// - Rejects raw `\`, space, `?`, `#`, double slashes `//`, matrix params `;`, double-encoding
///   `%25`, and case-insensitive `%2e`, `%2f`, `%5c`, `%3f`, `%23`, `%00`..`%20`, `%7f`.
/// - Rejects `.` and `..` path segments while allowing legitimate dots inside names such as
///   `/repos/acme/app/releases/v2.1.0`.
pub fn validate_request_path(raw_path: &str) -> Result<String, PolicyError> {
    if !raw_path.starts_with('/') || raw_path.len() > 4096 {
        return Err(PolicyError::InvalidPath(
            "path must start with '/' and be <= 4096 bytes",
        ));
    }
    let bytes = raw_path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b <= 0x20
            || b == 0x7f
            || matches!(b, b'\\' | b';' | b'?' | b'#')
            || !b.is_ascii()
        {
            return Err(PolicyError::InvalidPath("forbidden character in path"));
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return Err(PolicyError::InvalidPath("double slash in path"));
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err(PolicyError::InvalidPath("truncated percent-encoding"));
            }
            let hi = hex_val(bytes[i + 1]).ok_or(PolicyError::InvalidPath("invalid percent hex"))?;
            let lo = hex_val(bytes[i + 2]).ok_or(PolicyError::InvalidPath("invalid percent hex"))?;
            let decoded = (hi << 4) | lo;
            if decoded <= 0x20
                || decoded == 0x7f
                || decoded.is_ascii_alphanumeric()
                || matches!(
                    decoded,
                    b'.' | b'/' | b'\\' | b'%' | b';' | b'?' | b'#' | b'-' | b'_' | b'~'
                )
            {
                return Err(PolicyError::InvalidPath(
                    "forbidden or unreserved percent-encoded byte in path",
                ));
            }
            i += 3;
            continue;
        }
        i += 1;
    }

    for seg in raw_path[1..].split('/') {
        if seg == "." || seg == ".." {
            return Err(PolicyError::InvalidPath("dot segment in path"));
        }
    }
    Ok(raw_path.to_owned())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Evaluates `policy1` path template matching case-sensitively (§7.3 rule 1):
/// - `prefix/**` matches exact `prefix`, `prefix/`, AND any `prefix/...` subpath
/// - `*` matches a single non-empty segment
/// - Iterative $O(T + P)$ two-pointer matcher (immune to exponential multi-`**` backtracking).
pub fn path_matches(template: &str, path: &str) -> bool {
    path_matches_impl(template, path, false)
}

/// Case-insensitive variant used for `blocked_paths` so `PUT /-/USER/foo` cannot bypass `/-/user/**`.
pub fn path_matches_ci(template: &str, path: &str) -> bool {
    path_matches_impl(template, path, true)
}

fn path_matches_impl(template: &str, path: &str, case_insensitive: bool) -> bool {
    if !template.starts_with('/') || !path.starts_with('/') {
        return false;
    }
    let t_segs: Vec<&str> = template[1..].split('/').filter(|s| !s.is_empty()).collect();
    let p_segs: Vec<&str> = path[1..].split('/').filter(|s| !s.is_empty()).collect();

    let mut ti = 0usize;
    let mut pi = 0usize;
    let mut star_ti: Option<usize> = None;
    let mut star_pi = 0usize;

    while pi < p_segs.len() {
        if ti < t_segs.len() && t_segs[ti] == "**" {
            star_ti = Some(ti);
            star_pi = pi;
            ti += 1;
        } else if ti < t_segs.len()
            && (t_segs[ti] == "*"
                || if case_insensitive {
                    t_segs[ti].eq_ignore_ascii_case(p_segs[pi])
                } else {
                    t_segs[ti] == p_segs[pi]
                })
        {
            ti += 1;
            pi += 1;
        } else if let Some(s_ti) = star_ti {
            star_pi += 1;
            pi = star_pi;
            ti = s_ti + 1;
        } else {
            return false;
        }
    }

    while ti < t_segs.len() && t_segs[ti] == "**" {
        ti += 1;
    }
    ti == t_segs.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_double_star_blocks_exact_creation_endpoint() {
        assert!(path_matches("/user/keys/**", "/user/keys"));
        assert!(path_matches("/user/keys/**", "/user/keys/"));
        assert!(path_matches("/user/keys/**", "/user/keys/42"));
        assert!(!path_matches("/user/keys/**", "/user/keys2"));
        assert!(path_matches("/repos/*/releases/**", "/repos/acme/releases"));
        assert!(path_matches("/repos/*/releases/**", "/repos/acme/releases/v2.1.0"));
        assert!(path_matches_ci("/-/user/**", "/-/USER/secret"));
        // Multiple consecutive `**` run in linear time!
        assert!(path_matches("/**/**/**/**/x", "/a/b/c/d/e/f/g/h/i/j/k/x"));
        assert!(!path_matches("/**/**/**/**/x", "/a/b/c/d/e/f/g/h/i/j/k/y"));
    }

    #[test]
    fn segment_normalization_allows_version_dots_and_blocks_traversal() {
        assert!(validate_request_path("/repos/acme/app/releases/v2.1.0").is_ok());
        assert!(validate_request_path("/v1/refunds").is_ok());
        assert!(validate_request_path("/repos/acme/../user/keys").is_err());
        assert!(validate_request_path("/repos/./keys").is_err());
        assert!(validate_request_path("/repos/%2e%2e/keys").is_err());
        assert!(validate_request_path("/repos/%2E%2E/keys").is_err());
        assert!(validate_request_path("/repos/%2Fkeys").is_err());
        assert!(validate_request_path("/repos/%252e/keys").is_err());
        assert!(validate_request_path("/repos//keys").is_err());
        assert!(validate_request_path("/repos/app;bypass=1").is_err());
        assert!(validate_request_path("/repos\\keys").is_err());
        assert!(validate_request_path("/repos/with space").is_err());
        assert!(validate_request_path("/repos/with?query").is_err());
        assert!(validate_request_path("/repos/with#frag").is_err());
        assert!(validate_request_path("/repos/with%3fquery").is_err());
        assert!(validate_request_path("/repos/with%23frag").is_err());
        // KA-H04: percent-encoded RFC 3986 unreserved characters must be rejected so
        // `/-/user/**`, `/-/npm/v1/tokens/**`, and `/graphql` cannot be bypassed.
        assert!(validate_request_path("/-/%75ser/org.couchdb.user:alice").is_err());
        assert!(validate_request_path("/-/npm/v1/%74okens").is_err());
        assert!(validate_request_path("/%67raphql").is_err());
        assert!(validate_request_path("/%2D/user/x").is_err());
        assert!(validate_request_path("/repos/%30").is_err());
        assert!(validate_request_path("/repos/%5f").is_err());
        assert!(validate_request_path("/repos/%7e").is_err());
        // Non-unreserved safe percent-encodings (e.g. `@` as `%40`, `+` as `%2B`) stay allowed.
        assert!(validate_request_path("/%40acme/pkg").is_ok());
        assert!(validate_request_path("/items/a%2Bb").is_ok());
    }

    #[test]
    fn method_override_headers_are_detected() {
        assert!(is_forbidden_override_header("X-HTTP-Method-Override"));
        assert!(is_forbidden_override_header("x-original-url"));
        assert!(!is_forbidden_override_header("content-type"));
    }
}
