//! Strict `bodyConstraints` evaluator for BOTH `application/json` (post-`\uXXXX` duplicate-key
//! rejection, exact arbitrary-precision decimal comparisons with zero `f64` drift, strict array
//! `/*` wildcards, linear-time Thompson-NFA regex with compiled NFA size cap, canonical
//! re-serialization) AND `application/x-www-form-urlencoded` (Stripe & OAuth)
//! (`docs/agent-access.md` §7.3 rule 3).

use std::cmp::Ordering;
use std::collections::BTreeMap;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::PolicyError;

/// Maximum compiled NFA/DFA memory for user-supplied policy regexes (256 KiB).
const REGEX_SIZE_LIMIT_BYTES: usize = 256 * 1024;

/// Body encoding required when `bodyConstraints` or `summaryFields` is configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyEncoding {
    Json,
    FormUrlencoded,
}

/// Supported comparison operators for `bodyConstraints`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConstraintOp {
    Eq,
    Neq,
    Lte,
    Gte,
    In,
    NotIn,
    Regex,
    Absent,
}

/// A single declarative constraint over a JSON Pointer (with optional `/*` array wildcard)
/// or form field key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BodyConstraintRule {
    pub pointer: String,
    pub op: ConstraintOp,
    #[serde(default)]
    pub value: Value,
}

/// Declarative body constraint block attached to a `RestRule`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BodyConstraints {
    pub encoding: BodyEncoding,
    #[serde(default, alias = "allowedPlusJsonTypes")]
    pub allowed_plus_json_types: Vec<String>,
    #[serde(default)]
    pub rules: Vec<BodyConstraintRule>,
}

/// Result of validating and canonically re-serializing a request body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedBody {
    pub canonical_bytes: Vec<u8>,
    pub canonical_content_type: Option<String>,
    pub summary_fields: Vec<(String, String)>,
}

/// Exact internal JSON AST preserving raw numeric token strings so decimals/exponents NEVER suffer
/// IEEE-754 `f64` rounding drift during constraint evaluation or canonical re-serialization.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ExactJson {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<ExactJson>),
    Object(BTreeMap<String, ExactJson>),
}

/// Checks normalized media type and evaluates `bodyConstraints`, extracting WYSIWYS `summaryFields`
/// and canonically re-serializing the validated body.
pub fn validate_body(
    constraints: Option<&BodyConstraints>,
    summary_fields: &[String],
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    raw_body: &[u8],
) -> Result<ValidatedBody, PolicyError> {
    if constraints.is_none() && summary_fields.is_empty() {
        return Ok(ValidatedBody {
            canonical_bytes: raw_body.to_vec(),
            canonical_content_type: None,
            summary_fields: Vec::new(),
        });
    }

    // Outbound Content-Encoding is unconditionally forbidden when body inspection is required.
    if let Some(ce) = content_encoding
        && !ce.trim().is_empty()
        && !ce.trim().eq_ignore_ascii_case("identity")
    {
        return Err(PolicyError::BodyConstraint(
            "outbound Content-Encoding is forbidden on constrained endpoints".into(),
        ));
    }

    let encoding = match constraints {
        Some(c) => c.encoding,
        None => {
            if let Some(ct) = content_type {
                let (media, _) = normalize_media_type(ct)?;
                if media == "application/x-www-form-urlencoded" {
                    BodyEncoding::FormUrlencoded
                } else {
                    BodyEncoding::Json
                }
            } else {
                BodyEncoding::Json
            }
        }
    };

    match encoding {
        BodyEncoding::Json => validate_json_body(constraints, summary_fields, content_type, raw_body),
        BodyEncoding::FormUrlencoded => {
            validate_form_body(constraints, summary_fields, content_type, raw_body)
        }
    }
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'`' | b'|' | b'~'
        )
}

/// Strictly parses `"type/subtype; charset=utf-8"` into `(lower_media_type, optional_charset_lower)`.
/// Rejects commas, control/non-visible bytes, malformed parameters, and duplicate `charset` params.
pub fn normalize_media_type(raw: &str) -> Result<(String, Option<String>), PolicyError> {
    if raw.is_empty() || raw.len() > 256 {
        return Err(PolicyError::BodyConstraint("invalid Content-Type length".into()));
    }
    if raw
        .bytes()
        .any(|b| (b < 0x20 && b != b'\t') || b >= 0x7f || b == b',')
    {
        return Err(PolicyError::BodyConstraint(
            "forbidden character or comma in Content-Type".into(),
        ));
    }
    let mut parts = raw.split(';');
    let media_raw = parts.next().unwrap_or("").trim();
    let Some((t, st)) = media_raw.split_once('/') else {
        return Err(PolicyError::BodyConstraint("malformed media type".into()));
    };
    if t.is_empty()
        || st.is_empty()
        || !t.bytes().all(is_http_token_byte)
        || !st.bytes().all(is_http_token_byte)
    {
        return Err(PolicyError::BodyConstraint("invalid media type token".into()));
    }
    let media = format!("{}/{}", t.to_ascii_lowercase(), st.to_ascii_lowercase());
    let mut charset: Option<String> = None;
    for p in parts {
        let p = p.trim();
        if p.is_empty() {
            return Err(PolicyError::BodyConstraint(
                "empty parameter in Content-Type".into(),
            ));
        }
        let Some((k_raw, v_raw)) = p.split_once('=') else {
            return Err(PolicyError::BodyConstraint(
                "malformed parameter in Content-Type".into(),
            ));
        };
        let k = k_raw.trim();
        let v = v_raw.trim();
        if k.is_empty() || !k.bytes().all(is_http_token_byte) || v.is_empty() {
            return Err(PolicyError::BodyConstraint(
                "invalid parameter in Content-Type".into(),
            ));
        }
        let unquoted = if v.starts_with('"') || v.ends_with('"') {
            if v.len() < 2 || !v.starts_with('"') || !v.ends_with('"') {
                return Err(PolicyError::BodyConstraint(
                    "unterminated quoted Content-Type parameter".into(),
                ));
            }
            let inner = &v[1..v.len() - 1];
            if inner.contains('"') || inner.contains('\\') {
                return Err(PolicyError::BodyConstraint(
                    "invalid escape/quote in Content-Type parameter".into(),
                ));
            }
            inner
        } else {
            if !v.bytes().all(is_http_token_byte) {
                return Err(PolicyError::BodyConstraint(
                    "invalid unquoted Content-Type parameter value".into(),
                ));
            }
            v
        };
        if k.eq_ignore_ascii_case("charset") {
            if charset.is_some() {
                return Err(PolicyError::BodyConstraint(
                    "duplicate charset parameter in Content-Type".into(),
                ));
            }
            charset = Some(unquoted.to_ascii_lowercase());
        }
    }
    Ok((media, charset))
}

fn validate_json_body(
    constraints: Option<&BodyConstraints>,
    summary_fields: &[String],
    content_type: Option<&str>,
    raw_body: &[u8],
) -> Result<ValidatedBody, PolicyError> {
    let ct = content_type.ok_or_else(|| PolicyError::BodyConstraint("missing Content-Type".into()))?;
    let (media, charset) = normalize_media_type(ct)?;
    let extra_allowed = constraints
        .map(|c| c.allowed_plus_json_types.as_slice())
        .unwrap_or(&[]);
    if media != "application/json" && !extra_allowed.iter().any(|a| a.eq_ignore_ascii_case(&media)) {
        return Err(PolicyError::BodyConstraint(format!(
            "expected application/json, got {media}"
        )));
    }
    let has_charset = if let Some(cs) = charset {
        if cs != "utf-8" && cs != "utf8" {
            return Err(PolicyError::BodyConstraint(format!("unsupported charset {cs}")));
        }
        true
    } else {
        false
    };
    let canonical_ct = if has_charset {
        format!("{media}; charset=utf-8")
    } else {
        media
    };

    // Reject UTF-8 BOM and strictly parse with post-\uXXXX duplicate-key rejection.
    if raw_body.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(PolicyError::BodyConstraint("UTF-8 BOM rejected".into()));
    }
    let text = core::str::from_utf8(raw_body)
        .map_err(|_| PolicyError::BodyConstraint("invalid UTF-8 JSON body".into()))?;
    let parsed = parse_strict_exact_json(text)?;

    if let Some(c) = constraints {
        for rule in &c.rules {
            eval_json_rule(&parsed, rule)?;
        }
    }

    let mut extracted = Vec::new();
    for field in summary_fields {
        let ptr = if field.starts_with('/') {
            field.clone()
        } else {
            format!("/{field}")
        };
        if let Ok(resolved) = resolve_pointers(&parsed, &ptr, false)
            && !resolved.is_empty()
        {
            let summary = if resolved.len() == 1 {
                compact_summary_value(resolved[0])
            } else {
                const MAX_WILDCARD_SUMMARY_ITEMS: usize = 8;
                let mut parts: Vec<String> = resolved
                    .iter()
                    .take(MAX_WILDCARD_SUMMARY_ITEMS)
                    .map(|v| compact_summary_value(v))
                    .collect();
                if resolved.len() > MAX_WILDCARD_SUMMARY_ITEMS {
                    parts.push(format!(
                        "+{} more",
                        resolved.len() - MAX_WILDCARD_SUMMARY_ITEMS
                    ));
                }
                truncate_utf8(&format!("[{}]", parts.join(", ")), 128)
            };
            extracted.push((field.clone(), summary));
        }
    }

    let mut canonical_bytes = Vec::with_capacity(raw_body.len());
    write_canonical_json(&parsed, &mut canonical_bytes)?;
    Ok(ValidatedBody {
        canonical_bytes,
        canonical_content_type: Some(canonical_ct),
        summary_fields: extracted,
    })
}

fn validate_form_body(
    constraints: Option<&BodyConstraints>,
    summary_fields: &[String],
    content_type: Option<&str>,
    raw_body: &[u8],
) -> Result<ValidatedBody, PolicyError> {
    let ct = content_type.ok_or_else(|| PolicyError::BodyConstraint("missing Content-Type".into()))?;
    let (media, charset) = normalize_media_type(ct)?;
    if media != "application/x-www-form-urlencoded" {
        return Err(PolicyError::BodyConstraint(format!(
            "expected application/x-www-form-urlencoded, got {media}"
        )));
    }
    let has_charset = if let Some(cs) = charset {
        if cs != "utf-8" && cs != "utf8" {
            return Err(PolicyError::BodyConstraint(format!("unsupported charset {cs}")));
        }
        true
    } else {
        false
    };
    let canonical_ct = if has_charset {
        format!("{media}; charset=utf-8")
    } else {
        media
    };
    if raw_body.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(PolicyError::BodyConstraint("UTF-8 BOM rejected".into()));
    }
    let text = core::str::from_utf8(raw_body)
        .map_err(|_| PolicyError::BodyConstraint("invalid UTF-8 form body".into()))?;

    // Strict form parser rejecting duplicate keys!
    let mut fields: BTreeMap<String, String> = BTreeMap::new();
    if !text.is_empty() {
        for pair in text.split('&') {
            if pair.is_empty() {
                return Err(PolicyError::BodyConstraint("empty form segment".into()));
            }
            let (raw_k, raw_v) = pair
                .split_once('=')
                .ok_or_else(|| PolicyError::BodyConstraint("form pair missing '='".into()))?;
            let k = url::form_urlencoded::parse(raw_k.as_bytes())
                .next()
                .map(|(k, _)| k.into_owned())
                .unwrap_or_default();
            let v = url::form_urlencoded::parse(pair.as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
                .unwrap_or_else(|| raw_v.to_owned());
            if k.is_empty() || fields.insert(k.clone(), v).is_some() {
                return Err(PolicyError::BodyConstraint(format!(
                    "duplicate or empty form key '{k}'"
                )));
            }
        }
    }

    if let Some(c) = constraints {
        for rule in &c.rules {
            let key = rule.pointer.strip_prefix('/').unwrap_or(&rule.pointer);
            let compiled_re = compile_rule_regex(rule)?;
            match fields.get(key) {
                None => {
                    if rule.op != ConstraintOp::Absent {
                        return Err(PolicyError::BodyConstraint(format!(
                            "missing required form key '{key}'"
                        )));
                    }
                }
                Some(val_str) => {
                    if rule.op == ConstraintOp::Absent {
                        return Err(PolicyError::BodyConstraint(format!(
                            "forbidden form key '{key}' is present"
                        )));
                    }
                    eval_scalar_constraint(val_str, rule.op, &rule.value, compiled_re.as_ref(), key)?;
                }
            }
        }
    }

    let mut extracted = Vec::new();
    for field in summary_fields {
        let key = field.strip_prefix('/').unwrap_or(field);
        if let Some(v) = fields.get(key) {
            extracted.push((key.to_owned(), truncate_utf8(v, 128)));
        }
    }

    // Re-serialize canonically sorted by key.
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in &fields {
        ser.append_pair(k, v);
    }
    Ok(ValidatedBody {
        canonical_bytes: ser.finish().into_bytes(),
        canonical_content_type: Some(canonical_ct),
        summary_fields: extracted,
    })
}

/// Strict recursive-descent JSON parser returning `serde_json::Value` (rejects duplicate keys
/// AFTER `\uXXXX` unescaping, rejects lone surrogates, rejects trailing bytes, depth <= 64).
pub fn parse_strict_json(input: &str) -> Result<Value, PolicyError> {
    let exact = parse_strict_exact_json(input)?;
    exact_to_serde_value(&exact)
}

fn parse_strict_exact_json(input: &str) -> Result<ExactJson, PolicyError> {
    let mut p = StrictJsonParser {
        input,
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    p.skip_ws();
    let v = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(PolicyError::BodyConstraint("trailing bytes after JSON value".into()));
    }
    Ok(v)
}

fn exact_to_serde_value(v: &ExactJson) -> Result<Value, PolicyError> {
    Ok(match v {
        ExactJson::Null => Value::Null,
        ExactJson::Bool(b) => Value::Bool(*b),
        ExactJson::Number(s) => serde_json::from_str::<Value>(s)
            .map_err(|_| PolicyError::BodyConstraint("number out of range".into()))?,
        ExactJson::String(s) => Value::String(s.clone()),
        ExactJson::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(exact_to_serde_value(item)?);
            }
            Value::Array(out)
        }
        ExactJson::Object(map) => {
            let mut out = Map::new();
            for (k, val) in map {
                out.insert(k.clone(), exact_to_serde_value(val)?);
            }
            Value::Object(out)
        }
    })
}

fn write_canonical_json(v: &ExactJson, out: &mut Vec<u8>) -> Result<(), PolicyError> {
    match v {
        ExactJson::Null => out.extend_from_slice(b"null"),
        ExactJson::Bool(true) => out.extend_from_slice(b"true"),
        ExactJson::Bool(false) => out.extend_from_slice(b"false"),
        ExactJson::Number(n) => out.extend_from_slice(n.as_bytes()),
        ExactJson::String(s) => {
            let encoded = serde_json::to_vec(s)
                .map_err(|_| PolicyError::BodyConstraint("failed encoding JSON string".into()))?;
            out.extend_from_slice(&encoded);
        }
        ExactJson::Array(arr) => {
            out.push(b'[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(b']');
        }
        ExactJson::Object(map) => {
            out.push(b'{');
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                let k_enc = serde_json::to_vec(k)
                    .map_err(|_| PolicyError::BodyConstraint("failed encoding JSON key".into()))?;
                out.extend_from_slice(&k_enc);
                out.push(b':');
                write_canonical_json(val, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

struct StrictJsonParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<ExactJson, PolicyError> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| PolicyError::BodyConstraint("unexpected EOF in JSON".into()))?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => Ok(ExactJson::String(self.parse_string()?)),
            b't' => self.parse_lit(b"true", ExactJson::Bool(true)),
            b'f' => self.parse_lit(b"false", ExactJson::Bool(false)),
            b'n' => self.parse_lit(b"null", ExactJson::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(PolicyError::BodyConstraint("unexpected token in JSON".into())),
        }
    }

    fn parse_lit(&mut self, lit: &[u8], val: ExactJson) -> Result<ExactJson, PolicyError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(PolicyError::BodyConstraint("invalid JSON literal".into()))
        }
    }

    fn parse_object(&mut self) -> Result<ExactJson, PolicyError> {
        self.depth += 1;
        if self.depth > 64 {
            return Err(PolicyError::BodyConstraint("JSON nesting depth exceeded".into()));
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ExactJson::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(PolicyError::BodyConstraint("expected string key in JSON object".into()));
            }
            // Key is fully unescaped BEFORE duplicate detection!
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(PolicyError::BodyConstraint("expected ':' in JSON object".into()));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            if map.insert(key.clone(), val).is_some() {
                return Err(PolicyError::BodyConstraint(format!(
                    "duplicate JSON object key '{key}'"
                )));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ExactJson::Object(map));
                }
                _ => {
                    return Err(PolicyError::BodyConstraint(
                        "expected ',' or '}' in JSON object".into(),
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<ExactJson, PolicyError> {
        self.depth += 1;
        if self.depth > 64 {
            return Err(PolicyError::BodyConstraint("JSON nesting depth exceeded".into()));
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(ExactJson::Array(arr));
        }
        loop {
            arr.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(ExactJson::Array(arr));
                }
                _ => {
                    return Err(PolicyError::BodyConstraint(
                        "expected ',' or ']' in JSON array".into(),
                    ));
                }
            }
        }
    }

    /// O(N) string scanner copying contiguous unescaped spans directly from the already-validated
    /// `&'a str` (avoiding per-byte UTF-8 re-validation!).
    fn parse_string(&mut self) -> Result<String, PolicyError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let start = self.pos;
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            if self.pos > start {
                out.push_str(&self.input[start..self.pos]);
            }
            let Some(b) = self.peek() else {
                break;
            };
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self
                        .peek()
                        .ok_or_else(|| PolicyError::BodyConstraint("unterminated escape".into()))?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(PolicyError::BodyConstraint(
                                        "lone high surrogate".into(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(PolicyError::BodyConstraint(
                                        "invalid low surrogate".into(),
                                    ));
                                }
                                let cp = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| PolicyError::BodyConstraint("bad surrogate".into()))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(PolicyError::BodyConstraint(
                                    "lone low surrogate".into(),
                                ));
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    PolicyError::BodyConstraint("bad unicode escape".into())
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(PolicyError::BodyConstraint("invalid JSON escape".into())),
                    }
                }
                _ => {
                    return Err(PolicyError::BodyConstraint(
                        "unescaped control char in JSON string".into(),
                    ));
                }
            }
        }
        Err(PolicyError::BodyConstraint("unterminated JSON string".into()))
    }

    fn parse_hex4(&mut self) -> Result<u16, PolicyError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(PolicyError::BodyConstraint("truncated \\u escape".into()));
        };
        let mut val = 0u16;
        for &b in slice {
            let nibble = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(PolicyError::BodyConstraint("bad \\u hex".into())),
            };
            val = (val << 4) | nibble;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<ExactJson, PolicyError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(PolicyError::BodyConstraint("invalid JSON number".into())),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(PolicyError::BodyConstraint("invalid JSON fraction".into()));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            let exp_start = self.pos;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(PolicyError::BodyConstraint("invalid JSON exponent".into()));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            let exp_str = &self.input[exp_start..self.pos];
            let exp_val = exp_str.parse::<i64>().map_err(|_| {
                PolicyError::BodyConstraint("JSON number exponent out of bounds".into())
            })?;
            if !(-10_000..=10_000).contains(&exp_val) {
                return Err(PolicyError::BodyConstraint(
                    "JSON number exponent out of bounds".into(),
                ));
            }
        }
        let slice = &self.input[start..self.pos];
        if slice.len() > 128 {
            return Err(PolicyError::BodyConstraint("JSON number token too long".into()));
        }
        Ok(ExactJson::Number(slice.to_owned()))
    }
}

/// Resolves an RFC 6901 JSON Pointer with optional `/*` array wildcard segments.
///
/// When `strict_wildcards` is true (non-`Absent` rules), encountering `*` requires the parent to
/// be an `Array` (never silently matching a literal `"*"` object key), and every resolved element
/// along subsequent segments MUST exist (failing closed if any array element omits the constrained
/// field!).
fn resolve_pointers<'a>(
    root: &'a ExactJson,
    pointer: &str,
    strict_wildcards: bool,
) -> Result<Vec<&'a ExactJson>, PolicyError> {
    if pointer.is_empty() {
        return Ok(vec![root]);
    }
    if !pointer.starts_with('/') {
        return Err(PolicyError::BodyConstraint(
            "JSON pointer must start with '/'".into(),
        ));
    }
    let mut current = vec![root];
    let mut saw_wildcard = false;
    for raw_seg in pointer[1..].split('/') {
        let seg = raw_seg.replace("~1", "/").replace("~0", "~");
        let mut next = Vec::new();
        for val in current {
            if seg == "*" {
                saw_wildcard = true;
                match val {
                    ExactJson::Array(arr) => {
                        if strict_wildcards && arr.is_empty() {
                            return Err(PolicyError::BodyConstraint(format!(
                                "array at '{pointer}' is empty"
                            )));
                        }
                        for item in arr {
                            next.push(item);
                        }
                    }
                    _ => {
                        if strict_wildcards {
                            return Err(PolicyError::BodyConstraint(format!(
                                "wildcard segment in '{pointer}' requires JSON array"
                            )));
                        }
                    }
                }
                continue;
            }
            match val {
                ExactJson::Object(map) => {
                    if let Some(child) = map.get(&seg) {
                        next.push(child);
                    } else if strict_wildcards && saw_wildcard {
                        return Err(PolicyError::BodyConstraint(format!(
                            "array element missing required field '{seg}' in '{pointer}'"
                        )));
                    }
                }
                ExactJson::Array(arr) => {
                    if let Ok(idx) = seg.parse::<usize>()
                        && let Some(item) = arr.get(idx)
                    {
                        next.push(item);
                    } else if strict_wildcards && saw_wildcard {
                        return Err(PolicyError::BodyConstraint(format!(
                            "array element missing index '{seg}' in '{pointer}'"
                        )));
                    }
                }
                _ => {
                    if strict_wildcards && saw_wildcard {
                        return Err(PolicyError::BodyConstraint(format!(
                            "array element has incompatible type for '{seg}' in '{pointer}'"
                        )));
                    }
                }
            }
        }
        current = next;
        if current.is_empty() {
            break;
        }
    }
    Ok(current)
}

fn compile_rule_regex(rule: &BodyConstraintRule) -> Result<Option<Regex>, PolicyError> {
    if rule.op != ConstraintOp::Regex {
        return Ok(None);
    }
    let pat = rule
        .value
        .as_str()
        .ok_or_else(|| PolicyError::BodyConstraint("'regex' requires string pattern".into()))?;
    if pat.len() > 256 {
        return Err(PolicyError::BodyConstraint("regex pattern too long".into()));
    }
    let re = RegexBuilder::new(pat)
        .size_limit(REGEX_SIZE_LIMIT_BYTES)
        .build()
        .map_err(|_| PolicyError::BodyConstraint("invalid or overly complex regex pattern".into()))?;
    Ok(Some(re))
}

fn eval_json_rule(root: &ExactJson, rule: &BodyConstraintRule) -> Result<(), PolicyError> {
    let strict = rule.op != ConstraintOp::Absent;
    let matches = resolve_pointers(root, &rule.pointer, strict)?;
    if matches.is_empty() {
        if rule.op == ConstraintOp::Absent {
            return Ok(());
        }
        return Err(PolicyError::BodyConstraint(format!(
            "missing required pointer '{}'",
            rule.pointer
        )));
    }
    if rule.op == ConstraintOp::Absent {
        return Err(PolicyError::BodyConstraint(format!(
            "forbidden pointer '{}' is present",
            rule.pointer
        )));
    }
    // Compile regex ONCE per rule (outside array element loop!).
    let compiled_re = compile_rule_regex(rule)?;
    for val in matches {
        eval_json_value(val, rule.op, &rule.value, compiled_re.as_ref(), &rule.pointer)?;
    }
    Ok(())
}

fn eval_json_value(
    actual: &ExactJson,
    op: ConstraintOp,
    expected: &Value,
    compiled_re: Option<&Regex>,
    label: &str,
) -> Result<(), PolicyError> {
    match op {
        ConstraintOp::Eq => {
            if !values_equal_exact(actual, expected) {
                return Err(PolicyError::BodyConstraint(format!(
                    "'{label}' failed eq constraint"
                )));
            }
        }
        ConstraintOp::Neq => {
            if expected.is_number() && exact_decimal_from_actual(actual).is_none() {
                return Err(PolicyError::BodyConstraint(format!(
                    "'{label}' must be numeric for numeric neq constraint"
                )));
            }
            if values_equal_exact(actual, expected) {
                return Err(PolicyError::BodyConstraint(format!(
                    "'{label}' failed neq constraint"
                )));
            }
        }
        ConstraintOp::Lte => {
            let ord = compare_numeric_values(actual, expected)
                .ok_or_else(|| PolicyError::BodyConstraint(format!("'{label}' not numeric")))?;
            if ord == Ordering::Greater {
                return Err(PolicyError::BodyConstraint(format!(
                    "'{label}' exceeded lte limit"
                )));
            }
        }
        ConstraintOp::Gte => {
            let ord = compare_numeric_values(actual, expected)
                .ok_or_else(|| PolicyError::BodyConstraint(format!("'{label}' not numeric")))?;
            if ord == Ordering::Less {
                return Err(PolicyError::BodyConstraint(format!(
                    "'{label}' below gte limit"
                )));
            }
        }
        ConstraintOp::In => {
            let list = expected
                .as_array()
                .ok_or_else(|| PolicyError::BodyConstraint("'in' requires array".into()))?;
            if !list.iter().any(|item| values_equal_exact(actual, item)) {
                return Err(PolicyError::BodyConstraint(format!(
                    "'{label}' not in allowed set"
                )));
            }
        }
        ConstraintOp::NotIn => {
            let list = expected
                .as_array()
                .ok_or_else(|| PolicyError::BodyConstraint("'not_in' requires array".into()))?;
            if !list.is_empty()
                && list.iter().all(Value::is_number)
                && exact_decimal_from_actual(actual).is_none()
            {
                return Err(PolicyError::BodyConstraint(format!(
                    "'{label}' must be numeric for numeric not_in constraint"
                )));
            }
            if matches!(actual, ExactJson::Number(_)) && exact_decimal_from_actual(actual).is_none() {
                return Err(PolicyError::BodyConstraint(format!(
                    "'{label}' has unparseable numeric value"
                )));
            }
            if list.iter().any(|item| values_equal_exact(actual, item)) {
                return Err(PolicyError::BodyConstraint(format!(
                    "'{label}' in forbidden set"
                )));
            }
        }
        ConstraintOp::Regex => {
            let ExactJson::String(text) = actual else {
                return Err(PolicyError::BodyConstraint(format!("'{label}' not a string")));
            };
            let re = compiled_re
                .ok_or_else(|| PolicyError::BodyConstraint("missing compiled regex".into()))?;
            if !re.is_match(text) {
                return Err(PolicyError::BodyConstraint(format!(
                    "'{label}' failed regex constraint"
                )));
            }
        }
        ConstraintOp::Absent => unreachable!(),
    }
    Ok(())
}

fn eval_scalar_constraint(
    actual_str: &str,
    op: ConstraintOp,
    expected: &Value,
    compiled_re: Option<&Regex>,
    label: &str,
) -> Result<(), PolicyError> {
    let expects_number = matches!(op, ConstraintOp::Lte | ConstraintOp::Gte)
        || (expected.is_number() && matches!(op, ConstraintOp::Eq | ConstraintOp::Neq))
        || (matches!(op, ConstraintOp::In | ConstraintOp::NotIn)
            && expected
                .as_array()
                .is_some_and(|arr| arr.iter().any(Value::is_number)));

    let coerced = if expects_number {
        if parse_decimal_components(actual_str).is_none() {
            return Err(PolicyError::BodyConstraint(format!(
                "'{label}' expected valid decimal number"
            )));
        }
        ExactJson::Number(actual_str.trim().to_owned())
    } else {
        ExactJson::String(actual_str.to_owned())
    };
    eval_json_value(&coerced, op, expected, compiled_re, label)
}

/// Arbitrary-precision exact decimal representation `(negative, significant_digits, exponent_of_first_digit)`.
/// Zero is normalized to `(false, "", 0)`.
///
/// Value = `(-1)^neg * 0.<digits> * 10^scale` where `digits` has NO leading or trailing zeros!
/// This gives 100% exact comparison for arbitrarily large integers, arbitrary decimal places
/// (`5000.0000000000001 > 5000`), and scientific notation (`50000.000001e-1 > 5000`) with ZERO
/// `f64` rounding and ZERO truncating division!
#[derive(Clone, Debug, PartialEq, Eq)]
struct ExactDecimal {
    neg: bool,
    digits: String,
    scale: i64,
}

fn parse_decimal_components(raw: &str) -> Option<ExactDecimal> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 128 {
        return None;
    }
    let (neg, rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let (mant, exp_raw): (&str, Option<&str>) = match rest.split_once(['e', 'E']) {
        Some((m, e_str)) => (m, Some(e_str)),
        None => (rest, None),
    };
    let (whole, frac) = match mant.split_once('.') {
        Some((w, f)) => {
            if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (w, f)
        }
        None => (mant, ""),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    // Validate exponent syntax before checking zero mantissa.
    if let Some(e_str) = exp_raw {
        let digits_part = e_str
            .strip_prefix('+')
            .or_else(|| e_str.strip_prefix('-'))
            .unwrap_or(e_str);
        if digits_part.is_empty() || !digits_part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }

    let mut all_digits = String::with_capacity(whole.len() + frac.len());
    all_digits.push_str(whole);
    all_digits.push_str(frac);

    let leading_zeros = all_digits.bytes().take_while(|&b| b == b'0').count();
    if leading_zeros == all_digits.len() {
        return Some(ExactDecimal {
            neg: false,
            digits: String::new(),
            scale: 0,
        });
    }

    let exp_val = match exp_raw {
        Some(e_str) => {
            let e = e_str.parse::<i64>().ok()?;
            if !(-10_000..=10_000).contains(&e) {
                return None;
            }
            e
        }
        None => 0,
    };

    let trimmed = all_digits[leading_zeros..].trim_end_matches('0');
    let scale = (whole.len() as i64)
        .checked_sub(leading_zeros as i64)?
        .checked_add(exp_val)?;

    Some(ExactDecimal {
        neg,
        digits: trimmed.to_owned(),
        scale,
    })
}

fn compare_exact_decimals(a: &ExactDecimal, b: &ExactDecimal) -> Ordering {
    let a_zero = a.digits.is_empty();
    let b_zero = b.digits.is_empty();
    if a_zero && b_zero {
        return Ordering::Equal;
    }
    if a_zero {
        return if b.neg { Ordering::Greater } else { Ordering::Less };
    }
    if b_zero {
        return if a.neg { Ordering::Less } else { Ordering::Greater };
    }
    match (a.neg, b.neg) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        (false, false) => a.scale.cmp(&b.scale).then_with(|| a.digits.cmp(&b.digits)),
        (true, true) => b.scale.cmp(&a.scale).then_with(|| b.digits.cmp(&a.digits)),
    }
}

fn exact_decimal_from_actual(v: &ExactJson) -> Option<ExactDecimal> {
    match v {
        ExactJson::Number(s) => parse_decimal_components(s),
        _ => None,
    }
}

fn exact_decimal_from_expected(v: &Value) -> Option<ExactDecimal> {
    match v {
        Value::Number(n) => parse_decimal_components(&n.to_string()),
        _ => None,
    }
}

fn compare_numeric_values(actual: &ExactJson, expected: &Value) -> Option<Ordering> {
    let da = exact_decimal_from_actual(actual)?;
    let de = exact_decimal_from_expected(expected)?;
    Some(compare_exact_decimals(&da, &de))
}

fn values_equal_exact(actual: &ExactJson, expected: &Value) -> bool {
    match (actual, expected) {
        (ExactJson::Null, Value::Null) => true,
        (ExactJson::Bool(a), Value::Bool(b)) => a == b,
        (ExactJson::String(a), Value::String(b)) => a == b,
        (ExactJson::Number(_), Value::Number(_)) => {
            compare_numeric_values(actual, expected) == Some(Ordering::Equal)
        }
        (ExactJson::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| values_equal_exact(x, y))
        }
        (ExactJson::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.get(k).is_some_and(|bv| values_equal_exact(v, bv)))
        }
        _ => false,
    }
}

fn compact_summary_value(v: &ExactJson) -> String {
    let s = match v {
        ExactJson::Null => "null".to_owned(),
        ExactJson::Bool(b) => b.to_string(),
        ExactJson::Number(n) => n.clone(),
        ExactJson::String(s) => s.clone(),
        other => {
            let mut buf = Vec::new();
            let _ = write_canonical_json(other, &mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        }
    };
    truncate_utf8(&s, 128)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_rejects_unicode_escaped_duplicate_keys_and_enforces_array_wildcards() {
        let constraints = BodyConstraints {
            encoding: BodyEncoding::Json,
            allowed_plus_json_types: vec![],
            rules: vec![
                BodyConstraintRule {
                    pointer: "/target_commitish".into(),
                    op: ConstraintOp::Eq,
                    value: json!("main"),
                },
                BodyConstraintRule {
                    pointer: "/items/*/amount".into(),
                    op: ConstraintOp::Lte,
                    value: json!(5000),
                },
            ],
        };

        // Duplicate key hidden via `\u0061` ("a") MUST be rejected!
        let dup = br#"{"t\u0061rget_commitish":"evil","target_commitish":"main","items":[{"amount":100}]}"#;
        assert!(validate_body(Some(&constraints), &[], Some("application/json"), None, dup).is_err());

        // Array wildcard catches second element exceeding 5000.
        let over = br#"{"target_commitish":"main","items":[{"amount":100},{"amount":5001}]}"#;
        assert!(validate_body(Some(&constraints), &[], Some("application/json"), None, over).is_err());

        // Array element MISSING `amount` MUST fail closed (never silently skipped!).
        let partial_missing =
            br#"{"target_commitish":"main","items":[{"amount":100},{"other":"sneaky"}]}"#;
        assert!(
            validate_body(Some(&constraints), &[], Some("application/json"), None, partial_missing)
                .is_err()
        );

        // Object with literal `"*"` key MUST NOT fool array wildcard!
        let obj_star = br#"{"target_commitish":"main","items":{"*":{"amount":100}}}"#;
        assert!(
            validate_body(Some(&constraints), &[], Some("application/json"), None, obj_star).is_err()
        );

        // Valid JSON passes and extracts summary fields cleanly.
        let ok = br#"{"target_commitish":"main","items":[{"amount":100},{"amount":4999.99}]}"#;
        let out = validate_body(
            Some(&constraints),
            &["target_commitish".into()],
            Some("application/json; charset=utf-8"),
            None,
            ok,
        )
        .expect("valid json");
        assert_eq!(out.summary_fields, vec![("target_commitish".into(), "main".into())]);
    }

    #[test]
    fn exact_decimal_blocks_f64_rounding_and_scientific_truncation_bypasses() {
        let constraints = BodyConstraints {
            encoding: BodyEncoding::Json,
            allowed_plus_json_types: vec![],
            rules: vec![BodyConstraintRule {
                pointer: "/amount".into(),
                op: ConstraintOp::Lte,
                value: json!(5000),
            }],
        };

        // f64 would round 5000.0000000000001 to 5000.0 — exact decimal MUST reject!
        assert!(
            validate_body(
                Some(&constraints),
                &[],
                Some("application/json"),
                None,
                br#"{"amount":5000.0000000000001}"#,
            )
            .is_err()
        );

        // Scientific truncation bypass `50000.000001e-1` = 5000.0000001 > 5000 MUST reject!
        assert!(
            validate_body(
                Some(&constraints),
                &[],
                Some("application/json"),
                None,
                br#"{"amount":50000.000001e-1}"#,
            )
            .is_err()
        );

        // Exact 50000.0e-1 == 5000 passes cleanly.
        assert!(
            validate_body(
                Some(&constraints),
                &[],
                Some("application/json"),
                None,
                br#"{"amount":50000.0e-1}"#,
            )
            .is_ok()
        );
    }

    #[test]
    fn stripe_form_urlencoded_body_constraints_work_and_reject_duplicates_and_not_in() {
        let constraints = BodyConstraints {
            encoding: BodyEncoding::FormUrlencoded,
            allowed_plus_json_types: vec![],
            rules: vec![
                BodyConstraintRule {
                    pointer: "amount".into(),
                    op: ConstraintOp::Lte,
                    value: json!(5000),
                },
                BodyConstraintRule {
                    pointer: "amount".into(),
                    op: ConstraintOp::NotIn,
                    value: json!([0, 4242]),
                },
                BodyConstraintRule {
                    pointer: "currency".into(),
                    op: ConstraintOp::Eq,
                    value: json!("usd"),
                },
            ],
        };

        // Valid refund
        let ok = validate_body(
            Some(&constraints),
            &["charge".into(), "amount".into()],
            Some("application/x-www-form-urlencoded"),
            None,
            b"charge=ch_123&amount=2500&currency=usd",
        )
        .expect("valid form");
        assert_eq!(
            ok.summary_fields,
            vec![("charge".into(), "ch_123".into()), ("amount".into(), "2500".into())]
        );

        // Numeric `not_in` on form string `amount=4242` MUST be blocked!
        assert!(
            validate_body(
                Some(&constraints),
                &[],
                Some("application/x-www-form-urlencoded"),
                None,
                b"charge=ch_123&amount=4242&currency=usd",
            )
            .is_err()
        );

        // Duplicate `amount` parameter rejected!
        assert!(
            validate_body(
                Some(&constraints),
                &[],
                Some("application/x-www-form-urlencoded"),
                None,
                b"charge=ch_123&amount=100&amount=99999&currency=usd",
            )
            .is_err()
        );

        // Amount over cap rejected!
        assert!(
            validate_body(
                Some(&constraints),
                &[],
                Some("application/x-www-form-urlencoded"),
                None,
                b"charge=ch_123&amount=5001&currency=usd",
            )
            .is_err()
        );
    }

    #[test]
    fn ka_m01_parse_hex4_handles_multibyte_utf8_and_plus_sign_without_panicking() {
        // Multi-byte UTF-8 character landing across `pos + 4` must return Err, never panic!
        assert!(parse_strict_json(r#"{"a":"\u00€"}"#).is_err());
        assert!(parse_strict_json(r#"{"a":"\uéé"}"#).is_err());
        assert!(parse_strict_json(r#"{"a":"\u+041"}"#).is_err());
        assert_eq!(parse_strict_json(r#"{"a":"\u0041"}"#).expect("ok"), json!({"a": "A"}));
    }

    #[test]
    fn ka_m02_normalize_media_type_rejects_duplicate_charset_commas_and_controls() {
        assert!(normalize_media_type("application/json; charset=utf-16; charset=utf-8").is_err());
        assert!(normalize_media_type("application/json, text/plain").is_err());
        assert!(normalize_media_type("application/json\r\nX-Injected: 1").is_err());
        assert!(normalize_media_type("application/json; charset=\x7f").is_err());
        let (media, cs) =
            normalize_media_type("Application/JSON; charset=\"UTF-8\"").expect("valid");
        assert_eq!(media, "application/json");
        assert_eq!(cs.as_deref(), Some("utf-8"));
    }

    #[test]
    fn ka_m03_numeric_neq_not_in_and_exponent_bounds_fail_closed() {
        // Zero mantissa with huge exponent still normalizes to zero in parse_decimal_components.
        assert_eq!(
            parse_decimal_components("0e99999"),
            Some(ExactDecimal {
                neg: false,
                digits: String::new(),
                scale: 0,
            })
        );
        // JSON parser rejects out-of-bounds exponents like `0e99999`.
        assert!(parse_strict_json(r#"{"amount":0e99999}"#).is_err());

        // Form `NotIn` / `Neq` reject `+4242`, >128-byte padded numbers, and non-numeric strings!
        let form_not_in = BodyConstraints {
            encoding: BodyEncoding::FormUrlencoded,
            allowed_plus_json_types: vec![],
            rules: vec![BodyConstraintRule {
                pointer: "amount".into(),
                op: ConstraintOp::NotIn,
                value: json!([0, 4242]),
            }],
        };
        assert!(
            validate_body(
                Some(&form_not_in),
                &[],
                Some("application/x-www-form-urlencoded"),
                None,
                b"amount=%2B4242",
            )
            .is_err()
        );
        let long_padded = format!("amount={}4242", "0".repeat(130));
        assert!(
            validate_body(
                Some(&form_not_in),
                &[],
                Some("application/x-www-form-urlencoded"),
                None,
                long_padded.as_bytes(),
            )
            .is_err()
        );

        // JSON numeric `Neq` / `NotIn` fail closed on non-numeric strings!
        let json_neq = BodyConstraints {
            encoding: BodyEncoding::Json,
            allowed_plus_json_types: vec![],
            rules: vec![BodyConstraintRule {
                pointer: "/amount".into(),
                op: ConstraintOp::Neq,
                value: json!(4242),
            }],
        };
        assert!(
            validate_body(
                Some(&json_neq),
                &[],
                Some("application/json"),
                None,
                br#"{"amount":"4242"}"#,
            )
            .is_err()
        );
    }

    #[test]
    fn ka_h07_wildcard_summary_fields_include_all_elements() {
        let out = validate_body(
            None,
            &["/items/*/amount".into()],
            Some("application/json"),
            None,
            br#"{"items":[{"amount":10},{"amount":20},{"amount":9999}]}"#,
        )
        .expect("ok");
        assert_eq!(
            out.summary_fields,
            vec![("/items/*/amount".into(), "[10, 20, 9999]".into())]
        );
    }
}
