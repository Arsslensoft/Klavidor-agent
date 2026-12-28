//! Hardened GraphQL AST parser and policy filter (`docs/agent-access.md` §7.3 rule 4).
//!
//! Enforces:
//! - `POST` only, empty query string, normalized `application/json`, no outbound `Content-Encoding`.
//! - Top-level JSON object containing ONLY `{"query", "operationName", "variables"}` (rejects
//!   APQ `extensions`, JSON batch arrays, `application/graphql`, and `multipart/form-data`).
//! - Bounded parser with cycle detection, `maxDepth`, `maxAliases`, and `maxExpandedNodes`.
//! - Matches underlying root field names (NEVER aliases) across named + typed/untyped inline
//!   fragments, and returns exact root mutation count so every root mutation charges `maxWrites`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    PolicyError,
    body::{normalize_media_type, parse_strict_json},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GraphQlMode {
    ReadOnly,
    Allowlist,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphQlPolicy {
    #[serde(alias = "endpointPath")]
    pub endpoint_path: String,
    pub mode: GraphQlMode,
    #[serde(default = "default_true", alias = "allowQueries")]
    pub allow_queries: bool,
    #[serde(default, alias = "allowedMutations")]
    pub allowed_mutations: Vec<String>,
    #[serde(default = "default_max_depth", alias = "maxDepth")]
    pub max_depth: usize,
    #[serde(default = "default_max_aliases", alias = "maxAliases")]
    pub max_aliases: usize,
    #[serde(default = "default_max_expanded_nodes", alias = "maxExpandedNodes")]
    pub max_expanded_nodes: usize,
    #[serde(default = "default_true", alias = "blockIntrospection")]
    pub block_introspection: bool,
}

fn default_true() -> bool {
    true
}
fn default_max_depth() -> usize {
    8
}
fn default_max_aliases() -> usize {
    10
}
fn default_max_expanded_nodes() -> usize {
    1024
}

/// Output of a validated GraphQL HTTP request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedGraphQl {
    /// Canonically re-serialized JSON body (`{query, operationName?, variables?}`).
    pub canonical_bytes: Vec<u8>,
    /// Canonical `Content-Type` header value to forward upstream.
    pub canonical_content_type: String,
    /// Number of root mutation fields selected (each MUST charge `budgets.maxWrites`).
    pub root_mutation_count: u32,
}

/// Validates an HTTP request targeting `policy.endpoint_path`.
pub fn validate_graphql_request(
    policy: &GraphQlPolicy,
    method: &str,
    query_string: Option<&str>,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    raw_body: &[u8],
) -> Result<ValidatedGraphQl, PolicyError> {
    if !method.eq_ignore_ascii_case("POST") {
        return Err(PolicyError::GraphQl("GraphQL endpoint requires POST".into()));
    }
    if query_string.is_some_and(|q| !q.is_empty()) {
        return Err(PolicyError::GraphQl("query string forbidden on GraphQL endpoint".into()));
    }
    if let Some(ce) = content_encoding
        && !ce.trim().is_empty()
        && !ce.trim().eq_ignore_ascii_case("identity")
    {
        return Err(PolicyError::GraphQl("outbound Content-Encoding forbidden on GraphQL".into()));
    }
    let ct = content_type.ok_or_else(|| PolicyError::GraphQl("missing Content-Type".into()))?;
    let (media, charset) = normalize_media_type(ct)
        .map_err(|e| PolicyError::GraphQl(e.to_string()))?;
    if media != "application/json" {
        return Err(PolicyError::GraphQl(format!("GraphQL requires application/json, got {media}")));
    }
    let has_charset = if let Some(cs) = charset {
        if cs != "utf-8" && cs != "utf8" {
            return Err(PolicyError::GraphQl("GraphQL requires utf-8 charset".into()));
        }
        true
    } else {
        false
    };
    let canonical_content_type = if has_charset {
        "application/json; charset=utf-8".to_owned()
    } else {
        "application/json".to_owned()
    };
    if raw_body.len() > 256 * 1024 {
        return Err(PolicyError::GraphQl("GraphQL request body exceeds 256 KiB cap".into()));
    }
    if raw_body.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(PolicyError::GraphQl("BOM rejected".into()));
    }
    let text = core::str::from_utf8(raw_body)
        .map_err(|_| PolicyError::GraphQl("invalid UTF-8 body".into()))?;
    let envelope = parse_strict_json(text)?;
    let obj = envelope
        .as_object()
        .ok_or_else(|| PolicyError::GraphQl("GraphQL batch arrays and non-objects forbidden".into()))?;

    // Strict envelope keys: ONLY {"query", "operationName", "variables"} (blocks APQ `extensions`!).
    for key in obj.keys() {
        if !matches!(key.as_str(), "query" | "operationName" | "variables") {
            return Err(PolicyError::GraphQl(format!(
                "forbidden top-level GraphQL key '{key}' (APQ/extensions blocked)"
            )));
        }
    }
    let query = obj
        .get("query")
        .and_then(Value::as_str)
        .ok_or_else(|| PolicyError::GraphQl("missing string 'query' field".into()))?;
    if query.trim().is_empty() || query.len() > 65_536 {
        return Err(PolicyError::GraphQl("empty or oversized GraphQL query".into()));
    }
    if let Some(op_name) = obj.get("operationName")
        && !op_name.is_null()
        && !op_name.is_string()
    {
        return Err(PolicyError::GraphQl("operationName must be string or null".into()));
    }
    if let Some(vars) = obj.get("variables")
        && !vars.is_null()
        && !vars.is_object()
    {
        return Err(PolicyError::GraphQl("variables must be object or null".into()));
    }

    let doc = parse_graphql_document(query)?;
    if doc.operations.is_empty() {
        return Err(PolicyError::GraphQl("no GraphQL operation found".into()));
    }

    let allowed_set: BTreeSet<&str> = policy.allowed_mutations.iter().map(String::as_str).collect();
    let mut total_mutations = 0u32;
    let mut total_aliases = 0usize;
    let mut total_nodes = 0usize;

    // Validate EVERY operation in the document (eliminates operationName selection ambiguity).
    for op in &doc.operations {
        match op.kind {
            OpKind::Subscription => {
                return Err(PolicyError::GraphQl("GraphQL subscriptions are blocked".into()));
            }
            OpKind::Query => {
                if !policy.allow_queries {
                    return Err(PolicyError::GraphQl("GraphQL queries are disabled by policy".into()));
                }
            }
            OpKind::Mutation => {
                if policy.mode == GraphQlMode::ReadOnly {
                    return Err(PolicyError::GraphQl("GraphQL mutations blocked in read_only mode".into()));
                }
            }
        }
        let mut active_frags = BTreeSet::new();
        let mut root_fields = Vec::new();
        walk_selection(
            &op.selection_set,
            &doc.fragments,
            1,
            true,
            policy,
            &mut active_frags,
            &mut total_aliases,
            &mut total_nodes,
            &mut root_fields,
        )?;

        if op.kind == OpKind::Mutation {
            for field_name in root_fields {
                if !allowed_set.contains(field_name.as_str()) {
                    return Err(PolicyError::GraphQl(format!(
                        "GraphQL mutation '{field_name}' not in allowlist"
                    )));
                }
                total_mutations = total_mutations
                    .checked_add(1)
                    .ok_or_else(|| PolicyError::GraphQl("mutation count overflow".into()))?;
            }
        }
    }

    let canonical_bytes = serde_json::to_vec(&envelope)
        .map_err(|_| PolicyError::GraphQl("failed to re-serialize GraphQL JSON".into()))?;
    Ok(ValidatedGraphQl {
        canonical_bytes,
        canonical_content_type,
        root_mutation_count: total_mutations,
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_selection<'a>(
    selections: &'a [Selection],
    fragments: &'a BTreeMap<String, Vec<Selection>>,
    depth: usize,
    at_root: bool,
    policy: &GraphQlPolicy,
    active_frags: &mut BTreeSet<&'a str>,
    total_aliases: &mut usize,
    total_nodes: &mut usize,
    root_fields: &mut Vec<String>,
) -> Result<(), PolicyError> {
    if depth > policy.max_depth {
        return Err(PolicyError::GraphQl("GraphQL maxDepth exceeded".into()));
    }
    for sel in selections {
        *total_nodes += 1;
        if *total_nodes > policy.max_expanded_nodes {
            return Err(PolicyError::GraphQl("GraphQL maxExpandedNodes exceeded".into()));
        }
        match sel {
            Selection::Field {
                alias,
                name,
                sub_selections,
            } => {
                if alias.is_some() {
                    *total_aliases += 1;
                    if *total_aliases > policy.max_aliases {
                        return Err(PolicyError::GraphQl("GraphQL maxAliases exceeded".into()));
                    }
                }
                if policy.block_introspection && name.starts_with("__") {
                    return Err(PolicyError::GraphQl(format!(
                        "GraphQL introspection field '{name}' blocked"
                    )));
                }
                if at_root {
                    // Always record underlying `name`, NEVER `alias`!
                    root_fields.push(name.clone());
                }
                if !sub_selections.is_empty() {
                    walk_selection(
                        sub_selections,
                        fragments,
                        depth + 1,
                        false,
                        policy,
                        active_frags,
                        total_aliases,
                        total_nodes,
                        root_fields,
                    )?;
                }
            }
            Selection::InlineFragment { selections } => {
                walk_selection(
                    selections,
                    fragments,
                    depth,
                    at_root,
                    policy,
                    active_frags,
                    total_aliases,
                    total_nodes,
                    root_fields,
                )?;
            }
            Selection::FragmentSpread(frag_name) => {
                let target = fragments
                    .get(frag_name)
                    .ok_or_else(|| PolicyError::GraphQl(format!("unknown fragment '{frag_name}'")))?;
                if !active_frags.insert(frag_name.as_str()) {
                    return Err(PolicyError::GraphQl(format!("cyclic GraphQL fragment '{frag_name}'")));
                }
                walk_selection(
                    target,
                    fragments,
                    depth,
                    at_root,
                    policy,
                    active_frags,
                    total_aliases,
                    total_nodes,
                    root_fields,
                )?;
                active_frags.remove(frag_name.as_str());
            }
        }
    }
    Ok(())
}

// ─── Bounded GraphQL Lexer & Parser ─────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpKind {
    Query,
    Mutation,
    Subscription,
}

#[derive(Debug)]
struct Document {
    operations: Vec<Operation>,
    fragments: BTreeMap<String, Vec<Selection>>,
}

#[derive(Debug)]
struct Operation {
    kind: OpKind,
    selection_set: Vec<Selection>,
}

#[derive(Debug)]
enum Selection {
    Field {
        alias: Option<String>,
        name: String,
        sub_selections: Vec<Selection>,
    },
    InlineFragment {
        selections: Vec<Selection>,
    },
    FragmentSpread(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Name(String),
    Punct(char),
    Spread,
    StringLit,
    NumberLit,
}

fn lex_graphql(src: &str) -> Result<Vec<Token>, PolicyError> {
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' | b',' => i += 1,
            b'#' => {
                // GraphQL Spec §2.1.3-2.1.4: comments end at EITHER `\n` OR `\r`!
                while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    i += 1;
                }
            }
            b'.' => {
                if bytes[i..].starts_with(b"...") {
                    out.push(Token::Spread);
                    i += 3;
                } else {
                    return Err(PolicyError::GraphQl("invalid '.' token".into()));
                }
            }
            b'{' | b'}' | b'(' | b')' | b'[' | b']' | b':' | b'!' | b'$' | b'@' | b'=' => {
                out.push(Token::Punct(char::from(b)));
                i += 1;
            }
            b'"' => {
                if bytes[i..].starts_with(b"\"\"\"") {
                    i += 3;
                    let mut closed = false;
                    while i + 2 < bytes.len() {
                        if bytes[i] == b'\\' && bytes[i + 1..].starts_with(b"\"\"\"") {
                            i += 4;
                            continue;
                        }
                        if bytes[i..].starts_with(b"\"\"\"") {
                            i += 3;
                            closed = true;
                            break;
                        }
                        i += 1;
                    }
                    if !closed {
                        return Err(PolicyError::GraphQl("unterminated block string".into()));
                    }
                    out.push(Token::StringLit);
                } else {
                    i += 1;
                    let mut closed = false;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'"' {
                            i += 1;
                            closed = true;
                            break;
                        }
                        if matches!(bytes[i], b'\n' | b'\r') {
                            return Err(PolicyError::GraphQl("newline in string literal".into()));
                        }
                        i += 1;
                    }
                    if !closed {
                        return Err(PolicyError::GraphQl("unterminated string".into()));
                    }
                    out.push(Token::StringLit);
                }
            }
            b'-' | b'0'..=b'9' => {
                i += 1;
                while i < bytes.len()
                    && matches!(bytes[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
                {
                    i += 1;
                }
                out.push(Token::NumberLit);
            }
            b'A'..=b'Z' | b'a'..=b'z' | b'_' => {
                let start = i;
                i += 1;
                while i < bytes.len()
                    && matches!(bytes[i], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_')
                {
                    i += 1;
                }
                let name = core::str::from_utf8(&bytes[start..i])
                    .map_err(|_| PolicyError::GraphQl("invalid utf8 name".into()))?
                    .to_owned();
                out.push(Token::Name(name));
            }
            _ => return Err(PolicyError::GraphQl("unexpected character in GraphQL".into())),
        }
        if out.len() > 16_384 {
            return Err(PolicyError::GraphQl("GraphQL token limit exceeded".into()));
        }
    }
    Ok(out)
}

fn parse_graphql_document(src: &str) -> Result<Document, PolicyError> {
    let tokens = lex_graphql(src)?;
    let mut p = GqlParser {
        tokens: &tokens,
        pos: 0,
        depth: 0,
    };
    let mut operations = Vec::new();
    let mut fragments = BTreeMap::new();
    while p.pos < p.tokens.len() {
        match p.peek() {
            Some(Token::Punct('{')) => {
                let selection_set = p.parse_selection_set()?;
                operations.push(Operation {
                    kind: OpKind::Query,
                    selection_set,
                });
            }
            Some(Token::Name(kw)) if matches!(kw.as_str(), "query" | "mutation" | "subscription") => {
                let kind = match kw.as_str() {
                    "query" => OpKind::Query,
                    "mutation" => OpKind::Mutation,
                    _ => OpKind::Subscription,
                };
                p.pos += 1;
                if matches!(p.peek(), Some(Token::Name(_))) {
                    p.pos += 1; // optional operation name
                }
                if matches!(p.peek(), Some(Token::Punct('('))) {
                    p.skip_balanced('(', ')')?;
                }
                p.skip_directives()?;
                let selection_set = p.parse_selection_set()?;
                operations.push(Operation {
                    kind,
                    selection_set,
                });
            }
            Some(Token::Name(kw)) if kw == "fragment" => {
                p.pos += 1;
                let frag_name = p.expect_name()?;
                if frag_name == "on" {
                    return Err(PolicyError::GraphQl("fragment cannot be named 'on'".into()));
                }
                let on_kw = p.expect_name()?;
                if on_kw != "on" {
                    return Err(PolicyError::GraphQl("expected 'on' in fragment".into()));
                }
                let _type_cond = p.expect_name()?;
                p.skip_directives()?;
                let sels = p.parse_selection_set()?;
                if fragments.insert(frag_name.clone(), sels).is_some() {
                    return Err(PolicyError::GraphQl(format!("duplicate fragment '{frag_name}'")));
                }
            }
            _ => return Err(PolicyError::GraphQl("unexpected top-level GraphQL definition".into())),
        }
    }
    Ok(Document {
        operations,
        fragments,
    })
}

struct GqlParser<'a> {
    tokens: &'a [Token],
    pos: usize,
    depth: usize,
}

impl<'a> GqlParser<'a> {
    fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    fn expect_name(&mut self) -> Result<String, PolicyError> {
        match self.peek() {
            Some(Token::Name(s)) => {
                self.pos += 1;
                Ok(s.clone())
            }
            _ => Err(PolicyError::GraphQl("expected identifier".into())),
        }
    }

    fn skip_balanced(&mut self, open: char, close: char) -> Result<(), PolicyError> {
        if self.peek() != Some(&Token::Punct(open)) {
            return Err(PolicyError::GraphQl("expected opening delimiter".into()));
        }
        self.pos += 1;
        let mut nest = 1usize;
        while self.pos < self.tokens.len() && nest > 0 {
            match self.tokens[self.pos] {
                Token::Punct(c) if c == open => {
                    nest += 1;
                    if nest > 32 {
                        return Err(PolicyError::GraphQl("argument nesting too deep".into()));
                    }
                }
                Token::Punct(c) if c == close => nest -= 1,
                _ => {}
            }
            self.pos += 1;
        }
        if nest != 0 {
            return Err(PolicyError::GraphQl("unclosed delimiter".into()));
        }
        Ok(())
    }

    fn skip_directives(&mut self) -> Result<(), PolicyError> {
        while self.peek() == Some(&Token::Punct('@')) {
            self.pos += 1;
            let _dir_name = self.expect_name()?;
            if self.peek() == Some(&Token::Punct('(')) {
                self.skip_balanced('(', ')')?;
            }
        }
        Ok(())
    }

    fn parse_selection_set(&mut self) -> Result<Vec<Selection>, PolicyError> {
        self.depth += 1;
        if self.depth > 32 {
            return Err(PolicyError::GraphQl("selection set parse depth exceeded".into()));
        }
        if self.peek() != Some(&Token::Punct('{')) {
            return Err(PolicyError::GraphQl("expected '{'".into()));
        }
        self.pos += 1;
        let mut sels = Vec::new();
        while self.pos < self.tokens.len() && self.peek() != Some(&Token::Punct('}')) {
            if self.peek() == Some(&Token::Spread) {
                self.pos += 1;
                match self.peek() {
                    Some(Token::Name(n)) if n != "on" => {
                        let frag_name = n.clone();
                        self.pos += 1;
                        self.skip_directives()?;
                        sels.push(Selection::FragmentSpread(frag_name));
                    }
                    _ => {
                        // Inline fragment: `... on Type { ... }` or untyped `... { ... }`!
                        if matches!(self.peek(), Some(Token::Name(n)) if n == "on") {
                            self.pos += 1;
                            let _type_cond = self.expect_name()?;
                        }
                        self.skip_directives()?;
                        let inner = self.parse_selection_set()?;
                        sels.push(Selection::InlineFragment { selections: inner });
                    }
                }
            } else {
                let first = self.expect_name()?;
                let (alias, name) = if self.peek() == Some(&Token::Punct(':')) {
                    self.pos += 1;
                    let real_name = self.expect_name()?;
                    (Some(first), real_name)
                } else {
                    (None, first)
                };
                if self.peek() == Some(&Token::Punct('(')) {
                    self.skip_balanced('(', ')')?;
                }
                self.skip_directives()?;
                let sub_selections = if self.peek() == Some(&Token::Punct('{')) {
                    self.parse_selection_set()?
                } else {
                    Vec::new()
                };
                sels.push(Selection::Field {
                    alias,
                    name,
                    sub_selections,
                });
            }
        }
        if self.peek() != Some(&Token::Punct('}')) {
            return Err(PolicyError::GraphQl("expected '}'".into()));
        }
        self.pos += 1;
        self.depth -= 1;
        Ok(sels)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> GraphQlPolicy {
        GraphQlPolicy {
            endpoint_path: "/graphql".into(),
            mode: GraphQlMode::Allowlist,
            allow_queries: true,
            allowed_mutations: vec!["addComment".into(), "createIssue".into()],
            max_depth: 6,
            max_aliases: 4,
            max_expanded_nodes: 256,
            block_introspection: true,
        }
    }

    #[test]
    fn allows_queries_and_allowlisted_mutations_and_charges_aliases() {
        let p = policy();
        let ok_q = br#"{"query":"query { viewer { login } }"}"#;
        let res = validate_graphql_request(&p, "POST", None, Some("application/json"), None, ok_q)
            .expect("query ok");
        assert_eq!(res.root_mutation_count, 0);

        let ok_m = br#"{"query":"mutation { a: addComment(id: 1) { id } b: createIssue(t: \"hi\") { id } }"}"#;
        let res = validate_graphql_request(&p, "POST", None, Some("application/json"), None, ok_m)
            .expect("mutation ok");
        assert_eq!(res.root_mutation_count, 2);
    }

    #[test]
    fn blocks_apq_batching_untyped_inline_alias_smuggling_cycles_and_introspection() {
        let p = policy();
        // APQ persisted query (extensions)
        let apq = br#"{"query":"","extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}"#;
        assert!(validate_graphql_request(&p, "POST", None, Some("application/json"), None, apq).is_err());

        // JSON batch array
        let batch = br#"[{"query":"{ viewer { login } }"}]"#;
        assert!(validate_graphql_request(&p, "POST", None, Some("application/json"), None, batch).is_err());

        // GET /graphql
        let ok_q = br#"{"query":"{ viewer { login } }"}"#;
        assert!(validate_graphql_request(&p, "GET", None, Some("application/json"), None, ok_q).is_err());

        // Aliased destructive mutation
        let alias_evil = br#"{"query":"mutation { addComment: deleteRepository(id: 1) { ok } }"}"#;
        assert!(validate_graphql_request(&p, "POST", None, Some("application/json"), None, alias_evil).is_err());

        // Untyped inline fragment smuggling destructive mutation
        let inline_evil = br#"{"query":"mutation { ... { deleteRepository(id: 1) { ok } } }"}"#;
        assert!(validate_graphql_request(&p, "POST", None, Some("application/json"), None, inline_evil).is_err());

        // Cyclic fragments
        let cycle = br#"{"query":"query { ...A } fragment A on Query { ...B } fragment B on Query { ...A }"}"#;
        assert!(validate_graphql_request(&p, "POST", None, Some("application/json"), None, cycle).is_err());

        // Introspection
        let intro = br#"{"query":"query { __schema { types { name } } }"}"#;
        assert!(validate_graphql_request(&p, "POST", None, Some("application/json"), None, intro).is_err());

        // CRITICAL: Carriage-return `\r` comment termination smuggling MUST be blocked!
        let cr_mutation =
            br#"{"query":"mutation { addComment(id: 1) { id }\n# comment\r deleteRepository(id: 1) { ok }\n}"}"#;
        assert!(
            validate_graphql_request(&p, "POST", None, Some("application/json"), None, cr_mutation)
                .is_err()
        );
        let cr_intro = br#"{"query":"query { viewer { login } # c\r __schema { types { name } } }"}"#;
        assert!(
            validate_graphql_request(&p, "POST", None, Some("application/json"), None, cr_intro)
                .is_err()
        );
    }
}
