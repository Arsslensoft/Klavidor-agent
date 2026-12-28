//! `agent-profile` schema, strict declarative `argSchema` validator, and canonical manifest
//! hashing (`docs/agent-access.md` §7.4).

use std::collections::BTreeMap;

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{ApprovalMode, PolicyError, SecurityClass};

const LABEL_PROFILE_HASH: &[u8] = b"klavidor/v1/agent-profile-hash";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutableSpec {
    pub path: String,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default = "default_true")]
    pub require_root_owned: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkingDirSpec {
    pub allowed_roots: Vec<String>,
    #[serde(default)]
    pub forbid_agent_writable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ArgType {
    Enum { values: Vec<String> },
    Bool,
    Int { min: i64, max: i64 },
    Regex { pattern: String, max_len: usize },
    RelpathInCwd { max_len: usize },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArgSchemaItem {
    pub name: String,
    #[serde(default)]
    pub flag: Option<String>,
    #[serde(default)]
    pub required: bool,
    #[serde(flatten)]
    pub kind: ArgType,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretSlot {
    pub slot: String,
    pub grant_handle: String,
    pub class: SecurityClass,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentProfile {
    pub schema: String,
    pub version: u32,
    pub profile_id: String,
    pub runner_id: String,
    pub class: SecurityClass,
    #[serde(default)]
    pub approval_mode: ApprovalMode,
    #[serde(default)]
    pub snapshot_workspace: bool,
    pub executable: ExecutableSpec,
    pub working_dir: WorkingDirSpec,
    #[serde(default)]
    pub fixed_args_prefix: Vec<String>,
    #[serde(default)]
    pub arg_schema: Vec<ArgSchemaItem>,
    #[serde(default)]
    pub env_template: BTreeMap<String, String>,
    #[serde(default)]
    pub secret_slots: Vec<SecretSlot>,
    #[serde(default = "default_timeout")]
    pub timeout_sec: u32,
    #[serde(default = "default_max_output")]
    pub max_output_bytes: usize,
}

fn default_true() -> bool {
    true
}
fn default_timeout() -> u32 {
    180
}
fn default_max_output() -> usize {
    2 * 1024 * 1024
}

impl AgentProfile {
    /// Computes `SHA-256("klavidor/v1/agent-profile-hash" ‖ canonical_json(self))`.
    pub fn manifest_hash(&self) -> Result<[u8; 32], PolicyError> {
        let canonical = serde_json::to_vec(self)
            .map_err(|_| PolicyError::ProfileInvalid("failed to serialize profile".into()))?;
        let mut h = Sha256::new();
        h.update(LABEL_PROFILE_HASH);
        h.update(&canonical);
        Ok(h.finalize().into())
    }

    /// Validates structural invariants (Class C must forbid agent-writable cwd and stay `once`).
    pub fn validate_definition(&self) -> Result<(), PolicyError> {
        if self.schema != "policy1-profile" || self.version != 1 || self.profile_id.is_empty() {
            return Err(PolicyError::ProfileInvalid("invalid profile schema/version".into()));
        }
        if !self.executable.path.starts_with('/') {
            return Err(PolicyError::ProfileInvalid("executable.path must be absolute".into()));
        }
        if self.class == SecurityClass::C {
            if !self.working_dir.forbid_agent_writable {
                return Err(PolicyError::ProfileInvalid(
                    "Class C profile MUST set forbid_agent_writable = true".into(),
                ));
            }
            if !self.executable.require_root_owned {
                return Err(PolicyError::ProfileInvalid(
                    "Class C profile MUST set require_root_owned = true".into(),
                ));
            }
            if self.approval_mode != ApprovalMode::Once {
                return Err(PolicyError::ProfileInvalid(
                    "Class C profile MUST use approval_mode = once".into(),
                ));
            }
        }
        Ok(())
    }

    /// Validates caller-supplied named arguments strictly against `self.arg_schema` and builds the
    /// exact `argv` vector (never invoking a shell). Rejects unknown argument names!
    pub fn build_argv(&self, supplied: &BTreeMap<String, Value>) -> Result<Vec<String>, PolicyError> {
        self.validate_definition()?;
        // Reject any argument name not explicitly declared in `arg_schema`.
        for key in supplied.keys() {
            if !self.arg_schema.iter().any(|item| &item.name == key) {
                return Err(PolicyError::ArgValidation(format!("undeclared argument '{key}'")));
            }
        }

        let mut argv = self.fixed_args_prefix.clone();
        for item in &self.arg_schema {
            let Some(val) = supplied.get(&item.name) else {
                if item.required {
                    return Err(PolicyError::ArgValidation(format!(
                        "missing required argument '{}'",
                        item.name
                    )));
                }
                continue;
            };

            match &item.kind {
                ArgType::Bool => {
                    let b = val.as_bool().ok_or_else(|| {
                        PolicyError::ArgValidation(format!("'{}' must be boolean", item.name))
                    })?;
                    if b {
                        let flag = item.flag.as_ref().ok_or_else(|| {
                            PolicyError::ArgValidation(format!("bool arg '{}' requires flag", item.name))
                        })?;
                        argv.push(flag.clone());
                    }
                }
                ArgType::Enum { values } => {
                    let s = val.as_str().ok_or_else(|| {
                        PolicyError::ArgValidation(format!("'{}' must be string", item.name))
                    })?;
                    if !values.iter().any(|v| v == s) {
                        return Err(PolicyError::ArgValidation(format!(
                            "'{}' value '{}' not in allowlist",
                            item.name, s
                        )));
                    }
                    push_arg(&mut argv, item.flag.as_deref(), s);
                }
                ArgType::Int { min, max } => {
                    let n = val.as_i64().ok_or_else(|| {
                        PolicyError::ArgValidation(format!("'{}' must be integer", item.name))
                    })?;
                    if n < *min || n > *max {
                        return Err(PolicyError::ArgValidation(format!(
                            "'{}' out of range [{min}, {max}]",
                            item.name
                        )));
                    }
                    push_arg(&mut argv, item.flag.as_deref(), &n.to_string());
                }
                ArgType::Regex { pattern, max_len } => {
                    let s = val.as_str().ok_or_else(|| {
                        PolicyError::ArgValidation(format!("'{}' must be string", item.name))
                    })?;
                    if s.len() > *max_len
                        || s.starts_with('-')
                        || s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
                    {
                        return Err(PolicyError::ArgValidation(format!(
                            "'{}' rejected by safety/length check",
                            item.name
                        )));
                    }
                    let re = RegexBuilder::new(pattern)
                        .size_limit(256 * 1024)
                        .build()
                        .map_err(|_| PolicyError::ArgValidation("invalid or overly complex arg regex".into()))?;
                    if !re.is_match(s) {
                        return Err(PolicyError::ArgValidation(format!(
                            "'{}' did not match regex",
                            item.name
                        )));
                    }
                    push_arg(&mut argv, item.flag.as_deref(), s);
                }
                ArgType::RelpathInCwd { max_len } => {
                    let s = val.as_str().ok_or_else(|| {
                        PolicyError::ArgValidation(format!("'{}' must be string path", item.name))
                    })?;
                    validate_relpath_in_cwd(s, *max_len)?;
                    if self.snapshot_workspace
                        && matches!(
                            s.split('/').next(),
                            Some(".git" | "node_modules" | "target")
                        )
                    {
                        return Err(PolicyError::ArgValidation(format!(
                            "'{}' cannot target excluded directory in snapshotted workspace",
                            item.name
                        )));
                    }
                    push_arg(&mut argv, item.flag.as_deref(), s);
                }
            }
        }
        Ok(argv)
    }
}

fn push_arg(argv: &mut Vec<String>, flag: Option<&str>, val: &str) {
    if let Some(f) = flag {
        argv.push(f.to_owned());
    }
    argv.push(val.to_owned());
}

/// Validates a relative path argument strictly staying beneath cwd (no leading `/`, no `..`, no
/// leading `-` flag confusion, no NUL/backslash).
pub fn validate_relpath_in_cwd(path: &str, max_len: usize) -> Result<(), PolicyError> {
    if path.is_empty()
        || path.len() > max_len
        || path.starts_with('/')
        || path.starts_with('-')
        || path.contains('\\')
        || path.bytes().any(|b| b == 0 || b.is_ascii_control())
    {
        return Err(PolicyError::ArgValidation("invalid relative path".into()));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(PolicyError::ArgValidation("path traversal rejected".into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn profile_arg_schema_blocks_flag_injection_and_unknown_args() {
        let profile = AgentProfile {
            schema: "policy1-profile".into(),
            version: 1,
            profile_id: "npm-publish".into(),
            runner_id: "00000000-0000-0000-0000-000000000001".into(),
            class: SecurityClass::B,
            approval_mode: ApprovalMode::Once,
            snapshot_workspace: true,
            executable: ExecutableSpec {
                path: "/usr/bin/npm".into(),
                sha256: None,
                require_root_owned: true,
            },
            working_dir: WorkingDirSpec {
                allowed_roots: vec!["/var/home/arsslen/src".into()],
                forbid_agent_writable: false,
            },
            fixed_args_prefix: vec!["publish".into(), "--ignore-scripts".into()],
            arg_schema: vec![
                ArgSchemaItem {
                    name: "tag".into(),
                    flag: Some("--tag".into()),
                    required: false,
                    kind: ArgType::Enum {
                        values: vec!["latest".into(), "next".into(), "beta".into()],
                    },
                },
                ArgSchemaItem {
                    name: "dryRun".into(),
                    flag: Some("--dry-run".into()),
                    required: false,
                    kind: ArgType::Bool,
                },
                ArgSchemaItem {
                    name: "tarball".into(),
                    flag: None,
                    required: false,
                    kind: ArgType::RelpathInCwd { max_len: 128 },
                },
            ],
            env_template: BTreeMap::new(),
            secret_slots: vec![],
            timeout_sec: 180,
            max_output_bytes: 1_048_576,
        };

        let mut ok_args = BTreeMap::new();
        ok_args.insert("tag".into(), json!("latest"));
        ok_args.insert("dryRun".into(), json!(true));
        ok_args.insert("tarball".into(), json!("dist/app-2.1.0.tgz"));
        let argv = profile.build_argv(&ok_args).expect("argv");
        assert_eq!(
            argv,
            vec!["publish", "--ignore-scripts", "--tag", "latest", "--dry-run", "dist/app-2.1.0.tgz"]
        );

        // Flag injection via unknown arg or traversal path MUST fail.
        let mut bad_args = BTreeMap::new();
        bad_args.insert("registry".into(), json!("https://evil.com"));
        assert!(profile.build_argv(&bad_args).is_err());

        let mut bad_path = BTreeMap::new();
        bad_path.insert("tarball".into(), json!("../../etc/passwd"));
        assert!(profile.build_argv(&bad_path).is_err());

        // KA-H06: excluded directories in snapshotted workspace must be rejected for RelpathInCwd!
        for excluded in [".git/config", "node_modules/pkg/index.js", "target/debug/bin"] {
            let mut ex_args = BTreeMap::new();
            ex_args.insert("tarball".into(), json!(excluded));
            assert!(profile.build_argv(&ex_args).is_err(), "{excluded} must be rejected");
        }
    }
}
