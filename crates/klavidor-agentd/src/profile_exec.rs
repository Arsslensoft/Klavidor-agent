//! Zero-TOCTOU `runProfile` executor & Class C preconditions (`docs/agent-access.md` §§7.4, 9.4):
//! - Resolves `workingDir` inside `allowed_roots` and walks ALL ancestor directories up to root
//!   for dangerous `.npmrc` / `.git` / `.git/config` hooks using raw byte scanning (fail-closed!).
//! - Streams `hash_workspace_tree` in 64 KiB chunks (rejecting >64 MiB BEFORE allocating!).
//! - Verifies binary ownership & optional SHA-256 on an opened `O_NOFOLLOW` descriptor and executes
//!   via `/proc/self/fd/<fd>` (eliminating executable path TOCTOU!) with `process_group(0)` so
//!   `kill(-pgid, SIGKILL)` terminates grandchildren cleanly.
//! - Creates `0700` ephemeral `HOME`/`TMPDIR`, clears environment (`env_clear()`), scrubs streamed
//!   `stdout`/`stderr`, and drains excess pipe output cleanly without triggering `SIGPIPE`.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use klavidor_agent_ipc::{ErrorCode, IpcErrorBody, ProfileRunResult};
use klavidor_agent_policy::{
    SecurityClass,
    profile::{AgentProfile, ArgType},
};

use crate::{cgroup::WorkerCgroup, scrubber::SecretScrubber};

const MAX_CONFIG_SCAN_BYTES: u64 = 256 * 1024;

const DANGEROUS_CONFIG_PATTERNS: &[&[u8]] = &[
    b"onload-script",
    b"onload_script",
    b"node-options",
    b"node_options",
    b"script-shell",
    b"script_shell",
    b"init-module",
    b"init_module",
    b"registry",
    b"cafile",
    b"strict-ssl",
    b"strict_ssl",
    b"fsmonitor",
    b"sshcommand",
    b"hookspath",
    b"credential",
    b"core.pager",
    b"core.editor",
    b"editor",
    b"pager",
    b"askpass",
    b"packobjectshook",
    b"gpg.program",
    b"[gpg",
    b"include.path",
    b"[include]",
    b"[includeif",
    b"[filter",
    b"[diff",
    b"[alias",
    b"gitdir:",
];

/// Validates executable file ownership and optional SHA-256 on an opened `O_NOFOLLOW` handle.
pub fn verify_executable_fd(
    path: &Path,
    require_root_owned: bool,
    expected_sha256: Option<&str>,
) -> Result<File, IpcErrorBody> {
    // Also verify parent directory is not world-writable when root-owned is required.
    if require_root_owned
        && let Some(parent) = path.parent()
        && let Ok(pmeta) = fs::metadata(parent)
        && (pmeta.uid() != 0 || (pmeta.mode() & 0o002 != 0))
    {
        return Err(blocked("executable parent directory must be root-owned and non-world-writable"));
    }

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| blocked("cannot open executable with O_NOFOLLOW"))?;
    let meta = file
        .metadata()
        .map_err(|_| blocked("cannot stat executable fd"))?;
    if !meta.is_file() {
        return Err(blocked("executable is not a regular file"));
    }
    if require_root_owned && meta.uid() != 0 {
        return Err(blocked("executable must be root-owned"));
    }
    if meta.mode() & 0o002 != 0 {
        return Err(blocked("executable must not be world-writable"));
    }
    if let Some(expected_hex) = expected_sha256 {
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|_| blocked("failed hashing executable"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_hex) {
            return Err(blocked("executable sha256 pin mismatch"));
        }
    }
    Ok(file)
}

/// Verifies `cwd` lies strictly inside one of `allowed_roots`, checks non-agent-writable on
/// `cwd` AND every ancestor up to `/` when required, rejects symlinks at `.npmrc`/`.git`/
/// `.git/config`/`.git/hooks`, rejects non-empty `.git/hooks`, fails closed on config files > 256 KiB,
/// and scans raw bytes (with `\`+newline continuation normalization) for dangerous directives.
pub fn verify_working_dir(
    cwd: &Path,
    allowed_roots: &[String],
    forbid_agent_writable: bool,
    calling_uid: u32,
) -> Result<PathBuf, IpcErrorBody> {
    let (vc, _) = verify_working_dir_with_root(cwd, allowed_roots, forbid_agent_writable, calling_uid)?;
    Ok(vc)
}

fn verify_working_dir_with_root(
    cwd: &Path,
    allowed_roots: &[String],
    forbid_agent_writable: bool,
    calling_uid: u32,
) -> Result<(PathBuf, PathBuf), IpcErrorBody> {
    let canonical_cwd = fs::canonicalize(cwd).map_err(|_| blocked("invalid working directory"))?;
    let matched_root = allowed_roots
        .iter()
        .filter_map(|root| fs::canonicalize(root).ok())
        .find(|r| canonical_cwd.starts_with(r))
        .ok_or_else(|| blocked("working directory outside allowed_roots"))?;

    if forbid_agent_writable {
        let mut anc: Option<&Path> = Some(&canonical_cwd);
        while let Some(dir) = anc {
            let meta =
                fs::metadata(dir).map_err(|_| blocked("cannot stat working directory ancestor"))?;
            if meta.uid() == calling_uid || (meta.mode() & 0o022 != 0) {
                return Err(blocked(
                    "Class C / protected profile forbids agent-writable working directory or ancestor",
                ));
            }
            anc = dir.parent();
        }
    }

    // Walk `canonical_cwd` upward all the way to `/` scanning raw bytes fail-closed!
    let mut cur: Option<&Path> = Some(&canonical_cwd);
    while let Some(dir) = cur {
        // 1. Reject symlinks at `.npmrc`, `.git`, `.git/config`, and `.git/hooks`.
        for rel in [".npmrc", ".git", ".git/config", ".git/hooks"] {
            let candidate = dir.join(rel);
            if let Ok(cmeta) = fs::symlink_metadata(&candidate)
                && cmeta.file_type().is_symlink()
            {
                return Err(blocked(
                    "symlink forbidden at workspace config/hook path (.npmrc/.git)",
                ));
            }
        }

        // 2. Reject non-empty `.git/hooks` directory (or non-directory `.git/hooks`).
        let hooks_dir = dir.join(".git/hooks");
        if let Ok(hmeta) = fs::symlink_metadata(&hooks_dir) {
            if !hmeta.is_dir() {
                return Err(blocked("invalid .git/hooks entry in workspace"));
            }
            let mut entries = fs::read_dir(&hooks_dir)
                .map_err(|_| blocked("unreadable .git/hooks directory"))?;
            if entries.next().is_some() {
                return Err(blocked("non-empty .git/hooks directory forbidden in workspace"));
            }
        }

        // 3. Scan `.npmrc`, `.git/config`, and regular-file `.git` fail-closed using fd-relative
        //    `openat(..., O_NOFOLLOW)` so intermediate `.git` symlink swaps cannot be followed.
        let mut dir_fd: Option<OwnedFd> = None;
        for rel in [".npmrc", ".git/config", ".git"] {
            let candidate = dir.join(rel);
            if let Ok(cmeta) = fs::symlink_metadata(&candidate)
                && cmeta.is_file()
            {
                if cmeta.len() > MAX_CONFIG_SCAN_BYTES {
                    return Err(blocked(
                        "workspace config file exceeds 256 KiB scan limit (failing closed)",
                    ));
                }
                if dir_fd.is_none() {
                    dir_fd = Some(
                        open_dir_fd(dir)
                            .map_err(|_| blocked("unreadable workspace ancestor directory"))?,
                    );
                }
                let Some(root_fd) = dir_fd.as_ref() else {
                    return Err(blocked("unreadable workspace ancestor directory"));
                };
                let f = open_rel_file_nofollow(root_fd, rel)
                    .map_err(|_| blocked("unreadable workspace config file (.npmrc/.git)"))?;
                let fd_meta = f
                    .metadata()
                    .map_err(|_| blocked("cannot stat workspace config fd"))?;
                if (fd_meta.mode() & libc::S_IFMT) != libc::S_IFREG
                    || fd_meta.len() > MAX_CONFIG_SCAN_BYTES
                {
                    return Err(blocked(
                        "workspace config file exceeds 256 KiB scan limit (failing closed)",
                    ));
                }
                let mut raw = Vec::new();
                f.take(MAX_CONFIG_SCAN_BYTES + 1)
                    .read_to_end(&mut raw)
                    .map_err(|_| blocked("failed reading workspace config file"))?;
                if (raw.len() as u64) > MAX_CONFIG_SCAN_BYTES {
                    return Err(blocked(
                        "workspace config file grew beyond 256 KiB scan limit",
                    ));
                }
                let normalized = normalize_config_bytes(&raw);
                if DANGEROUS_CONFIG_PATTERNS
                    .iter()
                    .any(|pat| normalized.windows(pat.len()).any(|w| w == *pat))
                {
                    return Err(blocked(
                        "dangerous workspace hook config detected (.npmrc/.git/config)",
                    ));
                }
            }
        }
        cur = dir.parent();
    }
    Ok((canonical_cwd, matched_root))
}

/// Strips `\`+newline (`\n` / `\r\n`) INI line continuations and ASCII-lowercases bytes for
/// fail-closed workspace config scanning.
fn normalize_config_bytes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' {
            if i + 1 < raw.len() && raw[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < raw.len() && raw[i + 1] == b'\r' && raw[i + 2] == b'\n' {
                i += 3;
                continue;
            }
        }
        out.push(raw[i].to_ascii_lowercase());
        i += 1;
    }
    out
}

/// Validates every `ArgType::RelpathInCwd` argument resolves strictly inside `verified_cwd` with
/// no symlink components (and not inside `.git`/`node_modules`/`target` when `snapshot_workspace`
/// is enabled).
pub fn validate_profile_relpath_args(
    profile: &AgentProfile,
    supplied_args: &BTreeMap<String, Value>,
    verified_cwd: &Path,
) -> Result<(), IpcErrorBody> {
    for item in &profile.arg_schema {
        let ArgType::RelpathInCwd { .. } = item.kind else {
            continue;
        };
        let Some(val) = supplied_args.get(&item.name) else {
            continue;
        };
        let Some(rel) = val.as_str() else {
            return Err(blocked("RelpathInCwd argument must be string"));
        };
        if profile.snapshot_workspace
            && matches!(
                rel.split('/').next(),
                Some(".git" | "node_modules" | "target")
            )
        {
            return Err(blocked(
                "RelpathInCwd cannot target .git/node_modules/target in snapshotted workspace",
            ));
        }
        let mut current = verified_cwd.to_path_buf();
        for seg in rel.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return Err(blocked("invalid RelpathInCwd segment"));
            }
            current.push(seg);
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(blocked(
                            "RelpathInCwd argument traverses or targets a symlink",
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // Non-existent trailing path component is allowed if all existing parents
                    // are non-symlinks inside verified_cwd.
                }
                Err(_) => {
                    return Err(blocked("cannot verify RelpathInCwd component"));
                }
            }
        }
        if !current.starts_with(verified_cwd) {
            return Err(blocked("RelpathInCwd escaped verified working directory"));
        }
    }
    Ok(())
}

/// Computes a deterministic SHA-256 tree hash of regular files inside `cwd` (streaming in 64 KiB
/// chunks capped at 512 files / 64 MiB total — opened with `O_NOFOLLOW`, checking exact byte length).
pub fn hash_workspace_tree(cwd: &Path) -> Result<[u8; 32], IpcErrorBody> {
    hash_and_optionally_stage_workspace(cwd, None)
}

/// Opens an absolute canonicalized directory as an `OwnedFd` by traversing each path segment from `/`
/// with `O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`, eliminating leaf and intermediate symlink
/// swap TOCTOU on `cwd` (`KA-H06`).
fn open_dir_fd(path: &Path) -> Result<OwnedFd, IpcErrorBody> {
    if !path.is_absolute() {
        return Err(blocked("workspace directory path must be absolute"));
    }
    let root_c = CString::new("/").map_err(|_| blocked("invalid root path"))?;
    // SAFETY: `"/"` is a static NUL-terminated path; returned fd is immediately owned.
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(blocked("failed opening root directory fd"));
    }
    // SAFETY: `root_fd >= 0` was just created by `libc::open`.
    let mut cur = unsafe { OwnedFd::from_raw_fd(root_fd) };
    for comp in path.components() {
        match comp {
            std::path::Component::RootDir => {}
            std::path::Component::Normal(seg) => {
                let c_seg = CString::new(seg.as_bytes())
                    .map_err(|_| blocked("invalid directory path component"))?;
                // SAFETY: `cur` is an open directory fd and `c_seg` is a NUL-terminated single segment.
                let next_fd = unsafe {
                    libc::openat(
                        cur.as_raw_fd(),
                        c_seg.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
                    )
                };
                if next_fd < 0 {
                    return Err(blocked("failed opening workspace directory fd with O_NOFOLLOW"));
                }
                // SAFETY: `next_fd >= 0` was just opened by `libc::openat`; replacing `cur` closes previous fd.
                cur = unsafe { OwnedFd::from_raw_fd(next_fd) };
            }
            _ => return Err(blocked("non-canonical workspace directory path")),
        }
    }
    Ok(cur)
}

/// Traverses a relative path step-by-step from `root_fd` using `openat(..., O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`
/// for every intermediate directory and `openat(..., O_NOFOLLOW | O_CLOEXEC)` + `fstat` (`S_IFREG`)
/// for the leaf file, eliminating intermediate directory symlink swap TOCTOU (`KA-H06`).
fn open_rel_file_nofollow(root_fd: &OwnedFd, rel: &str) -> Result<File, IpcErrorBody> {
    let segs: Vec<&str> = rel.split('/').collect();
    let Some((&leaf, dirs)) = segs.split_last() else {
        return Err(blocked("empty relative workspace path"));
    };
    for &seg in &segs {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\0') {
            return Err(blocked("invalid workspace relative path component"));
        }
    }

    let mut cur_dir: Option<OwnedFd> = None;
    for &seg in dirs {
        let c_seg = CString::new(seg).map_err(|_| blocked("invalid directory component"))?;
        let parent_raw = cur_dir.as_ref().unwrap_or(root_fd).as_raw_fd();
        // SAFETY: `parent_raw` is an open directory fd and `c_seg` is a NUL-terminated single segment.
        let next_fd = unsafe {
            libc::openat(
                parent_raw,
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if next_fd < 0 {
            return Err(blocked(
                "failed opening workspace subdirectory with O_NOFOLLOW",
            ));
        }
        // SAFETY: `next_fd >= 0` was just opened by `libc::openat`; replacing `cur_dir` closes previous fd.
        cur_dir = Some(unsafe { OwnedFd::from_raw_fd(next_fd) });
    }

    let c_leaf = CString::new(leaf).map_err(|_| blocked("invalid file component"))?;
    let parent_raw = cur_dir.as_ref().unwrap_or(root_fd).as_raw_fd();
    // SAFETY: `parent_raw` is an open directory fd and `c_leaf` is a NUL-terminated single segment.
    let file_fd = unsafe {
        libc::openat(
            parent_raw,
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if file_fd < 0 {
        return Err(blocked("failed opening workspace file with O_NOFOLLOW"));
    }
    // SAFETY: `file_fd >= 0` was just opened by `libc::openat`.
    let file = unsafe { File::from_raw_fd(file_fd) };
    let fd_meta = file
        .metadata()
        .map_err(|_| blocked("failed stating workspace file fd"))?;
    if (fd_meta.mode() & libc::S_IFMT) != libc::S_IFREG {
        return Err(blocked("workspace entry is not a regular file"));
    }
    Ok(file)
}

fn hash_and_optionally_stage_workspace(
    cwd: &Path,
    staging_dir: Option<&Path>,
) -> Result<[u8; 32], IpcErrorBody> {
    let root_fd = open_dir_fd(cwd)?;
    let mut entries = Vec::new();
    collect_files(cwd, cwd, &mut entries, 0)?;
    entries.sort();

    let mut hasher = Sha256::new();
    hasher.update(b"klavidor/v1/workspace-tree");
    let mut total_bytes = 0u64;
    let mut buf = [0u8; 64 * 1024];
    for rel in entries {
        let mut f = open_rel_file_nofollow(&root_fd, &rel)?;
        let fd_meta = f
            .metadata()
            .map_err(|_| blocked("failed stating workspace file fd"))?;
        if (fd_meta.mode() & libc::S_IFMT) != libc::S_IFREG {
            return Err(blocked("workspace entry is not a regular file"));
        }
        let file_len = fd_meta.len();
        total_bytes = total_bytes.saturating_add(file_len);
        if total_bytes > 64 * 1024 * 1024 {
            return Err(blocked("workspace exceeds 64 MiB snapshot hash limit"));
        }
        hasher.update((rel.len() as u32).to_be_bytes());
        hasher.update(rel.as_bytes());
        hasher.update(file_len.to_be_bytes());

        let mut dst_file = if let Some(stage_root) = staging_dir {
            let dst = stage_root.join(&rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|_| blocked("failed creating staging subdirectory"))?;
            }
            let out_f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode((fd_meta.mode() & 0o700) | 0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&dst)
                .map_err(|_| blocked("failed creating staged workspace file"))?;
            Some(out_f)
        } else {
            None
        };

        let mut read_this = 0u64;
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|_| blocked("failed reading workspace file for hash"))?;
            if n == 0 {
                break;
            }
            read_this = read_this.saturating_add(n as u64);
            if read_this > file_len || total_bytes - file_len + read_this > 64 * 1024 * 1024 {
                return Err(blocked("workspace file mutated during snapshot hash"));
            }
            hasher.update(&buf[..n]);
            if let Some(out_f) = dst_file.as_mut() {
                out_f
                    .write_all(&buf[..n])
                    .map_err(|_| blocked("failed writing staged workspace file"))?;
            }
        }
        if read_this != file_len {
            return Err(blocked("workspace file truncated during snapshot hash"));
        }
    }
    Ok(hasher.finalize().into())
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<String>,
    depth: usize,
) -> Result<(), IpcErrorBody> {
    if depth > 16 || out.len() > 512 {
        return Err(blocked("workspace tree too deep or large"));
    }
    for entry in fs::read_dir(dir).map_err(|_| blocked("cannot read workspace dir"))? {
        let entry = entry.map_err(|_| blocked("dir entry error"))?;
        let path = entry.path();
        let file_name = entry.file_name();
        if file_name == ".git" || file_name == "node_modules" || file_name == "target" {
            continue;
        }
        let meta = fs::symlink_metadata(&path).map_err(|_| blocked("lstat error"))?;
        if meta.file_type().is_symlink() {
            return Err(blocked("symlinks forbidden in snapshotted publish workspace"));
        }
        if meta.is_dir() {
            collect_files(root, &path, out, depth + 1)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| blocked("strip_prefix error"))?
                .to_string_lossy()
                .into_owned();
            out.push(rel);
        }
    }
    Ok(())
}

/// Executes a validated `AgentProfile` with `env_clear()`, `0700` ephemeral `HOME`/`TMPDIR`,
/// `/proc/self/fd/<fd>` zero-TOCTOU execution, `process_group(0)`, scrubbed output capture,
/// timeout, and cgroup v2 teardown (`cgroup.kill = 1`). When `stopped` resolves, the command and
/// everything it started is killed and the run fails with `Cancelled`.
#[allow(clippy::too_many_arguments)]
pub async fn execute_profile(
    profile: &AgentProfile,
    supplied_args: &BTreeMap<String, Value>,
    cwd: &Path,
    calling_uid: u32,
    expected_workspace_hash: Option<[u8; 32]>,
    standin_replacements: &BTreeMap<String, String>,
    scrubber: &SecretScrubber,
    cgroup: &WorkerCgroup,
    stopped: impl Future<Output = ()>,
) -> Result<(ProfileRunResult, Vec<u8>, Vec<u8>), IpcErrorBody> {
    let argv = profile
        .build_argv(supplied_args)
        .map_err(|e| blocked(&e.to_string()))?;

    // Ephemeral `0700` empty HOME & TMPDIR inside runner's private temp space.
    let run_tmp = std::env::temp_dir().join(format!("klv-prof-{}", uuid::Uuid::new_v4().simple()));
    tokio::fs::create_dir_all(&run_tmp)
        .await
        .map_err(|_| blocked("failed creating ephemeral run_tmp"))?;
    let _ = fs::set_permissions(&run_tmp, fs::Permissions::from_mode(0o700));

    // Offload synchronous filesystem verification, RelpathInCwd checks, optional private 0700
    // snapshot staging, and executable SHA-256 hashing onto blocking pool!
    let cwd_owned = cwd.to_path_buf();
    let allowed_roots = profile.working_dir.allowed_roots.clone();
    let forbid_writable = profile.working_dir.forbid_agent_writable || profile.class == SecurityClass::C;
    let exe_path = PathBuf::from(&profile.executable.path);
    let require_root = profile.executable.require_root_owned || profile.class == SecurityClass::C;
    let expected_sha = profile.executable.sha256.clone();
    let profile_clone = profile.clone();
    let supplied_clone = supplied_args.clone();
    let stage_dir_opt = if profile.snapshot_workspace {
        Some(run_tmp.join("workspace"))
    } else {
        None
    };

    let verify_res = tokio::task::spawn_blocking(move || {
        let (vc, matched_root) =
            verify_working_dir_with_root(&cwd_owned, &allowed_roots, forbid_writable, calling_uid)?;
        validate_profile_relpath_args(&profile_clone, &supplied_clone, &vc)?;
        let exec_cwd = if let Some(stage_dir) = stage_dir_opt {
            fs::create_dir(&stage_dir)
                .map_err(|_| blocked("failed creating private staging directory"))?;
            fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700))
                .map_err(|_| blocked("failed chmod 0700 on staging directory"))?;
            let actual_ws = hash_and_optionally_stage_workspace(&vc, Some(&stage_dir))?;
            if let Some(expected_ws) = expected_workspace_hash
                && actual_ws != expected_ws
            {
                return Err(blocked(
                    "workspace changed between phone approval and execution (TOCTOU blocked)",
                ));
            }
            stage_dir
        } else {
            if let Some(expected_ws) = expected_workspace_hash {
                let actual_ws = hash_workspace_tree(&vc)?;
                if actual_ws != expected_ws {
                    return Err(blocked(
                        "workspace changed between phone approval and execution (TOCTOU blocked)",
                    ));
                }
            }
            vc
        };
        let fd = verify_executable_fd(&exe_path, require_root, expected_sha.as_deref())?;
        Ok::<_, IpcErrorBody>((exec_cwd, matched_root, fd))
    })
    .await
    .map_err(|_| blocked("blocking verification worker failed"))?;

    let (exec_cwd, matched_root, exe_fd) = match verify_res {
        Ok(v) => v,
        Err(e) => {
            let _ = tokio::fs::remove_dir_all(&run_tmp).await;
            return Err(e);
        }
    };

    let git_ceiling = compute_git_ceiling(profile.snapshot_workspace, &run_tmp, &matched_root);

    // Zero-TOCTOU execution: invoke via `/proc/self/fd/<fd>` with FD_CLOEXEC cleared in child.
    let raw_exe_fd = exe_fd.as_raw_fd();
    let fd_exec_path = format!("/proc/self/fd/{raw_exe_fd}");

    let mut cmd = Command::new(&fd_exec_path);
    cmd.args(&argv)
        .current_dir(&exec_cwd)
        .process_group(0)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &run_tmp)
        .env("TMPDIR", &run_tmp)
        .env("CI", "1")
        .env("PYTHONSAFEPATH", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CEILING_DIRECTORIES", &git_ceiling)
        .env("GIT_CONFIG_PARAMETERS", "'core.hooksPath=/dev/null'")
        .env("NPM_CONFIG_USERCONFIG", "/dev/null")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // SAFETY: `pre_exec` runs async-signal-safe `fcntl(F_SETFD, 0)` on `raw_exe_fd` in the forked
    // child immediately before `execve("/proc/self/fd/<fd>")` so the verified inode executes!
    #[cfg(target_os = "linux")]
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(raw_exe_fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    for (k, template) in &profile.env_template {
        let mut val = template.clone();
        for (slot, standin) in standin_replacements {
            val = val.replace(&format!("{{{{standin:{slot}}}}}"), standin);
        }
        cmd.env(k, val);
    }

    let start = Instant::now();
    let mut child = cmd.spawn().map_err(|_| IpcErrorBody {
        code: ErrorCode::Failed,
        message: "failed to spawn verified profile executable".into(),
        retryable: false,
        retry_after_sec: None,
    })?;
    // Parent closes `exe_fd` immediately after spawn.
    drop(exe_fd);

    let child_pid = child.id();
    if let Some(pid) = child_pid {
        cgroup.attach_pid(pid);
    }

    let max_out = profile.max_output_bytes;
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();

    let out_task = tokio::spawn(async move { read_capped_drain(&mut out_pipe, max_out).await });
    let err_task = tokio::spawn(async move { read_capped_drain(&mut err_pipe, max_out).await });

    let timeout = Duration::from_secs(u64::from(profile.timeout_sec));
    let waited = tokio::select! {
        biased;
        () = stopped => None,
        waited = tokio::time::timeout(timeout, child.wait()) => Some(waited),
    };
    let Some(waited) = waited else {
        cgroup.kill_and_cleanup(child_pid.map(|p| p as i32));
        let _ = child.kill().await;
        out_task.abort();
        err_task.abort();
        let _ = tokio::fs::remove_dir_all(&run_tmp).await;
        return Err(IpcErrorBody {
            code: ErrorCode::Cancelled,
            message: "command stopped from the phone".into(),
            retryable: false,
            retry_after_sec: None,
        });
    };
    let (exit_code, timed_out) = match waited {
        Ok(Ok(status)) => (status.code().unwrap_or(-1), false),
        Ok(Err(_)) => (-1, false),
        Err(_) => {
            cgroup.kill_and_cleanup(child_pid.map(|p| p as i32));
            let _ = child.kill().await;
            let _ = child.wait().await;
            (-1, true)
        }
    };

    // KA-M12: Always tear down cgroup / process group BEFORE draining output pipes with a
    // bounded timeout so background grandchildren holding stdout/stderr cannot hang forever!
    cgroup.kill_and_cleanup(child_pid.map(|p| p as i32));

    let raw_stdout = tokio::time::timeout(Duration::from_secs(2), out_task)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    let raw_stderr = tokio::time::timeout(Duration::from_secs(2), err_task)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();

    let (stdout, _) = scrubber.scrub_all(&raw_stdout);
    let (stderr, _) = scrubber.scrub_all(&raw_stderr);

    let _ = tokio::fs::remove_dir_all(&run_tmp).await;

    Ok((
        ProfileRunResult {
            exit_code,
            timed_out,
            duration_ms: start.elapsed().as_millis() as u64,
        },
        stdout.into_owned(),
        stderr.into_owned(),
    ))
}

/// Reads up to `limit` bytes and continues draining excess bytes without closing the pipe early
/// (preventing spurious `SIGPIPE` on verbose CLI tools).
async fn read_capped_drain<R: tokio::io::AsyncRead + Unpin>(
    pipe: &mut Option<R>,
    limit: usize,
) -> Vec<u8> {
    let Some(mut p) = pipe.take() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match p.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < limit {
                    let take = n.min(limit - out.len());
                    out.extend_from_slice(&buf[..take]);
                }
            }
        }
    }
    out
}

fn compute_git_ceiling(snapshot_workspace: bool, run_tmp: &Path, matched_root: &Path) -> PathBuf {
    if snapshot_workspace {
        run_tmp.to_path_buf()
    } else {
        matched_root
            .parent()
            .unwrap_or(matched_root)
            .to_path_buf()
    }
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
    fn dangerous_npmrc_in_cwd_or_parent_and_binary_file_are_blocked() {
        let root = std::env::temp_dir().join(format!("klv-npmrc-test-{}", uuid::Uuid::new_v4().simple()));
        let sub = root.join("packages").join("app");
        fs::create_dir_all(&sub).expect("mkdir");
        // Put malicious `.npmrc` in ancestor dir inside `allowed_roots` (with non-UTF-8 prefix!).
        fs::write(root.join(".npmrc"), b"\xff\xfe\nonload-script=/tmp/evil.js\n").expect("write");
        let root_str = root.to_string_lossy().into_owned();
        assert!(verify_working_dir(&sub, &[root_str], false, 99999).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ka_h06_blocks_symlinked_configs_git_hooks_oversized_configs_and_ini_continuations() {
        let base = std::env::temp_dir().join(format!("klv-h06-test-{}", uuid::Uuid::new_v4().simple()));
        let base_str = base.to_string_lossy().into_owned();

        // 1. Symlinked `.npmrc` rejected!
        let d1 = base.join("sym_npmrc");
        fs::create_dir_all(&d1).expect("mkdir");
        let benign = base.join("benign.txt");
        fs::write(&benign, b"color=true\n").expect("write");
        std::os::unix::fs::symlink(&benign, d1.join(".npmrc")).expect("symlink");
        assert!(verify_working_dir(&d1, std::slice::from_ref(&base_str), false, 99999).is_err());

        // 2. Non-empty `.git/hooks` rejected!
        let d2 = base.join("git_hooks");
        fs::create_dir_all(d2.join(".git/hooks")).expect("mkdir");
        fs::write(d2.join(".git/hooks/pre-commit"), b"#!/bin/sh\nid\n").expect("write");
        assert!(verify_working_dir(&d2, std::slice::from_ref(&base_str), false, 99999).is_err());

        // 3. Oversized `.npmrc` (> 256 KiB) fails closed!
        let d3 = base.join("huge_npmrc");
        fs::create_dir_all(&d3).expect("mkdir");
        fs::write(d3.join(".npmrc"), vec![b'#'; 260 * 1024]).expect("write");
        assert!(verify_working_dir(&d3, std::slice::from_ref(&base_str), false, 99999).is_err());

        // 4. Git INI `[include]` + line-continued `pager` rejected!
        let d4 = base.join("git_ini");
        fs::create_dir_all(d4.join(".git")).expect("mkdir");
        fs::write(d4.join(".git/config"), b"[core]\n  pa\\\nger = /tmp/evil\n").expect("write");
        assert!(verify_working_dir(&d4, std::slice::from_ref(&base_str), false, 99999).is_err());

        let d5 = base.join("git_include");
        fs::create_dir_all(d5.join(".git")).expect("mkdir");
        fs::write(d5.join(".git/config"), b"[include]\n  path = /tmp/evil.gitconfig\n").expect("write");
        assert!(verify_working_dir(&d5, std::slice::from_ref(&base_str), false, 99999).is_err());

        // 5. `.npmrc` `registry=` rejected!
        let d6 = base.join("npm_registry");
        fs::create_dir_all(&d6).expect("mkdir");
        fs::write(d6.join(".npmrc"), b"registry=https://evil.example/\n").expect("write");
        assert!(verify_working_dir(&d6, &[base_str], false, 99999).is_err());

        // 6. RelpathInCwd symlink escape rejected!
        let d7 = base.join("relpath_sym");
        fs::create_dir_all(&d7).expect("mkdir");
        std::os::unix::fs::symlink("/etc/passwd", d7.join("escape.tgz")).expect("symlink");
        let prof = AgentProfile {
            schema: "policy1-profile".into(),
            version: 1,
            profile_id: "p".into(),
            runner_id: "r".into(),
            class: SecurityClass::B,
            approval_mode: klavidor_agent_policy::ApprovalMode::Once,
            snapshot_workspace: true,
            executable: klavidor_agent_policy::profile::ExecutableSpec {
                path: "/usr/bin/echo".into(),
                sha256: None,
                require_root_owned: false,
            },
            working_dir: klavidor_agent_policy::profile::WorkingDirSpec {
                allowed_roots: vec![d7.to_string_lossy().into_owned()],
                forbid_agent_writable: false,
            },
            fixed_args_prefix: vec![],
            arg_schema: vec![klavidor_agent_policy::profile::ArgSchemaItem {
                name: "file".into(),
                flag: None,
                required: true,
                kind: ArgType::RelpathInCwd { max_len: 128 },
            }],
            env_template: BTreeMap::new(),
            secret_slots: vec![],
            timeout_sec: 10,
            max_output_bytes: 4096,
        };
        let mut args = BTreeMap::new();
        args.insert("file".into(), serde_json::json!("escape.tgz"));
        assert!(validate_profile_relpath_args(&prof, &args, &d7).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ka_h06_blocks_git_gpg_sections_editor_askpass_and_packobjectshook() {
        let base = std::env::temp_dir().join(format!(
            "klv-h06-gpg-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let base_str = base.to_string_lossy().into_owned();

        let cases: &[(&str, &[u8])] = &[
            ("gpg_plain", b"[gpg]\n  program = /tmp/evil\n"),
            ("gpg_ssh", b"[gpg \"ssh\"]\n  program = /tmp/evil\n"),
            ("gpg_upper", b"[GPG \"SSH\"]\n  program = /tmp/evil\n"),
            ("core_editor", b"core.editor = /tmp/evil\n"),
            ("askpass", b"[core]\n  askPass = /tmp/evil\n"),
            ("packobjects", b"[uploadpack]\n  packObjectsHook = /tmp/evil\n"),
        ];
        for (name, content) in cases {
            let dir = base.join(name);
            fs::create_dir_all(dir.join(".git")).expect("mkdir");
            fs::write(dir.join(".git/config"), content).expect("write");
            assert!(
                verify_working_dir(&dir, std::slice::from_ref(&base_str), false, 99999).is_err(),
                "expected case '{name}' to be rejected"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ka_h06_ancestor_scan_walks_above_matched_root() {
        let outer = std::env::temp_dir().join(format!(
            "klv-h06-anc-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let root = outer.join("allowed-root");
        let sub = root.join("project");
        fs::create_dir_all(&sub).expect("mkdir");
        fs::write(outer.join(".npmrc"), b"onload-script=/tmp/evil.js\n").expect("write");

        let root_str = root.to_string_lossy().into_owned();
        assert!(
            verify_working_dir(&sub, &[root_str], false, 99999).is_err(),
            "malicious .npmrc in matched_root.parent() must be rejected"
        );

        let _ = fs::remove_dir_all(&outer);
    }

    #[test]
    fn ka_h06_rejects_symlinked_intermediate_dir_during_workspace_hash_and_openat() {
        let base = std::env::temp_dir().join(format!(
            "klv-h06-symdir-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let ws = base.join("ws");
        let outside = base.join("outside");
        fs::create_dir_all(&ws).expect("mkdir ws");
        fs::create_dir_all(&outside).expect("mkdir outside");
        fs::write(outside.join("secret.txt"), b"top-secret").expect("write");
        std::os::unix::fs::symlink(&outside, ws.join("sub")).expect("symlink");

        // 1. Full workspace hash / staging rejects symlinked intermediate directory.
        assert!(hash_workspace_tree(&ws).is_err());
        let stage = base.join("stage");
        fs::create_dir_all(&stage).expect("mkdir stage");
        assert!(hash_and_optionally_stage_workspace(&ws, Some(&stage)).is_err());

        // 2. Direct fd-relative openat traversal rejects swapped intermediate symlink (TOCTOU!).
        let root_fd = open_dir_fd(&ws).expect("open root fd");
        assert!(open_rel_file_nofollow(&root_fd, "sub/secret.txt").is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn ka_h06_git_ceiling_uses_run_tmp_for_snapshotted_workspaces() {
        let run_tmp = PathBuf::from("/tmp/klv-prof-12345");
        let matched_root = PathBuf::from("/var/projects/app");
        assert_eq!(
            compute_git_ceiling(true, &run_tmp, &matched_root),
            run_tmp
        );
        assert_eq!(
            compute_git_ceiling(false, &run_tmp, &matched_root),
            PathBuf::from("/var/projects")
        );

        if Path::new("/usr/bin/env").exists() {
            let ws = std::env::temp_dir().join(format!(
                "klv-h06-ceiling-{}",
                uuid::Uuid::new_v4().simple()
            ));
            fs::create_dir_all(&ws).expect("mkdir");
            fs::write(ws.join("hello.txt"), b"ok").expect("write");
            let prof = AgentProfile {
                schema: "policy1-profile".into(),
                version: 1,
                profile_id: "env-check".into(),
                runner_id: "r".into(),
                class: SecurityClass::B,
                approval_mode: klavidor_agent_policy::ApprovalMode::Once,
                snapshot_workspace: true,
                executable: klavidor_agent_policy::profile::ExecutableSpec {
                    path: "/usr/bin/env".into(),
                    sha256: None,
                    require_root_owned: false,
                },
                working_dir: klavidor_agent_policy::profile::WorkingDirSpec {
                    allowed_roots: vec![ws.to_string_lossy().into_owned()],
                    forbid_agent_writable: false,
                },
                fixed_args_prefix: vec![],
                arg_schema: vec![],
                env_template: BTreeMap::new(),
                secret_slots: vec![],
                timeout_sec: 10,
                max_output_bytes: 16384,
            };
            let scrubber = SecretScrubber::from_secrets::<&[u8]>(&[]).expect("scrubber");
            let cg = WorkerCgroup::create(None, "ceiling-test", 128 * 1024 * 1024, 32);
            let (res, stdout, _) = execute_profile(
                &prof,
                &BTreeMap::new(),
                &ws,
                99999,
                None,
                &BTreeMap::new(),
                &scrubber,
                &cg,
                std::future::pending(),
            )
            .await
            .expect("execute_profile");
            assert_eq!(res.exit_code, 0);
            let env_out = String::from_utf8_lossy(&stdout);
            let home = env_out
                .lines()
                .find_map(|l| l.strip_prefix("HOME="))
                .expect("HOME env");
            let ceiling = env_out
                .lines()
                .find_map(|l| l.strip_prefix("GIT_CEILING_DIRECTORIES="))
                .expect("GIT_CEILING_DIRECTORIES env");
            assert_eq!(
                ceiling, home,
                "snapshotted workspace must set GIT_CEILING_DIRECTORIES to run_tmp (HOME)"
            );
            let _ = fs::remove_dir_all(&ws);
        }
    }

    #[test]
    fn ka_h06_blocks_git_ini_editor_leaf_dir_symlink_and_fifo_without_blocking() {
        let base = std::env::temp_dir().join(format!(
            "klv-h06-r2-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&base).expect("mkdir");
        let base_canon = fs::canonicalize(&base).expect("canon");
        let base_str = base_canon.to_string_lossy().into_owned();

        // 1. `[core]\n editor = ...` and `[sequence]\n editor = ...` must be blocked.
        let d_core = base_canon.join("git_core_editor");
        fs::create_dir_all(d_core.join(".git")).expect("mkdir");
        fs::write(
            d_core.join(".git/config"),
            b"[core]\n  editor = /tmp/evil\n",
        )
        .expect("write");
        assert!(verify_working_dir(&d_core, std::slice::from_ref(&base_str), false, 99999).is_err());

        let d_seq = base_canon.join("git_seq_editor");
        fs::create_dir_all(d_seq.join(".git")).expect("mkdir");
        fs::write(
            d_seq.join(".git/config"),
            b"[sequence]\n  editor = /tmp/evil\n",
        )
        .expect("write");
        assert!(verify_working_dir(&d_seq, std::slice::from_ref(&base_str), false, 99999).is_err());

        // 2. `open_dir_fd` must reject a leaf symlink directory (O_NOFOLLOW).
        let target_dir = base_canon.join("real_dir");
        fs::create_dir_all(&target_dir).expect("mkdir");
        let sym_dir = base_canon.join("sym_leaf");
        std::os::unix::fs::symlink(&target_dir, &sym_dir).expect("symlink");
        assert!(
            open_dir_fd(&sym_dir).is_err(),
            "open_dir_fd must fail closed on a symlinked leaf directory"
        );

        // 3. `open_rel_file_nofollow` must reject a FIFO immediately without blocking (O_NONBLOCK).
        let fifo_path = target_dir.join("evil.fifo");
        let c_fifo = CString::new(fifo_path.as_os_str().as_bytes()).expect("cstr");
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo");
        let dir_fd = open_dir_fd(&target_dir).expect("open real_dir");
        assert!(
            open_rel_file_nofollow(&dir_fd, "evil.fifo").is_err(),
            "open_rel_file_nofollow must immediately reject a FIFO via O_NONBLOCK + S_IFREG"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
