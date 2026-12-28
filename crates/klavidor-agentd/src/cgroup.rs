//! Linux peer credential verification (`SO_PEERCRED` + `SO_PEERPIDFD` + `/proc/<pid>/comm` &
//! `/proc/<pid>/cgroup` with post-read liveness verification — zero `EACCES` on `/proc/<pid>/exe`),
//! cgroup v2 atomic teardown (`cgroup.kill = 1`), and Amethystora live desktop pill IPC
//! (`docs/agent-access.md` §§8.1, 9.1).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::Serialize;
use tokio::net::UnixStream;

/// Verified kernel identity of a local `ipc1` peer connected over `AF_UNIX`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPeer {
    pub uid: u32,
    pub gid: u32,
    pub pid: i32,
    pub comm: String,
    pub cgroup: String,
    /// `true` ONLY when connected via a root-mounted `/run/klavidor-agent/sandboxes/<agent_id>.sock`.
    pub sandbox_verified: bool,
    pub bound_agent_id: Option<String>,
}

/// Inspects a live `UnixStream` peer via kernel credentials and verifies process liveness after
/// reading world-readable `/proc/<pid>/comm` and `/proc/<pid>/cgroup` to defeat PID reuse.
pub fn verify_unix_peer(
    stream: &UnixStream,
    sandbox_bound_agent: Option<String>,
) -> std::io::Result<VerifiedPeer> {
    let cred = stream.peer_cred()?;
    let uid = cred.uid();
    let gid = cred.gid();
    let pid = cred.pid().unwrap_or(0);

    #[cfg(target_os = "linux")]
    let pidfd = get_peer_pidfd(stream.as_raw_fd());

    let comm = if pid > 0 {
        fs::read_to_string(format!("/proc/{pid}/comm"))
            .unwrap_or_default()
            .trim()
            .to_owned()
    } else {
        String::new()
    };
    let cgroup = if pid > 0 {
        fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .unwrap_or_default()
            .trim()
            .to_owned()
    } else {
        String::new()
    };

    // Verify peer PID is still the exact same live process (defeating PID reuse race!).
    #[cfg(target_os = "linux")]
    if let Some(fd) = pidfd {
        let alive = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd, 0, 0usize, 0u32) == 0 };
        unsafe {
            libc::close(fd);
        }
        if !alive {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "peer process exited during identity verification",
            ));
        }
    }

    Ok(VerifiedPeer {
        uid,
        gid,
        pid,
        comm,
        cgroup,
        sandbox_verified: sandbox_bound_agent.is_some(),
        bound_agent_id: sandbox_bound_agent,
    })
}

#[cfg(target_os = "linux")]
fn get_peer_pidfd(sock_fd: libc::c_int) -> Option<libc::c_int> {
    // SO_PEERPIDFD = 77 on Linux (kernel 6.5+). Falls back gracefully on older kernels.
    const SO_PEERPIDFD: libc::c_int = 77;
    let mut pidfd: libc::c_int = -1;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            sock_fd,
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&mut pidfd as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc == 0 && pidfd >= 0 {
        Some(pidfd)
    } else {
        None
    }
}

/// Manages a dedicated cgroup v2 sub-cgroup per session worker so teardown writes `cgroup.kill = 1`
/// (atomically killing the worker AND all Chromium/bubblewrap grandchildren with zero orphans).
#[derive(Clone, Debug)]
pub struct WorkerCgroup {
    path: Option<PathBuf>,
}

impl WorkerCgroup {
    /// Creates a delegated sub-cgroup under `parent_cgroup` (e.g. `/sys/fs/cgroup/system.slice/klavidor-agentd.service`)
    /// with `memory.max` and `pids.max` caps. Returns an empty handle if cgroup delegation isn't
    /// available (e.g. rootless test environments), falling back to process-group kill.
    pub fn create(parent_cgroup: Option<&Path>, session_id: &str, mem_max_bytes: u64, pids_max: u32) -> Self {
        let Some(parent) = parent_cgroup else {
            return WorkerCgroup { path: None };
        };
        let safe_id: String = session_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(48)
            .collect();
        let dir = parent.join(format!("session-{safe_id}"));
        if fs::create_dir(&dir).is_err() {
            return WorkerCgroup { path: None };
        }
        let _ = fs::write(dir.join("memory.max"), format!("{mem_max_bytes}\n"));
        let _ = fs::write(dir.join("pids.max"), format!("{pids_max}\n"));
        WorkerCgroup { path: Some(dir) }
    }

    pub fn attach_pid(&self, pid: u32) {
        if let Some(dir) = &self.path {
            let _ = fs::write(dir.join("cgroup.procs"), format!("{pid}\n"));
        }
    }

    /// Atomically kills every process in the worker's cgroup (and falls back to `killpg` if not
    /// cgroup-delegated), then removes the empty sub-cgroup directory.
    pub fn kill_and_cleanup(&self, fallback_pgid: Option<i32>) {
        if let Some(dir) = &self.path {
            let _ = fs::write(dir.join("cgroup.kill"), "1\n");
            let _ = fs::remove_dir(dir);
        }
        if let Some(pgid) = fallback_pgid
            && pgid > 0
        {
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
}

/// Non-secret live session status published to Amethystora's desktop pill (`§9.1`).
#[derive(Clone, Debug, Serialize)]
pub struct DesktopPillStatus {
    pub active_sessions: Vec<PillSessionSummary>,
    pub lease_warning: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PillSessionSummary {
    pub handle_id: String,
    pub agent_name: String,
    pub target_host: String,
    pub class: String,
    pub expires_at: i64,
}

/// Discovers the current process's unified cgroup v2 directory from `/proc/self/cgroup`
/// when delegated and writable (returning `None` in non-delegated environments).
pub fn discover_self_cgroup() -> Option<PathBuf> {
    let raw = fs::read_to_string("/proc/self/cgroup").ok()?;
    for line in raw.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            let trimmed = rel.trim().trim_start_matches('/');
            let full = Path::new("/sys/fs/cgroup").join(trimmed);
            if full.is_dir() && full.join("cgroup.procs").exists() {
                return Some(full);
            }
        }
    }
    None
}

static PILL_WRITE_LOCK: Mutex<()> = Mutex::new(());

/// Atomically writes non-secret active-session status to the live pill state file (mode `0644`
/// inside `/run/klavidor-agent/pill-status.json`) using a mutex, `create_new(true)` + `O_NOFOLLOW`
/// unique temp file so symlinks in shared directories cannot be clobbered.
pub fn publish_pill_status(path: &Path, status: &DesktopPillStatus) {
    let Ok(_guard) = PILL_WRITE_LOCK.lock() else {
        return;
    };
    let Some(parent) = path.parent() else {
        return;
    };
    if let Ok(pmeta) = fs::symlink_metadata(parent)
        && (pmeta.file_type().is_symlink() || !pmeta.is_dir())
    {
        return;
    }
    if let Ok(tmeta) = fs::symlink_metadata(path)
        && tmeta.file_type().is_symlink()
    {
        return;
    }
    let Ok(json) = serde_json::to_vec(status) else {
        return;
    };
    let tmp = parent.join(format!(
        ".pill-status.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    let write_res = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .and_then(|mut f| {
            f.write_all(&json)?;
            f.sync_all()
        });
    if write_res.is_ok() {
        if fs::rename(&tmp, path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    } else {
        let _ = fs::remove_file(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ka_m12_publish_pill_status_refuses_symlink_target() {
        let dir = std::env::temp_dir().join(format!("klv-pill-test-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).expect("mkdir");
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"do-not-overwrite").expect("write");
        let link = dir.join("pill-status.json");
        std::os::unix::fs::symlink(&victim, &link).expect("symlink");

        let status = DesktopPillStatus {
            active_sessions: vec![],
            lease_warning: None,
        };
        publish_pill_status(&link, &status);
        assert_eq!(fs::read(&victim).expect("read"), b"do-not-overwrite");

        // Regular path writes atomically.
        let real = dir.join("real-pill.json");
        publish_pill_status(&real, &status);
        assert!(real.is_file());
        let _ = fs::remove_dir_all(&dir);
    }
}
