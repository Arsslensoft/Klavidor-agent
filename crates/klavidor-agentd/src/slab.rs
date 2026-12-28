//! Page-aligned `mmap` secret slab (`mlock` + `MADV_DONTDUMP` + `MADV_WIPEONFORK` once at
//! startup, segregated 256 B small slots & 4 KiB large slots to prevent fragmentation, zero
//! mid-process `munlock`, volatile zeroization on slot release; `docs/agent-access.md` §9.1).

use std::ptr::NonNull;
use std::sync::{Arc, Mutex};

use zeroize::Zeroize;

/// Default slab size: 2 MiB (256 KiB of 256 B small slots = 1,024 API-key slots + 1,792 KiB of
/// 4 KiB large slots = 448 PEM/token slots).
pub const DEFAULT_SLAB_BYTES: usize = 2 * 1024 * 1024;
/// Small slot size for typical API keys / OAuth tokens (eliminates 98% internal waste).
pub const SMALL_SLOT_BYTES: usize = 256;
/// Large slot size for PEM keys & multi-KiB secrets (large secrets span contiguous slots).
pub const SLOT_BYTES: usize = 4096;

struct SlabAllocatorState {
    small_used: Vec<bool>,
    large_used: Vec<bool>,
}

/// A locked, non-dumpable, wipe-on-fork secret memory slab. Never calls `munlock()` mid-process so
/// dropping one secret can NEVER unlock a sibling secret sharing a page.
pub struct SecretSlab {
    ptr: NonNull<u8>,
    len: usize,
    small_region_bytes: usize,
    locked: bool,
    alloc: Mutex<SlabAllocatorState>,
}

// SAFETY: The slab owns its private `MAP_PRIVATE | MAP_ANONYMOUS` mapping and serializes slot
// allocation/deallocation via `Mutex<SlabAllocatorState>`. Active `SlabSecret` handles borrow
// strictly disjoint byte ranges.
unsafe impl Send for SecretSlab {}
unsafe impl Sync for SecretSlab {}

impl core::fmt::Debug for SecretSlab {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretSlab")
            .field("len", &self.len)
            .field("mlock_active", &self.locked)
            .finish_non_exhaustive()
    }
}

impl SecretSlab {
    /// Allocates a page-aligned anonymous mapping, marks it `MADV_DONTDUMP` + `MADV_WIPEONFORK`,
    /// and locks it with `mlock()` once.
    pub fn new(total_bytes: usize, strict_mlock: bool) -> std::io::Result<Arc<Self>> {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize;
        let pages = total_bytes.max(page * 2).div_ceil(page);
        let len = pages
            .checked_mul(page)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "slab size overflow"))?;

        // Reserve 1/8th of the slab (at least 1 page) for 256 B small slots, remainder for 4 KiB slots.
        let small_region_bytes = ((len / 8).max(page) / page) * page;
        let large_region_bytes = len.saturating_sub(small_region_bytes);
        let small_count = small_region_bytes / SMALL_SLOT_BYTES;
        let large_count = large_region_bytes / SLOT_BYTES;

        // SAFETY: Anonymous private RW mapping of `len` bytes.
        let raw = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        let ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| std::io::Error::other("mmap returned null"))?;

        // Exclude from core dumps (`MADV_DONTDUMP`) AND wipe in forked child processes
        // (`MADV_WIPEONFORK`) so spawned profile workers NEVER inherit CoW slab pages!
        #[cfg(target_os = "linux")]
        unsafe {
            if libc::madvise(raw, len, libc::MADV_DONTDUMP) != 0 {
                let err = std::io::Error::last_os_error();
                if strict_mlock {
                    libc::munmap(raw, len);
                    return Err(err);
                }
                tracing::warn!(%err, "MADV_DONTDUMP failed");
            }
            if libc::madvise(raw, len, libc::MADV_WIPEONFORK) != 0 {
                let err = std::io::Error::last_os_error();
                if strict_mlock {
                    libc::munmap(raw, len);
                    return Err(err);
                }
                tracing::warn!(%err, "MADV_WIPEONFORK failed");
            }
        }

        // Lock entire slab ONCE. Never `munlock()` individual slots!
        let mlock_res = unsafe { libc::mlock(raw, len) };
        let locked = mlock_res == 0;
        if !locked && strict_mlock {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::munmap(raw, len);
            }
            return Err(err);
        }
        if !locked {
            tracing::warn!(
                len,
                "mlock failed (raise LimitMEMLOCK=16M in systemd unit); continuing with MADV_DONTDUMP + MADV_WIPEONFORK + zeroize"
            );
        }

        Ok(Arc::new(SecretSlab {
            ptr,
            len,
            small_region_bytes,
            locked,
            alloc: Mutex::new(SlabAllocatorState {
                small_used: vec![false; small_count],
                large_used: vec![false; large_count],
            }),
        }))
    }

    pub fn is_mlocked(&self) -> bool {
        self.locked
    }

    /// Copies `secret` into a freshly allocated slot range inside the locked slab (uses 256 B
    /// small slots for secrets <= 256 B, falling back to 4 KiB large slots).
    pub fn store(self: &Arc<Self>, secret: &[u8]) -> std::io::Result<SlabSecret> {
        let mut st = self.alloc.lock().unwrap_or_else(|e| e.into_inner());
        let (is_small, start_slot, slots_used, offset, alloc_bytes) =
            if secret.len() <= SMALL_SLOT_BYTES
                && let Some(idx) = find_free_run(&st.small_used, 1)
            {
                st.small_used[idx] = true;
                (true, idx, 1, idx * SMALL_SLOT_BYTES, SMALL_SLOT_BYTES)
            } else {
                let needed = secret.len().max(1).div_ceil(SLOT_BYTES);
                let idx = find_free_run(&st.large_used, needed).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::OutOfMemory, "secret slab full")
                })?;
                for slot in &mut st.large_used[idx..idx + needed] {
                    *slot = true;
                }
                (
                    false,
                    idx,
                    needed,
                    self.small_region_bytes + idx * SLOT_BYTES,
                    needed * SLOT_BYTES,
                )
            };
        drop(st);

        // SAFETY: Disjoint range `[offset .. offset + secret.len()]` inside owned mapping.
        unsafe {
            let dst = self.ptr.as_ptr().add(offset);
            std::ptr::copy_nonoverlapping(secret.as_ptr(), dst, secret.len());
        }
        Ok(SlabSecret {
            slab: Arc::clone(self),
            is_small,
            start_slot,
            slots_used,
            offset,
            alloc_bytes,
            secret_len: secret.len(),
        })
    }
}

impl Drop for SecretSlab {
    fn drop(&mut self) {
        // SAFETY: Exclusively owned mapping of `self.len` bytes; zeroize before unmapping.
        unsafe {
            let slice = std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len);
            slice.zeroize();
            if self.locked {
                let _ = libc::munlock(self.ptr.as_ptr().cast(), self.len);
            }
            let _ = libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}

fn find_free_run(table: &[bool], needed: usize) -> Option<usize> {
    let mut run = 0;
    for (i, &used) in table.iter().enumerate() {
        if !used {
            run += 1;
            if run == needed {
                return Some(i + 1 - needed);
            }
        } else {
            run = 0;
        }
    }
    None
}

/// An active secret stored inside [`SecretSlab`]. Zeroizes its bytes immediately on `Drop`
/// without ever calling `munlock()`. `Debug` never reveals contents.
pub struct SlabSecret {
    slab: Arc<SecretSlab>,
    is_small: bool,
    start_slot: usize,
    slots_used: usize,
    offset: usize,
    alloc_bytes: usize,
    secret_len: usize,
}

impl core::fmt::Debug for SlabSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SlabSecret")
            .field("len", &self.secret_len)
            .finish_non_exhaustive()
    }
}

impl SlabSecret {
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: Disjoint slice held exclusively by this `SlabSecret` until Drop.
        unsafe {
            std::slice::from_raw_parts(self.slab.ptr.as_ptr().add(self.offset), self.secret_len)
        }
    }
}

impl Drop for SlabSecret {
    fn drop(&mut self) {
        // SAFETY: Disjoint slice held exclusively by this `SlabSecret`; wipe before freeing slots.
        unsafe {
            let slice = std::slice::from_raw_parts_mut(
                self.slab.ptr.as_ptr().add(self.offset),
                self.alloc_bytes,
            );
            slice.zeroize();
        }
        let mut st = self.slab.alloc.lock().unwrap_or_else(|e| e.into_inner());
        let table = if self.is_small {
            &mut st.small_used
        } else {
            &mut st.large_used
        };
        for slot in &mut table[self.start_slot..self.start_slot + self.slots_used] {
            *slot = false;
        }
    }
}

/// Hardens the current process against core dumps (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`).
pub fn harden_process_memory() {
    #[cfg(target_os = "linux")]
    unsafe {
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            tracing::warn!(err = %std::io::Error::last_os_error(), "PR_SET_DUMPABLE=0 failed");
        }
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &lim) != 0 {
            tracing::warn!(err = %std::io::Error::last_os_error(), "RLIMIT_CORE=0 failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slab_stores_reads_and_reuses_wiped_slots() {
        let slab = SecretSlab::new(DEFAULT_SLAB_BYTES, false).expect("slab");
        let s1 = slab.store(b"top_secret_api_key_12345").expect("store1");
        let s2 = slab.store(&vec![b'P'; 5000]).expect("store_large");
        assert_eq!(s1.as_bytes(), b"top_secret_api_key_12345");
        assert_eq!(s2.as_bytes().len(), 5000);
        let dbg = format!("{s1:?}");
        assert!(!dbg.contains("top_secret"));
        drop(s1);
        let s3 = slab.store(b"reused_slot").expect("store3");
        assert_eq!(s3.as_bytes(), b"reused_slot");
    }
}
