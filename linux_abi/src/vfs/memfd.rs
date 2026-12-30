#![forbid(unsafe_code)]

//! Linux `memfd_create(2)` anonymous RAM files backed by growable Zero-Copy `Vmo` physical frames,
//! with `F_ADD_SEALS`/`F_GET_SEALS` (`F_SEAL_SEAL`, `F_SEAL_SHRINK`, `F_SEAL_GROW`, `F_SEAL_WRITE`)
//! and coherent cross-process `MAP_SHARED` tracking (`fork()` and `SCM_RIGHTS`).

pub const MFD_CLOEXEC: u64 = 0x0001;
pub const MFD_ALLOW_SEALING: u64 = 0x0002;
pub const MFD_NAME_MAX_LEN: usize = 249;

pub const F_ADD_SEALS: u64 = 1033;
pub const F_GET_SEALS: u64 = 1034;

pub const F_SEAL_SEAL: u32 = 0x0001;
pub const F_SEAL_SHRINK: u32 = 0x0002;
pub const F_SEAL_GROW: u32 = 0x0004;
pub const F_SEAL_WRITE: u32 = 0x0008;
pub const F_SEAL_ALL: u32 = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;

/// Initial Linux seal mask: `0` when `MFD_ALLOW_SEALING` is set, else `F_SEAL_SEAL`.
#[inline]
pub const fn initial_seals(allow_sealing: bool) -> u32 {
    if allow_sealing {
        0
    } else {
        F_SEAL_SEAL
    }
}

/// Pure Linux `F_ADD_SEALS` transition logic.
pub fn validate_add_seals(
    current: u32,
    new_seals_raw: u64,
    has_writable_shared_maps: bool,
) -> Result<u32, i64> {
    if (new_seals_raw & !(F_SEAL_ALL as u64)) != 0 {
        return Err(-22); // -EINVAL
    }
    if (current & F_SEAL_SEAL) != 0 {
        return Err(-1); // -EPERM
    }
    let add = new_seals_raw as u32;
    if (add & F_SEAL_WRITE) != 0 && (current & F_SEAL_WRITE) == 0 && has_writable_shared_maps {
        return Err(-16); // -EBUSY
    }
    Ok(current | add)
}

/// Validates seals before `write`, `pwrite64`, or `fallocate`.
#[inline]
pub const fn check_write_seals(seals: u32, cur_size: usize, write_end: usize) -> Result<(), i64> {
    if (seals & F_SEAL_WRITE) != 0 {
        return Err(-1); // -EPERM
    }
    if write_end > cur_size && (seals & F_SEAL_GROW) != 0 {
        return Err(-1); // -EPERM
    }
    Ok(())
}

/// Validates seals before `ftruncate`.
#[inline]
pub const fn check_truncate_seals(seals: u32, cur_size: usize, new_len: usize) -> Result<(), i64> {
    if new_len < cur_size && (seals & F_SEAL_SHRINK) != 0 {
        return Err(-1); // -EPERM
    }
    if new_len > cur_size && (seals & F_SEAL_GROW) != 0 {
        return Err(-1); // -EPERM
    }
    Ok(())
}

/// Validates seals before `mmap`.
#[inline]
pub const fn check_mmap_seals(seals: u32, writable: bool, shared: bool) -> Result<(), i64> {
    if shared && writable && (seals & F_SEAL_WRITE) != 0 {
        return Err(-1); // -EPERM
    }
    Ok(())
}

pub fn check_mprotect(sealed: bool, may_write: bool, write: bool) -> Result<(), i64> {
    if write && sealed { return Err(-1); }
    if write && !may_write { return Err(-13); }
    Ok(())
}

#[cfg(not(test))]
mod kernel_impl {
    use alloc::string::String;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU64, Ordering};
    use kernel_objects::{Vmo, VmoError, VmoUsage};
    use ostd::mm::{
        vm_space::map_private_frames_to_user, map_shared_frames_to_user, protect_user_segment,
        unmap_user_pages, VmSpaceToken, PAGE_SIZE,
    };
    use ostd::sync::{IoMutex, SpinLock};

    use super::{
        check_mmap_seals, check_truncate_seals, check_write_seals, initial_seals,
        validate_add_seals, F_SEAL_WRITE,
    };

    static NEXT_MEMFD_ID: AtomicU64 = AtomicU64::new(1);

    #[derive(Clone, Copy)]
    struct MemFdMapping {
        cr3: VmSpaceToken,
        vaddr: u64,
        len: usize,
        memfd_id: u64,
        writable: bool,
        may_write: bool,
        sealed: bool,
    }

    static MEMFD_MAPPINGS: SpinLock<Vec<MemFdMapping>> = SpinLock::new(Vec::new());

    pub fn has_writable_shared_mapping(memfd_id: u64) -> bool {
        MEMFD_MAPPINGS
            .lock()
            .iter()
            .any(|m| m.memfd_id == memfd_id && m.writable)
    }

    // The caller holds the VM operation lock, also taken by fork, mmap and F_SEAL_WRITE.
    pub fn protect_shared(addr: u64, len: usize, read: bool, write: bool, exec: bool) -> Result<(), i64> {
        let cr3 = ostd::mm::active_vm_space_token();
        let end = addr + len.next_multiple_of(PAGE_SIZE) as u64;
        let mut maps = MEMFD_MAPPINGS.lock();
        let mut extra = 0;
        for m in maps.iter() {
            let stop = m.vaddr + m.len as u64;
            if m.cr3 != cr3 || m.vaddr >= end || stop <= addr { continue; }
            super::check_mprotect(m.sealed, m.may_write, write)?;
            if m.writable != write {
                extra += usize::from(m.vaddr < addr) + usize::from(stop > end);
            }
        }
        maps.try_reserve(extra).map_err(|_| -12i64)?;
        drop(maps);
        protect_user_segment(addr, len, read, write, exec).map_err(|err| {
            if err == ostd::mm::vm_space::CAP_PROTECTION_DENIED { -13i64 } else { -12 }
        })?;
        let mut maps = MEMFD_MAPPINGS.lock();
        for i in 0..maps.len() {
            let m = maps[i];
            let stop = m.vaddr + m.len as u64;
            if m.cr3 != cr3 || m.vaddr >= end || stop <= addr || m.writable == write { continue; }
            if m.vaddr < addr {
                maps.push(MemFdMapping { len: (addr - m.vaddr) as usize, ..m });
            }
            if stop > end {
                maps.push(MemFdMapping { vaddr: end, len: (stop - end) as usize, ..m });
            }
            let start = m.vaddr.max(addr);
            maps[i] = MemFdMapping {
                vaddr: start, len: (stop.min(end) - start) as usize, writable: write, ..m
            };
        }
        Ok(())
    }

    pub fn overlaps(cr3: VmSpaceToken, addr: u64, len: usize) -> bool {
        MEMFD_MAPPINGS.lock().iter().any(|m| m.cr3 == cr3
            && m.vaddr < addr + len as u64 && addr < m.vaddr + m.len as u64)
    }

    /// Trims/splits tracked `memfd` shared mappings when `munmap` or `MAP_FIXED` unmaps `[addr, addr+len)`.
    pub fn on_munmap_range(cr3: VmSpaceToken, addr: u64, len: usize) {
        let Some(aligned_len) = len.checked_next_multiple_of(PAGE_SIZE) else {
            return;
        };
        let Some(unmap_end) = addr.checked_add(aligned_len as u64) else {
            return;
        };
        let mut maps = MEMFD_MAPPINGS.lock();
        let mut right = None;
        maps.retain_mut(|m| {
            let end = m.vaddr.saturating_add(m.len as u64);
            if m.cr3 != cr3 || m.vaddr >= unmap_end || end <= addr {
                return true;
            }
            if m.vaddr < addr {
                if end > unmap_end {
                    right = Some(MemFdMapping {
                        vaddr: unmap_end,
                        len: (end - unmap_end) as usize,
                        ..*m
                    });
                }
                m.len = (addr - m.vaddr) as usize;
                true
            } else if end > unmap_end {
                m.vaddr = unmap_end;
                m.len = (end - unmap_end) as usize;
                true
            } else {
                false
            }
        });
        if let Some(frag) = right {
            maps.push(frag);
        }
    }

    /// Clones `memfd` shared mapping records across `fork()` under `lock_vm_operations()`.
    pub fn on_fork_vm(parent_cr3: VmSpaceToken, child_cr3: VmSpaceToken) {
        let mut maps = MEMFD_MAPPINGS.lock();
        let mut extra = Vec::new();
        for m in maps.iter() {
            if m.cr3 == parent_cr3 {
                extra.push(MemFdMapping { cr3: child_cr3, ..*m });
            }
        }
        maps.extend(extra);
    }

    /// Drops all `memfd` shared mapping records when `cr3` exits or is replaced by `execve`.
    pub fn on_destroy_vm(cr3: VmSpaceToken) {
        MEMFD_MAPPINGS.lock().retain(|m| m.cr3 != cr3);
    }

    struct MemFdState {
        size: usize,
        seals: u32,
    }

    /// Anonymous sealable memory file backed by a dynamic Zero-Copy paged `Vmo`.
    pub struct MemFd {
        pub id: u64,
        pub name: String,
        pub vmo: Arc<Vmo>,
        // VM_OPERATIONS (seals/mmap) or GLOBAL_VFS (I/O) -> state ->
        // VMO / mapping registry. Never acquire either outer lock under state.
        state: IoMutex<MemFdState>,
    }

    impl MemFd {
        pub fn new(name: String, allow_sealing: bool) -> Arc<Self> {
            let id = NEXT_MEMFD_ID.fetch_add(1, Ordering::Relaxed);
            Arc::new(Self {
                id,
                name,
                vmo: Vmo::new_dynamic_paged(VmoUsage::ProcessMemory),
                state: IoMutex::new(MemFdState {
                    size: 0,
                    seals: initial_seals(allow_sealing),
                }),
            })
        }

        #[inline]
        pub fn ino(&self) -> u64 {
            0x4000_0000_0000_0000u64 | self.id
        }

        pub fn size(&self) -> usize {
            self.state.lock().size
        }

        pub fn seals(&self) -> u32 {
            self.state.lock().seals
        }

        pub fn add_seals(&self, new_seals: u64) -> Result<(), i64> {
            let _vm = if (new_seals & (F_SEAL_WRITE as u64)) != 0 {
                Some(crate::vfs::page_cache::lock_vm_operations())
            } else {
                None
            };
            let mut st = self.state.lock();
            let active_w = has_writable_shared_mapping(self.id);
            let next = validate_add_seals(st.seals, new_seals, active_w)?;
            if next & F_SEAL_WRITE != 0 && st.seals & F_SEAL_WRITE == 0 {
                for m in MEMFD_MAPPINGS.lock().iter_mut().filter(|m| m.memfd_id == self.id) {
                    m.sealed = true;
                }
            }
            st.seals = next;
            Ok(())
        }

        pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> Result<usize, i64> {
            let st = self.state.lock();
            if offset >= st.size || dst.is_empty() {
                return Ok(0);
            }
            let take = dst.len().min(st.size - offset);
            self.vmo.read(offset, &mut dst[..take]).map_err(|_| -5i64)?;
            Ok(take)
        }

        pub fn write_at(&self, offset: usize, src: &[u8]) -> Result<usize, i64> {
            if src.is_empty() {
                let st = self.state.lock();
                check_write_seals(st.seals, st.size, offset)?;
                return Ok(0);
            }
            let write_end = offset.checked_add(src.len()).ok_or(-27i64)?;
            let mut st = self.state.lock();
            check_write_seals(st.seals, st.size, write_end)?;
            let old_cap = self.vmo.size_bytes();
            crate::vfs::ram_vmo::grow_ram_vmo_charged(&self.vmo, write_end, true)?;
            if offset > st.size {
                crate::vfs::ram_vmo::zero_vmo_existing_tail(&self.vmo, st.size, offset, old_cap)?;
            }
            self.vmo.write(offset, src).map_err(|_| -5i64)?;
            if write_end > st.size {
                st.size = write_end;
            }
            Ok(src.len())
        }

        pub fn truncate(&self, new_len: usize) -> Result<(), i64> {
            let mut st = self.state.lock();
            check_truncate_seals(st.seals, st.size, new_len)?;
            if new_len > st.size {
                let old_cap = self.vmo.size_bytes();
                crate::vfs::ram_vmo::grow_ram_vmo_charged(&self.vmo, new_len, true)?;
                crate::vfs::ram_vmo::zero_vmo_existing_tail(&self.vmo, st.size, new_len, old_cap)?;
            } else if new_len < st.size {
                crate::vfs::ram_vmo::zero_vmo_range(&self.vmo, new_len, st.size - new_len)?;
                self.vmo.shrink_paged_len(new_len);
            }
            st.size = new_len;
            Ok(())
        }

        pub fn fallocate(&self, offset: usize, len: usize) -> Result<(), i64> {
            let end = offset.checked_add(len).ok_or(-27i64)?;
            let mut st = self.state.lock();
            check_write_seals(st.seals, st.size, end)?;
            if end > st.size {
                let old_cap = self.vmo.size_bytes();
                crate::vfs::ram_vmo::grow_ram_vmo_charged(&self.vmo, end, true)?;
                crate::vfs::ram_vmo::zero_vmo_existing_tail(&self.vmo, st.size, end, old_cap)?;
                st.size = end;
            }
            Ok(())
        }

        /// Maps this `memfd` (`MAP_SHARED` Zero-Copy or `MAP_PRIVATE`) under `lock_vm_operations()`.
        #[allow(clippy::too_many_arguments)]
        pub fn mmap(
            &self,
            target_vaddr: u64,
            len: usize,
            readable: bool,
            writable: bool,
            executable: bool,
            shared: bool,
            may_write: bool,
            offset: usize,
        ) -> Result<u64, i64> {
            let num_pages = len.div_ceil(PAGE_SIZE);
            if let Err(e) = crate::container::check_and_reserve_cgroup_pages(num_pages) {
                if e == -12 {
                    crate::alloc_telemetry::record_alloc_failure(
                        "mmap",
                        crate::alloc_telemetry::AllocFailCause::OomReserve,
                        e,
                        len,
                    );
                }
                return Err(e);
            }

            if shared {
                let start_page = offset / PAGE_SIZE;
                let (frames, sealed) = {
                    let st = self.state.lock();
                    check_mmap_seals(st.seals, writable, true)?;
                    if start_page.checked_add(num_pages).is_none_or(|end| end > st.size.div_ceil(PAGE_SIZE)) {
                        return Err(-22);
                    }
                    let frames = self.vmo
                        .clone_dynamic_frames(start_page, num_pages)
                        .ok_or(-19i64)?
                        .map_err(|e| match e {
                            VmoError::AllocationFailed(_) => -12i64,
                            _ => -22i64,
                        })?;
                    (frames, st.seals & F_SEAL_WRITE != 0)
                };
                if ostd::mm::memory_stats().free_frames < 4096 {
                    crate::vfs::ram_vmo::reclaim_if_unlocked();
                }
                let cr3 = ostd::mm::active_vm_space_token();
                if target_vaddr != 0 {
                    crate::vfs::page_cache::unmap_shared_range(cr3, target_vaddr, len)?;
                    on_munmap_range(cr3, target_vaddr, len);
                }
                let mapped = map_shared_frames_to_user(
                    target_vaddr,
                    &frames,
                    writable,
                    executable,
                    may_write && !sealed,
                )
                .map_err(|msg| {
                    crate::alloc_telemetry::record_alloc_failure(
                        "mmap",
                        crate::alloc_telemetry::classify_vm_err(msg),
                        -12,
                        len,
                    );
                    -12i64
                })?;
                crate::syscall::cap_ipc::on_munmap_range(cr3, mapped, len);
                if !readable && !writable && !executable
                    && protect_user_segment(mapped, len, false, false, false).is_err()
                {
                    let _ = unmap_user_pages(mapped, len);
                    return Err(-12);
                }
                let mut maps = MEMFD_MAPPINGS.lock();
                if maps.try_reserve(1).is_err() {
                    drop(maps);
                    let _ = unmap_user_pages(mapped, num_pages * PAGE_SIZE);
                    return Err(-12);
                }
                maps.push(MemFdMapping {
                    cr3,
                    vaddr: mapped,
                    len: num_pages * PAGE_SIZE,
                    memfd_id: self.id,
                    may_write,
                    sealed,
                    writable,
                });
                return Ok(mapped);
            }

            // Snapshot before replacing any target PTE. A private file is
            // never an anonymous demand-zero arena, including after fork.
            let mut frames = Vec::new();
            frames.try_reserve_exact(num_pages).map_err(|_| -12i64)?;
            {
                let st = self.state.lock();
                let avail = st.size.saturating_sub(offset).min(len);
                let mut buf = [0u8; PAGE_SIZE];
                for i in 0..num_pages {
                    let start = i * PAGE_SIZE;
                    let take = avail.saturating_sub(start).min(PAGE_SIZE);
                    let frame = ostd::mm::VmFrame::allocate_user().map_err(|_| -12i64)?;
                    if take != 0 {
                        self.vmo.read(offset + start, &mut buf[..take]).map_err(|_| -5i64)?;
                        frame.write_bytes(0, &buf[..take]).map_err(|_| -5i64)?;
                    }
                    frames.push(Arc::new(frame));
                }
            }
            let cr3 = ostd::mm::active_vm_space_token();
            if target_vaddr != 0 {
                crate::vfs::page_cache::unmap_shared_range(cr3, target_vaddr, len)?;
                on_munmap_range(cr3, target_vaddr, len);
            }
            let mapped = map_private_frames_to_user(target_vaddr, &frames, writable, executable)
                .map_err(|_| -12i64)?;
            crate::syscall::cap_ipc::on_munmap_range(cr3, mapped, len);
            if !readable && !writable && !executable
                && protect_user_segment(mapped, len, false, false, false).is_err()
            {
                let _ = unmap_user_pages(mapped, len);
                return Err(-12);
            }
            Ok(mapped)
        }
    }
}

#[cfg(not(test))]
pub use kernel_impl::{on_destroy_vm, on_fork_vm, on_munmap_range, overlaps, protect_shared, MemFd};
