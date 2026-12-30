#![forbid(unsafe_code)]

//! Private file mappings across the VFS, with page-cache shared mappings on ext2 and FAT32,
//! lazy zero-frame `PROT_NONE`, `O_PATH` rejection, and `MAP_FIXED_NOREPLACE` (`L12-07`).

use ostd::mm::{
    has_user_mapping_overlap, map_shared_frames_to_user,
    vm_space::reserve_file_prot_none_at, unmap_user_pages, PAGE_SIZE,
};

use crate::vfs::{
    VfsDeviceNode, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED, PROT_EXEC, PROT_READ,
    PROT_WRITE,
};
use super::GLOBAL_VFS;

const O_PATH: u64 = 0x200000;

/// Fast path invoked OUTSIDE `VM_OPERATIONS` for non-`PROT_NONE`, non-`memfd`, regular-file
/// `MAP_PRIVATE` mappings so multi-megabyte disk reads do not block other processes' VM syscalls.
pub(super) fn try_mmap_private_regular_file_unlocked(
    node: &VfsDeviceNode,
    addr: u64,
    len: usize,
    prot: u64,
    flags: u64,
    offset: usize,
    report: &mut Option<crate::vfs::page_cache::PrivateMapStats>,
) -> Option<Result<u64, i64>> {
    if (flags & MAP_PRIVATE) == 0 || (flags & MAP_SHARED) != 0 {
        return None;
    }
    let readable = (prot & PROT_READ) != 0;
    let writable = (prot & PROT_WRITE) != 0;
    let executable = (prot & PROT_EXEC) != 0;
    if !readable && !writable && !executable {
        return None;
    }
    if node.memfd.is_some()
        || node.is_device
        || node.is_dir
        || node.pipe.is_some()
        || node.pty.is_some()
        || node.socket_id.is_some()
        || node.unix_sock_id.is_some()
        || node.eventfd.is_some()
        || node.timerfd.is_some()
        || node.signalfd.is_some()
        || node.inotify.is_some()
        || node.epoll_id.is_some()
    {
        return None;
    }
    if (node.flags & O_PATH) != 0 || (node.status_flags() & O_PATH) != 0 {
        return Some(Err(-9));
    }
    if (node.status_flags() & 3) == 1 {
        return Some(Err(-13));
    }
    let is_fixed_noreplace = (flags & MAP_FIXED_NOREPLACE) != 0;
    let is_fixed = (flags & MAP_FIXED) != 0 || is_fixed_noreplace;
    let target_vaddr = if is_fixed { addr } else { 0 };
    if is_fixed_noreplace && has_user_mapping_overlap(addr, len) {
        return Some(Err(-17));
    }
    Some(
        crate::vfs::page_cache::map_file_private(
            target_vaddr,
            len,
            writable,
            executable,
            is_fixed_noreplace,
            node,
            offset,
        )
        .map(|(va, stats)| {
            if offset == 0 && !is_fixed && stats.pages >= 2048 && stats.zero < 2048 {
                *report = Some(stats);
            }
            va
        }),
    )
}

/// Attempts to map a regular file via `memfd`, lazy `PROT_NONE`, or `MAP_SHARED` (caller holds `VM_OPERATIONS`).
/// Regular-file `MAP_PRIVATE` mappings are handled earlier outside `VM_OPERATIONS` by
/// `try_mmap_private_regular_file_unlocked`.
pub(super) fn try_mmap_regular_file(
    node: &VfsDeviceNode,
    addr: u64,
    len: usize,
    prot: u64,
    flags: u64,
    offset: usize,
) -> Option<Result<u64, i64>> {
    if (node.flags & O_PATH) != 0 || (node.status_flags() & O_PATH) != 0 {
        return Some(Err(-9)); // -EBADF: O_PATH descriptors cannot be mmapped
    }
    if node.is_device
        || node.pipe.is_some()
        || node.pty.is_some()
        || node.socket_id.is_some()
        || node.unix_sock_id.is_some()
        || node.eventfd.is_some()
        || node.timerfd.is_some()
        || node.signalfd.is_some()
        || node.inotify.is_some()
        || node.epoll_id.is_some()
    {
        return None;
    }
    if node.is_dir {
        return Some(Err(-19)); // -ENODEV
    }
    let is_shared = (flags & MAP_SHARED) != 0;
    let is_private = (flags & MAP_PRIVATE) != 0;
    if is_shared == is_private {
        return Some(Err(-22)); // -EINVAL: must specify exactly one of MAP_SHARED or MAP_PRIVATE
    }

    let access = node.status_flags() & 3;
    if access == 1 {
        return Some(Err(-13)); // -EACCES: O_WRONLY fd cannot be mmapped
    }
    let readable = (prot & PROT_READ) != 0;
    let writable = (prot & PROT_WRITE) != 0;
    let executable = (prot & PROT_EXEC) != 0;
    let is_fixed_noreplace = (flags & MAP_FIXED_NOREPLACE) != 0;
    let is_fixed = (flags & MAP_FIXED) != 0 || is_fixed_noreplace;
    if is_fixed_noreplace && has_user_mapping_overlap(addr, len) {
        return Some(Err(-17)); // -EEXIST
    }
    let target_vaddr = if is_fixed { addr } else { 0 };

    if let Some(ref mfd) = node.memfd {
        if is_shared && writable && access != 2 {
            return Some(Err(-13)); // -EACCES
        }
        return Some(mfd.mmap(target_vaddr, len, readable, writable, executable, is_shared, access == 2, offset));
    }

    // Lazy `PROT_NONE` reservation: allocate ZERO physical frames and copy ZERO bytes (`L12-07`).
    if is_private && !readable && !writable && !executable {
        if is_fixed && !is_fixed_noreplace {
            let cr3 = ostd::mm::active_vm_space_token();
            if let Err(e) = crate::vfs::page_cache::unmap_shared_range(cr3, addr, len) {
                return Some(Err(e));
            }
            if unmap_user_pages(addr, len).is_err() { return Some(Err(-22)); }
            super::cap_ipc::on_munmap_range(cr3, addr, len);
            crate::vfs::memfd::on_munmap_range(cr3, addr, len);
        }
        return Some(reserve_file_prot_none_at(target_vaddr, len).map_err(|msg| {
            crate::alloc_telemetry::record_alloc_failure(
                "mmap",
                crate::alloc_telemetry::classify_vm_err(msg),
                -12,
                len,
            );
            -12i64
        }));
    }

    if is_shared {
        let protect = |mapped: Result<u64, i64>| {
            let va = mapped?;
            if !readable && !writable && !executable
                && ostd::mm::protect_user_segment(va, len, false, false, false).is_err()
            {
                let cr3 = ostd::mm::active_vm_space_token();
                let _ = crate::vfs::page_cache::unmap_shared_range(cr3, va, len);
                let _ = unmap_user_pages(va, len);
                return Err(-12);
            }
            Ok(va)
        };
        let write_access = if access == 2 {
            super::sandbox::check_write_fd_sandbox(node)
        } else {
            Err(-13)
        };
        if writable {
            if let Err(e) = write_access {
                return Some(Err(e));
            }
        }
        if let Some(mapped) = crate::vfs::page_cache::map_file_shared(
            target_vaddr,
            len,
            writable,
            executable,
            write_access.is_ok(),
            node,
            offset,
        ) {
            return Some(protect(mapped));
        }
        if node.handle != kernel_objects::HandleId::null() {
            let start_pg = offset / PAGE_SIZE;
            let num_pg = len.div_ceil(PAGE_SIZE);
            let frames_opt = {
                let vfs = GLOBAL_VFS.lock();
                let size = vfs.shared_vmo_state.get(&node.handle.raw())
                    .map_or(node.file_size, |&(size, _)| size);
                if start_pg.checked_add(num_pg).is_none_or(|end| end > size.div_ceil(PAGE_SIZE)) {
                    return Some(Err(-22));
                }
                vfs.open_vmo_by_handle(node.handle, kernel_objects::Rights::READ | kernel_objects::Rights::MAP)
                    .ok()
                    .and_then(|obj| obj.as_vmo().and_then(|vmo| vmo.clone_dynamic_frames(start_pg, num_pg)))
            };
            if let Some(frames_res) = frames_opt {
                let frames = match frames_res {
                    Ok(f) => f,
                    Err(kernel_objects::VmoError::AllocationFailed(_)) => {
                        crate::alloc_telemetry::record_alloc_failure(
                            "mmap",
                            crate::alloc_telemetry::AllocFailCause::OomReserve,
                            -12,
                            len,
                        );
                        return Some(Err(-12));
                    }
                    Err(_) => return Some(Err(-22)),
                };
                if let Err(e) = crate::container::check_and_reserve_cgroup_pages(num_pg) {
                    if e == -12 {
                        crate::alloc_telemetry::record_alloc_failure(
                            "mmap",
                            crate::alloc_telemetry::AllocFailCause::OomReserve,
                            e,
                            len,
                        );
                    }
                    return Some(Err(e));
                }
                if ostd::mm::memory_stats().free_frames < 4096 {
                    crate::vfs::ram_vmo::reclaim_if_unlocked();
                }
                let cr3 = ostd::mm::active_vm_space_token();
                if target_vaddr != 0 {
                    if let Err(e) = crate::vfs::page_cache::unmap_shared_range(cr3, target_vaddr, len) {
                        return Some(Err(e));
                    }
                    crate::vfs::memfd::on_munmap_range(cr3, target_vaddr, len);
                }
                let mapped = map_shared_frames_to_user(
                    target_vaddr,
                    &frames,
                    writable,
                    executable,
                    write_access.is_ok(),
                )
                .map_err(|msg| {
                    crate::alloc_telemetry::record_alloc_failure(
                        "mmap",
                        crate::alloc_telemetry::classify_vm_err(msg),
                        -12,
                        len,
                    );
                    -12i64
                });
                if let Ok(va) = mapped {
                    super::cap_ipc::on_munmap_range(cr3, va, len);
                }
                return Some(protect(mapped));
            }
        }
        return None;
    }

    None
}
