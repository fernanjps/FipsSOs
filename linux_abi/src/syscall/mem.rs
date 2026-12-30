#![forbid(unsafe_code)]

use ostd::mm::{
    expand_user_brk, has_user_mapping_overlap, mremap_anonymous_user_memory,
    unmap_user_pages,
};

const PROT_READ: u64 = 0x1;
const PROT_WRITE: u64 = 0x2;
const PROT_EXEC: u64 = 0x4;
const USER_END: u64 = 0x0000_7fff_ffff_f000;

const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;

/// Linux `sys_mprotect` (syscall 10): applies real `W^X` and `PROT_NONE` page table protections
/// over mapped Lower-Half User Space pages via `ostd::mm::protect_user_segment`.
pub fn sys_mprotect(addr: u64, len: usize, prot: u64) -> i64 {
    if (addr & 0xFFF) != 0 || addr >= USER_END {
        return -22; // -EINVAL
    }
    if len == 0 {
        return 0;
    }
    let readable = (prot & PROT_READ) != 0;
    let writable = (prot & PROT_WRITE) != 0;
    let executable = (prot & PROT_EXEC) != 0;
    if writable && executable {
        crate::security_audit::record(crate::security_audit::Category::MemoryAbi, "MPROTECT_WX", -13);
        return -13; // -EACCES (strict W^X enforcement)
    }
    if addr.checked_add(len as u64).is_none_or(|end| end > USER_END) {
        return -12;
    }
    let _vm = crate::vfs::page_cache::lock_vm_operations();
    if ostd::mm::memory_stats().free_frames < 4096 {
        crate::vfs::ram_vmo::reclaim_if_unlocked();
    }
    crate::vfs::memfd::protect_shared(addr, len, readable, writable, executable)
        .map_or_else(|e| e, |()| 0)
}

/// Linux `sys_brk` (syscall 12): queries (`new_addr == 0`) or expands the Ring 3 User Heap
/// starting dynamically above the loaded ELF image with strict `W^X` (`R+W+NX`) 4 KiB pages.
pub fn sys_brk(new_addr: u64) -> i64 {
    let _vm = crate::vfs::page_cache::lock_vm_operations();
    if new_addr != 0 {
        let add_pages = ostd::mm::brk_additional_pages(new_addr);
        if crate::container::check_and_reserve_cgroup_pages(add_pages).is_err() {
            return expand_user_brk(0) as i64;
        }
    }
    let updated_brk = expand_user_brk(new_addr);
    if new_addr != 0 {
        crate::container::refresh_current_container_pages();
        if super::SYSCALL_TRACE_VERBOSE {
            ostd::early_println!(
                "[linux_abi::syscall] sys_brk(new_addr={:#x}) -> UserHeap break={:#x} (W^X R+W+NX)",
                new_addr,
                updated_brk
            );
        }
    }
    updated_brk as i64
}

/// Linux `sys_mmap` (syscall 9): maps a regular file, capability VFS device node, or anonymous
/// memory (`MAP_PRIVATE` / `MAP_SHARED`, lazy `PROT_NONE`, `MAP_FIXED` / `MAP_FIXED_NOREPLACE`).
pub fn sys_mmap(
    addr: u64,
    len: usize,
    prot: u64,
    flags: u64,
    fd: u64,
    offset: usize,
) -> i64 {
    let anonymous = flags & crate::vfs::MAP_ANONYMOUS != 0;
    let fixed_noreplace = flags & crate::vfs::MAP_FIXED_NOREPLACE != 0;
    let fixed = (flags & crate::vfs::MAP_FIXED != 0) || fixed_noreplace;
    let shared = flags & crate::vfs::MAP_SHARED != 0;
    let private = flags & crate::vfs::MAP_PRIVATE != 0;

    if len == 0
        || offset & 0xfff != 0
        || len as u64 >= USER_END
        || shared == private
        || (!anonymous
            && (offset as u64)
                .checked_add(len as u64)
                .is_none_or(|end| end > i64::MAX as u64))
        || (fixed
            && (addr < ostd::mm::USER_SPACE_LOW_BASE
                || addr & 0xfff != 0
                || addr.checked_add(len as u64).is_none_or(|end| end > USER_END)))
    {
        return -22; // -EINVAL
    }
    if prot & (PROT_WRITE | PROT_EXEC) == PROT_WRITE | PROT_EXEC {
        crate::security_audit::record(crate::security_audit::Category::MemoryAbi, "MMAP_WX", -13);
        return -13; // -EACCES (W^X)
    }

    let is_prot_none = (prot & (PROT_READ | PROT_WRITE | PROT_EXEC)) == 0;
    let preloaded_node = if !anonymous {
        if fd == u64::MAX || (fd as i64) < 0 {
            return -9; // -EBADF
        }
        let Some(node) = super::fs::lookup_fd(fd) else {
            return -9;
        };
        if let Err(e) = super::sandbox::check_read_fd_sandbox(&node) {
            return e;
        }
        if private && !is_prot_none && node.path != crate::vfs::fb_dev::PATH_FB0 {
            let mut report = None;
            if let Some(res) = super::file_mmap::try_mmap_private_regular_file_unlocked(
                &node, addr, len, prot, flags, offset, &mut report,
            ) {
                if let Some(stats) = report {
                    ostd::early_println!(
                        "[mmap.private] slot={} pages={} resident={} exec={} zero={} file={}",
                        ostd::scheduler::active_slot(), stats.pages, stats.resident,
                        prot & PROT_EXEC != 0, stats.zero, node.path.rsplit('/').next().unwrap_or(""),
                    );
                }
                return match res {
                    Ok(vaddr) => vaddr as i64,
                    Err(e) => e,
                };
            }
        }
        Some(node)
    } else {
        None
    };

    let _vm = crate::vfs::page_cache::lock_vm_operations();
    let _usage = crate::container::RefreshVmOnDrop;
    if fixed_noreplace && has_user_mapping_overlap(addr, len) {
        return -17; // -EEXIST
    }

    let file_node = if anonymous {
        if !is_prot_none || shared {
            let add_pages = len.div_ceil(4096);
            let eager = shared || (prot & PROT_EXEC) != 0;
            let watermark = if eager {
                add_pages.saturating_add(2048)
            } else {
                4096
            };
            if ostd::mm::memory_stats().free_frames < watermark {
                crate::vfs::ram_vmo::reclaim_if_unlocked();
            }
            if let Err(e) = crate::container::check_and_reserve_cgroup_pages(add_pages) {
                if e == -12 {
                    crate::alloc_telemetry::record_alloc_failure(
                        "mmap",
                        crate::alloc_telemetry::AllocFailCause::OomReserve,
                        e,
                        len,
                    );
                }
                return e;
            }
        }
        None
    } else {
        preloaded_node
    };

    if let Some(ref node) = file_node {
        if node.path == crate::vfs::fb_dev::PATH_FB0 {
            if let Err(e) = super::sandbox::check_raw_fb_sandbox() {
                return e;
            }
            return match crate::vfs::fb_dev::mmap_fb0(node, len, prot, flags, offset) {
                Ok(vaddr) => vaddr as i64,
                Err(e) => e,
            };
        }
        if let Some(res) =
            super::file_mmap::try_mmap_regular_file(node, addr, len, prot, flags, offset)
        {
            return match res {
                Ok(vaddr) => vaddr as i64,
                Err(e) => e,
            };
        }
    }

    if fixed && !fixed_noreplace {
        let cr3 = ostd::mm::active_vm_space_token();
        if let Err(e) = crate::vfs::page_cache::unmap_shared_range(cr3, addr, len) {
            return e;
        }
        if unmap_user_pages(addr, len).is_err() { return -22; }
        super::cap_ipc::on_munmap_range(cr3, addr, len);
        crate::vfs::memfd::on_munmap_range(cr3, addr, len);
    }
    match crate::vfs::CapabilityVfs::mmap(addr, len, prot, flags, fd, offset) {
        Ok(mapped_addr) => mapped_addr as i64,
        Err(errno) => errno,
    }
}

/// Linux `sys_mremap` (syscall 25): resizes or relocates an anonymous mapping (`MREMAP_MAYMOVE`, `MREMAP_FIXED`).
pub fn sys_mremap(
    old_addr: u64,
    old_size: usize,
    new_size: usize,
    flags: u64,
    new_addr: u64,
) -> i64 {
    if (flags & !(MREMAP_MAYMOVE | MREMAP_FIXED)) != 0 {
        return -22; // -EINVAL
    }
    let may_move = (flags & MREMAP_MAYMOVE) != 0;
    let fixed = (flags & MREMAP_FIXED) != 0;
    if fixed && !may_move {
        return -22; // -EINVAL: MREMAP_FIXED requires MREMAP_MAYMOVE
    }
    if old_size == 0
        || new_size == 0
        || (old_addr & 0xFFF) != 0
        || old_addr < ostd::mm::USER_SPACE_LOW_BASE
        || old_addr.checked_add(old_size as u64).is_none_or(|e| e > USER_END)
    {
        return -22; // -EINVAL
    }
    let fixed_target = if fixed {
        if (new_addr & 0xFFF) != 0
            || new_addr < ostd::mm::USER_SPACE_LOW_BASE
            || new_addr.checked_add(new_size as u64).is_none_or(|e| e > USER_END)
        {
            return -22;
        }
        Some(new_addr)
    } else {
        None
    };

    let _vm = crate::vfs::page_cache::lock_vm_operations();
    let _usage = crate::container::RefreshVmOnDrop;
    let cr3 = ostd::mm::active_vm_space_token();
    if crate::vfs::memfd::overlaps(cr3, old_addr, old_size) { return -22; }
    if let Some(dst) = fixed_target {
        if crate::vfs::memfd::overlaps(cr3, dst, new_size) { return -22; }
        let old_end = old_addr + old_size as u64;
        if dst < old_end && old_addr < dst + new_size as u64 {
            return -22;
        }
        if crate::vfs::page_cache::overlaps_shared_file(
            ostd::mm::active_vm_space_token(), dst, new_size,
        ) {
            return -22;
        }
    }
    if new_size > old_size {
        let extra_pages = new_size.div_ceil(4096).saturating_sub(old_size.div_ceil(4096));
        if let Err(e) = crate::container::check_and_reserve_cgroup_pages(extra_pages) {
            return e;
        }
    }
    match mremap_anonymous_user_memory(old_addr, old_size, new_size, may_move, fixed_target) {
        Ok(addr) => addr as i64,
        Err(errno) => errno,
    }
}

/// Linux `sys_munmap` (syscall 11): unmaps Lower-Half user pages, flushes TLB, and frees physical frames.
pub fn sys_munmap(addr: u64, len: usize) -> i64 {
    if len == 0
        || addr & 0xfff != 0
        || addr < ostd::mm::USER_SPACE_LOW_BASE
        || addr.saturating_add(len as u64) > USER_END
    {
        return -22;
    }
    let _vm = crate::vfs::page_cache::lock_vm_operations();
    let cr3 = ostd::mm::active_vm_space_token();
    match crate::vfs::page_cache::unmap_shared_range(cr3, addr, len) {
        Ok(false) => {}
        result => {
            crate::container::refresh_current_container_pages();
            return result.map_or_else(|e| e, |_| 0);
        }
    }
    match unmap_user_pages(addr, len) {
        Ok(()) => {
            super::cap_ipc::on_munmap_range(cr3, addr, len);
            crate::vfs::memfd::on_munmap_range(cr3, addr, len);
            crate::container::refresh_current_container_pages();
            if super::SYSCALL_TRACE_VERBOSE {
                ostd::early_println!(
                    "[linux_abi::syscall] sys_munmap(addr={:#x}, len={}) -> OK (0)",
                    addr,
                    len
                );
            }
            0
        }
        Err(err) => {
            if super::SYSCALL_TRACE_VERBOSE {
                ostd::early_println!(
                    "[linux_abi::syscall] sys_munmap(addr={:#x}, len={}) -> Error: {}",
                    addr,
                    len,
                    err
                );
            }
            -22 // -EINVAL
        }
    }
}
