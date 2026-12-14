#![forbid(unsafe_code)]

use ostd::mm::{expand_user_brk, protect_user_segment};

const PROT_READ: u64 = 0x1;
const PROT_WRITE: u64 = 0x2;
const PROT_EXEC: u64 = 0x4;
const USER_END: u64 = 0x0000_7fff_ffff_f000;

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
        return -13; // -EACCES (strict W^X enforcement)
    }
    if addr.checked_add(len as u64).is_none_or(|end| end > USER_END) {
        return -12;
    }
    let _vm = crate::vfs::page_cache::lock_vm_operations();
    match protect_user_segment(addr, len, readable, writable, executable) {
        Ok(()) => 0,
        Err(ostd::mm::vm_space::CAP_PROTECTION_DENIED) => -13,
        Err(_) => -12, // -ENOMEM
    }
}

/// Linux `sys_brk` (syscall 12): queries (`new_addr == 0`) or expands the Ring 3 User Heap
/// starting at `0x0000_0000_0200_0000` with strict `W^X` (`R+W+NX`) 4 KiB page mappings.
pub fn sys_brk(new_addr: u64) -> i64 {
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


/// Linux `sys_mmap` (syscall 9): maps a capability VFS device node (`/dev/dri/card0` or `/dev/accel/accel0`)
/// backed by a Zero-Copy `Vmo`, or anonymous memory (`MAP_ANONYMOUS`) into Ring 3 Lower-Half User Space (`0x1000_0000+`).
pub fn sys_mmap(
    addr: u64,
    len: usize,
    prot: u64,
    flags: u64,
    fd: u64,
    offset: usize,
) -> i64 {
    let anonymous = flags & crate::vfs::MAP_ANONYMOUS != 0;
    let fixed = flags & crate::vfs::MAP_FIXED != 0;
    if len == 0 || offset & 0xfff != 0 || len as u64 >= USER_END
        || (!anonymous && (offset as u64).checked_add(len as u64).is_none_or(|end| end > i64::MAX as u64))
        || (fixed && (addr < ostd::mm::USER_SPACE_LOW_BASE || addr & 0xfff != 0
            || addr.checked_add(len as u64).is_none_or(|end| end > USER_END)))
    {
        return -22;
    }
    if prot & (PROT_WRITE | PROT_EXEC) == PROT_WRITE | PROT_EXEC {
        return -13;
    }
    let _vm = crate::vfs::page_cache::lock_vm_operations();
    let file_node = if anonymous {
        let add_pages = len.div_ceil(4096);
        if let Err(e) = crate::container::check_and_reserve_cgroup_pages(add_pages) {
            return e;
        }
        None
    } else {
        let Some(node) = super::fs::lookup_fd(fd) else { return -9; };
        if let Err(e) = super::sandbox::check_read_fd_sandbox(&node) {
            return e;
        }
        Some(node)
    };
    if let Some(ref node) = file_node {
        if node.path == crate::vfs::fb_dev::PATH_FB0 {
            if let Err(e) = super::sandbox::check_raw_fb_sandbox() {
                return e;
            }
            return match crate::vfs::fb_dev::mmap_fb0(node, len, prot, flags, offset) {
                Ok(vaddr) => {
                    crate::container::refresh_current_container_pages();
                    vaddr as i64
                }
                Err(e) => e,
            };
        }
        if let Some(res) = super::file_mmap::try_mmap_regular_file(node, addr, len, prot, flags, offset) {
            return match res {
                Ok(vaddr) => {
                    crate::container::refresh_current_container_pages();
                    vaddr as i64
                }
                Err(e) => e,
            };
        }
    }
    if fixed {
        if let Err(e) = crate::vfs::page_cache::unmap_shared_range(ostd::mm::active_vm_space_token(), addr, len) {
            return e;
        }
    }
    match crate::vfs::CapabilityVfs::mmap(addr, len, prot, flags, fd, offset) {
        Ok(mapped_addr) => {
            crate::container::refresh_current_container_pages();
            mapped_addr as i64
        }
        Err(errno) => errno,
    }
}


/// Linux `sys_munmap` (syscall 11): unmaps Lower-Half user pages, flushes TLB, and frees physical frames.
pub fn sys_munmap(addr: u64, len: usize) -> i64 {
    if len == 0 || addr & 0xfff != 0 || addr < ostd::mm::USER_SPACE_LOW_BASE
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
    match ostd::mm::unmap_user_pages(addr, len) {
        Ok(()) => {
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

