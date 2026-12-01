#![forbid(unsafe_code)]

//! Syscalls POSIX de Enlaces (`link`, `symlink`, `readlink`, `lstat`, `rename`) y `msync` (`linux_abi::syscall::link_sys`).

use alloc::string::String;
use alloc::vec;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};

use crate::vfs::{get_process_cwd, get_process_node, get_process_root};
use super::{get_active_program_name, GLOBAL_VFS};

const AT_FDCWD: i64 = -100;
const AT_SYMLINK_FOLLOW: u64 = 0x400;
const MS_SYNC: u64 = 0x4;

fn resolve_at_user(dirfd: i64, user_path_addr: u64, follow_final: bool) -> Result<String, i64> {
    let raw = super::fs_dir::read_user_cstr_path(user_path_addr)?;
    resolve_at_path(dirfd, &raw, follow_final)
}

pub(super) fn resolve_at_path(dirfd: i64, raw: &str, follow_final: bool) -> Result<String, i64> {
    if raw.is_empty() {
        return Err(-2);
    }
    let dirfd = dirfd as i32;
    let slot = ostd::scheduler::active_slot();
    let root = get_process_root(slot);
    if raw.starts_with('/') || i64::from(dirfd) == AT_FDCWD {
        let cwd = get_process_cwd(slot);
        crate::vfs::links::resolve_path_follow(&root, &cwd, raw, follow_final)
    } else {
        let base_node = get_process_node(slot, dirfd as u64)
            .ok_or(-9i64)?;
        if !base_node.is_dir {
            return Err(-20); // -ENOTDIR
        }
        crate::vfs::links::resolve_path_follow(&root, &base_node.path, raw, follow_final)
    }
}

pub fn read_user_resolved_follow(user_path_addr: u64, follow_final: bool) -> Result<String, i64> {
    resolve_at_user(AT_FDCWD, user_path_addr, follow_final)
}

pub(super) fn resolve_at_dirfd_user(dirfd: i64, user_path_addr: u64, follow_final: bool) -> Result<String, i64> {
    resolve_at_user(dirfd, user_path_addr, follow_final)
}

pub fn sys_lstat(path_addr: u64, statbuf_addr: u64) -> i64 {
    super::compat::sys_newfstatat(AT_FDCWD, path_addr, statbuf_addr, 0x100 /* AT_SYMLINK_NOFOLLOW */)
}

pub fn sys_link(oldpath_addr: u64, newpath_addr: u64) -> i64 {
    sys_linkat(AT_FDCWD, oldpath_addr, AT_FDCWD, newpath_addr, 0)
}

pub fn sys_linkat(
    olddirfd: i64,
    oldpath_addr: u64,
    newdirfd: i64,
    newpath_addr: u64,
    flags: u64,
) -> i64 {
    let follow_old = (flags & AT_SYMLINK_FOLLOW) != 0;
    let old_phys = match resolve_at_user(olddirfd, oldpath_addr, follow_old) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let new_phys = match resolve_at_user(newdirfd, newpath_addr, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = super::sandbox::check_write_path_sandbox(&old_phys) {
        return e;
    }
    if let Err(e) = super::sandbox::check_write_path_sandbox(&new_phys) {
        return e;
    }
    let mut vfs = GLOBAL_VFS.lock();
    match crate::vfs::links::vfs_link(&mut vfs, &old_phys, &new_phys) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

pub fn sys_symlink(target_addr: u64, linkpath_addr: u64) -> i64 {
    sys_symlinkat(target_addr, AT_FDCWD, linkpath_addr)
}

pub fn sys_symlinkat(target_addr: u64, newdirfd: i64, linkpath_addr: u64) -> i64 {
    let target = match super::fs_dir::read_user_cstr_path(target_addr) {
        Ok(t) if !t.is_empty() => t,
        Ok(_) => return -2,
        Err(e) => return e,
    };
    let link_phys = match resolve_at_user(newdirfd, linkpath_addr, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = super::sandbox::check_write_path_sandbox(&link_phys) {
        return e;
    }
    let mut vfs = GLOBAL_VFS.lock();
    match crate::vfs::links::vfs_symlink(&mut vfs, &target, &link_phys) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

pub fn sys_readlink(path_addr: u64, buf_addr: u64, bufsiz: usize) -> i64 {
    sys_readlinkat(AT_FDCWD, path_addr, buf_addr, bufsiz)
}

pub fn sys_readlinkat(dirfd: i64, path_addr: u64, buf_addr: u64, bufsiz: usize) -> i64 {
    if buf_addr == 0 {
        return -14;
    }
    let raw = match super::fs_dir::read_user_cstr_path(path_addr) {
        Ok(p) if !p.is_empty() => p,
        Ok(_) => return -2,
        Err(e) => return e,
    };
    if raw == "/proc/self/exe" {
        let prog = get_active_program_name();
        let root = get_process_root(ostd::scheduler::active_slot());
        let confined = if !root.is_empty() && root != "/" {
            if let Some(rel) = prog.strip_prefix(root.as_str()) {
                if rel.is_empty() { "/" } else { rel }
            } else {
                "/exe"
            }
        } else if prog.is_empty() {
            "/bin/busybox"
        } else {
            prog.as_str()
        };
        let target = confined.as_bytes();
        let copy_len = target.len().min(bufsiz);
        return if write_user_bytes(buf_addr, &target[..copy_len]).is_err() {
            -14
        } else {
            copy_len as i64
        };
    }
    let link_phys = match resolve_at_user(dirfd, path_addr, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = super::sandbox::check_read_path_sandbox(&link_phys) {
        return e;
    }
    let read_res = if crate::ext2::split_ext2_path(&link_phys).is_some() {
        crate::ext2::readlink(&link_phys)
    } else {
        crate::vfs::links::readlink_target(&link_phys)
    };
    match read_res {
        Ok(target) => {
            let bytes = target.as_bytes();
            let copy_len = bytes.len().min(bufsiz);
            if write_user_bytes(buf_addr, &bytes[..copy_len]).is_err() {
                -14
            } else {
                copy_len as i64
            }
        }
        Err(e) => {
            if e != -2 && e != -22 {
                e
            } else if crate::ext2::stat_path(&link_phys).is_ok()
                || GLOBAL_VFS.lock().path_exists(&link_phys)
            {
                -22 // -EINVAL (exists, not a symlink)
            } else {
                -2 // -ENOENT
            }
        }
    }
}

pub fn sys_rename(oldpath_addr: u64, newpath_addr: u64) -> i64 {
    sys_renameat(AT_FDCWD, oldpath_addr, AT_FDCWD, newpath_addr)
}

pub fn sys_renameat(olddirfd: i64, oldpath_addr: u64, newdirfd: i64, newpath_addr: u64) -> i64 {
    let old_phys = match resolve_at_user(olddirfd, oldpath_addr, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let new_phys = match resolve_at_user(newdirfd, newpath_addr, false) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = super::sandbox::check_write_path_sandbox(&old_phys) {
        return e;
    }
    if let Err(e) = super::sandbox::check_write_path_sandbox(&new_phys) {
        return e;
    }
    let mut vfs = GLOBAL_VFS.lock();
    match crate::vfs::links::vfs_rename(&mut vfs, &old_phys, &new_phys) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Linux `sys_msync` (syscall 26): flushes dirty Page Cache `MAP_SHARED` pages to disk.
pub fn sys_msync(addr: u64, len: usize, flags: u64) -> i64 {
    if (addr & 0xFFF) != 0 || addr >= 0x0000_7FFF_FFFF_F000 {
        return -22; // -EINVAL
    }
    let valid_mask = 0x7u64; // MS_ASYNC(1) | MS_INVALIDATE(2) | MS_SYNC(4)
    if (flags & !valid_mask) != 0 || ((flags & 1) != 0 && (flags & MS_SYNC) != 0) {
        return -22;
    }
    if len == 0 {
        return 0;
    }
    if addr.checked_add(len as u64).is_none_or(|e| e > 0x0000_7FFF_FFFF_F000) {
        return -12; // -ENOMEM
    }
    let cr3 = ostd::mm::active_vm_space_token();
    let ms_sync = (flags & MS_SYNC) != 0;
    match crate::vfs::page_cache::sync_range(cr3, addr, len, ms_sync) {
        Ok(_) => 0,
        Err(e) => e,
    }
}

/// Linux `sys_pread64` (syscall 17): positional read without advancing persistent FD offset.
pub fn sys_pread64(fd: u64, buf_addr: u64, count: usize, offset: usize) -> i64 {
    if count == 0 {
        return 0;
    }
    if buf_addr == 0 {
        return -14;
    }
    let slot = ostd::scheduler::active_slot();
    let mut tmp = match get_process_node(slot, fd).or_else(|| GLOBAL_VFS.lock().get_node(fd).cloned()) {
        Some(n) => n,
        None => return -9,
    };
    if tmp.is_dir {
        return -21;
    }
    if let Err(e) = super::sandbox::check_read_fd_sandbox(&tmp) {
        return e;
    }
    tmp.positional_io(offset);
    let take = count.min(4 * 1024 * 1024);
    let mut kbuf = vec![0u8; take];
    let n = match GLOBAL_VFS.lock().read_node_vmo(&mut tmp, &mut kbuf) {
        Ok(r) => r,
        Err(e) => return e,
    };
    if n > 0 && write_user_bytes(buf_addr, &kbuf[..n]).is_err() {
        return -14;
    }
    n as i64
}

/// Linux `sys_pwrite64` (syscall 18): positional write without advancing persistent FD offset.
pub fn sys_pwrite64(fd: u64, buf_addr: u64, count: usize, offset: usize) -> i64 {
    if count == 0 {
        return 0;
    }
    if buf_addr == 0 {
        return -14;
    }
    let slot = ostd::scheduler::active_slot();
    let mut tmp = match get_process_node(slot, fd).or_else(|| GLOBAL_VFS.lock().get_node(fd).cloned()) {
        Some(n) => n,
        None => return -9,
    };
    if tmp.is_dir {
        return -21;
    }
    if let Err(e) = super::sandbox::check_write_fd_sandbox(&tmp) {
        return e;
    }
    let put = count.min(4 * 1024 * 1024);
    let mut kbuf = vec![0u8; put];
    if read_user_bytes(buf_addr, &mut kbuf).is_err() {
        return -14;
    }
    tmp.positional_io(offset);
    match GLOBAL_VFS.lock().write_node_vmo(&mut tmp, &kbuf) {
        Ok(w) => w as i64,
        Err(e) => e,
    }
}
