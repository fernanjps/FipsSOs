#![forbid(unsafe_code)]

//! Fachada de operaciones de directorio y metadatos POSIX (`fs_entries` + `fs_meta` + `statfs`).

use ostd::arch::syscall::write_user_bytes;

use super::{get_cwd, GLOBAL_VFS};

mod statfs;
pub use statfs::fill_statfs;

pub(crate) use super::fs_entries::read_user_cstr_path;
pub(super) use super::fs_entries::create_dir_resolved;
pub use super::fs_entries::{sys_getdents64, sys_mkdir, sys_rmdir, sys_unlink, sys_unlinkat};
pub use super::fs_meta::{
    sys_chmod, sys_fallocate, sys_fchmod, sys_fchmodat, sys_fstatfs, sys_fsync, sys_ftruncate,
    sys_statfs, sys_sync, sys_truncate,
};

/// Linux `sys_getcwd` (syscall 79): copies current working directory into user buffer.
pub fn sys_getcwd(buf_addr: u64, size: usize) -> i64 {
    let slot = ostd::scheduler::active_slot();
    let root = crate::vfs::get_process_root(slot);
    let cwd = crate::container::virtual_cwd(&root, &get_cwd());
    let bytes = cwd.as_bytes();
    if size > 0 && ostd::mm::validate_user_range_bounds(buf_addr, size).is_err() {
        return -14; // -EFAULT
    }
    if size < bytes.len() + 1 {
        return -34; // -ERANGE
    }
    let Some(nul_addr) = buf_addr.checked_add(bytes.len() as u64) else {
        return -14;
    };
    if write_user_bytes(buf_addr, bytes).is_err()
        || write_user_bytes(nul_addr, &[0u8]).is_err()
    {
        return -14; // -EFAULT
    }
    (bytes.len() + 1) as i64
}

/// Linux `sys_chdir` (syscall 80): changes the process current working directory.
pub fn sys_chdir(path_addr: u64) -> i64 {
    let resolved = match super::link_sys::read_user_resolved_follow(path_addr, true) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = super::sandbox::check_read_path_sandbox(&resolved) {
        return e;
    }
    let vfs = GLOBAL_VFS.lock();
    if !vfs.is_directory(&resolved) {
        return if vfs.path_exists(&resolved) { -20 } else { -2 };
    }
    drop(vfs);
    super::set_cwd(resolved);
    0
}

/// Linux `sys_access` (syscall 21): checks real POSIX `R_OK`/`W_OK`/`X_OK` permissions.
pub fn sys_access(path_user_addr: u64, mode: u64) -> i64 {
    let resolved = match super::link_sys::read_user_resolved_follow(path_user_addr, true) {
        Ok(p) => p,
        Err(e) => return e,
    };
    super::musl_compat::check_access_resolved(&resolved, mode, true)
}
