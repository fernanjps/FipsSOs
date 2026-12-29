#![forbid(unsafe_code)]

//! Metadatos y persistencia de archivos (`statfs`, `fsync`, `sync`, `truncate`/`ftruncate`
//! sin tope artificial de 16 MiB, `chmod`, `fchmod` directo sobre `OpenInode`, `fchmodat`).

use super::fs_dir::fill_statfs;
use super::GLOBAL_VFS;

fn read_user_resolved_follow(path_user_addr: u64, follow_final: bool) -> Result<alloc::string::String, i64> {
    super::link_sys::read_user_resolved_follow(path_user_addr, follow_final)
}

/// Linux `sys_statfs` (syscall 137): gets filesystem statistics for a given path.
pub fn sys_statfs(path_user_addr: u64, buf_addr: u64) -> i64 {
    let resolved = match read_user_resolved_follow(path_user_addr, true) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = super::sandbox::check_read_path_sandbox(&resolved) {
        return e;
    }
    if crate::fat32::is_fat32_path(&resolved) && !crate::fat32::is_volume_mounted_for_path(&resolved) {
        return -2; // -ENOENT: unmounted FAT32 target (e.g. absent /mnt/usb0)
    }
    fill_statfs(&resolved, buf_addr, None)
}

/// Linux `sys_fstatfs` (syscall 138): gets filesystem statistics for an open descriptor.
pub fn sys_fstatfs(fd: u64, buf_addr: u64) -> i64 {
    let Some(node) = super::fs::lookup_fd(fd) else { return -9; };
    if let Err(e) = super::sandbox::check_read_fd_sandbox(&node) {
        return e;
    }
    if node.memfd.is_some() {
        return fill_statfs("/memfd:", buf_addr, None);
    }
    fill_statfs(&node.path, buf_addr, node.fat_file.as_ref().map(|f| f.epoch))
}

/// Linux `sys_fsync` / `sys_fdatasync` (74 / 75): flushes open dirty file or block cache to disk.
pub fn sys_fsync(fd: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    let Some(mut pnode) = crate::vfs::get_process_node(slot, fd) else {
        return -9; // -EBADF
    };
    if pnode.memfd.is_some() {
        return 0;
    }
    if pnode.pipe.is_some()
        || pnode.eventfd.is_some()
        || pnode.timerfd.is_some()
        || pnode.signalfd.is_some()
        || pnode.inotify.is_some()
        || (pnode.is_device && crate::vfs::resolve_block_device(&pnode.path).is_none())
    {
        return -22; // -EINVAL
    }
    let node_path = pnode.path.clone();
    if let Some(bdev) = crate::vfs::resolve_block_device(&node_path) {
        return if ostd::storage::flush_device_cache(bdev).is_ok() { 0 } else { -5 };
    }
    let res = GLOBAL_VFS.lock().fsync_node_vmo(&mut pnode);
    if let Err(e) = res {
        return e;
    }
    let p = &node_path;
    if let Err(e) = crate::vfs::page_cache::sync_range(ostd::mm::active_vm_space_token(), 0, 0, false) {
        return e;
    }
    if crate::ext2::split_ext2_path(p).is_some() {
        // Include dirty superblock/group counters before the device barrier.
        if crate::ext2::flush().is_err() { return -5; }
    } else if let Some(bdev) = crate::fat32::device_for_path(p) {
        if ostd::storage::flush_device_cache(bdev).is_err() {
            return -5;
        }
    } else if p.starts_with("/disk/")
        && ostd::storage::flush_device_cache(ostd::storage::BlockDeviceId::Sata0).is_err()
    {
        return -5;
    }
    0
}

/// Linux `sys_sync` (162): flushes all dirty Page Cache pages and block cache buffers across every physical disk.
pub fn sys_sync() -> i64 {
    let pages = crate::vfs::page_cache::sync_all_dirty();
    let fat = crate::fat32::open::reap();
    let ext2 = crate::ext2::flush();
    let caches = ostd::storage::flush_all_caches();
    if pages.is_ok() && fat.is_ok() && ext2.is_ok() && caches.is_ok() { 0 } else { -5 }
}

/// Linux `sys_ftruncate` (77): truncates or extends an open writable file descriptor (no 16 MiB cap).
pub fn sys_ftruncate(fd: u64, length: i64) -> i64 {
    if length < 0 {
        return -22; // -EINVAL
    }
    let Ok(new_len) = usize::try_from(length) else {
        return -27; // -EFBIG
    };
    let slot = ostd::scheduler::active_slot();
    let Some(node) = super::fs::lookup_fd(fd) else { return -9; };
    if node.pipe.is_some()
        || node.eventfd.is_some()
        || node.timerfd.is_some()
        || node.signalfd.is_some()
        || node.inotify.is_some()
        || node.is_device
        || node.is_dir
    {
        return -22; // -EINVAL
    }
    if let Err(e) = super::sandbox::check_write_fd_sandbox(&node) {
        return e;
    }
    if let Err(e) = crate::vfs::reject_live_ro(&node.path) {
        return e;
    }
    if node.flags & 3 == 0 {
        return -22; // -EINVAL: ftruncate needs a writable descriptor
    }
    if let Some(ref mfd) = node.memfd {
        return match mfd.truncate(new_len) {
            Ok(()) => 0,
            Err(e) => {
                if matches!(e, -12 | -28) {
                    crate::alloc_telemetry::record_alloc_failure(
                        "ftruncate",
                        crate::alloc_telemetry::AllocFailCause::OomReserve,
                        e,
                        new_len,
                    );
                }
                e
            }
        };
    }
    if let Some(inode) = &node.ext2_inode {
        let _vfs = GLOBAL_VFS.lock();
        return crate::vfs::ext2_io::truncate_ext2_inode(&node.path, inode, new_len)
            .map_or_else(|e| e, |()| 0);
    }
    let pre_cap = match pregrow_ram_file_vmo(&node, new_len) {
        Ok(c) => c,
        Err(e) => {
            if matches!(e, -12 | -28) && crate::alloc_telemetry::is_shm_or_tmp_path(&node.path) {
                crate::alloc_telemetry::record_alloc_failure(
                    "ftruncate",
                    crate::alloc_telemetry::AllocFailCause::OomReserve,
                    e,
                    new_len,
                );
            }
            return e;
        }
    };
    let res = GLOBAL_VFS.lock().truncate_node_with_cap(&node, new_len, pre_cap);
    match res {
        Ok(()) => {
            if node.handle != kernel_objects::HandleId::null() {
                crate::vfs::sync_process_fd_size(slot, node.handle.raw(), new_len);
            }
            0
        }
        Err(e) => {
            if matches!(e, -12 | -28) && crate::alloc_telemetry::is_shm_or_tmp_path(&node.path) {
                crate::alloc_telemetry::record_alloc_failure(
                    "ftruncate",
                    crate::alloc_telemetry::AllocFailCause::OomReserve,
                    e,
                    new_len,
                );
            }
            e
        }
    }
}

/// Pre-grows a RAM/tmpfs VMO outside `GLOBAL_VFS` (`IF=1`) so physical frame allocation and
/// page-cache reclamation never execute under an IRQ-masking `SpinLock`.
/// Returns `Ok(Some(old_cap))` when a RAM VMO was inspected/grown.
fn pregrow_ram_file_vmo(
    node: &crate::vfs::VfsDeviceNode,
    target_len: usize,
) -> Result<Option<usize>, i64> {
    if target_len == 0
        || node.handle == kernel_objects::HandleId::null()
        || node.path.starts_with("/disk/")
        || crate::vfs::fat32_io::is_direct_fat32_node(node)
    {
        return Ok(None);
    }
    crate::container_log::check_size(&node.path, target_len)?;
    let vmo_obj = {
        let vfs = GLOBAL_VFS.lock();
        vfs.open_vmo_by_handle(node.handle, kernel_objects::Rights::WRITE).ok()
    };
    if let Some(obj) = vmo_obj {
        if let Some(vmo) = obj.as_vmo() {
            let old_cap = vmo.size_bytes();
            crate::vfs::ram_vmo::grow_ram_vmo_charged(vmo, target_len, true)?;
            return Ok(Some(old_cap));
        }
    }
    Ok(None)
}

/// Linux `sys_truncate` (76): truncates or extends a file identified by path (no 16 MiB cap).
pub fn sys_truncate(path_user_addr: u64, length: i64) -> i64 {
    if length < 0 {
        return -22;
    }
    let Ok(new_len) = usize::try_from(length) else {
        return -27;
    };
    let resolved = match read_user_resolved_follow(path_user_addr, true) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if let Err(e) = super::sandbox::check_write_path_sandbox(&resolved) {
        return e;
    }
    if let Err(e) = crate::vfs::reject_live_ro(&resolved) {
        return e;
    }
    match GLOBAL_VFS.lock().truncate_path(&resolved, new_len) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

fn chmod_resolved(resolved: &str, mode: u64) -> i64 {
    if let Err(e) = super::sandbox::check_write_path_sandbox(resolved) {
        return e;
    }
    if let Err(e) = crate::vfs::reject_live_ro(resolved) {
        return e;
    }
    if crate::vfs::unix_sock::set_bound_path_mode(resolved, (mode & 0o7777) as u16) {
        return 0;
    }
    if crate::ext2::split_ext2_path(resolved).is_some() && resolved != "/mnt/ext2" {
        return crate::ext2::chmod(resolved, mode as u16).map_or_else(|e| e, |()| 0);
    }
    let mut vfs = GLOBAL_VFS.lock();
    if vfs.set_file_mode(resolved, (mode & 0o7777) as u16)
        || vfs.path_exists(resolved)
        || crate::vfs::ext2_io::is_any_virtual_char_dev(resolved)
    {
        0
    } else {
        -2 // -ENOENT
    }
}

/// Linux `sys_chmod` (90): validates target path exists and updates POSIX mode (real on `ext2`).
pub fn sys_chmod(path_user_addr: u64, mode: u64) -> i64 {
    let resolved = match read_user_resolved_follow(path_user_addr, true) {
        Ok(p) => p,
        Err(e) => return e,
    };
    chmod_resolved(&resolved, mode)
}

/// Linux `sys_fchmod` (91): updates POSIX mode directly on `OpenInode` without path TOCTOU.
pub fn sys_fchmod(fd: u64, mode: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    let Some(node) = crate::vfs::get_process_node(slot, fd) else {
        return -9; // -EBADF
    };
    if let Err(e) = super::sandbox::check_write_path_sandbox(&node.path) {
        return e;
    }
    if let Err(e) = crate::vfs::reject_live_ro(&node.path) {
        return e;
    }
    if let Some(inode) = &node.ext2_inode {
        return inode.chmod(mode as u16).map_or_else(|e| e, |()| 0);
    }
    chmod_resolved(&node.path, mode)
}

#[path = "fallocate.rs"]
mod fallocate;

/// Linux mode 0 allocation extends regular files without shrinking existing data.
pub fn sys_fallocate(fd: u64, mode: u64, offset: i64, len: i64) -> i64 {
    let end = match fallocate::end(mode, offset, len) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let slot = ostd::scheduler::active_slot();
    let Some(node) = super::fs::lookup_fd(fd) else {
        return -9; // -EBADF
    };
    if node.pipe.is_some() {
        return -29; // -ESPIPE
    }
    if node.is_dir
        || node.is_device
        || node.socket_id.is_some()
        || node.unix_sock_id.is_some()
        || node.eventfd.is_some()
        || node.timerfd.is_some()
        || node.signalfd.is_some()
        || node.inotify.is_some()
        || node.epoll_id.is_some()
    {
        return -19; // -ENODEV
    }
    if let Err(e) = fallocate::writable(node.status_flags()) { return e; }
    if let Err(e) = crate::vfs::reject_live_ro(&node.path) {
        return e;
    }
    if let Err(e) = super::sandbox::check_write_fd_sandbox(&node) {
        return e;
    }
    if let Some(ref mfd) = node.memfd {
        return match mfd.fallocate(offset as usize, len as usize) {
            Ok(()) => 0,
            Err(e) => {
                if matches!(e, -12 | -28) {
                    crate::alloc_telemetry::record_alloc_failure(
                        "ftruncate",
                        crate::alloc_telemetry::AllocFailCause::OomReserve,
                        e,
                        end,
                    );
                }
                e
            }
        };
    }
    if let Some(ref inode) = node.ext2_inode {
        return crate::vfs::ext2_io::resize_ext2_inode(&node.path, inode, end, true)
            .map_or_else(|e| e, |()| 0);
    }
    if node.fat_file.is_some() {
        return crate::vfs::fat32_io::resize_node(&node, end, true).map_or_else(|e| e, |()| 0);
    }
    let need_grow = {
        let vfs = GLOBAL_VFS.lock();
        let cur = vfs
            .shared_vmo_state
            .get(&node.handle.raw())
            .map(|(sz, _)| *sz)
            .unwrap_or(node.file_size);
        end > cur
    };
    let pre_cap = if need_grow {
        match pregrow_ram_file_vmo(&node, end) {
            Ok(c) => c,
            Err(e) => {
                if matches!(e, -12 | -28) && crate::alloc_telemetry::is_shm_or_tmp_path(&node.path) {
                    crate::alloc_telemetry::record_alloc_failure(
                        "ftruncate",
                        crate::alloc_telemetry::AllocFailCause::OomReserve,
                        e,
                        end,
                    );
                }
                return e;
            }
        }
    } else {
        None
    };
    let mut vfs = GLOBAL_VFS.lock();
    let cur = vfs
        .shared_vmo_state
        .get(&node.handle.raw())
        .map(|(sz, _)| *sz)
        .unwrap_or(node.file_size);
    if end > cur {
        if let Err(e) = vfs.truncate_node_with_cap(&node, end, pre_cap) {
            return e;
        }
        drop(vfs);
        if node.handle != kernel_objects::HandleId::null() {
            crate::vfs::sync_process_fd_size(slot, node.handle.raw(), end);
        }
    }
    0
}

/// Linux `sys_fchmodat` (268): resolves `dirfd`-relative path and updates POSIX mode.
pub fn sys_fchmodat(dirfd: i64, path_user_addr: u64, mode: u64) -> i64 {
    let resolved = match super::link_sys::resolve_at_dirfd_user(dirfd, path_user_addr, true) {
        Ok(p) => p,
        Err(e) => return e,
    };
    chmod_resolved(&resolved, mode)
}
