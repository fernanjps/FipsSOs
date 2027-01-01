#![forbid(unsafe_code)]

//! Descriptor lookup and POSIX `open` / `openat` allocation into per-process FD tables (`L12-01`).

use crate::vfs::{get_process_node, install_lowest_process_fd, VfsDeviceNode};
use super::fs_lifecycle::finish_orphan_nodes;
use super::GLOBAL_VFS;

const O_CREAT: u64 = 0x40;
const O_EXCL: u64 = 0x80;
const O_NOFOLLOW: u64 = 0x20000;

pub(super) fn lookup_fd(fd: u64) -> Option<VfsDeviceNode> {
    get_process_node(ostd::scheduler::active_slot(), fd)
}

/// Opens an already-resolved path with POSIX creation `mode` and assigns the lowest free
/// per-process FD (`0..RLIMIT_NOFILE_MAX`) in `PROCESS_FD_MAP`.
pub(super) fn open_resolved_path_mode(resolved: &str, flags: u64, mode: u64) -> i64 {
    if flags & 3 == 3 { return -22; }
    // A read-only mount rejects even O_RDONLY | O_TRUNC before access-mode checks.
    if flags & (3 | O_CREAT | 0x200) != 0 && crate::ext2::split_ext2_path(resolved).is_some()
        && crate::vfs::live_ro_container_net_file(resolved).is_some()
    {
        return -30;
    }
    if let Err(e) = super::sandbox::check_open_sandbox(resolved, flags) {
        return e;
    }
    if resolved == crate::container_runtime::PATH_WAYLAND_SOCK
        && crate::vfs::get_process_container_id(ostd::scheduler::active_slot()) != 0
    {
        return -6;
    }
    if crate::vfs::unix_sock::is_bound_path(resolved) {
        return -6; // -ENXIO: cannot open an AF_UNIX socket via open(2)
    }
    if crate::vfs::procfs_pid::proc_fd(resolved).is_some_and(|n| n.unix_sock_id.is_some() || n.socket_id.is_some()) {
        return if flags & O_NOFOLLOW != 0 { -40 } else { -6 };
    }
    if let Some(mfd) = crate::vfs::procfs_pid::proc_memfd(resolved) {
        if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL { return -17; }
        if flags & O_NOFOLLOW != 0 { return -40; }
        if flags & 0x10000 != 0 { return -20; }
        if flags & 0x200 != 0 {
            if let Err(e) = mfd.truncate(0) { return e; }
        }
        let mut node = VfsDeviceNode::new_vmo(0, alloc::format!("/memfd:{}", mfd.name),
            kernel_objects::HandleId::null(), mfd.size(), false);
        node.memfd = Some(mfd);
        node.flags = flags;
        return install_lowest_process_fd(ostd::scheduler::active_slot(), node)
            .map_or_else(|e| e, |fd| fd as i64);
    }
    let caps_snapshot = (resolved == crate::vfs::devfs_sysfs::PATH_SYS_CAPS)
        .then(super::sandbox::build_sys_caps_text);
    let slot = ostd::scheduler::active_slot();
    if !crate::vfs::has_free_process_fd(slot) {
        if crate::alloc_telemetry::is_shm_or_tmp_path(resolved) {
            crate::alloc_telemetry::record_alloc_failure(
                "open_shm",
                crate::alloc_telemetry::AllocFailCause::NofileLimit,
                -24,
                0,
            );
        }
        return -24; // -EMFILE before creating files or allocating VFS handles
    }
    if let Some(res) = crate::vfs::pty::try_open_pty_node(resolved, flags) {
        return match res {
            Ok(node) => {
                let endpoint = node.pty;
                match install_lowest_process_fd(slot, node) {
                    Ok(fd) => fd as i64,
                    Err(e) => {
                        if let Some(ep) = endpoint {
                            crate::vfs::pty::dec_ref(ep);
                        }
                        e
                    }
                }
            }
            Err(e) => e,
        };
    }

    let mut vfs = GLOBAL_VFS.lock();
    let exclusive = flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL);
    if (exclusive || flags & O_NOFOLLOW != 0) && crate::vfs::links::is_symlink(resolved) {
        return if exclusive { -17 } else { -40 }; // EEXIST or ELOOP
    }
    let effective_mode = if (flags & O_CREAT) != 0 {
        super::musl_compat::apply_umask(mode)
    } else {
        mode
    };
    let res = vfs.open_with_mode(resolved, flags, effective_mode, caps_snapshot);
    match res {
        Ok(tmp_id) => {
            // Detach staging node from `GLOBAL_VFS.devices` so per-process FDs never collide globally.
            let maybe_node = vfs.remove_device_node(tmp_id);
            let Some(mut node) = maybe_node else {
                return -9;
            };
            if node.ram_ino.is_none()
                && node.ext2_inode.is_none()
                && !node.is_device
                && !crate::fat32::is_fat32_path(resolved)
            {
                node.ram_ino = Some(crate::vfs::links::path_inode(&node.path));
            }
            drop(vfs);
            node.flags = (node.flags & !0x80000) | (flags & 0x80000);
            match install_lowest_process_fd(slot, node.clone()) {
                Ok(proc_fd) => proc_fd as i64,
                Err(e) => {
                    finish_orphan_nodes(alloc::vec![node]);
                    e
                }
            }
        }
        Err(errno) => {
            drop(vfs);
            if crate::alloc_telemetry::is_shm_or_tmp_path(resolved)
                && matches!(errno, -12 | -24 | -28)
            {
                let cause = if errno == -24 {
                    crate::alloc_telemetry::AllocFailCause::ShmTableFull
                } else {
                    crate::alloc_telemetry::AllocFailCause::OomReserve
                };
                crate::alloc_telemetry::record_alloc_failure("open_shm", cause, errno, 0);
            }
            errno
        }
    }
}

/// Linux `sys_open` (syscall 2): resolves a null-terminated virtual device or file path from Ring 3
/// and returns the lowest free per-process capability file descriptor.
pub fn sys_open(user_path_vaddr: u64, flags: u64, mode: u64) -> i64 {
    open_at(super::compat::AT_FDCWD, user_path_vaddr, flags, mode)
}

pub(super) fn open_at(dirfd: i64, user_path_vaddr: u64, flags: u64, mode: u64) -> i64 {
    let follow_final = flags & O_NOFOLLOW == 0 && flags & (O_CREAT | O_EXCL) != (O_CREAT | O_EXCL);
    let resolved = match super::link_sys::resolve_at_dirfd_user(dirfd, user_path_vaddr, follow_final) {
        Ok(p) => p,
        Err(e) => return e,
    };
    open_resolved_path_mode(&resolved, flags, mode)
}
