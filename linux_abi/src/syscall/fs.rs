#![forbid(unsafe_code)]

use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;

use crate::vfs::{
    get_process_node, insert_process_fd, remove_process_fd, update_process_node, VfsDeviceNode,
    FD_FB0, FD_STDERR, FD_STDIN, FD_STDOUT,
};
use super::GLOBAL_VFS;

pub use super::fs_dir::*;

pub(crate) const PIPE_RETRY_SENTINEL: isize = -512;
const O_CREAT: u64 = 0x40;
const O_EXCL: u64 = 0x80;
const O_NOFOLLOW: u64 = 0x20000;

fn lookup_fd_path(proc_node: &Option<VfsDeviceNode>, fd: u64) -> Option<alloc::string::String> {
    if let Some(ref node) = proc_node {
        return Some(node.path.clone());
    }
    GLOBAL_VFS.lock().get_node(fd).map(|n| n.path.clone())
}

pub(super) fn lookup_fd(fd: u64) -> Option<VfsDeviceNode> {
    get_process_node(ostd::scheduler::active_slot(), fd)
        .or_else(|| GLOBAL_VFS.lock().get_node(fd).cloned())
}

/// Linux `sys_read` (syscall 0):
/// - When `fd == FD_STDIN (0)`: reads an interactive line from `IRQ1` PS/2 keyboard / console with echo,
///   unless redirected to a file or pipe.
/// - When `fd` is a pipe, file or device: reads up to `len` bytes from the backing descriptor.
pub fn sys_read(fd: u64, user_buf_vaddr: u64, len: usize) -> isize {
    let slot = ostd::scheduler::active_slot();
    let proc_node = get_process_node(slot, fd);
    if let Some(node) = proc_node.clone().or_else(|| GLOBAL_VFS.lock().get_node(fd).cloned()) {
        if let Err(e) = super::sandbox::check_read_fd_sandbox(&node) {
            return e as isize;
        }
        if let Some(event) = &node.eventfd {
            return event.read(user_buf_vaddr, len, node.status_flags() & 0x800 != 0);
        }
        if let Some(input) = &node.input_file {
            if proc_node.is_none() { return -9; }
            return input.read(user_buf_vaddr, len, node.status_flags() & 0x800 != 0);
        }
        if len == 0 {
            return 0;
        }
        if node.path == crate::vfs::audio_dev::PATH_DSP {
            if proc_node.is_none() || node.flags & 3 == 1 { return -9; }
            return crate::vfs::audio_dev::transfer(user_buf_vaddr, len, false);
        }
        if node.path == crate::vfs::gamepad_dev::PATH_JS0 {
            if proc_node.is_none() || node.flags & 3 == 1 { return -9; }
            return crate::vfs::gamepad_dev::transfer_read(user_buf_vaddr, len);
        }
        if node.path == crate::vfs::fb_dev::PATH_FB0 {
            if let Err(e) = super::sandbox::check_raw_fb_sandbox() { return e as isize; }
            return crate::vfs::fb_dev::handle_fd_rw(&node, proc_node.is_some(), user_buf_vaddr, len, false);
        }
    }

    if len == 0 {
        return 0;
    }

    // 1. If reading from a PTY or KernelPipe:
    if let Some(rc) = super::tty_sys::try_pty_read(&proc_node, user_buf_vaddr, len) {
        return rc;
    }
    if let Some(ref node) = proc_node {
        if let Some(ref pipe) = node.pipe {
            if node.is_pipe_write {
                return -9; // -EBADF
            }
            let max_len = len.min(4096);
            if validate_user_buffer(user_buf_vaddr, max_len, true).is_err() {
                return -14; // -EFAULT
            }
            let mut kernel_buf = [0u8; 4096];
            for pass in 0..2 {
                let mut p = pipe.lock();
                if p.count > 0 {
                    let n = p.read(&mut kernel_buf[..max_len]);
                    drop(p);
                    ostd::scheduler::wake_io_waiters();
                    if write_user_bytes(user_buf_vaddr, &kernel_buf[..n]).is_err() {
                        return -14;
                    }
                    return n as isize;
                }
                if p.writers_count == 0 {
                    return 0;
                }
                drop(p);
                if node.status_flags() & 0x800 != 0 {
                    return -11; // -EAGAIN
                }
                if pass == 0 {
                    reclaim_dead_process_fds();
                }
            }
            return PIPE_RETRY_SENTINEL;
        }
    }

    let vdev_path = lookup_fd_path(&proc_node, fd);
    if let Some(ref p) = vdev_path {
        if crate::vfs::ext2_io::is_virtual_byte_dev(p) {
            return super::musl_compat::read_virtual_byte_dev_user(p, user_buf_vaddr, len);
        }
    }
    let is_tty_dev = vdev_path.as_deref().map_or(false, crate::vfs::ext2_io::is_virtual_tty);

    if let Some(rc) = crate::vfs::try_unlocked_sock_or_block_rw(slot, fd, user_buf_vaddr, len, false) {
        return rc;
    }

    let is_pipe_or_vmo = if let Some(ref node) = proc_node {
        !node.is_device || node.socket_id.is_some() || node.unix_sock_id.is_some()
    } else {
        let vfs = GLOBAL_VFS.lock();
        if let Some(node) = vfs.get_node(fd) {
            node.pipe.is_some() || node.socket_id.is_some() || node.unix_sock_id.is_some() || !node.is_device
        } else {
            false
        }
    };

    if (is_pipe_or_vmo || fd >= 3) && !is_tty_dev {
        let max_len = len.min(4096);
        if validate_user_buffer(user_buf_vaddr, max_len, true).is_err() {
            return -14; // -EFAULT
        }
        let mut kernel_buf = [0u8; 4096];
        if let Some(mut pnode) = process_only_regular_node(slot, fd, &proc_node) {
            let res = GLOBAL_VFS.lock().read_node_vmo(&mut pnode, &mut kernel_buf[..max_len]);
            let n = match res {
                Ok(n) => n,
                Err(e) => return e as isize,
            };
            update_process_node(slot, fd, pnode);
            if n > 0 && write_user_bytes(user_buf_vaddr, &kernel_buf[..n]).is_err() {
                return -14;
            }
            return n as isize;
        }
        let bytes_read = match GLOBAL_VFS.lock().read_file(fd, &mut kernel_buf[..max_len]) {
            Ok(n) => n,
            Err(errno) => return errno as isize,
        };
        if bytes_read > 0 && write_user_bytes(user_buf_vaddr, &kernel_buf[..bytes_read]).is_err() {
            return -14; // -EFAULT
        }
        return bytes_read as isize;
    }

    if fd != FD_STDIN && !is_tty_dev {
        return -9; // -EBADF
    }

    if validate_user_buffer(user_buf_vaddr, len, true).is_err() {
        return -14; // -EFAULT
    }

    super::musl_compat::read_tty(user_buf_vaddr, len)

}


/// Opens an already-resolved path with POSIX creation `mode` and registers it in `PROCESS_FD_MAP`.
pub(super) fn open_resolved_path_mode(resolved: &str, flags: u64, mode: u64) -> i64 {
    if let Err(e) = super::sandbox::check_open_sandbox(resolved, flags) {
        return e;
    }
    let caps_snapshot = (resolved == crate::vfs::devfs_sysfs::PATH_SYS_CAPS)
        .then(super::sandbox::build_sys_caps_text);
    let slot = ostd::scheduler::active_slot();
    if let Some(res) = crate::vfs::pty::try_open_pty_node(resolved, flags) {
        return match res {
            Ok(node) => { let fd = node.fd; insert_process_fd(slot, fd, node); fd as i64 }
            Err(e) => e,
        };
    }
    let mut vfs = GLOBAL_VFS.lock();
    let exclusive = flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL);
    if (exclusive || flags & O_NOFOLLOW != 0) && crate::vfs::links::is_symlink(resolved) {
        return if exclusive { -17 } else { -40 }; // EEXIST or ELOOP
    }
    let mut res = vfs.open_with_mode(resolved, flags, mode, caps_snapshot);
    if res == Err(-2) && (flags & O_CREAT) != 0 && resolved.starts_with("/disk/") {
        if vfs.create_or_update_disk_file(resolved, &[]).is_ok() {
            res = vfs.open_with_mode(resolved, flags, mode, None);
        }
    }
    match res {
        Ok(fd) => {
            let maybe_node = vfs.get_node(fd).cloned();
            drop(vfs);
            if let Some(node) = maybe_node {
                insert_process_fd(slot, fd, node);
            }
            fd as i64
        }
        Err(errno) => {
            drop(vfs);
            errno
        }
    }
}

/// Linux `sys_open` (syscall 2): resolves a null-terminated virtual device or file path from Ring 3
/// and returns its capability file descriptor.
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


fn close_socket_node(fd: u64, sid: u64) {
    let mut close_hw_sock = false;
    {
        let mut vfs = GLOBAL_VFS.lock();
        if fd >= crate::vfs::FIRST_DYNAMIC_FD
            && vfs.get_node(fd).and_then(|g| g.socket_id) == Some(sid)
            && !crate::vfs::any_process_holds_fd(fd)
        {
            vfs.remove_device_node(fd);
        }
        if !crate::vfs::any_process_holds_socket(sid) {
            close_hw_sock = true;
        }
    }
    if close_hw_sock {
        super::epoll::remove_socket_watches(sid);
        if !super::httpd_bg::owns_listener(sid) {
            let _ = ostd::net::close_any_socket(sid);
        }
    }
}

fn release_closed_fd_node(node: VfsDeviceNode) -> Result<(), i64> {
    if let Some(sid) = node.socket_id {
        close_socket_node(node.fd, sid);
        return Ok(());
    }
    if let Some(eid) = node.epoll_id {
        super::epoll::close_epoll_node(node.fd, eid);
        return Ok(());
    }
    if let Some(uid) = node.unix_sock_id {
        super::sock_ipc::close_unix_socket_node(node.fd, uid);
        return Ok(());
    }
    let mut vfs = GLOBAL_VFS.lock();
    if node.fd >= crate::vfs::FIRST_DYNAMIC_FD && !crate::vfs::any_process_holds_fd(node.fd) {
        let global_same = vfs
            .get_node(node.fd)
            .map(|g| {
                g.handle == node.handle
                    && g.is_device == node.is_device
                    && g.is_dir == node.is_dir
                    && g.pipe.is_some() == node.pipe.is_some()
            })
            .unwrap_or(false);
        if global_same {
            vfs.remove_device_node(node.fd);
        }
    }
    vfs.finish_closed_fd_node(&node)
}

/// Linux `sys_close` (syscall 3): validates and closes an open capability file descriptor.
pub fn sys_close(fd: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    if let Some(node) = remove_process_fd(slot, fd) {
        return match release_closed_fd_node(node) {
            Ok(()) => 0,
            Err(e) => e,
        };
    }
    if fd <= FD_STDERR {
        return 0;
    }
    if crate::vfs::any_process_holds_fd(fd) {
        return -9; // -EBADF
    }
    match GLOBAL_VFS.lock().close(fd) {
        Ok(val) => val as i64,
        Err(errno) => errno,
    }
}

/// Flushes/releases regular-file nodes, dynamic FDs, and TCP sockets dropped from a process FD table.
pub fn finish_orphan_nodes(nodes: alloc::vec::Vec<VfsDeviceNode>) {
    for node in nodes {
        let _ = release_closed_fd_node(node);
    }
}

/// Reclaims residual open file descriptors/VMOs/sockets for any recently freed/killed slots.
pub fn reclaim_dead_process_fds() {
    ostd::scheduler::reap_orphan_zombies();
    let mask = ostd::scheduler::take_reclaimed_slots_mask();
    if mask == 0 {
        return;
    }
    for slot in 2..32u64 {
        if (mask & (1u32 << slot)) != 0 {
            let cid = crate::vfs::get_process_container_id(slot);
            finish_orphan_nodes(crate::vfs::cleanup_process_fds(slot));
            let _ = super::cap_sys::on_exit_slot(slot);
            ostd::fb_console::release_vt_graphics_for_slot(slot);
            if cid != 0 {
                let status = ostd::scheduler::reclaimed_slot_wait_status(slot);
                let signal = status & 0x7f;
                let exit_code = if signal == 0 { status >> 8 } else { 128 + signal };
                crate::container::on_process_exit(cid, exit_code);
            }
        }
    }
    crate::vfs::page_cache::reclaim_orphans();
    ostd::scheduler::finish_reclaimed_slots(mask);
}

/// Returns a process-local regular-file node when it is NOT mirrored in `GLOBAL_VFS` (dup'd FDs).
fn process_only_regular_node(slot: u64, fd: u64, proc_node: &Option<VfsDeviceNode>) -> Option<VfsDeviceNode> {
    let node = proc_node.as_ref()?;
    if node.is_device || node.is_dir || node.eventfd.is_some() || node.pipe.is_some() || node.socket_id.is_some() || node.unix_sock_id.is_some() {
        return None;
    }
    let mirrored = GLOBAL_VFS
        .lock()
        .get_node(fd)
        .map(|g| g.handle == node.handle && g.path == node.path)
        .unwrap_or(false);
    if mirrored {
        return None;
    }
    let _ = slot;
    Some(node.clone())
}


/// Linux `sys_write` (syscall 1): writes bytes from a verified Ring 3 user buffer
/// to the serial port / Framebuffer console, or to regular files / pipes.
pub fn sys_write(fd: u64, user_buf_vaddr: u64, len: usize) -> isize {
    let slot = ostd::scheduler::active_slot();
    let proc_node = get_process_node(slot, fd);
    if let Some(node) = proc_node.clone().or_else(|| GLOBAL_VFS.lock().get_node(fd).cloned()) {
        if let Err(e) = super::sandbox::check_write_fd_sandbox(&node) {
            return e as isize;
        }
        if let Some(event) = &node.eventfd {
            return event.write(user_buf_vaddr, len, node.status_flags() & 0x800 != 0);
        }
        if let Some(input) = &node.input_file {
            return if proc_node.is_none() { -9 } else { input.write(len) };
        }
        if len == 0 {
            return 0;
        }
        if node.path == crate::vfs::audio_dev::PATH_DSP {
            if proc_node.is_none() || node.flags & 3 == 0 { return -9; }
            return crate::vfs::audio_dev::transfer(user_buf_vaddr, len, true);
        }
        if node.path == crate::vfs::fb_dev::PATH_FB0 {
            if let Err(e) = super::sandbox::check_raw_fb_sandbox() { return e as isize; }
            return crate::vfs::fb_dev::handle_fd_rw(&node, proc_node.is_some(), user_buf_vaddr, len, true);
        }
    }

    if len == 0 {
        return 0;
    }

    // 1. If writing to a PTY or KernelPipe:
    if let Some(rc) = super::tty_sys::try_pty_write(&proc_node, user_buf_vaddr, len) {
        return rc;
    }
    if let Some(ref node) = proc_node {
        if let Some(ref pipe) = node.pipe {
            if !node.is_pipe_write {
                return -9; // -EBADF
            }
            let mut written = 0usize;
            let mut kernel_buf = [0u8; 512];
            while written < len {
                let chunk = core::cmp::min(len - written, kernel_buf.len());
                if read_user_bytes(user_buf_vaddr + (written as u64), &mut kernel_buf[..chunk]).is_err() {
                    return if written > 0 { written as isize } else { -14 }; // -EFAULT
                }
                let mut res = pipe.lock().write(&kernel_buf[..chunk]);
                if matches!(res, Ok(0)) {
                    reclaim_dead_process_fds();
                    res = pipe.lock().write(&kernel_buf[..chunk]);
                }
                match res {
                    Ok(0) if written > 0 => {
                        ostd::scheduler::wake_io_waiters();
                        return written as isize;
                    }
                    Ok(0) if node.status_flags() & 0x800 != 0 => return -11,
                    Ok(0) => return PIPE_RETRY_SENTINEL,
                    Ok(n) => {
                        written += n;
                        if n < chunk {
                            break;
                        }
                    }
                    Err(e) => {
                        if written > 0 {
                            ostd::scheduler::wake_io_waiters();
                            return written as isize;
                        }
                        return e as isize;
                    }
                }
            }
            if written > 0 {
                ostd::scheduler::wake_io_waiters();
            }
            return written as isize;
        }
    }

    let w_vdev = lookup_fd_path(&proc_node, fd);
    if w_vdev.as_deref().map_or(false, crate::vfs::ext2_io::is_virtual_byte_dev) {
        if validate_user_buffer(user_buf_vaddr, len, false).is_err() {
            return -14; // -EFAULT
        }
        return len as isize;
    }
    let is_tty_out = w_vdev.as_deref().map_or(false, crate::vfs::ext2_io::is_virtual_tty);

    if let Some(rc) = crate::vfs::try_unlocked_sock_or_block_rw(slot, fd, user_buf_vaddr, len, true) {
        return rc;
    }

    let is_pipe_or_file = if let Some(ref node) = proc_node {
        !node.is_device || node.socket_id.is_some()
    } else {
        let vfs = GLOBAL_VFS.lock();
        if let Some(node) = vfs.get_node(fd) {
            node.pipe.is_some() || node.socket_id.is_some() || !node.is_device
        } else {
            false
        }
    };

    if let Some(mut pnode) = process_only_regular_node(slot, fd, &proc_node) {
        let mut written = 0usize;
        let mut kernel_buf = [0u8; 4096];
        while written < len {
            let chunk = core::cmp::min(len - written, kernel_buf.len());
            if read_user_bytes(user_buf_vaddr + (written as u64), &mut kernel_buf[..chunk]).is_err() {
                return if written == 0 { -14 } else { written as isize };
            }
            match GLOBAL_VFS.lock().write_node_vmo(&mut pnode, &kernel_buf[..chunk]) {
                Ok(n) => {
                    written += n;
                    if n < chunk {
                        break;
                    }
                }
                Err(e) => return if written == 0 { e as isize } else { written as isize },
            }
        }
        update_process_node(slot, fd, pnode);
        return if written > 0 { written as isize } else { -14 };
    }

    if (is_pipe_or_file || (fd != FD_STDOUT && fd != FD_STDERR && fd != FD_FB0)) && !is_tty_out {
        let mut written = 0usize;
        let mut kernel_buf = [0u8; 4096];
        while written < len {
            let chunk = core::cmp::min(len - written, kernel_buf.len());
            if read_user_bytes(user_buf_vaddr + (written as u64), &mut kernel_buf[..chunk]).is_err() {
                return if written > 0 { written as isize } else { -14 }; // -EFAULT
            }
            let res = GLOBAL_VFS.lock().write_file(fd, &kernel_buf[..chunk]);
            match res {
                Ok(n) => {
                    written += n;
                    if n < chunk {
                        break;
                    }
                }
                Err(e) => {
                    return if written > 0 { written as isize } else { e as isize };
                }
            }
        }
        return written as isize;
    }

    let mut written = 0usize;
    let mut kernel_buf = [0u8; 256];
    while written < len {
        let chunk = core::cmp::min(len - written, kernel_buf.len());
        if read_user_bytes(user_buf_vaddr + (written as u64), &mut kernel_buf[..chunk]).is_err() {
            return if written > 0 { written as isize } else { -14 }; // -EFAULT
        }

        let bytes = &kernel_buf[..chunk];
        ostd::arch::serial::write_bytes_atomic(bytes);
        if let Ok(text) = core::str::from_utf8(bytes) {
            ostd::fb_print!("{}", text);
        }
        written += chunk;
    }

    written as isize
}


/// Linux `sys_ioctl` (syscall 16): dispatches device control operations, including POSIX terminal
pub use super::fs_ioctl::sys_ioctl;

/// Linux `sys_lseek` (syscall 8): repositions read/write file offset.
pub fn sys_lseek(fd: u64, offset: i64, whence: u64) -> i64 {
    if fd == FD_STDIN || fd == FD_STDOUT || fd == FD_STDERR {
        return -29; // -ESPIPE
    }
    let slot = ostd::scheduler::active_slot();
    let proc_node = get_process_node(slot, fd);
    if proc_node.as_ref().is_some_and(|node| node.eventfd.is_some()) {
        return -29;
    }
    if let Some(pnode) = proc_node.clone() {
        if pnode.path == crate::vfs::fb_dev::PATH_FB0 {
            let _io = crate::vfs::fb_dev::lock_file_io();
            let next = crate::vfs::fb_dev::lseek_fb0(pnode.position(), offset, whence);
            if next >= 0 {
                pnode.seek_to(next as usize);
            }
            return next;
        }
        if pnode.input_file.is_some() {
            return -29;
        }
    }
    if let Some(pnode) = process_only_regular_node(slot, fd, &proc_node) {
        let vfs = GLOBAL_VFS.lock();
        const SEEK_SET: u64 = 0;
        const SEEK_CUR: u64 = 1;
        const SEEK_END: u64 = 2;
        let new_offset = match whence {
            SEEK_SET => offset,
            SEEK_CUR => (pnode.position() as i64).saturating_add(offset),
            SEEK_END => (pnode.ext2_inode.as_ref().and_then(|inode| inode.stat().ok()).map(|st| st.size as usize)
                .or_else(|| vfs.network_file_size(&pnode)).unwrap_or(pnode.file_size) as i64).saturating_add(offset),
            _ => return -22,
        };
        if new_offset < 0 {
            return -22;
        }
        pnode.seek_to(new_offset as usize);
        update_process_node(slot, fd, pnode);
        return new_offset;
    }
    GLOBAL_VFS.lock().lseek(fd, offset, whence).map_or_else(|e| e, |pos| pos as i64)
}


