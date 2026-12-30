#![forbid(unsafe_code)]

//! POSIX descriptor I/O (`sys_read`, `sys_write`, `sys_lseek`) over per-process FD tables.

use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::{validate_user_buffer, validate_user_range_bounds};

use crate::vfs::{get_process_node, update_process_node};
use super::GLOBAL_VFS;

pub use super::fs_dir::*;
pub use super::fs_ioctl::sys_ioctl;
pub use super::fs_lifecycle::*;
pub use super::fs_open::*;

pub(crate) const PIPE_RETRY_SENTINEL: isize = -512;

/// Linux `sys_read` (syscall 0): reads from the calling process's open file descriptor `fd`.
pub fn sys_read(fd: u64, user_buf_vaddr: u64, len: usize) -> isize {
    let slot = ostd::scheduler::active_slot();
    let Some(mut node) = get_process_node(slot, fd) else {
        return -9; // -EBADF
    };
    if let Err(e) = super::sandbox::check_read_fd_sandbox(&node) {
        return e as isize;
    }
    if len > 0 && validate_user_range_bounds(user_buf_vaddr, len).is_err() {
        return -14; // -EFAULT
    }
    if let Some(event) = &node.eventfd {
        return event.read(user_buf_vaddr, len, node.status_flags() & 0x800 != 0);
    }
    if let Some(timer) = &node.timerfd {
        return timer.read(user_buf_vaddr, len, node.status_flags() & 0x800 != 0);
    }
    if let Some(sigfd) = &node.signalfd {
        return sigfd.read(slot, user_buf_vaddr, len, node.status_flags() & 0x800 != 0);
    }
    if let Some(inotify) = &node.inotify {
        return inotify.read(user_buf_vaddr, len, node.status_flags() & 0x800 != 0);
    }
    if let Some(input) = &node.input_file {
        return input.read(user_buf_vaddr, len, node.status_flags() & 0x800 != 0);
    }
    if len == 0 {
        return 0;
    }
    if node.path == crate::vfs::audio_dev::PATH_DSP
        || node.path == crate::vfs::devfs_sysfs::PATH_AUDIO
    {
        if node.flags & 3 == 1 {
            return -9;
        }
        return crate::vfs::audio_dev::transfer(user_buf_vaddr, len, false, None);
    }
    if node.path == crate::vfs::gamepad_dev::PATH_JS0 {
        if node.flags & 3 == 1 {
            return -9;
        }
        return crate::vfs::gamepad_dev::transfer_read(user_buf_vaddr, len);
    }
    if node.path == crate::vfs::fb_dev::PATH_FB0 {
        if let Err(e) = super::sandbox::check_raw_fb_sandbox() {
            return e as isize;
        }
        return crate::vfs::fb_dev::handle_fd_rw(&node, true, user_buf_vaddr, len, false);
    }

    let proc_node = Some(node.clone());
    if let Some(rc) = super::tty_sys::try_pty_read(&proc_node, user_buf_vaddr, len) {
        return rc;
    }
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

    if crate::vfs::ext2_io::is_virtual_byte_dev(&node.path) {
        return super::musl_compat::read_virtual_byte_dev_user(&node.path, user_buf_vaddr, len);
    }
    let is_console_in = node.is_device
        && (node.path == "stdin" || crate::vfs::ext2_io::is_virtual_tty(&node.path));
    if is_console_in {
        if validate_user_buffer(user_buf_vaddr, len, true).is_err() {
            return -14; // -EFAULT
        }
        return super::musl_compat::read_tty(user_buf_vaddr, len);
    }
    if node.is_device && (node.path == "stdout" || node.path == "stderr") {
        return -9; // -EBADF
    }

    if let Some(rc) = crate::vfs::try_unlocked_sock_or_block_rw(slot, fd, user_buf_vaddr, len, false)
    {
        return rc;
    }

    let max_len = len.min(4096);
    if validate_user_buffer(user_buf_vaddr, max_len, true).is_err() {
        return -14; // -EFAULT
    }
    let mut kernel_buf = [0u8; 4096];
    let n = match GLOBAL_VFS.lock().read_node_vmo(&mut node, &mut kernel_buf[..max_len]) {
        Ok(n) => n,
        Err(e) => return e as isize,
    };
    update_process_node(slot, fd, node);
    if n > 0 && write_user_bytes(user_buf_vaddr, &kernel_buf[..n]).is_err() {
        return -14;
    }
    n as isize
}

/// Linux `sys_write` (syscall 1): writes to the calling process's open file descriptor `fd`.
pub fn sys_write(fd: u64, user_buf_vaddr: u64, len: usize) -> isize {
    let slot = ostd::scheduler::active_slot();
    let Some(mut node) = get_process_node(slot, fd) else {
        return -9; // -EBADF
    };
    if let Err(e) = super::sandbox::check_write_fd_sandbox(&node) {
        return e as isize;
    }
    if len > 0 && validate_user_range_bounds(user_buf_vaddr, len).is_err() {
        return -14; // -EFAULT
    }
    if let Some(event) = &node.eventfd {
        return event.write(user_buf_vaddr, len, node.status_flags() & 0x800 != 0);
    }
    if node.timerfd.is_some() || node.signalfd.is_some() || node.inotify.is_some() {
        return -22; // -EINVAL: timerfd, signalfd, and inotify are read-only
    }
    if let Some(input) = &node.input_file {
        return input.write(user_buf_vaddr, len);
    }
    if len == 0 {
        return 0;
    }
    if node.path == crate::vfs::audio_dev::PATH_DSP
        || node.path == crate::vfs::devfs_sysfs::PATH_AUDIO
    {
        if node.flags & 3 == 0 {
            return -9;
        }
        return crate::vfs::audio_dev::transfer(
            user_buf_vaddr,
            len,
            true,
            node.dsp_session.as_deref(),
        );
    }
    if node.path == crate::vfs::fb_dev::PATH_FB0 {
        if let Err(e) = super::sandbox::check_raw_fb_sandbox() {
            return e as isize;
        }
        return crate::vfs::fb_dev::handle_fd_rw(&node, true, user_buf_vaddr, len, true);
    }

    let proc_node = Some(node.clone());
    if let Some(rc) = super::tty_sys::try_pty_write(&proc_node, user_buf_vaddr, len) {
        return rc;
    }
    if let Some(ref pipe) = node.pipe {
        if !node.is_pipe_write {
            return -9; // -EBADF
        }
        let mut written = 0usize;
        let mut kernel_buf = [0u8; 512];
        while written < len {
            let chunk = core::cmp::min(len - written, kernel_buf.len());
            if read_user_bytes(user_buf_vaddr + (written as u64), &mut kernel_buf[..chunk]).is_err()
            {
                if written == 0 { return -14; }
                break; // Wake the reader for the committed prefix.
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
                    if e == -32 {
                        let (_, tid) = ostd::scheduler::active_pid_and_tid();
                        let _ = ostd::scheduler::send_signal_tid(None, tid, 13); // SIGPIPE
                    }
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

    if crate::vfs::ext2_io::is_virtual_byte_dev(&node.path) {
        if validate_user_buffer(user_buf_vaddr, len, false).is_err() {
            return -14; // -EFAULT
        }
        return len as isize;
    }
    let is_console_out = node.is_device
        && (matches!(node.path.as_str(), "stdout" | "stderr" | "stdin")
            || crate::vfs::ext2_io::is_virtual_tty(&node.path));
    if is_console_out {
        let mut written = 0usize;
        let mut kernel_buf = [0u8; 256];
        while written < len {
            let chunk = core::cmp::min(len - written, kernel_buf.len());
            if read_user_bytes(user_buf_vaddr + (written as u64), &mut kernel_buf[..chunk]).is_err()
            {
                if written == 0 { return -14; }
                break; // Wake the reader for the committed prefix.
            }
            let bytes = &kernel_buf[..chunk];
            ostd::arch::serial::write_bytes_atomic(bytes);
            if let Ok(text) = core::str::from_utf8(bytes) {
                ostd::fb_print!("{}", text);
            }
            written += chunk;
        }
        return written as isize;
    }

    if let Some(rc) = crate::vfs::try_unlocked_sock_or_block_rw(slot, fd, user_buf_vaddr, len, true)
    {
        return rc;
    }

    let mut written = 0usize;
    let mut kernel_buf = [0u8; 4096];
    while written < len {
        let chunk = core::cmp::min(len - written, kernel_buf.len());
        if read_user_bytes(user_buf_vaddr + (written as u64), &mut kernel_buf[..chunk]).is_err() {
            return if written == 0 { -14 } else { written as isize };
        }
        match GLOBAL_VFS.lock().write_node_vmo(&mut node, &kernel_buf[..chunk]) {
            Ok(n) => {
                written += n;
                if n < chunk {
                    break;
                }
            }
            Err(e) => return if written == 0 { e as isize } else { written as isize },
        }
    }
    update_process_node(slot, fd, node);
    if written > 0 { written as isize } else { -14 }
}

/// Linux `sys_lseek` (syscall 8): repositions read/write file offset based on actual descriptor type.
pub fn sys_lseek(fd: u64, offset: i64, whence: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    let Some(node) = get_process_node(slot, fd) else {
        return -9; // -EBADF
    };
    if node.eventfd.is_some()
        || node.timerfd.is_some()
        || node.signalfd.is_some()
        || node.inotify.is_some()
        || node.pipe.is_some()
        || node.pty.is_some()
        || node.socket_id.is_some()
        || node.unix_sock_id.is_some()
        || node.epoll_id.is_some()
        || node.input_file.is_some()
        || node.perf_id.is_some()
    {
        return -29; // -ESPIPE
    }
    if node.path == crate::vfs::fb_dev::PATH_FB0 {
        let _io = crate::vfs::fb_dev::lock_file_io();
        let next = crate::vfs::fb_dev::lseek_fb0(node.position(), offset, whence);
        if next >= 0 {
            node.seek_to(next as usize);
        }
        return next;
    }
    const SEEK_SET: u64 = 0;
    const SEEK_CUR: u64 = 1;
    const SEEK_END: u64 = 2;
    if let Some(target) = crate::vfs::resolve_block_target(&node.path) {
        let new_offset = match whence {
            SEEK_SET => offset,
            SEEK_CUR => match (node.position() as i64).checked_add(offset) {
                Some(pos) => pos, None => return -75,
            },
            SEEK_END => match (target.size_bytes() as i64).checked_add(offset) {
                Some(pos) => pos, None => return -75,
            },
            _ => return -22,
        };
        if new_offset < 0 {
            return -22;
        }
        node.seek_to(new_offset as usize);
        update_process_node(slot, fd, node);
        return new_offset;
    }
    if node.is_device {
        return -29; // -ESPIPE (console/tty/null/etc.)
    }

    let vfs = GLOBAL_VFS.lock();
    let end_size = node
        .memfd
        .as_ref()
        .map(|m| m.size())
        .or_else(|| {
            node.ext2_inode
                .as_ref()
                .and_then(|inode| inode.stat().ok())
                .map(|st| st.size as usize)
        })
        .or_else(|| {
            node.fat_file.as_ref().map(|file| file.size())
        })
        .or_else(|| vfs.network_file_size(&node))
        .or_else(|| vfs.shared_vmo_state.get(&node.handle.raw()).map(|(sz, _)| *sz))
        .unwrap_or(node.file_size);
    let new_offset = match whence {
        SEEK_SET => offset,
        SEEK_CUR => match (node.position() as i64).checked_add(offset) {
                Some(pos) => pos, None => return -75,
            },
        SEEK_END => match (end_size as i64).checked_add(offset) {
            Some(pos) => pos, None => return -75,
        },
        _ => return -22,
    };
    if new_offset < 0 {
        return -22;
    }
    if node.is_dir && new_offset == 0 {
        node.reset_dir_snapshot();
    }
    node.seek_to(new_offset as usize);
    update_process_node(slot, fd, node);
    new_offset
}
