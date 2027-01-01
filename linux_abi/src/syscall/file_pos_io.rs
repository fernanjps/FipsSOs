#![forbid(unsafe_code)]

//! POSIX Positional File I/O (`sys_pread64` = 17, `sys_pwrite64` = 18).
//! Processes transfers in bounded 32 KiB chunks without holding `GLOBAL_VFS` across user copies
//! or allocating multi-MiB kernel buffers.

use alloc::vec;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};

use crate::vfs::{get_process_node, VfsDeviceNode};
use super::GLOBAL_VFS;

const POS_IO_CHUNK: usize = 32 * 1024;

fn is_non_seekable(node: &VfsDeviceNode) -> bool {
    node.eventfd.is_some()
        || node.timerfd.is_some()
        || node.signalfd.is_some()
        || node.inotify.is_some()
        || node.epoll_id.is_some()
        || node.pipe.is_some()
        || node.socket_id.is_some()
        || node.unix_sock_id.is_some()
        || node.pty.is_some()
        || node.input_file.is_some()
        || node.perf_id.is_some()
        || node.is_device
}

fn lookup_positional_node(fd: u64, offset: i64, count: usize) -> Result<VfsDeviceNode, i64> {
    if offset < 0 {
        return Err(-22); // -EINVAL
    }
    let slot = ostd::scheduler::active_slot();
    let node = get_process_node(slot, fd).ok_or(-9i64)?; // -EBADF
    // A read even at OFF_MAX is EOF for the bounded, read-only network image.
    if node.net_snapshot.is_none() && i64::try_from(count).ok().and_then(|n| offset.checked_add(n)).is_none() {
        return Err(-22);
    }
    if node.is_dir {
        return Err(-21); // -EISDIR
    }
    if is_non_seekable(&node) {
        return Err(-29); // -ESPIPE
    }
    Ok(node)
}

/// Linux `sys_pread64` (syscall 17): chunked positional read without advancing persistent FD offset.
pub fn sys_pread64(fd: u64, buf_addr: u64, count: usize, offset: i64) -> i64 {
    let mut tmp = match lookup_positional_node(fd, offset, count) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if tmp.status_flags() & 3 == 1 {
        return -9; // -EBADF (O_WRONLY)
    }
    if let Err(e) = super::sandbox::check_read_fd_sandbox(&tmp) {
        return e;
    }
    if count == 0 {
        return 0;
    }
    if buf_addr == 0 || ostd::mm::validate_user_range_bounds(buf_addr, count).is_err() {
        return -14; // -EFAULT
    }

    tmp.positional_io(offset as usize);
    let mut kbuf = vec![0u8; count.min(POS_IO_CHUNK)];
    let mut done = 0usize;

    while done < count {
        let step = (count - done).min(kbuf.len());
        let Some(dst_addr) = buf_addr.checked_add(done as u64) else {
            return if done > 0 { done as i64 } else { -14 };
        };
        let n = match GLOBAL_VFS.lock().read_node_vmo(&mut tmp, &mut kbuf[..step]) {
            Ok(r) => r,
            Err(e) => return if done > 0 { done as i64 } else { e },
        };
        if n == 0 {
            break;
        }
        if write_user_bytes(dst_addr, &kbuf[..n]).is_err() {
            return if done > 0 { done as i64 } else { -14 };
        }
        done += n;
        if n < step {
            break;
        }
    }
    done as i64
}

/// Linux `sys_pwrite64` (syscall 18): chunked positional write without advancing persistent FD offset.
pub fn sys_pwrite64(fd: u64, buf_addr: u64, count: usize, offset: i64) -> i64 {
    let mut tmp = match lookup_positional_node(fd, offset, count) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if let Err(e) = super::sandbox::check_write_fd_sandbox(&tmp) {
        return e;
    }
    if tmp.flags & 3 == 0 {
        return -9; // -EBADF: descriptor not open for writing
    }
    if count == 0 {
        return 0;
    }
    if buf_addr == 0 || ostd::mm::validate_user_range_bounds(buf_addr, count).is_err() {
        return -14; // -EFAULT
    }

    tmp.positional_io(offset as usize);
    let mut kbuf = vec![0u8; count.min(POS_IO_CHUNK)];
    let mut done = 0usize;

    while done < count {
        let step = (count - done).min(kbuf.len());
        let Some(src_addr) = buf_addr.checked_add(done as u64) else {
            return if done > 0 { done as i64 } else { -14 };
        };
        if read_user_bytes(src_addr, &mut kbuf[..step]).is_err() {
            return if done > 0 { done as i64 } else { -14 };
        }
        let w = match GLOBAL_VFS.lock().write_node_vmo(&mut tmp, &kbuf[..step]) {
            Ok(n) => n,
            Err(e) => return if done > 0 { done as i64 } else { e },
        };
        done += w;
        if w < step {
            break;
        }
    }
    done as i64
}
