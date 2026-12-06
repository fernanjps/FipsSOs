#![forbid(unsafe_code)]

//! POSIX Positional File I/O (`sys_pread64` = 17, `sys_pwrite64` = 18).
//! Reads and writes at an exact byte offset without altering the descriptor's persistent cursor `pos`.
//! Returns `-EINVAL` (`-22`) for negative offsets and `-ESPIPE` (`-29`) for non-seekable streams.

use alloc::vec;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};

use crate::vfs::{get_process_node, VfsDeviceNode};
use super::GLOBAL_VFS;

const MAX_POS_IO_CHUNK: usize = 4 * 1024 * 1024;

fn is_non_seekable(node: &VfsDeviceNode) -> bool {
    node.eventfd.is_some()
        || node.epoll_id.is_some()
        || node.pipe.is_some()
        || node.socket_id.is_some()
        || node.unix_sock_id.is_some()
        || node.pty.is_some()
        || node.is_device
}

fn lookup_positional_node(fd: u64, offset: i64, count: usize) -> Result<VfsDeviceNode, i64> {
    if offset < 0 || i64::try_from(count).ok().and_then(|n| offset.checked_add(n)).is_none() {
        return Err(-22); // -EINVAL
    }
    let slot = ostd::scheduler::active_slot();
    let node = get_process_node(slot, fd)
        .or_else(|| GLOBAL_VFS.lock().get_node(fd).cloned())
        .ok_or(-9i64)?; // -EBADF
    if node.is_dir {
        return Err(-21); // -EISDIR
    }
    if is_non_seekable(&node) {
        return Err(-29); // -ESPIPE
    }
    Ok(node)
}

/// Linux `sys_pread64` (syscall 17): positional read without advancing persistent FD offset.
pub fn sys_pread64(fd: u64, buf_addr: u64, count: usize, offset: i64) -> i64 {
    let mut tmp = match lookup_positional_node(fd, offset, count) {
        Ok(n) => n,
        Err(e) => return e,
    };
    if tmp.status_flags() & 3 == 1 {
        return -9;
    }
    if let Err(e) = super::sandbox::check_read_fd_sandbox(&tmp) {
        return e;
    }
    if count == 0 {
        return 0;
    }
    if buf_addr == 0 {
        return -14; // -EFAULT
    }
    tmp.positional_io(offset as usize);
    let take = count.min(MAX_POS_IO_CHUNK);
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
    if buf_addr == 0 {
        return -14; // -EFAULT
    }
    let put = count.min(MAX_POS_IO_CHUNK);
    let mut kbuf = vec![0u8; put];
    if read_user_bytes(buf_addr, &mut kbuf).is_err() {
        return -14;
    }
    tmp.positional_io(offset as usize);
    match GLOBAL_VFS.lock().write_node_vmo(&mut tmp, &kbuf) {
        Ok(w) => w as i64,
        Err(e) => e,
    }
}
