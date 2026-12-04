#![forbid(unsafe_code)]

//! Descriptor duplication, pipes, `fcntl` and `sendfile` syscalls.

use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::sync::SpinLock;

use crate::vfs::fd_table::{
    alloc_unified_fd, get_process_node, remove_process_fd,
    replace_table_fd, PROCESS_FD_MAP,
};
use crate::vfs::{KernelPipe, ProcessFdTable, CapabilityVfs, VfsDeviceNode};

use super::fs::finish_orphan_nodes;
use super::GLOBAL_VFS;


pub const F_DUPFD: u64 = 0;
pub const F_GETFD: u64 = 1;
pub const F_SETFD: u64 = 2;
pub const F_GETFL: u64 = 3;
pub const F_SETFL: u64 = 4;
pub const F_DUPFD_CLOEXEC: u64 = 1030;
pub const FD_CLOEXEC: u64 = 1;

fn write_sendfile(vfs: &mut CapabilityVfs, out: &mut VfsDeviceNode, src: &[u8]) -> Result<usize, i64> {
    if let Some(ep) = out.pty {
        let (written, signal, (sid, foreground)) = crate::vfs::pty::write_endpoint(ep, src)?;
        if let Some(sig) = signal.filter(|_| foreground > 0) {
            let _ = ostd::scheduler::send_signal_pgrp(sid, foreground, sig as usize);
        }
        if written > 0 {
            ostd::scheduler::wake_io_waiters();
        }
        return Ok(written);
    }
    if let Some(pipe) = &out.pipe {
        if !out.is_pipe_write {
            return Err(-9);
        }
        let written = pipe.lock().write(src)?;
        if written == 0 {
            return Err(-11);
        }
        ostd::scheduler::wake_io_waiters();
        return Ok(written);
    }
    if crate::vfs::ext2_io::is_virtual_byte_dev(&out.path) {
        return Ok(src.len());
    }
    if out.is_device {
        if !matches!(out.path.as_str(), "stdout" | "stderr")
            && !crate::vfs::ext2_io::is_virtual_tty(&out.path)
        {
            return Err(-22);
        }
        ostd::arch::serial::write_bytes_atomic(src);
        if let Ok(text) = core::str::from_utf8(src) {
            ostd::fb_print!("{}", text);
        }
        return Ok(src.len());
    }
    vfs.write_node_vmo(out, src)
}

/// Linux sendfile copies from a regular file. A supplied offset leaves the shared input cursor intact.
pub fn sys_sendfile(out_fd: u64, in_fd: u64, offset_ptr: u64, count: usize) -> isize {
    let (Some(input), Some(mut output)) = (super::fs::lookup_fd(in_fd), super::fs::lookup_fd(out_fd)) else {
        return -9;
    };
    if let Err(e) = super::sandbox::check_read_fd_sandbox(&input)
        .and_then(|_| super::sandbox::check_write_fd_sandbox(&output))
    {
        return e as isize;
    }
    if input.status_flags() & 3 == 1 || (!output.is_device && output.status_flags() & 3 == 0) {
        return -9;
    }
    if input.is_device || input.is_dir || output.is_dir || input.same_description(&output) {
        return -22;
    }
    let mut offset = if offset_ptr == 0 {
        0
    } else {
        let mut bytes = [0; 8];
        if read_user_bytes(offset_ptr, &mut bytes).is_err()
            || ostd::mm::validate_user_buffer(offset_ptr, bytes.len(), true).is_err()
        {
            return -14;
        }
        let start = i64::from_le_bytes(bytes);
        if start < 0 {
            return -22;
        }
        start as usize
    };
    let waitable = output.pipe.is_some() || output.pty.is_some();
    let nonblocking = output.status_flags() & 0x800 != 0;
    let mut reader = input.clone();
    reader.positional_io(offset);
    let count = count.min(0x7fff_f000);
    let mut total = 0;
    let mut buf = [0u8; 4096];
    while total < count {
        let mut vfs = GLOBAL_VFS.lock();
        if offset_ptr == 0 {
            offset = input.position();
        }
        reader.seek_to(offset);
        let chunk = (count - total).min(buf.len()).min((i64::MAX as usize).saturating_sub(offset));
        if chunk == 0 {
            break;
        }
        let result = vfs.read_node_vmo(&mut reader, &mut buf[..chunk]).and_then(|read| {
            if read == 0 {
                return Ok((0, 0));
            }
            let data = &buf[..read];
            let written = if let Some(socket) = output.socket_id {
                drop(vfs);
                ostd::net::socket_send(socket, data, nonblocking)
            } else if let Some(socket) = output.unix_sock_id {
                drop(vfs);
                crate::vfs::unix_sock::write(socket, data, nonblocking)
            } else {
                write_sendfile(&mut vfs, &mut output, data)
            };
            written.map(|w| (read, w))
        });
        match result {
            Ok((read, written)) => {
                offset += written;
                total += written;
                if offset_ptr == 0 {
                    input.seek_to(offset);
                }
                if read == 0 || written < read {
                    break;
                }
            }
            Err(-11) if total == 0 && waitable && !nonblocking => return super::fs::PIPE_RETRY_SENTINEL,
            Err(e) if total == 0 => return e as isize,
            Err(_) => break,
        }
    }
    if offset_ptr != 0 && total != 0 && write_user_bytes(offset_ptr, &(offset as i64).to_le_bytes()).is_err() {
        return -14;
    }
    total as isize
}

/// Linux `sys_pipe2` (syscall 293 / 22): creates an anonymous pipe pair `[read_fd, write_fd]`.
pub fn sys_pipe2(pipefd_addr: u64, flags: u64) -> i64 {
    if (flags & !(0x80000 | 0x800)) != 0 {
        return -22; // -EINVAL
    }
    let slot = ostd::scheduler::active_slot();
    let pipe = alloc::sync::Arc::new(SpinLock::new(KernelPipe::new()));
    let r_fd = alloc_unified_fd();
    let w_fd = alloc_unified_fd();

    let fd_flags = flags & (0x80000 | 0x800);
    let mut r_node = VfsDeviceNode::new_pipe(r_fd, alloc::sync::Arc::clone(&pipe), false);
    r_node.flags |= fd_flags;
    let mut w_node = VfsDeviceNode::new_pipe(w_fd, pipe, true);
    w_node.flags |= fd_flags | 1;

    let owner = ostd::scheduler::slot_fd_owner(slot);
    {
        let mut map = PROCESS_FD_MAP.lock();
        let table = map.entry(owner).or_insert_with(ProcessFdTable::new);
        table.descriptors.insert(r_fd, r_node);
        table.descriptors.insert(w_fd, w_node);
        if w_fd >= table.next_fd {
            table.next_fd = w_fd + 1;
        }
    }

    let mut buf = [0u8; 8];
    buf[0..4].copy_from_slice(&(r_fd as i32).to_le_bytes());
    buf[4..8].copy_from_slice(&(w_fd as i32).to_le_bytes());
    if write_user_bytes(pipefd_addr, &buf).is_err() {
        remove_process_fd(slot, r_fd);
        remove_process_fd(slot, w_fd);
        return -14;
    }
    0
}

/// Linux `sys_eventfd2` (syscall 290): creates a bidirectional wakeup descriptor (`O_RDWR` pipe-backed)
/// supporting `EFD_CLOEXEC` (`0x80000`), `EFD_NONBLOCK` (`0x800`), `read`/`write`, and `poll`/`epoll`.
pub fn sys_eventfd2(initval: u32, flags: u64) -> i64 {
    if (flags & !(0x80000 | 0x800 | 1)) != 0 {
        return -22; // -EINVAL
    }
    let slot = ostd::scheduler::active_slot();
    let pipe = alloc::sync::Arc::new(SpinLock::new(KernelPipe::new()));
    if initval != 0 {
        let _ = pipe.lock().write(&(initval as u64).to_le_bytes());
    }
    let fd = alloc_unified_fd();
    let mut node = VfsDeviceNode::new_pipe(fd, pipe, false);
    node.flags |= (flags & (0x80000 | 0x800)) | 2; // O_RDWR marks eventfd2 bidirectional
    let owner = ostd::scheduler::slot_fd_owner(slot);
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(owner).or_insert_with(ProcessFdTable::new);
    table.descriptors.insert(fd, node);
    if fd >= table.next_fd {
        table.next_fd = fd + 1;
    }
    fd as i64
}

fn duplicate_fd(oldfd: u64, target: u64, find_free: bool, cloexec: bool) -> i64 {
    if target > i32::MAX as u64 { return if find_free { -22 } else { -9 }; }
    let owner = ostd::scheduler::slot_fd_owner(ostd::scheduler::active_slot());
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(owner).or_insert_with(ProcessFdTable::new);
    let Some(mut cloned) = table.descriptors.get(&oldfd).cloned() else { return -9; };
    let mut newfd = target;
    while find_free && table.descriptors.contains_key(&newfd) { newfd += 1; }
    if newfd > i32::MAX as u64 { return -24; }
    cloned.fd = newfd;
    if cloexec {
        cloned.flags |= 0x80000;
    } else {
        cloned.flags &= !0x80000;
    }
    if let Some(ep) = cloned.pty {
        crate::vfs::pty::inc_ref(ep);
    }
    if let Some(ref p) = cloned.pipe {
        let mut pipe = p.lock();
        if cloned.is_pipe_write {
            pipe.writers_count += 1;
        } else {
            pipe.readers_count += 1;
        }
    }
    let displaced = replace_table_fd(table, newfd, cloned);
    drop(map);
    if let Some(prev) = displaced {
        if prev.pipe.is_some() || prev.pty.is_some() {
            ostd::scheduler::wake_io_waiters();
        } else {
            finish_orphan_nodes(alloc::vec![prev]);
        }
    }
    newfd as i64
}

/// Linux `sys_dup` (syscall 32): duplicates an open file descriptor.
pub fn sys_dup(oldfd: u64) -> i64 {
    let newfd = alloc_unified_fd();
    sys_dup2(oldfd, newfd)
}

/// Linux `sys_dup2` (syscall 33): duplicates an open file descriptor to `newfd`.
pub fn sys_dup2(oldfd: u64, newfd: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    if oldfd == newfd {
        return if get_process_node(slot, oldfd).is_some() { newfd as i64 } else { -9 };
    }
    duplicate_fd(oldfd, newfd, false, false)
}

/// Linux `sys_dup3` (syscall 292): duplicates an open file descriptor with optional `O_CLOEXEC`.
pub fn sys_dup3(oldfd: u64, newfd: u64, flags: u64) -> i64 {
    if oldfd == newfd || (flags & !0x80000) != 0 {
        return -22; // -EINVAL
    }
    duplicate_fd(oldfd, newfd, false, (flags & 0x80000) != 0)
}

/// Linux `sys_fcntl` (syscall 72): file descriptor duplication and flag control.
pub fn sys_fcntl(fd: u64, cmd: u64, arg: u64) -> i64 {
    if cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC {
        return duplicate_fd(fd, arg, true, cmd == F_DUPFD_CLOEXEC);
    }
    let owner = ostd::scheduler::slot_fd_owner(ostd::scheduler::active_slot());
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(owner).or_insert_with(ProcessFdTable::new);
    let Some(node) = table.descriptors.get_mut(&fd) else { return -9; };
    match cmd {
        F_GETFD => i64::from(node.flags & 0x80000 != 0),
        F_SETFD => {
            node.flags = (node.flags & !0x80000) | ((arg & FD_CLOEXEC) << 19);
            0
        }
        F_GETFL => node.status_flags() as i64,
        F_SETFL => { node.set_status_flags(arg); 0 }
        _ => -22,
    }
}
