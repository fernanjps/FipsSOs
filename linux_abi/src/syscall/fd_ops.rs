#![forbid(unsafe_code)]

//! Descriptor duplication (`dup`/`dup2`/`dup3`/`fcntl`), pipes (`pipe2`), `eventfd2`, and `sendfile`.

use ostd::arch::syscall::{read_user_bytes, write_user_bytes, SyscallAction};
use ostd::sync::SpinLock;

use crate::vfs::fd_table::{
    get_process_node, install_lowest_process_fd_pair, remove_process_fd, replace_table_fd,
    PROCESS_FD_MAP, RLIMIT_NOFILE_MAX,
};
use crate::vfs::{CapabilityVfs, KernelPipe, ProcessFdTable, VfsDeviceNode};

use super::fs::finish_orphan_nodes;
use super::GLOBAL_VFS;

pub const F_DUPFD: u64 = 0;
pub const F_GETFD: u64 = 1;
pub const F_SETFD: u64 = 2;
pub const F_GETFL: u64 = 3;
pub const F_SETFL: u64 = 4;
pub const F_GETLK: u64 = 5;
pub const F_SETLK: u64 = 6;
pub const F_SETLKW: u64 = 7;
pub const F_DUPFD_CLOEXEC: u64 = 1030;
pub const F_SETPIPE_SZ: u64 = 1031;
pub const F_GETPIPE_SZ: u64 = 1032;
pub const F_ADD_SEALS: u64 = crate::vfs::memfd::F_ADD_SEALS;
pub const F_GET_SEALS: u64 = crate::vfs::memfd::F_GET_SEALS;
pub const FD_CLOEXEC: u64 = 1;

fn write_sendfile(
    vfs: &mut CapabilityVfs,
    out: &mut VfsDeviceNode,
    src: &[u8],
) -> Result<usize, i64> {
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
    let (Some(input), Some(mut output)) = (super::fs::lookup_fd(in_fd), super::fs::lookup_fd(out_fd))
    else {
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
    let waitable = output.pipe.is_some() || output.pty.is_some() || output.unix_sock_id.is_some();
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
        let chunk = (count - total)
            .min(buf.len())
            .min((i64::MAX as usize).saturating_sub(offset));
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
            Err(e) if e == super::fs::PIPE_RETRY_SENTINEL as i64 && total == 0 => {
                return super::fs::PIPE_RETRY_SENTINEL;
            }
            Err(-11) if total == 0 && waitable && !nonblocking => {
                return super::fs::PIPE_RETRY_SENTINEL;
            }
            Err(e) if total == 0 => return e as isize,
            Err(_) => break,
        }
    }
    if offset_ptr != 0
        && total != 0
        && write_user_bytes(offset_ptr, &(offset as i64).to_le_bytes()).is_err()
    {
        return -14;
    }
    total as isize
}

/// Linux `sys_pipe2` (syscall 293 / 22): creates an anonymous pipe pair at the two lowest free FDs.
pub fn sys_pipe2(pipefd_addr: u64, flags: u64) -> i64 {
    if (flags & !(0x80000 | 0x800)) != 0 {
        return -22; // -EINVAL
    }
    let slot = ostd::scheduler::active_slot();
    let pipe = alloc::sync::Arc::new(SpinLock::new(KernelPipe::new()));
    let fd_flags = flags & (0x80000 | 0x800);
    let mut r_node = VfsDeviceNode::new_pipe(0, alloc::sync::Arc::clone(&pipe), false);
    r_node.flags |= fd_flags;
    let mut w_node = VfsDeviceNode::new_pipe(0, pipe, true);
    w_node.flags |= fd_flags | 1;

    let (r_fd, w_fd) = match install_lowest_process_fd_pair(slot, r_node, w_node) {
        Ok(pair) => pair,
        Err(e) => return e,
    };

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

fn duplicate_fd(oldfd: u64, target: u64, find_free: bool, cloexec: bool) -> i64 {
    if target >= RLIMIT_NOFILE_MAX {
        return if find_free { -22 } else { -9 };
    }
    let owner = ostd::scheduler::slot_fd_owner(ostd::scheduler::active_slot());
    let (newfd, displaced, released) = {
        let mut map = PROCESS_FD_MAP.lock();
        let table = map.entry(owner).or_insert_with(ProcessFdTable::new);
        let Some(mut cloned) = table.get(oldfd).cloned() else {
            return -9;
        };
        let newfd = if find_free {
            match table.alloc_lowest_fd(target) {
                Ok(fd) => fd,
                Err(e) => return e,
            }
        } else {
            target
        };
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
        let displaced = match replace_table_fd(table, newfd, cloned) {
            Ok(prev) => prev,
            Err(e) => return e,
        };
        let released = displaced.is_some() && crate::vfs::flock::prune_closed_locks(&map);
        (newfd, displaced, released)
    };

    if released {
        ostd::scheduler::wake_io_waiters();
    }
    if let Some(prev) = displaced {
        if prev.pipe.is_some() || prev.pty.is_some() {
            super::epoll::on_desc_possibly_closed(prev.open_desc_id());
            ostd::scheduler::wake_io_waiters();
        } else {
            if prev.eventfd.is_some() || prev.inotify.is_some() {
                ostd::scheduler::wake_io_waiters();
            }
            finish_orphan_nodes(alloc::vec![prev]);
        }
    }
    newfd as i64
}

/// Linux `sys_dup` (syscall 32): duplicates `oldfd` onto the lowest unused per-process FD (`>= 0`).
pub fn sys_dup(oldfd: u64) -> i64 {
    duplicate_fd(oldfd, 0, true, false)
}

/// Linux `sys_dup2` (syscall 33): duplicates an open file descriptor to `newfd`.
pub fn sys_dup2(oldfd: u64, newfd: u64) -> i64 {
    if newfd >= RLIMIT_NOFILE_MAX {
        return -9; // -EBADF
    }
    let slot = ostd::scheduler::active_slot();
    if oldfd == newfd {
        return if get_process_node(slot, oldfd).is_some() {
            newfd as i64
        } else {
            -9
        };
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

/// Linux `sys_fcntl` (syscall 72): file descriptor duplication, flag control, memfd seals, and POSIX locks.
pub fn sys_fcntl(fd: u64, cmd: u64, arg: u64) -> SyscallAction {
    if matches!(cmd, F_GETLK | F_SETLK | F_SETLKW) {
        return crate::vfs::flock::sys_fcntl_lock(fd, cmd, arg);
    }
    if cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC {
        return SyscallAction::Continue(duplicate_fd(fd, arg, true, cmd == F_DUPFD_CLOEXEC) as u64);
    }
    if cmd == F_ADD_SEALS || cmd == F_GET_SEALS {
        let Some(node) = get_process_node(ostd::scheduler::active_slot(), fd) else {
            return SyscallAction::Continue((-9i64) as u64); // -EBADF
        };
        let Some(ref mfd) = node.memfd else {
            return SyscallAction::Continue((-22i64) as u64); // -EINVAL
        };
        let rc = if cmd == F_GET_SEALS {
            mfd.seals() as i64
        } else if (node.status_flags() & 3) == 0 {
            -1 // -EPERM: F_ADD_SEALS requires writable descriptor
        } else {
            mfd.add_seals(arg).map_or_else(|e| e, |()| 0)
        };
        return SyscallAction::Continue(rc as u64);
    }
    let owner = ostd::scheduler::slot_fd_owner(ostd::scheduler::active_slot());
    let mut map = PROCESS_FD_MAP.lock();
    let table = map.entry(owner).or_insert_with(ProcessFdTable::new);
    let Some(node) = table.get_mut(fd) else {
        return SyscallAction::Continue((-9i64) as u64);
    };
    let rc = match cmd {
        F_GETFD => i64::from(node.flags & 0x80000 != 0),
        F_SETFD => {
            node.flags = (node.flags & !0x80000) | ((arg & FD_CLOEXEC) << 19);
            0
        }
        F_GETFL => node.status_flags() as i64,
        F_SETFL => {
            node.set_status_flags(arg);
            if let Some(uid) = node.unix_sock_id {
                crate::vfs::unix_sock::set_nonblock(uid, (arg & 0x800) != 0);
            }
            0
        }
        F_GETPIPE_SZ => {
            if node.pipe.is_some() {
                crate::vfs::pipe::PIPE_CAPACITY as i64
            } else {
                -22 // -EINVAL
            }
        }
        F_SETPIPE_SZ => {
            if node.pipe.is_none() || arg == 0 || (arg as i64) < 0 {
                -22 // -EINVAL
            } else {
                crate::vfs::pipe::PIPE_CAPACITY as i64
            }
        }
        _ => -22,
    };
    SyscallAction::Continue(rc as u64)
}
