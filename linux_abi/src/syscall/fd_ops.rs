#![forbid(unsafe_code)]

//! Descriptor duplication, pipes, `fcntl` and `sendfile` syscalls.

use ostd::arch::syscall::write_user_bytes;
use ostd::sync::SpinLock;

use crate::vfs::fd_table::{
    alloc_unified_fd, get_process_node, remove_process_fd,
    replace_table_fd, PROCESS_FD_MAP,
};
use crate::vfs::{KernelPipe, ProcessFdTable, VfsDeviceNode, FD_STDERR, FD_STDOUT};

use super::fs::finish_orphan_nodes;
use super::GLOBAL_VFS;


pub const F_DUPFD: u64 = 0;
pub const F_GETFD: u64 = 1;
pub const F_SETFD: u64 = 2;
pub const F_GETFL: u64 = 3;
pub const F_SETFL: u64 = 4;
pub const F_DUPFD_CLOEXEC: u64 = 1030;
pub const FD_CLOEXEC: u64 = 1;

/// Linux `sys_sendfile` (syscall 40): copies data between descriptors in kernel space.
pub fn sys_sendfile(out_fd: u64, in_fd: u64, offset_ptr: u64, count: usize) -> isize {
    let Some(input) = super::fs::lookup_fd(in_fd) else { return -9; };
    if let Err(e) = super::sandbox::check_read_fd_sandbox(&input) {
        return e as isize;
    }
    let out_node = super::fs::lookup_fd(out_fd);
    let out_is_redirected = out_node
        .as_ref()
        .is_some_and(|n| n.pipe.is_some() || n.socket_id.is_some() || !n.is_device);
    if out_is_redirected || (out_fd != FD_STDOUT && out_fd != FD_STDERR) {
        let Some(ref output) = out_node else { return -9; };
        if let Err(e) = super::sandbox::check_write_fd_sandbox(output) {
            return e as isize;
        }
    }
    let slot = ostd::scheduler::active_slot();
    let mut total = 0;
    let mut buf = [0u8; 4096];
    while total < count {
        let chunk = (count - total).min(4096);
        let n = match GLOBAL_VFS.lock().read_file(in_fd, &mut buf[..chunk]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                if total > 0 {
                    break;
                } else {
                    return e as isize;
                }
            }
        };
        if !out_is_redirected && (out_fd == FD_STDOUT || out_fd == FD_STDERR) {
            ostd::arch::serial::write_bytes_atomic(&buf[..n]);
            if let Ok(text) = core::str::from_utf8(&buf[..n]) {
                ostd::fb_print!("{}", text);
            }
            total += n;
        } else if let Some(mut pnode) = crate::vfs::get_process_node(slot, out_fd)
            .filter(|n| !n.is_device && n.pipe.is_none() && n.socket_id.is_none())
        {
            match GLOBAL_VFS.lock().write_node_vmo(&mut pnode, &buf[..n]) {
                Ok(w) => {
                    crate::vfs::update_process_node(slot, out_fd, pnode);
                    total += w;
                    if w < n {
                        break;
                    }
                }
                Err(e) => {
                    if total > 0 {
                        break;
                    } else {
                        return e as isize;
                    }
                }
            }
        } else {
            match GLOBAL_VFS.lock().write_file(out_fd, &buf[..n]) {
                Ok(w) => {
                    total += w;
                    if w < n {
                        break;
                    }
                }
                Err(e) => {
                    if total > 0 {
                        break;
                    } else {
                        return e as isize;
                    }
                }
            }
        }
    }
    if offset_ptr != 0 {
        let _ = write_user_bytes(offset_ptr, &(total as u64).to_le_bytes());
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
