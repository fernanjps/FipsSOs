#![forbid(unsafe_code)]

//! Linux `AF_UNIX` `socketpair(2)`, `shutdown(2)`, `sendmsg(2)`, and `recvmsg(2)` syscalls.

use alloc::vec;
use alloc::vec::Vec;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;

use super::GLOBAL_VFS;
use crate::vfs::{get_process_node, insert_process_fd, unix_sock};

pub(super) const MSG_DONTWAIT: u64 = 0x40;
pub(super) const MSG_PEEK: u64 = 0x02;
const MSGHDR_SIZE: usize = 56;
const IOVEC_SIZE: usize = 16;
const MAX_IOVECS: usize = 64;
const MAX_MSG_TOTAL: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct ParsedMsgHdr {
    iov_ptr: u64,
    iovlen: usize,
    controllen: u64,
}

#[derive(Clone, Copy)]
pub(super) enum SocketBackend {
    Unix(u64),
    Inet(u64),
}

pub(super) fn resolve_socket_backend(fd: u64) -> Result<SocketBackend, i64> {
    let slot = ostd::scheduler::active_slot();
    if let Some(node) = get_process_node(slot, fd) {
        if let Some(uid) = node.unix_sock_id {
            return Ok(SocketBackend::Unix(uid));
        }
        if let Some(sid) = node.socket_id {
            return Ok(SocketBackend::Inet(sid));
        }
        return Err(-88); // -ENOTSOCK
    }
    let vfs = GLOBAL_VFS.lock();
    let Some(node) = vfs.get_node(fd) else {
        return Err(-9); // -EBADF
    };
    // Global socket entries are used for node reclamation, not as process descriptors.
    if node.unix_sock_id.is_some() || node.socket_id.is_some() {
        return Err(-9); // -EBADF
    }
    Err(-88) // -ENOTSOCK
}

fn read_msghdr(msg_ptr: u64) -> Result<ParsedMsgHdr, i64> {
    if msg_ptr == 0 {
        return Err(-14); // -EFAULT
    }
    let mut raw = [0u8; MSGHDR_SIZE];
    read_user_bytes(msg_ptr, &mut raw).map_err(|_| -14i64)?;
    let iov_ptr = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    let iovlen_u64 = u64::from_le_bytes(raw[24..32].try_into().unwrap());
    let controllen = u64::from_le_bytes(raw[40..48].try_into().unwrap());
    if iovlen_u64 > MAX_IOVECS as u64 {
        return Err(-22); // -EINVAL
    }
    let iovlen = iovlen_u64 as usize;
    if iovlen > 0 && iov_ptr == 0 {
        return Err(-14); // -EFAULT
    }
    Ok(ParsedMsgHdr {
        iov_ptr,
        iovlen,
        controllen,
    })
}

fn read_iovecs(iov_ptr: u64, iovlen: usize) -> Result<Vec<(u64, usize)>, i64> {
    let mut out = Vec::with_capacity(iovlen);
    for idx in 0..iovlen {
        let mut raw = [0u8; IOVEC_SIZE];
        let ptr = iov_ptr.checked_add((idx * IOVEC_SIZE) as u64).ok_or(-14i64)?;
        read_user_bytes(ptr, &mut raw).map_err(|_| -14i64)?;
        let base = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let len_u64 = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        let len = usize::try_from(len_u64).map_err(|_| -22i64)?;
        if len > 0 && base == 0 {
            return Err(-14); // -EFAULT
        }
        out.push((base, len));
    }
    Ok(out)
}

/// Closes a `VfsDeviceNode` backed by an `AF_UNIX` endpoint when no descriptor holds it.
pub fn close_unix_socket_node(fd: u64, uid: u64) {
    let close_ep = {
        let mut vfs = GLOBAL_VFS.lock();
        if fd >= crate::vfs::FIRST_DYNAMIC_FD
            && vfs.get_node(fd).and_then(|g| g.unix_sock_id) == Some(uid)
            && !crate::vfs::any_process_holds_fd(fd)
        {
            vfs.remove_device_node(fd);
        }
        !crate::vfs::any_process_holds_unix_socket(uid)
    };
    if close_ep {
        unix_sock::close(uid);
    }
}

/// Linux `sys_socketpair` (53): creates a connected pair of `AF_UNIX` stream or datagram sockets.
pub fn sys_socketpair(domain: u64, sock_type: u64, protocol: u64, sv_ptr: u64) -> i64 {
    if domain != unix_sock::AF_UNIX {
        return -97; // -EAFNOSUPPORT
    }
    if protocol != 0 {
        return -93; // -EPROTONOSUPPORT
    }
    if sv_ptr == 0 {
        return -14; // -EFAULT
    }
    let (id0, id1) = match unix_sock::create_pair(sock_type) {
        Ok(ids) => ids,
        Err(e) => return e,
    };
    let slot = ostd::scheduler::active_slot();
    let (fd0, fd1) = {
        let mut vfs = GLOBAL_VFS.lock();
        let Ok(f0) = vfs.register_unix_socket_id(id0, sock_type) else {
            drop(vfs);
            unix_sock::close(id0);
            unix_sock::close(id1);
            return -24; // -EMFILE
        };
        let Ok(f1) = vfs.register_unix_socket_id(id1, sock_type) else {
            let _ = vfs.close(f0);
            drop(vfs);
            unix_sock::close(id0);
            unix_sock::close(id1);
            return -24;
        };
        if let Some(n0) = vfs.get_node(f0).cloned() {
            insert_process_fd(slot, f0, n0);
        }
        if let Some(n1) = vfs.get_node(f1).cloned() {
            insert_process_fd(slot, f1, n1);
        }
        (f0, f1)
    };

    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&(fd0 as i32).to_le_bytes());
    out[4..8].copy_from_slice(&(fd1 as i32).to_le_bytes());
    if write_user_bytes(sv_ptr, &out).is_err() {
        let _ = super::fs::sys_close(fd0);
        let _ = super::fs::sys_close(fd1);
        return -14; // -EFAULT
    }
    0
}

/// Linux `sys_shutdown` (48): shuts down part or all of a full-duplex socket connection.
pub fn sys_shutdown(fd: u64, how: u64) -> i64 {
    if how > unix_sock::SHUT_RDWR {
        return -22; // -EINVAL
    }
    match resolve_socket_backend(fd) {
        Ok(SocketBackend::Unix(uid)) => unix_sock::shutdown(uid, how).map_or_else(|e| e, |()| 0),
        Ok(SocketBackend::Inet(sid)) => ostd::net::shutdown_any_socket(
            sid, how != unix_sock::SHUT_WR, how != unix_sock::SHUT_RD,
        ).map_or_else(|errno| errno, |()| 0),
        Err(e) => e,
    }
}

/// Linux `sys_sendmsg` (46): transmits scattered `iovec` buffers over a connected socket.
pub fn sys_sendmsg(fd: u64, msg_ptr: u64, flags: u64) -> i64 {
    let hdr = match read_msghdr(msg_ptr) {
        Ok(h) => h,
        Err(e) => return e,
    };
    let slot = ostd::scheduler::active_slot();
    let backend = match resolve_socket_backend(fd) {
        Ok(b) => b,
        Err(e) => return e,
    };
    if hdr.controllen != 0 {
        return -95; // -EOPNOTSUPP (ancillary control data unsupported)
    }
    let iovs = match read_iovecs(hdr.iov_ptr, hdr.iovlen) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut payload = Vec::new();
    for (base, len) in iovs {
        if len == 0 {
            continue;
        }
        if payload.len().saturating_add(len) > MAX_MSG_TOTAL {
            return -90; // -EMSGSIZE
        }
        let old = payload.len();
        payload.resize(old + len, 0);
        if read_user_bytes(base, &mut payload[old..]).is_err() {
            return -14; // -EFAULT
        }
    }
    let node_nb = get_process_node(slot, fd).map(|n| (n.status_flags() & 0x800) != 0).unwrap_or(false);
    let nonblock = (flags & MSG_DONTWAIT) != 0 || node_nb;
    match backend {
        SocketBackend::Unix(uid) => unix_sock::write(uid, &payload, nonblock).map_or_else(|e| e, |n| n as i64),
        SocketBackend::Inet(sid) => ostd::net::socket_send(sid, &payload, nonblock).map_or_else(|e| e, |n| n as i64),
    }
}

/// Linux `sys_recvmsg` (47): receives bytes into scattered `iovec` buffers on a socket.
pub fn sys_recvmsg(fd: u64, msg_ptr: u64, flags: u64) -> i64 {
    let hdr = match read_msghdr(msg_ptr) {
        Ok(h) => h,
        Err(e) => return e,
    };
    let slot = ostd::scheduler::active_slot();
    let backend = match resolve_socket_backend(fd) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let iovs = match read_iovecs(hdr.iov_ptr, hdr.iovlen) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut total_cap = 0usize;
    for &(base, len) in &iovs {
        if len > 0 {
            if validate_user_buffer(base, len, true).is_err() {
                return -14; // -EFAULT
            }
            total_cap = total_cap.saturating_add(len).min(MAX_MSG_TOTAL);
        }
    }
    // Clear msg_controllen (8 bytes @ +40) and msg_flags (4 bytes @ +48) in caller msghdr.
    let zero_ctrl = [0u8; 8];
    let zero_flags = [0u8; 4];
    if write_user_bytes(msg_ptr + 40, &zero_ctrl).is_err()
        || write_user_bytes(msg_ptr + 48, &zero_flags).is_err()
    {
        return -14;
    }
    if total_cap == 0 {
        return 0;
    }
    let mut kbuf = vec![0u8; total_cap];
    let node_nb = get_process_node(slot, fd).map(|n| (n.status_flags() & 0x800) != 0).unwrap_or(false);
    let nonblock = (flags & MSG_DONTWAIT) != 0 || node_nb;
    let peek = flags & MSG_PEEK != 0;
    let result = match backend {
        SocketBackend::Unix(uid) if peek => unix_sock::peek(uid, &mut kbuf, nonblock),
        SocketBackend::Unix(uid) => unix_sock::read(uid, &mut kbuf, nonblock),
        SocketBackend::Inet(sid) if peek => ostd::net::socket_peek(sid, &mut kbuf, nonblock),
        SocketBackend::Inet(sid) => ostd::net::socket_recv(sid, &mut kbuf, nonblock),
    };
    let recvd = match result {
        Ok(n) => n,
        Err(e) => return e,
    };
    let mut copied = 0usize;
    for (base, len) in iovs {
        if copied >= recvd {
            break;
        }
        if len == 0 {
            continue;
        }
        let n = len.min(recvd - copied);
        if write_user_bytes(base, &kbuf[copied..copied + n]).is_err() {
            return if copied > 0 { copied as i64 } else { -14 };
        }
        copied += n;
    }
    copied as i64
}
