#![forbid(unsafe_code)]

//! Linux `AF_UNIX` `socketpair(2)`, `shutdown(2)`, `sendmsg(2)`, and `recvmsg(2)` syscalls.
//!
//! Supports `msg_name`/`msg_namelen` (unconnected UDP / `musl` DNS), `MSG_WAITALL`,
//! `MSG_NOSIGNAL`, `check_net_sandbox()`, and fallible bounded allocations (`L12-27`).

use alloc::vec::Vec;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;

use super::net_sys::read_ipv4_sockaddr;
use crate::vfs::{get_process_node, install_lowest_process_fd_pair, unix_sock, VfsDeviceNode};

pub(super) const MSG_PEEK: u64 = 0x02;
pub(super) const MSG_DONTWAIT: u64 = 0x40;
pub(super) const MSG_WAITALL: u64 = 0x100;
pub(super) const MSG_NOSIGNAL: u64 = 0x4000;

const MSGHDR_SIZE: usize = 56;
const IOVEC_SIZE: usize = 16;
const MAX_IOVECS: usize = 64;
const MAX_MSG_TOTAL: usize = 64 * 1024;

#[derive(Clone, Copy)]
struct ParsedMsgHdr {
    name_ptr: u64,
    namelen: u32,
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
    Err(-9) // -EBADF
}

fn read_msghdr(msg_ptr: u64) -> Result<ParsedMsgHdr, i64> {
    if msg_ptr == 0 {
        return Err(-14); // -EFAULT
    }
    let mut raw = [0u8; MSGHDR_SIZE];
    read_user_bytes(msg_ptr, &mut raw).map_err(|_| -14i64)?;
    let name_ptr = u64::from_le_bytes(raw[0..8].try_into().unwrap());
    let namelen = u32::from_le_bytes(raw[8..12].try_into().unwrap());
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
        name_ptr,
        namelen,
        iov_ptr,
        iovlen,
        controllen,
    })
}

fn read_iovecs(iov_ptr: u64, iovlen: usize) -> Result<Vec<(u64, usize)>, i64> {
    let mut out = Vec::new();
    out.try_reserve_exact(iovlen).map_err(|_| -12i64)?;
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

fn write_msg_name_in(msg_ptr: u64, hdr: ParsedMsgHdr, ip: [u8; 4], port: u16) -> Result<(), i64> {
    if hdr.name_ptr == 0 {
        return Ok(());
    }
    let mut sin = [0u8; 16];
    sin[0..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
    sin[2..4].copy_from_slice(&port.to_be_bytes());
    sin[4..8].copy_from_slice(&ip);
    let copy_len = (hdr.namelen as usize).min(sin.len());
    if copy_len > 0 {
        write_user_bytes(hdr.name_ptr, &sin[..copy_len]).map_err(|_| -14i64)?;
    }
    write_user_bytes(msg_ptr + 8, &(sin.len() as u32).to_le_bytes()).map_err(|_| -14i64)
}

/// Closes an `AF_UNIX` endpoint when no descriptor holds it.
pub fn close_unix_socket_node(uid: u64) {
    if !crate::vfs::any_process_holds_unix_socket(uid) {
        super::sockopt::remove_unix_opts(uid);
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
    let n0 = VfsDeviceNode::new_unix_socket(0, id0, sock_type);
    let n1 = VfsDeviceNode::new_unix_socket(0, id1, sock_type);
    let (fd0, fd1) = match install_lowest_process_fd_pair(slot, n0, n1) {
        Ok(pair) => pair,
        Err(e) => {
            unix_sock::close(id0);
            unix_sock::close(id1);
            return e;
        }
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
            sid,
            how != unix_sock::SHUT_WR,
            how != unix_sock::SHUT_RD,
        )
        .map_or_else(|errno| errno, |()| 0),
        Err(e) => e,
    }
}

/// Linux `sys_sendmsg` (46): transmits scattered `iovec` buffers honoring `msg_name` and `MSG_NOSIGNAL`.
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
    if matches!(backend, SocketBackend::Inet(_)) {
        if let Err(e) = super::sandbox::check_net_sandbox() {
            return e;
        }
    }
    if hdr.controllen != 0 {
        return -95; // -EOPNOTSUPP
    }
    let iovs = match read_iovecs(hdr.iov_ptr, hdr.iovlen) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut total_len = 0usize;
    for &(_, len) in &iovs {
        total_len = total_len.saturating_add(len);
        if total_len > MAX_MSG_TOTAL {
            return -90; // -EMSGSIZE
        }
    }
    let mut payload = Vec::new();
    if payload.try_reserve_exact(total_len).is_err() {
        return -12; // -ENOMEM
    }
    for (base, len) in iovs {
        if len == 0 {
            continue;
        }
        let old = payload.len();
        payload.resize(old + len, 0);
        if read_user_bytes(base, &mut payload[old..]).is_err() {
            return -14; // -EFAULT
        }
    }
    let node_nb = get_process_node(slot, fd)
        .map(|n| (n.status_flags() & 0x800) != 0)
        .unwrap_or(false);
    let nonblock = (flags & MSG_DONTWAIT) != 0 || node_nb;
    let _nosignal = (flags & MSG_NOSIGNAL) != 0; // Kernel returns -EPIPE without raising SIGPIPE.

    match backend {
        SocketBackend::Unix(uid) => {
            unix_sock::write(uid, &payload, nonblock).map_or_else(|e| e, |n| n as i64)
        }
        SocketBackend::Inet(sid) if ostd::net::udp::is_udp_socket(sid) => {
            let dest = if hdr.name_ptr != 0 && hdr.namelen > 0 {
                match read_ipv4_sockaddr(hdr.name_ptr, u64::from(hdr.namelen)) {
                    Ok(v) => Some(v),
                    Err(e) => return e,
                }
            } else {
                None
            };
            ostd::net::udp::sendto(sid, &payload, dest).map_or_else(|e| e, |n| n as i64)
        }
        SocketBackend::Inet(sid) => {
            ostd::net::tcp::send_with_mode(sid, &payload, nonblock).map_or_else(|e| e, |n| n as i64)
        }
    }
}

/// Linux `sys_recvmsg` (47): receives bytes into scattered `iovec` buffers with `msg_name` and `MSG_WAITALL`.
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
    if matches!(backend, SocketBackend::Inet(_)) {
        if let Err(e) = super::sandbox::check_net_sandbox() {
            return e;
        }
    }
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
    if hdr.name_ptr != 0 && hdr.namelen > 0 {
        let cap = (hdr.namelen as usize).min(128);
        if validate_user_buffer(hdr.name_ptr, cap, true).is_err() {
            return -14;
        }
    }
    if write_user_bytes(msg_ptr + 40, &[0u8; 8]).is_err()
        || write_user_bytes(msg_ptr + 48, &[0u8; 4]).is_err()
    {
        return -14;
    }
    let is_udp = matches!(backend, SocketBackend::Inet(sid) if ostd::net::udp::is_udp_socket(sid));
    if total_cap == 0 && !is_udp {
        return 0;
    }

    let mut kbuf = Vec::new();
    if kbuf.try_reserve_exact(total_cap).is_err() {
        return -12; // -ENOMEM
    }
    kbuf.resize(total_cap, 0);

    let node_nb = get_process_node(slot, fd)
        .map(|n| (n.status_flags() & 0x800) != 0)
        .unwrap_or(false);
    let nonblock = (flags & MSG_DONTWAIT) != 0 || node_nb;
    let peek = (flags & MSG_PEEK) != 0;
    let waitall = (flags & MSG_WAITALL) != 0 && !nonblock && !peek;

    let (recvd, udp_src) = match backend {
        SocketBackend::Unix(uid) => {
            let r = if peek {
                unix_sock::peek(uid, &mut kbuf, nonblock)
            } else if waitall {
                unix_sock::read_waitall(uid, &mut kbuf, nonblock)
            } else {
                unix_sock::read(uid, &mut kbuf, nonblock)
            };
            match r {
                Ok(n) => (n, None),
                Err(e) => return e,
            }
        }
        SocketBackend::Inet(sid) if is_udp => {
            let r = if peek {
                ostd::net::udp::peek_from(sid, &mut kbuf, nonblock)
            } else {
                ostd::net::udp::recvfrom(sid, &mut kbuf, nonblock)
            };
            match r {
                Ok((n, ip, port)) => (n, Some((ip, port))),
                Err(e) => return e,
            }
        }
        SocketBackend::Inet(sid) => {
            let mut got = 0usize;
            while got < total_cap {
                let r = if peek {
                    ostd::net::tcp::peek_with_mode(sid, &mut kbuf[got..], nonblock)
                } else {
                    ostd::net::tcp::recv_with_mode(sid, &mut kbuf[got..], nonblock)
                };
                match r {
                    Ok(0) => break,
                    Ok(n) => {
                        got += n;
                        if !waitall {
                            break;
                        }
                    }
                    Err(e) => {
                        if got > 0 {
                            break;
                        }
                        return e;
                    }
                }
            }
            (got, ostd::net::socket_connected_peer(sid))
        }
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

    if let Some((ip, port)) = udp_src {
        if let Err(e) = write_msg_name_in(msg_ptr, hdr, ip, port) {
            return e;
        }
    } else if hdr.name_ptr != 0 {
        let _ = write_user_bytes(msg_ptr + 8, &0u32.to_le_bytes());
    }
    copied as i64
}
