#![forbid(unsafe_code)]

//! Linux `AF_UNIX` `socketpair(2)`, `shutdown(2)`, `sendmsg(2)`, and `recvmsg(2)` syscalls.
//!
//! Supports `SCM_RIGHTS` FD passing (`SOL_SOCKET`/`SCM_RIGHTS`, `MSG_CMSG_CLOEXEC`, `MSG_CTRUNC`,
//! atomic rollback on `-EMFILE`/`-EFAULT`), `SOCK_SEQPACKET`/`SOCK_DGRAM` packet boundaries,
//! `msg_name`/`msg_namelen` (unconnected UDP & `AF_UNIX` `SOCK_DGRAM`), `MSG_PEEK`, `MSG_DONTWAIT`,
//! `MSG_WAITALL`, and `MSG_NOSIGNAL`.

use alloc::vec::Vec;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::{validate_user_buffer, validate_user_range_bounds};

use super::net_sys::{read_ipv4_sockaddr, read_unix_sockaddr};
use super::unix_cmsg::{
    deliver_recvmsg_rights, parse_sendmsg_rights, MSG_TRUNC,
};
use crate::vfs::{
    get_process_node, install_lowest_process_fd_pair,
    unix_sock::{self, UnixAddrKey},
    VfsDeviceNode,
};

pub(super) const MSG_PEEK: u64 = 0x02;
pub(super) const MSG_DONTWAIT: u64 = 0x40;
pub(super) const MSG_WAITALL: u64 = 0x100;
pub(super) const MSG_NOSIGNAL: u64 = 0x4000;

const MSGHDR_SIZE: usize = 56;
const MAX_IOVECS: usize = 256;
fn packet_limit(backend: SocketBackend) -> Option<usize> {
    match backend {
        SocketBackend::Unix(id) if unix_sock::is_packet_socket(id) => Some(unix_sock::UNIX_MAX_DGRAM_BYTES),
        SocketBackend::Inet(id) if ostd::net::udp::is_udp_socket(id) => Some(ostd::net::udp::MAX_UDP_PAYLOAD),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct ParsedMsgHdr {
    name_ptr: u64,
    namelen: u32,
    iov_ptr: u64,
    iovlen: usize,
    control_ptr: u64,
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
            node.check_socket_namespace()?;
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
    if namelen > i32::MAX as u32 {
        return Err(-22);
    }
    let iov_ptr = u64::from_le_bytes(raw[16..24].try_into().unwrap());
    let iovlen_u64 = u64::from_le_bytes(raw[24..32].try_into().unwrap());
    let control_ptr = u64::from_le_bytes(raw[32..40].try_into().unwrap());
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
        control_ptr,
        controllen,
    })
}

/// Closes an `AF_UNIX` endpoint when no descriptor or in-flight message holds it.
pub fn close_unix_socket_node(uid: u64) {
    if !crate::vfs::any_process_holds_unix_socket(uid) {
        super::sockopt::remove_unix_opts(uid);
        unix_sock::close(uid);
    }
}

/// Linux `sys_socketpair` (53): creates a connected pair of `AF_UNIX` stream/dgram/seqpacket sockets.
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

/// Linux `sys_sendmsg` (46): transmits scattered `iovec` buffers with `msg_name` and `AF_UNIX` `SCM_RIGHTS`.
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
        if hdr.controllen != 0 {
            return -95; // -EOPNOTSUPP: SCM_RIGHTS is only supported on AF_UNIX
        }
    }

    let mut inet_dest = None;
    let mut unix_dest: Option<UnixAddrKey> = None;
    if hdr.namelen != 0 {
        if hdr.name_ptr == 0 {
            return -14;
        }
        match backend {
            SocketBackend::Inet(_) => match read_ipv4_sockaddr(hdr.name_ptr, u64::from(hdr.namelen)) {
                Ok(addr) => inet_dest = Some(addr),
                Err(e) => return e,
            },
            SocketBackend::Unix(_) => match read_unix_sockaddr(hdr.name_ptr, u64::from(hdr.namelen)) {
                Ok(addr) => {
                    if let UnixAddrKey::Path(ref p) = addr {
                        if let Err(e) = super::sandbox::check_read_path_sandbox(p) {
                            return e;
                        }
                    }
                    unix_dest = Some(addr);
                }
                Err(e) => return e,
            },
        }
    }

    let iovs = match super::iovec_sys::read_iovecs(hdr.iov_ptr, hdr.iovlen as u64) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let total_len = match super::msg_size::send_len(&iovs, packet_limit(backend)) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let mut payload = Vec::new();
    if payload.try_reserve_exact(total_len).is_err() {
        return -12; // -ENOMEM
    }
    for (base, len) in iovs {
        if payload.len() == total_len { break; }
        let len = len.min(total_len - payload.len());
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
    let _nosignal = (flags & MSG_NOSIGNAL) != 0;

    match backend {
        SocketBackend::Unix(uid) => {
            let rights_ids = match parse_sendmsg_rights(slot, uid, hdr.control_ptr, hdr.controllen) {
                Ok(ids) => ids,
                Err(e) => {
                    if matches!(e, -12 | -24) {
                        let cause = if e == -24 {
                            crate::alloc_telemetry::AllocFailCause::NofileLimit
                        } else {
                            crate::alloc_telemetry::AllocFailCause::OomReserve
                        };
                        crate::alloc_telemetry::record_alloc_failure(
                            "scm_rights",
                            cause,
                            e,
                            hdr.controllen as usize,
                        );
                    }
                    return e;
                }
            };
            unix_sock::send_msg(uid, payload, unix_dest.as_ref(), rights_ids, nonblock)
                .map_or_else(|e| e, |n| n as i64)
        }
        SocketBackend::Inet(sid) if ostd::net::udp::is_udp_socket(sid) => {
            ostd::net::udp::sendto(sid, &payload, inet_dest).map_or_else(|e| e, |n| n as i64)
        }
        SocketBackend::Inet(sid) => {
            ostd::net::tcp::send_with_mode(sid, &payload, nonblock).map_or_else(|e| e, |n| n as i64)
        }
    }
}

/// Linux `sys_recvmsg` (47): receives bytes + `AF_UNIX` `SCM_RIGHTS` with clean rollback on error.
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
    let iovs = match super::iovec_sys::read_iovecs(hdr.iov_ptr, hdr.iovlen as u64) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let limit = packet_limit(backend).unwrap_or(super::msg_size::MAX_MSG_TOTAL);
    let mut total_cap = 0usize;
    for &(base, len) in &iovs {
        if total_cap == limit { continue; }
        let len = len.min(limit - total_cap);
        if len > 0 {
            if validate_user_buffer(base, len, true).is_err() {
                return -14; // -EFAULT
            }
            total_cap += len;
        }
    }
    if validate_user_buffer(msg_ptr, MSGHDR_SIZE, true).is_err() {
        return -14;
    }
    if hdr.control_ptr != 0 && hdr.controllen > 0 {
        let Ok(check_len) = usize::try_from(hdr.controllen) else { return -14; };
        if validate_user_range_bounds(hdr.control_ptr, check_len).is_err() {
            return -14; // -EFAULT
        }
        if hdr.controllen > super::unix_cmsg::MAX_CONTROL_BYTES as u64 { return -22; }
        if validate_user_buffer(hdr.control_ptr, check_len, true).is_err() {
            return -14; // -EFAULT before consuming message/FDs
        }
    }
    let name = if hdr.name_ptr != 0 {
        let size = if matches!(backend, SocketBackend::Unix(_)) { 110 } else { 16 };
        match super::sockopt::SocketOutput::new(hdr.name_ptr, msg_ptr + 8, size) {
            Ok(out) => Some(out),
            Err(e) => return e,
        }
    } else {
        None
    };

    let is_udp = matches!(backend, SocketBackend::Inet(sid) if ostd::net::udp::is_udp_socket(sid));
    let is_unix_pkt = matches!(backend, SocketBackend::Unix(uid) if unix_sock::is_packet_socket(uid));
    if total_cap == 0 && !is_udp && !is_unix_pkt {
        // Do not consume the head rights, or report stale control bytes.
        if write_user_bytes(msg_ptr + 40, &[0; 12]).is_err() { return -14; }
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

    let mut msg_flags = 0u32;
    let mut reservation = None;
    let mut full_length = None;
    let mut rx_rights: Vec<u64> = Vec::new();
    let mut unix_src: Option<UnixAddrKey> = None;

    let (recvd, udp_src) = match backend {
        SocketBackend::Unix(uid) => {
            match unix_sock::recv_msg(uid, &mut kbuf, nonblock, peek, waitall, true) {
                Ok(res) => {
                    reservation = res.reservation;
                    if res.packet_len > res.bytes {
                        if flags & u64::from(MSG_TRUNC) != 0 { full_length = Some(res.packet_len); }
                        msg_flags |= MSG_TRUNC;
                    }
                    rx_rights = res.rights_ids;
                    unix_src = res.sender_addr;
                    (res.bytes, None)
                }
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
            unix_sock::discard_inflight_ids(&rx_rights);
            // A reserved UNIX packet remains queued on rollback. Reporting
            // a successful prefix here would deliver those bytes twice.
            return if reservation.is_none() && copied > 0 { copied as i64 } else { -14 };
        }
        copied += n;
    }

    if let Some(out) = name {
        let result = match (backend, udp_src) {
            (_, Some((ip, port))) => out.write_sockaddr_in(ip, port),
            (SocketBackend::Unix(uid), _) => {
                let src = unix_src.clone().or_else(|| unix_sock::peer_addr(uid));
                match src {
                    Some(peer) => out.write_sockaddr_un(Some(&peer)),
                    None => out.write(&[], 0),
                }
            }
            _ => out.write(&[], 0),
        };
        if let Err(e) = result {
            unix_sock::discard_inflight_ids(&rx_rights);
            return e;
        }
    }

    if let Err(e) = deliver_recvmsg_rights(
        slot, &rx_rights, hdr.control_ptr, hdr.controllen, flags,
        |written, extra| {
            let mut tail = [0u8; 12];
            tail[..8].copy_from_slice(&(written as u64).to_le_bytes());
            tail[8..].copy_from_slice(&(msg_flags | extra).to_le_bytes());
            write_user_bytes(msg_ptr + 40, &tail).map_err(|_| -14i64)
        },
    ) {
        if matches!(e, -12 | -24) {
            let cause = if e == -24 {
                crate::alloc_telemetry::AllocFailCause::NofileLimit
            } else {
                crate::alloc_telemetry::AllocFailCause::OomReserve
            };
            crate::alloc_telemetry::record_alloc_failure(
                "scm_rights",
                cause,
                e,
                rx_rights.len().saturating_mul(4),
            );
        }
        // Sustained FD contention must not abort a blocking broker recvmsg.
        // Dropping the reservation leaves the packet queued for syscall retry.
        if e == -11 && !nonblock { return super::fs::PIPE_RETRY_SENTINEL as i64; }
        return e;
    }
    if let Some(rx) = reservation { rx.commit(); }
    full_length.unwrap_or(copied) as i64
}
