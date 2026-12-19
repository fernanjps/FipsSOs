#![forbid(unsafe_code)]

//! Linux `sendto(2)` and `recvfrom(2)` datagram & chunked stream transfer syscalls.

use alloc::vec::Vec;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;

use super::net_sys::{node_is_nonblock, read_ipv4_sockaddr, read_unix_sockaddr};
use super::sock_ipc::{
    resolve_socket_backend, SocketBackend, MSG_DONTWAIT, MSG_PEEK, MSG_WAITALL,
};
use super::sockopt::SocketOutput;
use crate::vfs::unix_sock::{self, UnixAddrKey};

/// Linux `sys_sendto` (syscall 44): sends data on TCP, UDP, or `AF_UNIX` without infallible allocs.
pub fn sys_sendto(
    fd: u64,
    buf_user_vaddr: u64,
    len: usize,
    flags: u64,
    dest_addr: u64,
    addr_len: u64,
) -> i64 {
    let backend = match resolve_socket_backend(fd) {
        Ok(b) => b,
        Err(e) => return e,
    };
    if matches!(backend, SocketBackend::Inet(_)) {
        if let Err(e) = super::sandbox::check_net_sandbox() {
            return e;
        }
    }
    if len == 0 {
        return 0;
    }
    let nonblock = (flags & MSG_DONTWAIT) != 0 || node_is_nonblock(fd);

    match backend {
        SocketBackend::Inet(sid) if ostd::net::udp::is_udp_socket(sid) => {
            if len > ostd::net::udp::MAX_UDP_PAYLOAD {
                return -90; // -EMSGSIZE
            }
            if validate_user_buffer(buf_user_vaddr, len, false).is_err() {
                return -14;
            }
            let mut dgram = [0u8; ostd::net::udp::MAX_UDP_PAYLOAD];
            if read_user_bytes(buf_user_vaddr, &mut dgram[..len]).is_err() {
                return -14;
            }
            let dest = if dest_addr != 0 {
                match read_ipv4_sockaddr(dest_addr, addr_len) {
                    Ok(v) => Some(v),
                    Err(e) => return e,
                }
            } else {
                None
            };
            ostd::net::udp::sendto(sid, &dgram[..len], dest).map_or_else(|e| e, |n| n as i64)
        }
        SocketBackend::Unix(uid) if unix_sock::is_packet_socket(uid) => {
            if len > unix_sock::UNIX_MAX_DGRAM_BYTES {
                return -90;
            }
            if validate_user_buffer(buf_user_vaddr, len, false).is_err() {
                return -14;
            }
            let dest = if dest_addr != 0 {
                match read_unix_sockaddr(dest_addr, addr_len) {
                    Ok(a) => {
                        if let UnixAddrKey::Path(ref p) = a {
                            if let Err(e) = super::sandbox::check_read_path_sandbox(p) {
                                return e;
                            }
                        }
                        Some(a)
                    }
                    Err(e) => return e,
                }
            } else {
                None
            };
            let mut kbuf = Vec::new();
            if kbuf.try_reserve_exact(len).is_err() {
                return -12;
            }
            kbuf.resize(len, 0);
            if read_user_bytes(buf_user_vaddr, &mut kbuf).is_err() {
                return -14;
            }
            unix_sock::send_msg(uid, kbuf, dest.as_ref(), Vec::new(), nonblock)
                .map_or_else(|e| e, |n| n as i64)
        }
        _ => {
            let mut kbuf = [0u8; 4096];
            let mut sent = 0usize;
            while sent < len {
                let step = (len - sent).min(kbuf.len());
                if read_user_bytes(buf_user_vaddr + sent as u64, &mut kbuf[..step]).is_err() {
                    return if sent > 0 { sent as i64 } else { -14 };
                }
                let res = match backend {
                    SocketBackend::Unix(uid) => unix_sock::write(uid, &kbuf[..step], nonblock),
                    SocketBackend::Inet(sid) => {
                        ostd::net::tcp::send_with_mode(sid, &kbuf[..step], nonblock)
                    }
                };
                match res {
                    Ok(0) => break,
                    Ok(n) => {
                        sent += n;
                        if n < step || nonblock {
                            break;
                        }
                    }
                    Err(e) => return if sent > 0 { sent as i64 } else { e },
                }
            }
            sent as i64
        }
    }
}

/// Linux `sys_recvfrom` (syscall 45): receives data with optional `src_addr` and `MSG_WAITALL`.
pub fn sys_recvfrom(
    fd: u64,
    buf_user_vaddr: u64,
    len: usize,
    flags: u64,
    src_addr: u64,
    addr_len: u64,
) -> i64 {
    let backend = match resolve_socket_backend(fd) {
        Ok(b) => b,
        Err(e) => return e,
    };
    if matches!(backend, SocketBackend::Inet(_)) {
        if let Err(e) = super::sandbox::check_net_sandbox() {
            return e;
        }
    }
    let udp = matches!(backend, SocketBackend::Inet(sid) if ostd::net::udp::is_udp_socket(sid));
    let unix_pkt = matches!(backend, SocketBackend::Unix(uid) if unix_sock::is_packet_socket(uid));
    if len == 0 && !udp && !unix_pkt {
        return 0;
    }
    let source = if src_addr == 0 {
        None
    } else {
        let addr_size = if matches!(backend, SocketBackend::Unix(_)) { 110 } else { 16 };
        match SocketOutput::new(src_addr, addr_len, addr_size) {
            Ok(output) => Some(output),
            Err(e) => return e,
        }
    };
    let nonblock = (flags & MSG_DONTWAIT) != 0 || node_is_nonblock(fd);
    let peek = (flags & MSG_PEEK) != 0;
    let waitall = (flags & MSG_WAITALL) != 0 && !nonblock && !peek;

    if udp {
        let SocketBackend::Inet(sid) = backend else { unreachable!() };
        let cap = len.min(ostd::net::udp::MAX_UDP_PAYLOAD);
        if cap > 0 && validate_user_buffer(buf_user_vaddr, cap, true).is_err() {
            return -14;
        }
        let mut dgram = [0u8; ostd::net::udp::MAX_UDP_PAYLOAD];
        let recv = if peek { ostd::net::udp::peek_from } else { ostd::net::udp::recvfrom };
        let (n, ip, port) = match recv(sid, &mut dgram[..cap], nonblock) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if n > 0 && write_user_bytes(buf_user_vaddr, &dgram[..n]).is_err() {
            return -14;
        }
        if let Some(out) = source {
            if let Err(e) = out.write_sockaddr_in(ip, port) {
                return e;
            }
        }
        return n as i64;
    }

    if let SocketBackend::Unix(uid) = backend {
        if unix_sock::is_packet_socket(uid) {
            let cap = len.min(unix_sock::UNIX_MAX_DGRAM_BYTES);
            if cap > 0 && validate_user_buffer(buf_user_vaddr, cap, true).is_err() {
                return -14;
            }
            let mut kbuf = Vec::new();
            if kbuf.try_reserve_exact(cap).is_err() {
                return -12;
            }
            kbuf.resize(cap, 0);
            let res = match unix_sock::recv_msg(uid, &mut kbuf, nonblock, peek, false, false) {
                Ok(r) => r,
                Err(e) => return e,
            };
            if res.bytes > 0 && write_user_bytes(buf_user_vaddr, &kbuf[..res.bytes]).is_err() {
                return -14;
            }
            if let Some(out) = source {
                let peer = res.sender_addr.or_else(|| unix_sock::peer_addr(uid));
                if let Err(e) = out.write_sockaddr_un(peer.as_ref()) {
                    return e;
                }
            }
            return if flags & u64::from(super::unix_cmsg::MSG_TRUNC) != 0 {
                res.packet_len as i64
            } else { res.bytes as i64 };
        }
    }

    let mut kbuf = [0u8; 4096];
    let mut received = 0usize;
    while received < len {
        let step = (len - received).min(kbuf.len());
        if validate_user_buffer(buf_user_vaddr + received as u64, step, true).is_err() {
            return if received > 0 { received as i64 } else { -14 };
        }
        let res = match backend {
            SocketBackend::Unix(uid) => {
                if peek {
                    unix_sock::peek(uid, &mut kbuf[..step], nonblock)
                } else if waitall && received == 0 {
                    unix_sock::read_waitall(uid, &mut kbuf[..step], nonblock)
                } else {
                    unix_sock::read(uid, &mut kbuf[..step], nonblock)
                }
            }
            SocketBackend::Inet(sid) => {
                if peek {
                    ostd::net::tcp::peek_with_mode(sid, &mut kbuf[..step], nonblock)
                } else {
                    ostd::net::tcp::recv_with_mode(sid, &mut kbuf[..step], nonblock)
                }
            }
        };
        match res {
            Ok(0) => break,
            Ok(n) => {
                if write_user_bytes(buf_user_vaddr + received as u64, &kbuf[..n]).is_err() {
                    return if received > 0 { received as i64 } else { -14 };
                }
                received += n;
                if !waitall {
                    break;
                }
            }
            Err(e) => return if received > 0 { received as i64 } else { e },
        }
    }
    if let Some(out) = source {
        let wres = match backend {
            SocketBackend::Inet(sid) => match ostd::net::socket_connected_peer(sid) {
                Some((ip, port)) => out.write_sockaddr_in(ip, port),
                None => out.write(&[], 0),
            },
            SocketBackend::Unix(uid) => {
                let peer = unix_sock::peer_addr(uid);
                out.write_sockaddr_un(peer.as_ref())
            }
        };
        if let Err(e) = wres {
            return e;
        }
    }
    received as i64
}
