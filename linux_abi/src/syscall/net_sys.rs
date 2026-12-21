#![forbid(unsafe_code)]

//! Linux POSIX Socket Lifecycle Syscalls (`socket`, `bind`, `listen`, `accept`/`accept4`,
//! `connect`, `getsockname`, `getpeername`) for both `AF_INET` and `AF_UNIX`.

use alloc::vec::Vec;
use ostd::arch::syscall::read_user_bytes;
use ostd::mm::validate_user_buffer;

use super::sock_ipc::{resolve_socket_backend, SocketBackend};
use super::sockopt::SocketOutput;
use crate::vfs::{
    install_lowest_process_fd,
    unix_sock::{self, UnixAddrKey},
    VfsDeviceNode,
};

pub use super::sock_io::{sys_recvfrom, sys_sendto};

pub(super) fn read_ipv4_sockaddr(addr_user_vaddr: u64, addr_len: u64) -> Result<([u8; 4], u16), i64> {
    if !(16..=128).contains(&addr_len) {
        return Err(-22); // -EINVAL
    }
    let inspect_len = 16;
    if validate_user_buffer(addr_user_vaddr, addr_len as usize, false).is_err() {
        return Err(-14); // -EFAULT
    }
    let mut buf = [0u8; 16];
    if read_user_bytes(addr_user_vaddr, &mut buf[..inspect_len]).is_err() {
        return Err(-14);
    }
    let sin_family = u16::from_le_bytes([buf[0], buf[1]]);
    if sin_family != 2 {
        return Err(-97); // -EAFNOSUPPORT
    }
    let sin_port = u16::from_be_bytes([buf[2], buf[3]]);
    let sin_addr = [buf[4], buf[5], buf[6], buf[7]];
    Ok((sin_addr, sin_port))
}

pub(super) fn read_unix_sockaddr(addr_user_vaddr: u64, addr_len: u64) -> Result<UnixAddrKey, i64> {
    if !(3..=110).contains(&addr_len) {
        return Err(-22); // -EINVAL
    }
    let len = addr_len as usize;
    if validate_user_buffer(addr_user_vaddr, len, false).is_err() {
        return Err(-14); // -EFAULT
    }
    let mut buf = [0u8; 110];
    if read_user_bytes(addr_user_vaddr, &mut buf[..len]).is_err() {
        return Err(-14);
    }
    let family = u16::from_le_bytes([buf[0], buf[1]]);
    if family != 1 {
        return Err(-97); // -EAFNOSUPPORT
    }
    let path_slice = &buf[2..len];
    if path_slice[0] == 0 {
        if path_slice.len() <= 1 {
            return Err(-22); // empty abstract name
        }
        let mut name = Vec::new();
        name.try_reserve_exact(path_slice.len() - 1).map_err(|_| -12i64)?;
        name.extend_from_slice(&path_slice[1..]);
        return Ok(UnixAddrKey::Abstract(name));
    }
    let nul_pos = path_slice.iter().position(|&b| b == 0).unwrap_or(path_slice.len());
    if nul_pos == 0 {
        return Err(-22);
    }
    let raw_str = core::str::from_utf8(&path_slice[..nul_pos]).map_err(|_| -22i64)?;
    let resolved = super::try_resolve_path(raw_str)?;
    Ok(UnixAddrKey::Path(resolved))
}

pub(super) fn node_is_nonblock(fd: u64) -> bool {
    let slot = ostd::scheduler::active_slot();
    crate::vfs::get_process_node(slot, fd)
        .map(|n| (n.status_flags() & 0x800) != 0)
        .unwrap_or(false)
}

/// Linux `sys_socket` (syscall 41): creates an `AF_INET` (TCP/UDP) or `AF_UNIX` endpoint.
pub fn sys_socket(domain: u64, type_: u64, protocol: u64) -> i64 {
    const AF_UNSPEC: u64 = 0;
    const AF_UNIX: u64 = 1;
    const AF_INET: u64 = 2;
    const AF_INET6: u64 = 10;
    const AF_NETLINK: u64 = 16;
    const SOCK_STREAM: u64 = 1;
    const SOCK_DGRAM: u64 = 2;

    if type_ & !(0xf | 0x800 | 0x80000) != 0 { return -22; }
    let base_type = type_ & 0x0F;
    let nonblock = (type_ & 0x800) != 0;
    let cloexec = (type_ & 0x80000) != 0;
    if domain == AF_INET6 || domain == AF_NETLINK {
        return -97; // -EAFNOSUPPORT (clean fallback for IPv6 / netlink interface queries)
    }
    if domain == AF_UNIX {
        if protocol != 0 {
            return -93; // -EPROTONOSUPPORT
        }
        let uid = match unix_sock::create_socket(type_) {
            Ok(id) => id,
            Err(e) => return e,
        };
        let slot = ostd::scheduler::active_slot();
        let node = VfsDeviceNode::new_unix_socket(0, uid, type_);
        return match install_lowest_process_fd(slot, node) {
            Ok(fd) => fd as i64,
            Err(e) => {
                unix_sock::close(uid);
                e
            }
        };
    }

    if let Err(e) = super::sandbox::check_net_sandbox() {
        return e;
    }
    if domain != AF_INET && domain != AF_UNSPEC {
        if domain != 10 && super::SYSCALL_TRACE_VERBOSE {
            ostd::early_println!("[linux_abi::sys_socket] Dominio no soportado: {}", domain);
        }
        return -97; // -EAFNOSUPPORT
    }
    if base_type != SOCK_STREAM && base_type != SOCK_DGRAM {
        return -93; // -EPROTONOSUPPORT
    }

    let sock_id = match if base_type == SOCK_DGRAM {
        ostd::net::udp::create_in_namespace(crate::seccomp::ns::net_namespace(ostd::scheduler::active_slot()))
    } else {
        ostd::net::tcp::create_socket()
    } {
        Ok(id) => id,
        Err(e) => return e,
    };

    let slot = ostd::scheduler::active_slot();
    let mut node = VfsDeviceNode::new_socket(0, sock_id);
    if nonblock {
        node.flags |= 0x800;
    }
    if cloexec {
        node.flags |= 0x80000;
    }
    match install_lowest_process_fd(slot, node) {
        Ok(fd) => fd as i64,
        Err(e) => {
            let _ = ostd::net::close_any_socket(sock_id);
            e
        }
    }
}

/// Linux `sys_connect` (syscall 42): connects an `AF_INET` or named `AF_UNIX` socket.
pub fn sys_connect(fd: u64, addr_user_vaddr: u64, addr_len: u64) -> i64 {
    let backend = match resolve_socket_backend(fd) {
        Ok(b) => b,
        Err(e) => return e,
    };
    match backend {
        SocketBackend::Unix(uid) => {
            let target = match read_unix_sockaddr(addr_user_vaddr, addr_len) {
                Ok(a) => a,
                Err(e) => return e,
            };
            if let UnixAddrKey::Path(ref p) = target {
                if let Err(e) = super::sandbox::check_read_path_sandbox(p) {
                    return e;
                }
            }
            unix_sock::connect(uid, target).map_or_else(|e| e, |()| 0)
        }
        SocketBackend::Inet(sock_id) => {
            if let Err(e) = super::sandbox::check_net_sandbox() {
                return e;
            }
            let (sin_addr, sin_port) = match read_ipv4_sockaddr(addr_user_vaddr, addr_len) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let netns = crate::seccomp::ns::net_namespace(ostd::scheduler::active_slot());
            if netns != 0 && sin_addr[0] != 127
            {
                return -101; // -ENETUNREACH in isolated CLONE_NEWNET namespace
            }
            let nonblock = node_is_nonblock(fd);
            let res = if ostd::net::udp::is_udp_socket(sock_id) {
                ostd::net::udp::connect(sock_id, sin_addr, sin_port)
            } else if netns != 0 {
                ostd::net::tcp::connect_local_in_namespace(netns, sock_id, sin_addr, sin_port)
            } else {
                ostd::net::tcp::connect_with_mode(sock_id, sin_addr, sin_port, nonblock)
            };
            res.map_or_else(|e| e, |()| 0)
        }
    }
}

/// Linux `sys_getsockname` (syscall 51): returns local socket address for `AF_INET` and `AF_UNIX`.
pub fn sys_getsockname(fd: u64, addr_user_vaddr: u64, addr_len_user: u64) -> i64 {
    match resolve_socket_backend(fd) {
        Ok(SocketBackend::Inet(sock_id)) => {
            let (ip, port) = ostd::net::socket_local_addr(sock_id);
            SocketOutput::new(addr_user_vaddr, addr_len_user, 16)
                .and_then(|out| out.write_sockaddr_in(ip, port))
                .map_or_else(|e| e, |()| 0)
        }
        Ok(SocketBackend::Unix(uid)) => {
            let addr = unix_sock::local_addr(uid);
            SocketOutput::new(addr_user_vaddr, addr_len_user, 110)
                .and_then(|out| out.write_sockaddr_un(addr.as_ref()))
                .map_or_else(|e| e, |()| 0)
        }
        Err(e) => e,
    }
}

/// Linux `sys_getpeername` (syscall 52): returns peer socket address for `AF_INET` and `AF_UNIX`.
pub fn sys_getpeername(fd: u64, addr_user_vaddr: u64, addr_len_user: u64) -> i64 {
    match resolve_socket_backend(fd) {
        Ok(SocketBackend::Inet(sock_id)) => {
            let Some((ip, port)) = ostd::net::socket_connected_peer(sock_id) else {
                return -107; // -ENOTCONN
            };
            SocketOutput::new(addr_user_vaddr, addr_len_user, 16)
                .and_then(|out| out.write_sockaddr_in(ip, port))
                .map_or_else(|e| e, |()| 0)
        }
        Ok(SocketBackend::Unix(uid)) => {
            let addr = match unix_sock::connected_peer_addr(uid) {
                Ok(a) => a,
                Err(e) => return e,
            };
            SocketOutput::new(addr_user_vaddr, addr_len_user, 110)
                .and_then(|out| out.write_sockaddr_un(addr.as_ref()))
                .map_or_else(|e| e, |()| 0)
        }
        Err(e) => e,
    }
}

/// Linux `sys_bind` (syscall 49): binds `AF_INET` (honoring `sin_addr`) or named `AF_UNIX`.
pub fn sys_bind(fd: u64, addr_user_vaddr: u64, addr_len: u64) -> i64 {
    match resolve_socket_backend(fd) {
        Ok(SocketBackend::Unix(uid)) => {
            let addr = match read_unix_sockaddr(addr_user_vaddr, addr_len) {
                Ok(a) => a,
                Err(e) => return e,
            };
            if let UnixAddrKey::Path(ref p) = addr {
                if let Err(e) = super::sandbox::check_write_path_sandbox(p) {
                    return e;
                }
                if super::stat_sys::query_stat_resolved(p, false).is_ok() {
                    return -98; // EADDRINUSE: do not shadow an existing file or directory
                }
            }
            unix_sock::bind(uid, addr).map_or_else(|e| e, |()| 0)
        }
        Ok(SocketBackend::Inet(sock_id)) => {
            if let Err(e) = super::sandbox::check_net_sandbox() {
                return e;
            }
            let (sin_addr, sin_port) = match read_ipv4_sockaddr(addr_user_vaddr, addr_len) {
                Ok(v) => v,
                Err(e) => return e,
            };
            let res = if ostd::net::udp::is_udp_socket(sock_id) {
                ostd::net::udp::bind(sock_id, sin_addr, sin_port)
            } else {
                ostd::net::tcp::bind_in_namespace(
                    crate::seccomp::ns::net_namespace(ostd::scheduler::active_slot()), sock_id, sin_addr, sin_port,
                )
            };
            res.map_or_else(|e| e, |()| 0)
        }
        Err(e) => e,
    }
}

/// Linux `sys_listen` (syscall 50): marks a bound TCP or `AF_UNIX` socket as passive listener.
pub fn sys_listen(fd: u64, backlog: u64) -> i64 {
    match resolve_socket_backend(fd) {
        Ok(SocketBackend::Unix(uid)) => {
            unix_sock::listen(uid, backlog as usize).map_or_else(|e| e, |()| 0)
        }
        Ok(SocketBackend::Inet(sock_id)) => {
            ostd::net::tcp::listen(sock_id).map_or_else(|e| e, |()| 0)
        }
        Err(e) => e,
    }
}

/// Linux `sys_accept` (syscall 43): accepts a connection on a listening TCP or `AF_UNIX` socket.
pub fn sys_accept(fd: u64, addr_user_vaddr: u64, addr_len_ptr: u64) -> i64 {
    sys_accept4(fd, addr_user_vaddr, addr_len_ptr, 0)
}

/// Linux `sys_accept4` (syscall 288): accepts a connection honoring `O_NONBLOCK`, `addr`, and `flags`.
pub fn sys_accept4(fd: u64, addr_user_vaddr: u64, addr_len_ptr: u64, flags: u64) -> i64 {
    if (flags & !(0x800 | 0x80000)) != 0 {
        return -22; // -EINVAL
    }
    let backend = match resolve_socket_backend(fd) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let out = if addr_user_vaddr != 0 {
        let max_sz = if matches!(backend, SocketBackend::Unix(_)) { 110 } else { 16 };
        match SocketOutput::new(addr_user_vaddr, addr_len_ptr, max_sz) {
            Ok(o) => Some(o),
            Err(e) => return e,
        }
    } else {
        None
    };

    let listen_nb = node_is_nonblock(fd);
    let slot = ostd::scheduler::active_slot();
    match backend {
        SocketBackend::Unix(uid) => {
            let (child_uid, peer_addr) = match unix_sock::accept(uid, listen_nb) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if (flags & 0x800) != 0 {
                unix_sock::set_nonblock(child_uid, true);
            }
            let node = VfsDeviceNode::new_unix_socket(0, child_uid, flags);
            let new_fd = match install_lowest_process_fd(slot, node) {
                Ok(f) => f,
                Err(e) => {
                    unix_sock::close(child_uid);
                    return e;
                }
            };
            if let Some(o) = out {
                if let Err(e) = o.write_sockaddr_un(peer_addr.as_ref()) {
                    let _ = super::fs::sys_close(new_fd);
                    return e;
                }
            }
            new_fd as i64
        }
        SocketBackend::Inet(sock_id) => {
            if let Err(e) = super::sandbox::check_net_sandbox() { return e; }
            let client_sock = match ostd::net::tcp::accept_with_mode(sock_id, listen_nb) {
                Ok(id) => id,
                Err(e) => return e,
            };
            let mut node = VfsDeviceNode::new_socket(0, client_sock);
            node.flags |= flags & (0x800 | 0x80000);
            let new_fd = match install_lowest_process_fd(slot, node) {
                Ok(f) => f,
                Err(e) => {
                    let _ = ostd::net::tcp::close(client_sock);
                    return e;
                }
            };
            if let Some(o) = out {
                let wres = match ostd::net::socket_connected_peer(client_sock) {
                    Some((ip, port)) => o.write_sockaddr_in(ip, port),
                    None => o.write(&[], 0),
                };
                if let Err(e) = wres {
                    let _ = super::fs::sys_close(new_fd);
                    return e;
                }
            }
            new_fd as i64
        }
    }
}
