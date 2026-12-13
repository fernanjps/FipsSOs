#![forbid(unsafe_code)]

use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;

use super::sock_ipc::{resolve_socket_backend, SocketBackend, MSG_DONTWAIT, MSG_PEEK};
use super::GLOBAL_VFS;
use crate::vfs::unix_sock;

fn active_socket_id(fd: u64) -> Result<u64, i64> {
    match resolve_socket_backend(fd)? {
        SocketBackend::Inet(id) => Ok(id),
        SocketBackend::Unix(_) => Err(-88), // -ENOTSOCK for IPv4-only operations
    }
}

fn read_ipv4_sockaddr(addr_user_vaddr: u64, addr_len: u64) -> Result<([u8; 4], u16), i64> {
    if addr_len < 8 || addr_len > 128 {
        return Err(-22); // -EINVAL
    }
    let inspect_len = (addr_len as usize).min(16);
    if validate_user_buffer(addr_user_vaddr, inspect_len, false).is_err() {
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

fn node_is_nonblock(fd: u64) -> bool {
    let slot = ostd::scheduler::active_slot();
    crate::vfs::get_process_node(slot, fd)
        .map(|n| (n.status_flags() & 0x800) != 0)
        .unwrap_or(false)
}

/// Linux `sys_socket` (syscall 41): creates a TCP (`SOCK_STREAM`) or UDP (`SOCK_DGRAM`) endpoint.
pub fn sys_socket(domain: u64, type_: u64, protocol: u64) -> i64 {
    if let Err(e) = super::sandbox::check_net_sandbox() {
        return e;
    }
    const AF_UNSPEC: u64 = 0;
    const AF_INET: u64 = 2;
    const SOCK_STREAM: u64 = 1;
    const SOCK_DGRAM: u64 = 2;

    let base_type = type_ & 0x0F;
    let nonblock = (type_ & 0x800) != 0;
    let cloexec = (type_ & 0x80000) != 0;
    if domain != AF_INET && domain != AF_UNSPEC {
        if domain != 10 {
            ostd::early_println!("[linux_abi::sys_socket] Dominio no soportado: {}", domain);
        }
        return -97; // -EAFNOSUPPORT
    }
    if base_type != SOCK_STREAM && base_type != SOCK_DGRAM {
        ostd::early_println!("[linux_abi::sys_socket] Tipo de socket no soportado: {}", base_type);
        return -93; // -EPROTONOSUPPORT
    }

    let sock_id = match if base_type == SOCK_DGRAM {
        ostd::net::udp::create_socket()
    } else {
        ostd::net::tcp::create_socket()
    } {
        Ok(id) => id,
        Err(e) => return e,
    };

    let slot = ostd::scheduler::active_slot();
    let res = {
        let mut vfs = GLOBAL_VFS.lock();
        match vfs.register_socket_id(sock_id) {
            Ok(fd) => {
                if nonblock || cloexec {
                    if let Some(n) = vfs.get_node_mut(fd) {
                        if nonblock {
                            n.flags |= 0x800;
                        }
                        if cloexec {
                            n.flags |= 0x80000;
                        }
                    }
                }
                Ok((fd, vfs.get_node(fd).cloned()))
            }
            Err(e) => Err(e),
        }
    };
    match res {
        Ok((fd, maybe_node)) => {
            if let Some(node) = maybe_node {
                crate::vfs::insert_process_fd(slot, fd, node);
            }
            ostd::early_println!(
                "[linux_abi::sys_socket] socket(AF_INET, type={}, proto={}) -> fd={} (sid={})",
                base_type,
                protocol,
                fd,
                sock_id
            );
            fd as i64
        }
        Err(e) => {
            let _ = ostd::net::close_any_socket(sock_id);
            e
        }
    }
}

/// Linux `sys_connect` (syscall 42): connects a TCP/UDP socket to a remote IPv4 address & port.
pub fn sys_connect(fd: u64, addr_user_vaddr: u64, addr_len: u64) -> i64 {
    if let Err(e) = super::sandbox::check_net_sandbox() {
        return e;
    }
    let (sin_addr, sin_port) = match read_ipv4_sockaddr(addr_user_vaddr, addr_len) {
        Ok(v) => v,
        Err(e) => return e,
    };

    let sock_id = match active_socket_id(fd) {
        Ok(id) => id,
        Err(e) => return e,
    };

    let nonblock = node_is_nonblock(fd);
    let res = if ostd::net::udp::is_udp_socket(sock_id) {
        ostd::net::udp::connect(sock_id, sin_addr, sin_port)
    } else {
        ostd::net::tcp::connect_with_mode(sock_id, sin_addr, sin_port, nonblock)
    };
    match res {
        Ok(_) => 0,
        Err(e) => e,
    }
}

/// Linux `sys_sendto` (syscall 44): sends data on a TCP or UDP socket (with optional `dest_addr`).
pub fn sys_sendto(
    fd: u64,
    buf_user_vaddr: u64,
    len: usize,
    flags: u64,
    dest_addr: u64,
    addr_len: u64,
) -> i64 {
    let backend = match resolve_socket_backend(fd) {
        Ok(backend) => backend,
        Err(e) => return e,
    };
    if len == 0 {
        return 0;
    }
    let max_len = len.min(16384);
    if validate_user_buffer(buf_user_vaddr, max_len, false).is_err() {
        return -14; // -EFAULT
    }
    let mut kernel_buf = alloc::vec![0u8; max_len];
    if read_user_bytes(buf_user_vaddr, &mut kernel_buf).is_err() {
        return -14; // -EFAULT
    }
    let nonblock = (flags & MSG_DONTWAIT) != 0 || node_is_nonblock(fd);
    let result = match backend {
        SocketBackend::Unix(uid) => unix_sock::write(uid, &kernel_buf, nonblock),
        SocketBackend::Inet(sid) if ostd::net::udp::is_udp_socket(sid) => {
            let dest = if dest_addr != 0 {
                match read_ipv4_sockaddr(dest_addr, addr_len) {
                    Ok(v) => Some(v),
                    Err(e) => return e,
                }
            } else {
                None
            };
            ostd::net::udp::sendto(sid, &kernel_buf, dest)
        }
        SocketBackend::Inet(sid) => ostd::net::tcp::send_with_mode(sid, &kernel_buf, nonblock),
    };
    result.map_or_else(|e| e, |n| n as i64)
}

/// Linux `sys_recvfrom` (syscall 45): receives data from a TCP or UDP socket and writes `src_addr`.
pub fn sys_recvfrom(
    fd: u64,
    buf_user_vaddr: u64,
    len: usize,
    flags: u64,
    src_addr: u64,
    addr_len: u64,
) -> i64 {
    let backend = match resolve_socket_backend(fd) {
        Ok(backend) => backend,
        Err(e) => return e,
    };
    let udp = matches!(backend, SocketBackend::Inet(sid) if ostd::net::udp::is_udp_socket(sid));
    if len == 0 && !udp {
        return 0;
    }
    let max_len = len.min(16384);
    if validate_user_buffer(buf_user_vaddr, max_len, true).is_err() {
        return -14; // -EFAULT
    }
    let source = if src_addr == 0 {
        None
    } else {
        let addr_size = if matches!(backend, SocketBackend::Unix(_)) { 0 } else { 16 };
        match SocketOutput::new(src_addr, addr_len, addr_size) {
            Ok(output) => Some(output),
            Err(e) => return e,
        }
    };
    let mut kernel_buf = alloc::vec![0u8; max_len];
    let nonblock = (flags & MSG_DONTWAIT) != 0 || node_is_nonblock(fd);
    let peek = (flags & MSG_PEEK) != 0;
    let result = match backend {
        SocketBackend::Unix(uid) => {
            let recv = if peek { unix_sock::peek } else { unix_sock::read };
            recv(uid, &mut kernel_buf, nonblock).map(|n| (n, None))
        }
        SocketBackend::Inet(sid) if udp => {
            let recv = if peek { ostd::net::udp::peek_from } else { ostd::net::udp::recvfrom };
            recv(sid, &mut kernel_buf, nonblock).map(|(n, ip, port)| (n, Some((ip, port))))
        }
        SocketBackend::Inet(sid) => {
            let recv = if peek { ostd::net::tcp::peek_with_mode } else { ostd::net::tcp::recv_with_mode };
            recv(sid, &mut kernel_buf, nonblock)
                .map(|n| (n, source.as_ref().and_then(|_| ostd::net::socket_connected_peer(sid))))
        }
    };
    let (bytes_read, peer) = match result {
        Ok(result) => result,
        Err(e) => return e,
    };
    if bytes_read > 0 && write_user_bytes(buf_user_vaddr, &kernel_buf[..bytes_read]).is_err() {
        return -14; // -EFAULT
    }
    if let Some(out) = source {
        let result = match peer {
            Some((ip, port)) => out.write_sockaddr(ip, port),
            None => out.write(&[], 0),
        };
        if let Err(e) = result {
            return e;
        }
    }
    bytes_read as i64
}

/// Linux `sys_setsockopt` (syscall 54): validates user buffer and sets socket options.
pub fn sys_setsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen: u64) -> i64 {
    let sock_id = match active_socket_id(fd) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let arg_size = match (level, optname) {
        (1, 0x4648) => 2, // FipSOs HTTP server port
        (1, 2 | 7 | 8 | 9) | (6, 1) => 4, // Integer socket options and TCP_NODELAY
        (1, 20 | 21) => 16, // SO_RCVTIMEO / SO_SNDTIMEO
        _ => return -92, // -ENOPROTOOPT
    };
    if !((arg_size as u64)..=4096).contains(&optlen) {
        return -22; // -EINVAL
    }
    let mut raw = [0u8; 16];
    if read_user_bytes(optval, &mut raw[..arg_size]).is_err() {
        return -14; // -EFAULT
    }
    if (level, optname) == (1, 0x4648) {
        if let Err(e) = super::sandbox::check_host_admin(
            kernel_objects::CAP_NET | kernel_objects::CAP_FS_READ,
        ) {
            return e;
        }
        let port = u16::from_le_bytes(raw[..2].try_into().unwrap());
        return super::httpd_bg::start_bg_httpd(sock_id, port);
    }
    if (level, optname) == (6, 1) && ostd::net::socket_type(sock_id) != 1 {
        return -92; // -ENOPROTOOPT
    }
    if arg_size == 16 {
        let sec = i64::from_le_bytes(raw[..8].try_into().unwrap());
        let usec = i64::from_le_bytes(raw[8..].try_into().unwrap());
        if sec < 0 || !(0..1_000_000).contains(&usec) {
            return -33; // -EDOM
        }
        if optname == 20 {
            let ms = (sec as u64).saturating_mul(1000).saturating_add((usec as u64).div_ceil(1000));
            ostd::net::socket_set_rcv_timeout_ms(sock_id, if ms == 0 { 15_000 } else { ms });
        }
    }
    0
}

/// A Linux output buffer whose capacity is provided through a writable socklen_t pointer.
struct SocketOutput {
    addr: u64,
    len_ptr: u64,
    cap: usize,
}

impl SocketOutput {
    fn new(addr: u64, len_ptr: u64, max_size: usize) -> Result<Self, i64> {
        validate_user_buffer(len_ptr, 4, true).map_err(|_| -14i64)?;
        let mut raw = [0u8; 4];
        read_user_bytes(len_ptr, &mut raw).map_err(|_| -14i64)?;
        let requested = usize::try_from(i32::from_le_bytes(raw)).map_err(|_| -22i64)?;
        let cap = requested.min(max_size);
        validate_user_buffer(addr, cap, true).map_err(|_| -14i64)?;
        Ok(Self { addr, len_ptr, cap })
    }

    fn write(&self, value: &[u8], report_len: u32) -> Result<(), i64> {
        let count = value.len().min(self.cap);
        if count != 0 {
            write_user_bytes(self.addr, &value[..count]).map_err(|_| -14i64)?;
        }
        write_user_bytes(self.len_ptr, &report_len.to_le_bytes()).map_err(|_| -14i64)
    }

    fn write_sockaddr(&self, ip: [u8; 4], port: u16) -> Result<(), i64> {
        let mut sin = [0u8; 16];
        sin[..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
        sin[2..4].copy_from_slice(&port.to_be_bytes());
        sin[4..8].copy_from_slice(&ip);
        self.write(&sin, sin.len() as u32)
    }
}

/// Linux `sys_getsockopt` (syscall 55): returns up to the caller's available capacity.
pub fn sys_getsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen_ptr: u64) -> i64 {
    let sock_id = match active_socket_id(fd) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let size = match (level, optname) {
        (1, 2 | 3 | 4 | 7 | 8 | 9) => 4,
        (6, 1) if ostd::net::socket_type(sock_id) == 1 => 4,
        (1, 20 | 21) => 16,
        _ => return -92, // -ENOPROTOOPT
    };
    let out = match SocketOutput::new(optval, optlen_ptr, size) {
        Ok(out) => out,
        Err(e) => return e,
    };

    let mut value = [0u8; 16];
    let scalar = match (level, optname) {
        (1, 3) => ostd::net::socket_type(sock_id), // SO_TYPE
        (1, 4) if out.cap > 0 => ostd::net::socket_take_error(sock_id), // SO_ERROR
        (1, 7 | 8) => 65536, // SO_SNDBUF / SO_RCVBUF
        _ => 0,
    };
    value[..4].copy_from_slice(&scalar.to_le_bytes());
    out.write(&value[..size], out.cap as u32).map_or_else(|e| e, |()| 0)
}

/// Linux `sys_getsockname` (syscall 51): returns local socket address safely.
pub fn sys_getsockname(fd: u64, addr_user_vaddr: u64, addr_len_user: u64) -> i64 {
    let sock_id = match active_socket_id(fd) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let (ip, port) = ostd::net::socket_local_addr(sock_id);
    SocketOutput::new(addr_user_vaddr, addr_len_user, 16)
        .and_then(|out| out.write_sockaddr(ip, port))
        .map_or_else(|e| e, |()| 0)
}

/// Linux `sys_getpeername` (syscall 52): returns the address of a connected peer.
pub fn sys_getpeername(fd: u64, addr_user_vaddr: u64, addr_len_user: u64) -> i64 {
    let sock_id = match active_socket_id(fd) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let Some((ip, port)) = ostd::net::socket_connected_peer(sock_id) else {
        return -107; // -ENOTCONN
    };
    SocketOutput::new(addr_user_vaddr, addr_len_user, 16)
        .and_then(|out| out.write_sockaddr(ip, port))
        .map_or_else(|e| e, |()| 0)
}

/// Linux `sys_bind` (syscall 49): binds a TCP or UDP socket descriptor to a local IPv4 port.
pub fn sys_bind(fd: u64, addr_user_vaddr: u64, addr_len: u64) -> i64 {
    if let Err(e) = super::sandbox::check_net_sandbox() {
        return e;
    }
    let (sin_addr, sin_port) = match read_ipv4_sockaddr(addr_user_vaddr, addr_len) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let sock_id = match active_socket_id(fd) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let res = if ostd::net::udp::is_udp_socket(sock_id) {
        ostd::net::udp::bind(sock_id, sin_addr, sin_port)
    } else {
        ostd::net::tcp::bind(sock_id, sin_port)
    };
    match res {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Linux `sys_listen` (syscall 50): marks a bound TCP socket as passive listener.
pub fn sys_listen(fd: u64, _backlog: u64) -> i64 {
    let sock_id = match active_socket_id(fd) {
        Ok(id) => id,
        Err(e) => return e,
    };
    match ostd::net::tcp::listen(sock_id) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Linux `sys_accept` (syscall 43): accepts an inbound TCP connection on a listening socket.
pub fn sys_accept(fd: u64, _addr_user_vaddr: u64, _addr_len_ptr: u64) -> i64 {
    let sock_id = match active_socket_id(fd) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let client_sock = match ostd::net::tcp::accept(sock_id) {
        Ok(id) => id,
        Err(e) => return e,
    };
    let slot = ostd::scheduler::active_slot();
    let res = {
        let mut vfs = GLOBAL_VFS.lock();
        match vfs.register_socket_id(client_sock) {
            Ok(new_fd) => Ok((new_fd, vfs.get_node(new_fd).cloned())),
            Err(e) => Err(e),
        }
    };
    match res {
        Ok((new_fd, maybe_node)) => {
            if let Some(node) = maybe_node {
                crate::vfs::insert_process_fd(slot, new_fd, node);
            }
            new_fd as i64
        }
        Err(e) => {
            let _ = ostd::net::tcp::close(client_sock);
            e
        }
    }
}
