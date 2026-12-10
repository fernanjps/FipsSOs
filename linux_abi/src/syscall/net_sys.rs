#![forbid(unsafe_code)]

use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;

use super::GLOBAL_VFS;

fn active_socket_id(fd: u64) -> Option<u64> {
    let slot = ostd::scheduler::active_slot();
    crate::vfs::get_process_node(slot, fd)
        .and_then(|n| n.socket_id)
        .or_else(|| GLOBAL_VFS.lock().get_socket_id(fd))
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
        Some(id) => id,
        None => return -88, // -ENOTSOCK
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
    if let Some(sock_id) = active_socket_id(fd) {
        if ostd::net::udp::is_udp_socket(sock_id) {
            let dest = if dest_addr != 0 {
                match read_ipv4_sockaddr(dest_addr, addr_len) {
                    Ok(v) => Some(v),
                    Err(e) => return e,
                }
            } else {
                None
            };
            return match ostd::net::udp::sendto(sock_id, &kernel_buf, dest) {
                Ok(n) => n as i64,
                Err(e) => e,
            };
        }
        let nonblock = (flags & 0x40) != 0 || node_is_nonblock(fd);
        return match ostd::net::tcp::send_with_mode(sock_id, &kernel_buf, nonblock) {
            Ok(n) => n as i64,
            Err(e) => e,
        };
    }
    match GLOBAL_VFS.lock().write_file(fd, &kernel_buf) {
        Ok(n) => n as i64,
        Err(e) => e,
    }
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
    if len == 0 {
        return 0;
    }
    let max_len = len.min(16384);
    if validate_user_buffer(buf_user_vaddr, max_len, true).is_err() {
        return -14; // -EFAULT
    }
    let mut kernel_buf = alloc::vec![0u8; max_len];
    let (bytes_read, peer_opt) = if let Some(sock_id) = active_socket_id(fd) {
        let nonblock = (flags & 0x40) != 0 || node_is_nonblock(fd);
        let peek = (flags & 0x02) != 0;
        if ostd::net::udp::is_udp_socket(sock_id) {
            match ostd::net::udp::recvfrom(sock_id, &mut kernel_buf, nonblock) {
                Ok((n, sip, sport)) => (n, Some((sip, sport))),
                Err(e) => return e,
            }
        } else {
            let rx_res = if peek {
                ostd::net::tcp::peek_with_mode(sock_id, &mut kernel_buf, nonblock)
            } else {
                ostd::net::tcp::recv_with_mode(sock_id, &mut kernel_buf, nonblock)
            };
            match rx_res {
                Ok(n) => {
                    let p = ostd::net::socket_peer_addr(sock_id);
                    (n, Some((p.0, p.1)))
                }
                Err(e) => return e,
            }
        }
    } else {
        match GLOBAL_VFS.lock().read_file(fd, &mut kernel_buf) {
            Ok(n) => (n, None),
            Err(e) => return e,
        }
    };
    if bytes_read > 0 && write_user_bytes(buf_user_vaddr, &kernel_buf[..bytes_read]).is_err() {
        return -14; // -EFAULT
    }
    if src_addr != 0 {
        if let Some((pip, pport)) = peer_opt {
            let rc = write_ipv4_sockaddr(src_addr, addr_len, pport, pip);
            if rc < 0 {
                return rc;
            }
        }
    }
    bytes_read as i64
}

/// Linux `sys_setsockopt` (syscall 54): validates user buffer and sets socket options.
pub fn sys_setsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen: u64) -> i64 {
    if optlen > 4096 {
        return -22; // -EINVAL
    }
    if optlen > 0 && validate_user_buffer(optval, optlen as usize, false).is_err() {
        return -14; // -EFAULT
    }
    if level == 1 && optname == 0x4648 && optlen >= 2 && optval != 0 {
        let mut port_bytes = [0u8; 2];
        if read_user_bytes(optval, &mut port_bytes).is_err() {
            return -14;
        }
        let port = u16::from_le_bytes(port_bytes);
        if let Some(sock_id) = active_socket_id(fd) {
            return super::httpd_bg::start_bg_httpd(sock_id, port);
        }
        return -88; // -ENOTSOCK
    }
    if level == 1 && optname == 20 {
        // SOL_SOCKET / SO_RCVTIMEO (struct timeval: i64 tv_sec, i64 tv_usec)
        if optlen < 16 {
            return -22;
        }
        let mut tv = [0u8; 16];
        if read_user_bytes(optval, &mut tv).is_err() {
            return -14;
        }
        let sec = i64::from_le_bytes(tv[0..8].try_into().unwrap());
        let usec = i64::from_le_bytes(tv[8..16].try_into().unwrap());
        if sec < 0 || !(0..1_000_000).contains(&usec) {
            return -33; // EDOM
        }
        let ms = (sec as u64).saturating_mul(1000).saturating_add((usec as u64).div_ceil(1000));
        if let Some(sock_id) = active_socket_id(fd) {
            ostd::net::socket_set_rcv_timeout_ms(sock_id, if ms == 0 { 15_000 } else { ms });
        }
        return 0;
    }
    if (level == 1 && matches!(optname, 2 | 9 | 21)) || (level == 6 && optname == 1) {
        // SOL_SOCKET SO_REUSEADDR(2)/SO_KEEPALIVE(9)/SO_SNDTIMEO(21), IPPROTO_TCP TCP_NODELAY(1)
        return 0;
    }
    0
}

/// Linux `sys_getsockopt` (syscall 55): validates user output buffers and reports socket options.
pub fn sys_getsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen_ptr: u64) -> i64 {
    if optlen_ptr != 0 {
        if validate_user_buffer(optlen_ptr, 4, true).is_err() {
            return -14; // -EFAULT
        }
        let mut len_bytes = [0u8; 4];
        if read_user_bytes(optlen_ptr, &mut len_bytes).is_err() {
            return -14; // -EFAULT
        }
        let raw_cap = i32::from_le_bytes(len_bytes);
        if raw_cap < 0 {
            return -22; // -EINVAL
        }
        let cap = (raw_cap as usize).min(256);
        if cap > 0 {
            if optval == 0 || validate_user_buffer(optval, cap, true).is_err() {
                return -14; // -EFAULT
            }
            let sid_opt = active_socket_id(fd);
            if ((level == 1 && matches!(optname, 2 | 3 | 4 | 7 | 8 | 9)) || (level == 6 && optname == 1))
                && cap >= 4
            {
                let val: i32 = match (level, optname) {
                    (1, 3) => sid_opt.map(ostd::net::socket_type).unwrap_or(1), // SO_TYPE
                    (1, 4) => sid_opt.map(ostd::net::socket_take_error).unwrap_or(0), // SO_ERROR
                    (1, 7 | 8) => 65536, // SO_SNDBUF / SO_RCVBUF
                    _ => 0,
                };
                if write_user_bytes(optval, &val.to_le_bytes()).is_err() {
                    return -14;
                }
                let _ = write_user_bytes(optlen_ptr, &4u32.to_le_bytes());
                return 0;
            }
            let zeros = alloc::vec![0u8; cap.min(16)];
            if write_user_bytes(optval, &zeros).is_err() {
                return -14; // -EFAULT
            }
            let _ = write_user_bytes(optlen_ptr, &(zeros.len() as u32).to_le_bytes());
        }
    }
    0
}

fn write_ipv4_sockaddr(addr_user_vaddr: u64, addr_len_user: u64, port: u16, ip: [u8; 4]) -> i64 {
    if addr_user_vaddr == 0 {
        return 0;
    }
    let mut cap = 16usize;
    if addr_len_user != 0 {
        if validate_user_buffer(addr_len_user, 4, true).is_err() {
            return -14; // -EFAULT
        }
        let mut len_bytes = [0u8; 4];
        if read_user_bytes(addr_len_user, &mut len_bytes).is_err() {
            return -14; // -EFAULT
        }
        let raw_cap = i32::from_le_bytes(len_bytes);
        if raw_cap < 0 {
            return -22; // -EINVAL
        }
        cap = (raw_cap as usize).min(16);
    }

    let mut sin = [0u8; 16];
    sin[0..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
    sin[2..4].copy_from_slice(&port.to_be_bytes());
    sin[4..8].copy_from_slice(&ip);

    if cap > 0 {
        if validate_user_buffer(addr_user_vaddr, cap, true).is_err()
            || write_user_bytes(addr_user_vaddr, &sin[..cap]).is_err()
        {
            return -14; // -EFAULT
        }
    }
    if addr_len_user != 0 && write_user_bytes(addr_len_user, &16u32.to_le_bytes()).is_err() {
        return -14; // -EFAULT
    }
    0
}

/// Linux `sys_getsockname` (syscall 51): returns local socket address safely.
pub fn sys_getsockname(fd: u64, addr_user_vaddr: u64, addr_len_user: u64) -> i64 {
    let (ip, port) = active_socket_id(fd)
        .map(ostd::net::socket_local_addr)
        .unwrap_or((ostd::net::current_ipv4(), 49152));
    write_ipv4_sockaddr(addr_user_vaddr, addr_len_user, port, ip)
}

/// Linux `sys_getpeername` (syscall 52): returns connected peer address or `-ENOTCONN` / `-ENOTSOCK`.
pub fn sys_getpeername(fd: u64, addr_user_vaddr: u64, addr_len_user: u64) -> i64 {
    let Some(sock_id) = active_socket_id(fd) else {
        return -88; // -ENOTSOCK
    };
    let Some((ip, port)) = ostd::net::socket_connected_peer(sock_id) else {
        return -107; // -ENOTCONN
    };
    write_ipv4_sockaddr(addr_user_vaddr, addr_len_user, port, ip)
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
        Some(id) => id,
        None => return -88, // -ENOTSOCK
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
        Some(id) => id,
        None => return -88, // -ENOTSOCK
    };
    match ostd::net::tcp::listen(sock_id) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

/// Linux `sys_accept` (syscall 43): accepts an inbound TCP connection on a listening socket.
pub fn sys_accept(fd: u64, _addr_user_vaddr: u64, _addr_len_ptr: u64) -> i64 {
    let sock_id = match active_socket_id(fd) {
        Some(id) => id,
        None => return -88, // -ENOTSOCK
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
