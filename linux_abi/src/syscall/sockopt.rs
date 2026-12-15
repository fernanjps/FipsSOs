#![forbid(unsafe_code)]

//! Linux `setsockopt(2)` / `getsockopt(2)` option registry and `sockaddr` output helpers.
//!
//! Extracted from `net_sys.rs` to keep syscall modules focused and under 450 lines.

use alloc::collections::BTreeMap;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::mm::validate_user_buffer;
use ostd::sync::SpinLock;

use super::sock_ipc::{resolve_socket_backend, SocketBackend};
use crate::vfs::unix_sock::{self, UnixAddrKey};

const SOL_SOCKET: u64 = 1;
const IPPROTO_IP: u64 = 0;
const IPPROTO_TCP: u64 = 6;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum OptKey {
    Inet(u64),
    Unix(u64),
}

#[derive(Clone, Copy)]
struct SocketOpts {
    reuseaddr: i32,
    reuseport: i32,
    broadcast: i32,
    keepalive: i32,
    sndbuf: i32,
    rcvbuf: i32,
    linger: [i32; 2],
    rcvtimeo: [i64; 2],
    sndtimeo: [i64; 2],
    tcp_nodelay: i32,
    tcp_keepidle: i32,
    tcp_keepintvl: i32,
    tcp_keepcnt: i32,
    tcp_user_timeout: i32,
    ip_tos: i32,
    ip_ttl: i32,
}

impl Default for SocketOpts {
    fn default() -> Self {
        Self {
            reuseaddr: 0,
            reuseport: 0,
            broadcast: 0,
            keepalive: 0,
            sndbuf: 65_536,
            rcvbuf: 65_536,
            linger: [0, 0],
            rcvtimeo: [0, 0],
            sndtimeo: [0, 0],
            tcp_nodelay: 0,
            tcp_keepidle: 7200,
            tcp_keepintvl: 75,
            tcp_keepcnt: 9,
            tcp_user_timeout: 0,
            ip_tos: 0,
            ip_ttl: 64,
        }
    }
}

static SOCKET_OPTS: SpinLock<BTreeMap<OptKey, SocketOpts>> = SpinLock::new(BTreeMap::new());

pub(super) fn remove_inet_opts(sid: u64) {
    SOCKET_OPTS.lock().remove(&OptKey::Inet(sid));
}

pub(super) fn remove_unix_opts(uid: u64) {
    SOCKET_OPTS.lock().remove(&OptKey::Unix(uid));
}

/// A Linux output buffer whose capacity is provided through a writable `socklen_t` pointer.
pub(super) struct SocketOutput {
    pub(super) addr: u64,
    pub(super) len_ptr: u64,
    pub(super) cap: usize,
}

impl SocketOutput {
    pub(super) fn new(addr: u64, len_ptr: u64, max_size: usize) -> Result<Self, i64> {
        validate_user_buffer(len_ptr, 4, true).map_err(|_| -14i64)?;
        let mut raw = [0u8; 4];
        read_user_bytes(len_ptr, &mut raw).map_err(|_| -14i64)?;
        let requested = usize::try_from(i32::from_le_bytes(raw)).map_err(|_| -22i64)?;
        let cap = requested.min(max_size);
        if cap > 0 {
            validate_user_buffer(addr, cap, true).map_err(|_| -14i64)?;
        }
        Ok(Self { addr, len_ptr, cap })
    }

    pub(super) fn write(&self, value: &[u8], report_len: u32) -> Result<(), i64> {
        let count = value.len().min(self.cap);
        if count != 0 {
            write_user_bytes(self.addr, &value[..count]).map_err(|_| -14i64)?;
        }
        write_user_bytes(self.len_ptr, &report_len.to_le_bytes()).map_err(|_| -14i64)
    }

    pub(super) fn write_sockaddr_in(&self, ip: [u8; 4], port: u16) -> Result<(), i64> {
        let mut sin = [0u8; 16];
        sin[..2].copy_from_slice(&2u16.to_le_bytes()); // AF_INET
        sin[2..4].copy_from_slice(&port.to_be_bytes());
        sin[4..8].copy_from_slice(&ip);
        self.write(&sin, sin.len() as u32)
    }

    pub(super) fn write_sockaddr_un(&self, addr: Option<&UnixAddrKey>) -> Result<(), i64> {
        let mut sun = [0u8; 110];
        sun[0..2].copy_from_slice(&1u16.to_le_bytes()); // AF_UNIX
        let full_len = match addr {
            None => 2usize,
            Some(UnixAddrKey::Path(path)) => {
                let bytes = path.as_bytes();
                let n = bytes.len().min(107);
                sun[2..2 + n].copy_from_slice(&bytes[..n]);
                sun[2 + n] = 0;
                2 + n + 1
            }
            Some(UnixAddrKey::Abstract(name)) => {
                let n = name.len().min(107);
                sun[2] = 0;
                sun[3..3 + n].copy_from_slice(&name[..n]);
                3 + n
            }
        };
        self.write(&sun[..full_len], full_len as u32)
    }
}

fn opt_size_for(backend: SocketBackend, level: u64, optname: u64, for_get: bool) -> Result<usize, i64> {
    let is_inet = matches!(backend, SocketBackend::Inet(_));
    let is_tcp = matches!(backend, SocketBackend::Inet(sid) if ostd::net::socket_type(sid) == 1);
    match (level, optname) {
        (SOL_SOCKET, 0x4648) if is_inet && !for_get => Ok(2), // FipSOs HTTP server port
        (SOL_SOCKET, 2 | 6 | 7 | 8 | 9 | 15) => Ok(4),        // REUSEADDR, BROADCAST, SNDBUF, RCVBUF, KEEPALIVE, REUSEPORT
        (SOL_SOCKET, 3 | 4 | 39) if for_get => Ok(4),         // SO_TYPE, SO_ERROR, SO_DOMAIN
        (SOL_SOCKET, 17) if !is_inet && for_get => Ok(12),    // SO_PEERCRED (AF_UNIX struct ucred)
        (SOL_SOCKET, 13) => Ok(8),                            // SO_LINGER
        (SOL_SOCKET, 20 | 21) => Ok(16),                      // SO_RCVTIMEO / SO_SNDTIMEO
        (IPPROTO_IP, 1 | 2) if is_inet => Ok(4),              // IP_TOS / IP_TTL
        (IPPROTO_TCP, 1 | 4 | 5 | 6 | 18) if is_tcp => Ok(4), // TCP_NODELAY, KEEP*, USER_TIMEOUT
        _ => Err(-92),                                        // -ENOPROTOOPT
    }
}

/// Linux `sys_setsockopt` (syscall 54): validates user buffer and stores/applies socket options.
pub fn sys_setsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen: u64) -> i64 {
    let backend = match resolve_socket_backend(fd) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let arg_size = match opt_size_for(backend, level, optname, false) {
        Ok(sz) => sz,
        Err(e) => return e,
    };
    if !((arg_size as u64)..=4096).contains(&optlen) {
        return -22; // -EINVAL
    }
    let mut raw = [0u8; 16];
    if read_user_bytes(optval, &mut raw[..arg_size]).is_err() {
        return -14; // -EFAULT
    }

    if (level, optname) == (SOL_SOCKET, 0x4648) {
        let SocketBackend::Inet(sock_id) = backend else {
            return -92;
        };
        if let Err(e) = super::sandbox::check_host_admin(
            kernel_objects::CAP_NET | kernel_objects::CAP_FS_READ,
        ) {
            return e;
        }
        let port = u16::from_le_bytes(raw[..2].try_into().unwrap());
        return super::httpd_bg::start_bg_httpd(sock_id, port);
    }

    let key = match backend {
        SocketBackend::Inet(sid) => OptKey::Inet(sid),
        SocketBackend::Unix(uid) => OptKey::Unix(uid),
    };

    if arg_size == 16 {
        let sec = i64::from_le_bytes(raw[..8].try_into().unwrap());
        let usec = i64::from_le_bytes(raw[8..16].try_into().unwrap());
        if sec < 0 || !(0..1_000_000).contains(&usec) {
            return -33; // -EDOM
        }
        let mut map = SOCKET_OPTS.lock();
        let entry = map.entry(key).or_default();
        if optname == 20 {
            entry.rcvtimeo = [sec, usec];
            drop(map);
            if let SocketBackend::Inet(sock_id) = backend {
                let ms = if sec == 0 && usec == 0 {
                    0 // Infinite receive timeout per POSIX
                } else {
                    (sec as u64)
                        .saturating_mul(1000)
                        .saturating_add((usec as u64).div_ceil(1000))
                        .max(1)
                };
                ostd::net::socket_set_rcv_timeout_ms(sock_id, ms);
            }
        } else {
            entry.sndtimeo = [sec, usec];
        }
        return 0;
    }

    let mut map = SOCKET_OPTS.lock();
    let entry = map.entry(key).or_default();
    if arg_size == 8 {
        entry.linger = [
            i32::from_le_bytes(raw[0..4].try_into().unwrap()),
            i32::from_le_bytes(raw[4..8].try_into().unwrap()),
        ];
        return 0;
    }
    let val = i32::from_le_bytes(raw[0..4].try_into().unwrap());
    match (level, optname) {
        (SOL_SOCKET, 2) => entry.reuseaddr = i32::from(val != 0),
        (SOL_SOCKET, 6) => entry.broadcast = i32::from(val != 0),
        (SOL_SOCKET, 7) => entry.sndbuf = val.clamp(4096, 1024 * 1024),
        (SOL_SOCKET, 8) => entry.rcvbuf = val.clamp(4096, 1024 * 1024),
        (SOL_SOCKET, 9) => entry.keepalive = i32::from(val != 0),
        (SOL_SOCKET, 15) => entry.reuseport = i32::from(val != 0),
        (IPPROTO_IP, 1) => entry.ip_tos = val & 0xFF,
        (IPPROTO_IP, 2) => {
            if !(1..=255).contains(&val) {
                return -22;
            }
            entry.ip_ttl = val;
        }
        (IPPROTO_TCP, 1) => entry.tcp_nodelay = i32::from(val != 0),
        (IPPROTO_TCP, 4) => {
            if val < 1 {
                return -22;
            }
            entry.tcp_keepidle = val;
        }
        (IPPROTO_TCP, 5) => {
            if val < 1 {
                return -22;
            }
            entry.tcp_keepintvl = val;
        }
        (IPPROTO_TCP, 6) => {
            if val < 1 {
                return -22;
            }
            entry.tcp_keepcnt = val;
        }
        (IPPROTO_TCP, 18) => {
            if val < 0 {
                return -22;
            }
            entry.tcp_user_timeout = val;
        }
        _ => return -92,
    }
    0
}

/// Linux `sys_getsockopt` (syscall 55): returns up to the caller's available capacity.
pub fn sys_getsockopt(fd: u64, level: u64, optname: u64, optval: u64, optlen_ptr: u64) -> i64 {
    let backend = match resolve_socket_backend(fd) {
        Ok(b) => b,
        Err(e) => return e,
    };
    let size = match opt_size_for(backend, level, optname, true) {
        Ok(sz) => sz,
        Err(e) => return e,
    };
    let out = match SocketOutput::new(optval, optlen_ptr, size) {
        Ok(out) => out,
        Err(e) => return e,
    };

    let key = match backend {
        SocketBackend::Inet(sid) => OptKey::Inet(sid),
        SocketBackend::Unix(uid) => OptKey::Unix(uid),
    };
    let opts = SOCKET_OPTS.lock().get(&key).copied().unwrap_or_default();

    let mut value = [0u8; 16];
    match (level, optname) {
        (SOL_SOCKET, 3) => {
            let st = match backend {
                SocketBackend::Inet(sid) => ostd::net::socket_type(sid),
                SocketBackend::Unix(uid) => unix_sock::socket_type(uid),
            };
            value[..4].copy_from_slice(&st.to_le_bytes());
        }
        (SOL_SOCKET, 4) => {
            let err = if out.cap > 0 {
                match backend {
                    SocketBackend::Inet(sid) => ostd::net::socket_take_error(sid),
                    SocketBackend::Unix(uid) => unix_sock::take_last_error(uid),
                }
            } else {
                0
            };
            value[..4].copy_from_slice(&err.to_le_bytes());
        }
        (SOL_SOCKET, 17) => {
            let SocketBackend::Unix(uid) = backend else {
                return -92;
            };
            let cred = unix_sock::peer_cred(uid);
            value[0..4].copy_from_slice(&cred.pid.to_le_bytes());
            value[4..8].copy_from_slice(&cred.uid.to_le_bytes());
            value[8..12].copy_from_slice(&cred.gid.to_le_bytes());
        }
        (SOL_SOCKET, 39) => {
            let dom: i32 = match backend {
                SocketBackend::Inet(_) => 2, // AF_INET
                SocketBackend::Unix(_) => 1, // AF_UNIX
            };
            value[..4].copy_from_slice(&dom.to_le_bytes());
        }
        (SOL_SOCKET, 13) => {
            value[0..4].copy_from_slice(&opts.linger[0].to_le_bytes());
            value[4..8].copy_from_slice(&opts.linger[1].to_le_bytes());
        }
        (SOL_SOCKET, 20) => {
            value[0..8].copy_from_slice(&opts.rcvtimeo[0].to_le_bytes());
            value[8..16].copy_from_slice(&opts.rcvtimeo[1].to_le_bytes());
        }
        (SOL_SOCKET, 21) => {
            value[0..8].copy_from_slice(&opts.sndtimeo[0].to_le_bytes());
            value[8..16].copy_from_slice(&opts.sndtimeo[1].to_le_bytes());
        }
        _ => {
            let scalar = match (level, optname) {
                (SOL_SOCKET, 2) => opts.reuseaddr,
                (SOL_SOCKET, 6) => opts.broadcast,
                (SOL_SOCKET, 7) => opts.sndbuf,
                (SOL_SOCKET, 8) => opts.rcvbuf,
                (SOL_SOCKET, 9) => opts.keepalive,
                (SOL_SOCKET, 15) => opts.reuseport,
                (IPPROTO_IP, 1) => opts.ip_tos,
                (IPPROTO_IP, 2) => opts.ip_ttl,
                (IPPROTO_TCP, 1) => opts.tcp_nodelay,
                (IPPROTO_TCP, 4) => opts.tcp_keepidle,
                (IPPROTO_TCP, 5) => opts.tcp_keepintvl,
                (IPPROTO_TCP, 6) => opts.tcp_keepcnt,
                (IPPROTO_TCP, 18) => opts.tcp_user_timeout,
                _ => 0,
            };
            value[..4].copy_from_slice(&scalar.to_le_bytes());
        }
    }
    out.write(&value[..size], out.cap as u32)
        .map_or_else(|e| e, |()| 0)
}
