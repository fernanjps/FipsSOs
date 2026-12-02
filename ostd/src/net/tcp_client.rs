//! FipSOs Ring 0 TCP State Machine & Outbound Socket Transport (ostd::net::tcp_client).
//! RFC 793 Three-Way Handshake, RFC 1071 Pseudo-Header Checksum, PSH/ACK Stream
//! Transmission & Orderly FIN/ACK Teardown over Intel e1000e PCIe Bus Master DMA.

use alloc::collections::{BTreeMap, VecDeque};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::SpinLock;
use super::arp_ipv4::{build_tcp_frame, TcpSegment};
use super::{read_tsc, NET_STACK};

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;
pub const TCP_FLAG_URG: u8 = 0x20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    SynSent,
    Established,
    CloseWait,
}

pub struct TcpConnection {
    pub socket_id: u64,
    pub state: TcpState,
    pub local_ip: [u8; 4],
    pub local_port: u16,
    pub remote_ip: [u8; 4],
    pub remote_port: u16,
    pub local_mac: [u8; 6],
    pub remote_mac: [u8; 6],
    pub snd_nxt: u32,
    pub snd_una: u32,
    pub rcv_nxt: u32,
    pub peer_wnd: u16,
    pub(super) window_update: (u32, u32),
    pub rx_buffer: VecDeque<u8>,
    pub is_eof: bool,
    pub(super) rst_received: bool,
    pub(super) last_error: i32,
    rcv_timeout_ms: u64,
    pub(super) window_closed: bool,
    pub(super) read_shutdown: bool,
    pub(super) write_shutdown: bool,
}

impl TcpConnection {
    pub(super) fn matches(&self, segment: &TcpSegment<'_>) -> bool {
        self.state != TcpState::Closed
            && self.local_port == segment.dst_port && self.local_ip == segment.dst_ip
            && self.remote_port == segment.src_port && self.remote_ip == segment.src_ip
    }

    pub(super) fn send_window(&self) -> usize {
        let in_flight = self.snd_nxt.wrapping_sub(self.snd_una) as usize;
        usize::from(self.peer_wnd).saturating_sub(in_flight)
    }

    pub(super) fn reset(&mut self, error: i32) {
        self.rst_received = true;
        self.is_eof = true;
        self.last_error = error;
        self.state = TcpState::Closed;
        self.rx_buffer = VecDeque::new();
    }
}

#[inline]
pub(super) fn advertised_window(rx_len: usize) -> u16 {
    65535usize.saturating_sub(rx_len).min(65535) as u16
}

pub(super) static TCP_REGISTRY: SpinLock<BTreeMap<u64, TcpConnection>> = SpinLock::new(BTreeMap::new());
static NEXT_SOCKET_ID: AtomicU64 = AtomicU64::new(1);
const EPHEMERAL_START: u16 = 49152;
const EPHEMERAL_END: u16 = 65000;
static NEXT_EPHEMERAL_PORT: AtomicU64 = AtomicU64::new(0);

fn next_ephemeral_port() -> u16 {
    let count = u64::from(EPHEMERAL_END - EPHEMERAL_START + 1);
    EPHEMERAL_START + (NEXT_EPHEMERAL_PORT.fetch_add(1, Ordering::Relaxed) % count) as u16
}

pub(super) fn connected_on_port(port: u16) -> bool {
    TCP_REGISTRY.lock().values().any(|c| c.state != TcpState::Closed && c.local_port == port)
}

pub(super) fn socket_reset(sid: u64) -> bool {
    TCP_REGISTRY.lock().get(&sid).is_none_or(|c| c.rst_received)
}


#[inline]
pub fn alloc_socket_id() -> u64 {
    NEXT_SOCKET_ID.fetch_add(1, Ordering::SeqCst)
}

pub fn create_socket() -> Result<u64, i64> {
    let sock_id = alloc_socket_id();
    let local_port = next_ephemeral_port();

    let local_ip = super::current_ipv4();
    let conn = TcpConnection {
        socket_id: sock_id,
        state: TcpState::Closed,
        local_ip,
        local_port,
        remote_ip: [0; 4],
        remote_port: 0,
        local_mac: [0; 6],
        remote_mac: [0; 6],
        snd_nxt: 0,
        snd_una: 0,
        rcv_nxt: 0,
        peer_wnd: 16384,
        window_update: (0, 0),
        rx_buffer: VecDeque::new(),
        is_eof: false,
        rst_received: false,
        last_error: 0,
        rcv_timeout_ms: 15_000,
        window_closed: false,
        read_shutdown: false,
        write_shutdown: false,
    };

    TCP_REGISTRY.lock().insert(sock_id, conn);
    crate::early_println!("[ostd::net::tcp] Socket creado: ID={} (Puerto local efimero={})", sock_id, local_port);
    Ok(sock_id)
}

/// Registers an already-established inbound TCP connection (accepted by `tcp_server`) in `TCP_REGISTRY`.
pub(super) fn insert_accepted_connection(
    segment: &TcpSegment<'_>, local_mac: [u8; 6], remote_mac: [u8; 6],
) -> Result<u64, i64> {
    let mut registry = TCP_REGISTRY.lock();
    if registry.values().any(|conn| conn.matches(segment)) {
        return Err(-98);
    }
    let sock_id = alloc_socket_id();
    let hdr = &segment.header;
    let conn = TcpConnection {
        socket_id: sock_id,
        state: TcpState::Established,
        local_ip: segment.dst_ip,
        local_port: segment.dst_port,
        remote_ip: segment.src_ip,
        remote_port: segment.src_port,
        local_mac,
        remote_mac,
        snd_nxt: hdr.ack_num,
        snd_una: hdr.ack_num,
        rcv_nxt: hdr.seq_num,
        peer_wnd: hdr.window,
        window_update: (hdr.seq_num, hdr.ack_num),
        rx_buffer: VecDeque::new(),
        is_eof: false,
        rst_received: false,
        last_error: 0,
        rcv_timeout_ms: 15_000,
        window_closed: false,
        read_shutdown: false,
        write_shutdown: false,
    };
    registry.insert(sock_id, conn);
    Ok(sock_id)
}

/// Executes the RFC 793 Three-Way Handshake (SYN -> SYN-ACK -> ACK) or fast in-kernel loopback.
pub fn connect(socket_id: u64, remote_ip: [u8; 4], remote_port: u16) -> Result<(), i64> {
    if super::loopback::is_loopback_ip(remote_ip)
        || (remote_ip == super::current_ipv4() && super::tcp_server::is_listening_port(remote_port))
    {
        let local_port = TCP_REGISTRY
            .lock()
            .get(&socket_id)
            .map(|c| c.local_port)
            .ok_or(-9i64)?;
        super::tcp_server::connect_loopback(socket_id, local_port, remote_port)?;
        TCP_REGISTRY.lock().remove(&socket_id);
        return Ok(());
    }

    let local_ip = super::current_ipv4();
    let (_, src_mac, dst_mac) = super::rx_dispatch::resolve_next_hop_mac(remote_ip);

    let isn = (read_tsc() as u32) ^ 0x5F19_5001;
    let local_port = {
        let _ports = super::tcp_server::PORT_ASSIGNMENT.lock();
        let mut candidate = TCP_REGISTRY.lock().get(&socket_id).ok_or(-9i64)?.local_port;
        let mut assigned = None;
        for _ in EPHEMERAL_START..=EPHEMERAL_END {
            if !super::tcp_server::is_bound_port(candidate) {
                let mut registry = TCP_REGISTRY.lock();
                if !registry.values().any(|c| {
                    c.socket_id != socket_id && c.state != TcpState::Closed
                        && c.local_port == candidate
                }) {
                    let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
                    if conn.state != TcpState::Closed {
                        return Err(-106); // EISCONN
                    }
                    conn.local_port = candidate;
                    conn.local_ip = local_ip;
                    conn.remote_ip = remote_ip;
                    conn.remote_port = remote_port;
                    conn.local_mac = src_mac;
                    conn.remote_mac = dst_mac;
                    conn.snd_nxt = isn.wrapping_add(1);
                    conn.snd_una = isn;
                    conn.state = TcpState::SynSent;
                    conn.rst_received = false;
                    conn.is_eof = false;
                    conn.last_error = 0;
                    assigned = Some(candidate);
                    break;
                }
            }
            candidate = next_ephemeral_port();
        }
        assigned.ok_or(-99i64)? // EADDRNOTAVAIL
    };

    crate::early_println!(
        "[ostd::net::tcp] Iniciando Three-Way Handshake TCP: {}.{}.{}.{}:{} -> {}.{}.{}.{}:{} (ISN={:#x})",
        local_ip[0], local_ip[1], local_ip[2], local_ip[3],
        local_port,
        remote_ip[0], remote_ip[1], remote_ip[2], remote_ip[3],
        remote_port,
        isn
    );

    // 1. Enter SynSent and transmit TCP SYN (with periodic retransmit up to 3000 ms)
    let mut syn_frame = [0u8; 128];
    let syn_len = build_tcp_frame(
        src_mac,
        dst_mac,
        local_ip,
        remote_ip,
        local_port,
        remote_port,
        isn,
        0,
        TCP_FLAG_SYN,
        65535,
        &[],
        &mut syn_frame,
    );

    let total_dl = crate::time::tsc_deadline_ms(3000);
    let mut next_syn_tx = 0u64;
    while !crate::time::tsc_expired(total_dl) {
        if next_syn_tx == 0 || crate::time::tsc_expired(next_syn_tx) {
            {
                let mut guard = NET_STACK.lock();
                let _ = guard.nic.transmit_frame(&syn_frame[..syn_len]);
            }
            next_syn_tx = crate::time::tsc_deadline_ms(600);
        }
        let nic_ep = super::hal::irq_epoch();
        let _ = super::rx_dispatch::drain_nic_frames(16);

        let st = {
            let registry = TCP_REGISTRY.lock();
            registry.get(&socket_id).map(|c| (c.state, c.rst_received, c.snd_nxt, c.rcv_nxt))
        };
        match st {
            Some((TcpState::Established, _, snd_nxt, rcv_nxt)) => {
                crate::early_println!(
                    "[ostd::net::tcp] Three-Way Handshake completado exitosamente: Estado ESTABLISHED (Seq={:#x}, Ack={:#x})",
                    snd_nxt,
                    rcv_nxt
                );
                return Ok(());
            }
            Some((_, true, _, _)) => {
                crate::early_println!("[ostd::net::tcp] Conexion rechazada con RST por el servidor!");
                return Err(-111); // -ECONNREFUSED
            }
            None => return Err(-9),
            _ => {}
        }
        let _ = super::rx_dispatch::wait_net_irq_brief(nic_ep, total_dl);
    }

    {
        let mut registry = TCP_REGISTRY.lock();
        if let Some(conn) = registry.get_mut(&socket_id) {
            conn.state = TcpState::Closed;
            conn.last_error = 110;
        }
    }
    crate::early_println!("[ostd::net::tcp] Timeout esperando SYN-ACK del servidor!");
    Err(-110) // -ETIMEDOUT
}

/// Transmits payload data over an established TCP connection (loopback or `e1000e` wire DMA).
pub fn send(socket_id: u64, data: &[u8]) -> Result<usize, i64> {
    send_with_mode(socket_id, data, false)
}

pub fn send_with_mode(socket_id: u64, data: &[u8], nonblock: bool) -> Result<usize, i64> {
    let mut sent = 0;
    let deadline = crate::time::tsc_deadline_ms(15_000);
    while sent < data.len() {
        let epoch = super::hal::irq_epoch();
        match super::tcp_tx::send_segment_windowed(socket_id, &data[sent..]) {
            Ok(0) if sent > 0 => break,
            Ok(0) if nonblock || crate::time::tsc_expired(deadline) => return Err(-11),
            Ok(0) => {
                if super::rx_dispatch::drain_nic_frames(16) == 0 {
                    let _ = super::rx_dispatch::wait_net_irq_brief(epoch, deadline);
                }
            }
            Ok(n) => sent += n,
            Err(e) if sent == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(sent)
}

/// Reads received stream data from the TCP buffer (loopback or `e1000e` wire IRQ-driven RX).
pub fn recv(socket_id: u64, out: &mut [u8]) -> Result<usize, i64> {
    recv_with_mode(socket_id, out, false)
}

pub fn recv_with_mode(socket_id: u64, out: &mut [u8], nonblock: bool) -> Result<usize, i64> {
    if out.is_empty() {
        return Ok(0);
    }
    if super::loopback::is_loopback_socket(socket_id) {
        return super::loopback::tcp_recv(socket_id, out, nonblock);
    }

    let timeout_ms = {
        let registry = TCP_REGISTRY.lock();
        registry.get(&socket_id).ok_or(-9i64)?.rcv_timeout_ms
    };
    let rx_dl = crate::time::tsc_deadline_ms(timeout_ms);
    let mut drained_once = false;
    loop {
        let mut win_ack = None;
        let res = {
            let mut registry = TCP_REGISTRY.lock();
            let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
            if !conn.rx_buffer.is_empty() {
                let to_copy = core::cmp::min(out.len(), conn.rx_buffer.len());
                for slot in out.iter_mut().take(to_copy) {
                    *slot = conn.rx_buffer.pop_front().unwrap();
                }
                let win = advertised_window(conn.rx_buffer.len());
                if conn.window_closed && win > 0 && conn.state == TcpState::Established {
                    conn.window_closed = false;
                    let lip = if conn.local_ip == [0; 4] { super::current_ipv4() } else { conn.local_ip };
                    win_ack = Some((
                        conn.local_mac, conn.remote_mac, lip, conn.remote_ip,
                        conn.local_port, conn.remote_port, conn.snd_nxt, conn.rcv_nxt, win,
                    ));
                }
                Some(Ok(to_copy))
            } else if conn.last_error != 0 {
                Some(Err(-i64::from(core::mem::take(&mut conn.last_error))))
            } else if conn.is_eof || conn.read_shutdown {
                Some(Ok(0))
            } else {
                None
            }
        };
        if let Some((lm, rm, lip, rip, lp, rp, seq, ack, win)) = win_ack {
            let mut ack_frame = [0u8; 64];
            let ack_len = build_tcp_frame(lm, rm, lip, rip, lp, rp, seq, ack, TCP_FLAG_ACK, win, &[], &mut ack_frame);
            let mut guard = NET_STACK.lock();
            let _ = guard.nic.transmit_frame(&ack_frame[..ack_len]);
        }
        if let Some(r) = res {
            return r;
        }
        if nonblock {
            if drained_once {
                return Err(-11); // -EAGAIN
            }
            drained_once = true;
            let _ = super::rx_dispatch::drain_nic_frames(16);
            continue;
        }
        if crate::time::tsc_expired(rx_dl) {
            return Err(-11); // -EAGAIN (never fake EOF on timeout)
        }
        let nic_ep = super::hal::irq_epoch();
        if super::rx_dispatch::drain_nic_frames(16) == 0 {
            let _ = super::rx_dispatch::wait_net_irq_brief(nic_ep, rx_dl);
        }
    }
}

fn send_fin(conn: &mut TcpConnection) -> Result<(), i64> {
    let mut frame = [0u8; 64];
    let len = build_tcp_frame(
        conn.local_mac, conn.remote_mac, conn.local_ip, conn.remote_ip,
        conn.local_port, conn.remote_port, conn.snd_nxt, conn.rcv_nxt,
        TCP_FLAG_FIN | TCP_FLAG_ACK, advertised_window(conn.rx_buffer.len()), &[], &mut frame,
    );
    if !NET_STACK.lock().nic.transmit_frame(&frame[..len]) {
        return Err(-5);
    }
    conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
    conn.write_shutdown = true;
    Ok(())
}

pub(super) fn shutdown(socket_id: u64, read: bool, write: bool) -> Result<(), i64> {
    if super::loopback::is_loopback_socket(socket_id) {
        return super::loopback::tcp_shutdown(socket_id, read, write);
    }
    let mut registry = TCP_REGISTRY.lock();
    let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
    if !matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
        return Err(-107);
    }
    if write && !conn.write_shutdown {
        send_fin(conn)?;
    }
    if read {
        conn.read_shutdown = true;
        conn.rx_buffer.clear();
    }
    Ok(())
}

/// Closes the descriptor's transport, sending a FIN if the write side is still open.
pub fn close(socket_id: u64) -> Result<(), i64> {
    super::tcp_server::unbind(socket_id);
    close_transport(socket_id);
    Ok(())
}

pub(super) fn close_transport(socket_id: u64) {
    if super::loopback::is_loopback_socket(socket_id) {
        super::loopback::tcp_close(socket_id);
        return;
    }
    let mut registry = TCP_REGISTRY.lock();
    if let Some(mut conn) = registry.remove(&socket_id) {
        if !conn.write_shutdown && matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
            let _ = send_fin(&mut conn);
        }
    }
}

pub fn socket_addrs(socket_id: u64) -> Option<(([u8; 4], u16), ([u8; 4], u16))> {
    if let Some(addrs) = super::loopback::tcp_addrs(socket_id) {
        return Some(addrs);
    }
    let registry = TCP_REGISTRY.lock();
    let conn = registry.get(&socket_id)?;
    Some(((conn.local_ip, conn.local_port), (conn.remote_ip, conn.remote_port)))
}

/// Returns `true` if the TCP socket has buffered bytes or EOF ready to read.
pub fn has_readable(socket_id: u64) -> bool {
    if super::loopback::is_loopback_socket(socket_id) {
        return super::loopback::tcp_has_readable(socket_id);
    }
    let _ = super::rx_dispatch::drain_nic_frames(8);
    TCP_REGISTRY
        .lock()
        .get(&socket_id)
        .map(|c| !c.rx_buffer.is_empty() || c.is_eof || c.rst_received)
        .unwrap_or(false)
}

pub fn poll_events(socket_id: u64) -> u32 {
    const POLLIN: u32 = 0x0001;
    const POLLOUT: u32 = 0x0004;
    const POLLERR: u32 = 0x0008;
    const POLLHUP: u32 = 0x0010;
    let _ = super::rx_dispatch::drain_nic_frames(8);
    let registry = TCP_REGISTRY.lock();
    let Some(c) = registry.get(&socket_id) else {
        return POLLOUT;
    };
    let mut ev = 0u32;
    if !c.rx_buffer.is_empty() || c.is_eof || c.read_shutdown {
        ev |= POLLIN;
    }
    if matches!(c.state, TcpState::Established | TcpState::CloseWait)
        && !c.write_shutdown && c.send_window() > 0
    {
        ev |= POLLOUT;
    }
    if c.is_eof && (c.state == TcpState::Closed || c.write_shutdown) {
        ev |= POLLHUP;
    }
    if c.last_error != 0 {
        ev |= POLLERR;
    }
    ev
}

pub fn set_rcv_timeout_ms(socket_id: u64, ms: u64) {
    if let Some(c) = TCP_REGISTRY.lock().get_mut(&socket_id) {
        c.rcv_timeout_ms = ms.clamp(100, 120_000);
    }
}

pub fn take_last_error(socket_id: u64) -> i32 {
    TCP_REGISTRY
        .lock()
        .get_mut(&socket_id)
        .map(|c| core::mem::replace(&mut c.last_error, 0))
        .unwrap_or(0)
}

pub use super::tcp_rx::feed_client_socket;

