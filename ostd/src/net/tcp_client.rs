//! FipSOs Ring 0 TCP State Machine & Outbound Socket Transport (ostd::net::tcp_client).
//! RFC 793 Three-Way Handshake, RFC 1071 Pseudo-Header Checksum, PSH/ACK Stream
//! Transmission & Orderly FIN/ACK Teardown over Intel e1000e PCIe Bus Master DMA.

use alloc::collections::{BTreeMap, VecDeque};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::SpinLock;
use super::arp_ipv4::{build_tcp_frame, TcpSegment};
use super::NET_STACK;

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
    pub(super) syn_isn: u32,
    pub(super) syn_deadline_tsc: u64,
    pub(super) syn_next_tx_tsc: u64,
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
        self.syn_deadline_tsc = 0;
        self.syn_next_tx_tsc = 0;
        self.rx_buffer = VecDeque::new();
    }
}

#[inline]
pub(super) fn advertised_window(rx_len: usize) -> u16 {
    65535usize.saturating_sub(rx_len).min(65535) as u16
}

pub(super) static TCP_REGISTRY: SpinLock<BTreeMap<u64, TcpConnection>> = SpinLock::new(BTreeMap::new());
static NEXT_SOCKET_ID: AtomicU64 = AtomicU64::new(1);
pub(super) const EPHEMERAL_START: u16 = 49152;
pub(super) const EPHEMERAL_END: u16 = 65000;
static NEXT_EPHEMERAL_PORT: AtomicU64 = AtomicU64::new(0);

pub(super) fn next_ephemeral_port() -> u16 {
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
        syn_isn: 0,
        syn_deadline_tsc: 0,
        syn_next_tx_tsc: 0,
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
        syn_isn: 0,
        syn_deadline_tsc: 0,
        syn_next_tx_tsc: 0,
    };
    registry.insert(sock_id, conn);
    Ok(sock_id)
}

/// Executes the RFC 793 Three-Way Handshake (SYN -> SYN-ACK -> ACK) or fast in-kernel loopback.
pub fn connect(socket_id: u64, remote_ip: [u8; 4], remote_port: u16) -> Result<(), i64> {
    super::tcp_connect::connect_with_mode(socket_id, remote_ip, remote_port, false)
}

/// Executes a blocking or non-blocking (`O_NONBLOCK` -> `-EINPROGRESS`) TCP handshake.
pub fn connect_with_mode(
    socket_id: u64,
    remote_ip: [u8; 4],
    remote_port: u16,
    nonblock: bool,
) -> Result<(), i64> {
    super::tcp_connect::connect_with_mode(socket_id, remote_ip, remote_port, nonblock)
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
    recv_inner(socket_id, out, nonblock, false)
}

pub fn peek_with_mode(socket_id: u64, out: &mut [u8], nonblock: bool) -> Result<usize, i64> {
    recv_inner(socket_id, out, nonblock, true)
}

fn recv_inner(socket_id: u64, out: &mut [u8], nonblock: bool, peek: bool) -> Result<usize, i64> {
    if out.is_empty() {
        return Ok(0);
    }
    if super::loopback::is_loopback_socket(socket_id) {
        return if peek {
            super::loopback::tcp_peek(socket_id, out, nonblock)
        } else {
            super::loopback::tcp_recv(socket_id, out, nonblock)
        };
    }

    let timeout_ms = {
        let registry = TCP_REGISTRY.lock();
        registry.get(&socket_id).ok_or(-9i64)?.rcv_timeout_ms
    };
    let rx_dl = crate::time::tsc_deadline_ms(timeout_ms);
    let mut drained_once = false;
    loop {
        let res = {
            let mut registry = TCP_REGISTRY.lock();
            let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
            if !conn.rx_buffer.is_empty() {
                let to_copy = core::cmp::min(out.len(), conn.rx_buffer.len());
                if peek {
                    for (slot, b) in out.iter_mut().zip(conn.rx_buffer.iter().copied()).take(to_copy) {
                        *slot = b;
                    }
                } else {
                    for slot in out.iter_mut().take(to_copy) {
                        *slot = conn.rx_buffer.pop_front().unwrap();
                    }
                    let win = advertised_window(conn.rx_buffer.len());
                    if conn.window_closed && win > 0 && conn.state == TcpState::Established {
                        conn.window_closed = false;
                        let mut ack = [0u8; 64];
                        let len = build_tcp_frame(
                            conn.local_mac, conn.remote_mac, conn.local_ip, conn.remote_ip,
                            conn.local_port, conn.remote_port, conn.snd_nxt, conn.rcv_nxt,
                            TCP_FLAG_ACK, win, &[], &mut ack,
                        );
                        let _ = NET_STACK.lock().nic.transmit_frame(&ack[..len]);
                    }
                }
                Some(Ok(to_copy))
            } else if conn.state == TcpState::SynSent && nonblock {
                Some(Err(-11)) // -EAGAIN while handshake is in progress
            } else if conn.last_error != 0 {
                Some(Err(-i64::from(core::mem::take(&mut conn.last_error))))
            } else if conn.is_eof || conn.read_shutdown {
                Some(Ok(0))
            } else if conn.state == TcpState::Closed {
                Some(Err(-107)) // -ENOTCONN
            } else {
                None
            }
        };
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
    let mut registry = TCP_REGISTRY.lock();
    if let Some(mut conn) = registry.remove(&socket_id) {
        if !conn.write_shutdown && matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
            let _ = send_fin(&mut conn);
        }
    } else {
        super::loopback::tcp_close(socket_id);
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

pub(super) fn connected_peer(socket_id: u64) -> Option<([u8; 4], u16)> {
    if let Some((_, peer)) = super::loopback::tcp_addrs(socket_id) {
        return Some(peer);
    }
    let registry = TCP_REGISTRY.lock();
    let conn = registry.get(&socket_id)?;
    matches!(conn.state, TcpState::Established | TcpState::CloseWait)
        .then_some((conn.remote_ip, conn.remote_port))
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
    super::tcp_connect::advance_syn_sent(socket_id);
    let registry = TCP_REGISTRY.lock();
    let Some(c) = registry.get(&socket_id) else {
        return POLLOUT;
    };
    if c.state == TcpState::SynSent {
        return 0;
    }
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
        ev |= POLLERR | POLLOUT;
    }
    ev
}

pub fn set_rcv_timeout_ms(socket_id: u64, ms: u64) {
    if let Some(c) = TCP_REGISTRY.lock().get_mut(&socket_id) {
        c.rcv_timeout_ms = ms.clamp(100, 120_000);
    }
}

pub fn take_last_error(socket_id: u64) -> i32 {
    super::tcp_connect::advance_syn_sent(socket_id);
    TCP_REGISTRY
        .lock()
        .get_mut(&socket_id)
        .map(|c| core::mem::take(&mut c.last_error))
        .unwrap_or(0)
}

pub use super::tcp_rx::feed_client_socket;

