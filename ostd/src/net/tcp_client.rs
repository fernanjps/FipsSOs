//! FipSOs Ring 0 TCP State Machine & Socket Registry (`ostd::net::tcp_client`).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::sync::SpinLock;
use super::arp_ipv4::TcpSegment;
use super::tcp_proto::{
    mix_isn, OooBuffer, TcpTxEngine, TCP_DEFAULT_MSS, TCP_MAX_MSS, TCP_MIN_MSS,
    TCP_RX_BUF_CAP_BASE, TCP_RX_BUF_CAP_SCALED,
};

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;
pub const TCP_FLAG_URG: u8 = 0x20;

pub(super) const TIME_WAIT_MS: u64 = 250;
pub(super) const CLOSING_TIMEOUT_MS: u64 = 4_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    SynSent,
    Established,
    FinWait1,
    FinWait2,
    Closing,
    TimeWait,
    CloseWait,
    LastAck,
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
    pub peer_wnd: u32,
    pub snd_wscale: u8,
    pub rcv_wscale: u8,
    pub wscale_enabled: bool,
    pub(super) window_update: (u32, u32),
    pub rx_buffer: VecDeque<u8>,
    pub(super) ooo: OooBuffer,
    pub(super) tx: TcpTxEngine,
    pub is_eof: bool,
    pub(super) rst_received: bool,
    pub(super) last_error: i32,
    pub(super) rcv_timeout_ms: u64,
    /// Bytes advertised at the last successful DMA enqueue, including piggyback ACKs.
    pub(super) last_advertised_wnd: Arc<AtomicU32>,
    pub(super) read_shutdown: bool,
    pub(super) write_shutdown: bool,
    pub(super) user_closed: bool,
    pub(super) close_deadline_ms: u64,
    pub(super) syn_isn: u32,
    pub(super) syn_deadline_tsc: u64,
    pub(super) syn_next_tx_tsc: u64,
    pub(super) rx_epoch: AtomicU64,
    pub(super) tx_epoch: AtomicU64,
}

impl TcpConnection {
    pub(super) fn matches(&self, segment: &TcpSegment<'_>) -> bool {
        self.matches_tuple(segment.src_ip, segment.src_port, segment.dst_ip, segment.dst_port)
    }

    fn matches_tuple(&self, src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16) -> bool {
        self.state != TcpState::Closed && self.local_port == dport && self.local_ip == dst
            && self.remote_port == sport && self.remote_ip == src
    }

    #[inline]
    pub(super) fn rx_capacity(&self) -> usize {
        if self.wscale_enabled {
            TCP_RX_BUF_CAP_SCALED
        } else {
            TCP_RX_BUF_CAP_BASE
        }
    }

    #[inline]
    pub(super) fn advertised_window_raw(&self) -> u16 {
        let free = self.rx_capacity().saturating_sub(self.rx_buffer.len());
        (free >> self.rcv_wscale).min(65_535) as u16
    }

    #[inline]
    pub(super) fn rcv_window_bytes(&self) -> u32 {
        u32::from(self.advertised_window_raw()) << self.rcv_wscale
    }

    pub(super) fn window_update_due(&self) -> bool {
        if !matches!(self.state, TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2) {
            return false;
        }
        let last = self.last_advertised_wnd.load(Ordering::Acquire);
        let current = self.rcv_window_bytes();
        let mss = u32::from(super::tcp_proto::TCP_LOCAL_MSS);
        (last < mss && current >= 2 * mss)
            || current.saturating_sub(last) >= (self.rx_capacity() / 2) as u32
    }

    #[inline]
    pub(super) fn send_window(&self) -> usize {
        self.tx
            .effective_send_window(self.snd_una, self.snd_nxt, self.peer_wnd)
    }

    #[inline]
    pub(super) fn bump_rx_epoch(&self) {
        self.rx_epoch.fetch_add(1, Ordering::Release);
    }

    #[inline]
    pub(super) fn bump_tx_epoch(&self) {
        self.tx_epoch.fetch_add(1, Ordering::Release);
    }

    #[inline]
    pub(super) fn epochs(&self) -> [u64; 2] {
        [
            self.rx_epoch.load(Ordering::Acquire),
            self.tx_epoch.load(Ordering::Acquire),
        ]
    }

    pub(super) fn reset(&mut self, error: i32) {
        self.rst_received = true;
        self.is_eof = true;
        self.last_error = error;
        self.state = TcpState::Closed;
        self.syn_deadline_tsc = 0;
        self.syn_next_tx_tsc = 0;
        self.rx_buffer = VecDeque::new();
        self.ooo.clear();
        self.tx.clear();
        self.bump_rx_epoch();
        self.bump_tx_epoch();
    }

    pub(super) fn enter_time_wait(&mut self, now_ms: u64) {
        self.state = TcpState::TimeWait;
        self.is_eof = true;
        self.write_shutdown = true;
        self.close_deadline_ms = now_ms.saturating_add(TIME_WAIT_MS);
        self.ooo.clear();
        self.tx.clear();
        if self.user_closed {
            self.rx_buffer = VecDeque::new();
        }
        self.bump_rx_epoch();
        self.bump_tx_epoch();
    }
}

#[inline]
pub(super) fn advertised_window(rx_len: usize) -> u16 {
    65_535usize.saturating_sub(rx_len).min(65_535) as u16
}

#[inline]
pub(super) fn tcp_now_ms() -> u64 {
    crate::time::monotonic_ns() / 1_000_000
}

/// Generates an RFC 6528 style unpredictable ISN from kernel CSPRNG/RDRAND + TSC + 4-tuple.
pub(super) fn generate_isn(
    local_ip: [u8; 4],
    local_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
) -> Option<u32> {
    let mut secret = [0u8; 8];
    #[cfg(target_arch = "x86_64")]
    crate::arch::x86_64::entropy::fill_bytes(&mut secret).ok()?;
    let tsc = crate::time::read_tsc();
    let tsc_bytes = tsc.to_le_bytes();
    for (s, t) in secret.iter_mut().zip(tsc_bytes.iter()) {
        *s ^= *t;
    }
    let ticks_per_4us = (crate::time::tsc_hz() / 250_000).max(1);
    let clock_4us = (tsc / ticks_per_4us) as u32;
    Some(mix_isn(local_ip, local_port, remote_ip, remote_port, clock_4us, secret))
}

pub(super) static TCP_REGISTRY: SpinLock<BTreeMap<u64, TcpConnection>> =
    SpinLock::new(BTreeMap::new());

/// Checks whether `(src_ip, src_port) -> (dst_ip, dst_port)` belongs to a live TCP socket.
#[cfg(not(test))]
pub(super) fn has_established_tuple(
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
) -> bool {
    // Snapshot the decision only. No NIC, RX drain or firewall calls under this guard.
    TCP_REGISTRY.lock().values().any(|c| c.matches_tuple(src_ip, src_port, dst_ip, dst_port))
}
static NEXT_SOCKET_ID: AtomicU64 = AtomicU64::new(1);
pub(super) const EPHEMERAL_START: u16 = 49152;
pub(super) const EPHEMERAL_END: u16 = 65000;
static NEXT_EPHEMERAL_PORT: AtomicU64 = AtomicU64::new(0);

pub(super) fn next_ephemeral_port() -> u16 {
    let count = u64::from(EPHEMERAL_END - EPHEMERAL_START + 1);
    EPHEMERAL_START + (NEXT_EPHEMERAL_PORT.fetch_add(1, Ordering::Relaxed) % count) as u16
}

pub(super) fn connected_on_port(port: u16) -> bool {
    TCP_REGISTRY.lock().values().any(|c| {
        !matches!(c.state, TcpState::Closed | TcpState::TimeWait) && c.local_port == port
    })
}

pub(super) fn socket_reset(sid: u64) -> bool {
    TCP_REGISTRY.lock().get(&sid).is_none_or(|c| c.rst_received)
}

#[inline]
pub fn alloc_socket_id() -> u64 {
    NEXT_SOCKET_ID.fetch_add(1, Ordering::SeqCst)
}

pub fn create_socket() -> Result<u64, i64> {
    super::tcp_lifecycle::reap_connections();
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
        peer_wnd: 16_384,
        snd_wscale: 0,
        rcv_wscale: 0,
        wscale_enabled: false,
        window_update: (0, 0),
        rx_buffer: VecDeque::new(),
        ooo: OooBuffer::new(),
        tx: TcpTxEngine::new(usize::from(TCP_DEFAULT_MSS)),
        is_eof: false,
        rst_received: false,
        last_error: 0,
        rcv_timeout_ms: 15_000,
        last_advertised_wnd: Arc::new(AtomicU32::new(u16::MAX.into())),
        read_shutdown: false,
        write_shutdown: false,
        user_closed: false,
        close_deadline_ms: 0,
        syn_isn: 0,
        syn_deadline_tsc: 0,
        syn_next_tx_tsc: 0,
        rx_epoch: AtomicU64::new(0),
        tx_epoch: AtomicU64::new(0),
    };
    TCP_REGISTRY.lock().insert(sock_id, conn);
    Ok(sock_id)
}

/// Registers an already-established inbound TCP connection accepted by `tcp_server`.
pub(super) fn insert_accepted_connection(
    segment: &TcpSegment<'_>,
    local_mac: [u8; 6],
    remote_mac: [u8; 6],
    peer_mss: u16,
    snd_wscale: u8,
    rcv_wscale: u8,
) -> Result<u64, i64> {
    let mut registry = TCP_REGISTRY.lock();
    if registry.values().any(|conn| conn.matches(segment)) {
        return Err(-98);
    }
    let sock_id = alloc_socket_id();
    let hdr = &segment.header;
    let mss = usize::from(peer_mss.clamp(TCP_MIN_MSS, TCP_MAX_MSS));
    let wscale_enabled = snd_wscale > 0 || rcv_wscale > 0;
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
        peer_wnd: u32::from(hdr.window) << snd_wscale,
        snd_wscale,
        rcv_wscale,
        wscale_enabled,
        window_update: (hdr.seq_num, hdr.ack_num),
        rx_buffer: VecDeque::new(),
        ooo: OooBuffer::new(),
        tx: TcpTxEngine::new(mss),
        is_eof: false,
        rst_received: false,
        last_error: 0,
        rcv_timeout_ms: 15_000,
        last_advertised_wnd: Arc::new(AtomicU32::new(u16::MAX.into())),
        read_shutdown: false,
        write_shutdown: false,
        user_closed: false,
        close_deadline_ms: 0,
        syn_isn: 0,
        syn_deadline_tsc: 0,
        syn_next_tx_tsc: 0,
        rx_epoch: AtomicU64::new(0),
        tx_epoch: AtomicU64::new(0),
    };
    registry.insert(sock_id, conn);
    Ok(sock_id)
}

pub fn connect(socket_id: u64, remote_ip: [u8; 4], remote_port: u16) -> Result<(), i64> {
    super::tcp_connect::connect_with_mode(socket_id, remote_ip, remote_port, false)
}

pub fn connect_with_mode(
    socket_id: u64,
    remote_ip: [u8; 4],
    remote_port: u16,
    nonblock: bool,
) -> Result<(), i64> {
    super::tcp_connect::connect_with_mode(socket_id, remote_ip, remote_port, nonblock)
}

pub use super::tcp_io::{has_readable, peek_with_mode, recv, recv_with_mode, send, send_with_mode};
pub use super::tcp_lifecycle::{
    close, poll_events, poll_readiness, poll_readiness_cached, service_tcp_timers,
    set_rcv_timeout_ms, socket_addrs, take_last_error,
};
pub(super) use super::tcp_lifecycle::{close_transport, connected_peer, shutdown};
pub use super::tcp_rx::feed_client_socket;
