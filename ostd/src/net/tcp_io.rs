//! Blocking and Non-Blocking TCP Stream Read/Write I/O (`ostd::net::tcp_io`).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, Ordering};
use super::arp_ipv4::build_tcp_frame;
use super::tcp_client::{TcpConnection, TcpState, TCP_FLAG_ACK, TCP_REGISTRY};
use super::NET_STACK;

/// Transmits a pre-built raw Ethernet frame while holding `NET_STACK` ONLY for the DMA enqueue.
#[inline]
pub(super) fn transmit_raw_frame(frame: &[u8], window: Option<Advertisement>) -> bool {
    let mut stack = NET_STACK.lock();
    if frame.is_empty() || !stack.nic.transmit_frame(frame) {
        return false;
    }
    if let Some(window) = window {
        window.last.store(window.bytes, Ordering::Release);
    }
    true
}

/// Snapshot with the frame under TCP_REGISTRY. Commit under NET_STACK in
/// actual NIC enqueue order, without ever nesting the two locks.
pub(super) struct Advertisement {
    last: Arc<AtomicU32>,
    bytes: u32,
}

impl Advertisement {
    pub(super) fn new(conn: &TcpConnection) -> Self {
        Self {
            last: conn.last_advertised_wnd.clone(),
            // The SYN window is never scaled, including a reconnect.
            bytes: if conn.state == TcpState::SynSent {
                u32::from(u16::MAX)
            } else {
                conn.rcv_window_bytes()
            },
        }
    }

    pub(super) fn send(self, frame: &[u8]) -> bool {
        transmit_raw_frame(frame, Some(self))
    }
}

pub(super) struct Ack {
    frame: [u8; 64],
    len: usize,
    window: Advertisement,
}

impl Ack {
    pub(super) fn new(conn: &TcpConnection) -> Self {
        let mut frame = [0; 64];
        let len = build_tcp_frame(
            conn.local_mac, conn.remote_mac, conn.local_ip, conn.remote_ip,
            conn.local_port, conn.remote_port, conn.snd_nxt, conn.rcv_nxt,
            TCP_FLAG_ACK, conn.advertised_window_raw(), &[], &mut frame,
        );
        Self { frame, len, window: Advertisement::new(conn) }
    }

    pub(super) fn send(self) {
        self.window.send(&self.frame[..self.len]);
    }
}

/// Transmits payload data over an established TCP connection (loopback or wire DMA).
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
                if crate::scheduler::has_pending_caught_signal()
                    || crate::scheduler::has_pending_fatal_signal()
                {
                    return Err(-4); // -EINTR
                }
                super::tcp_client::service_tcp_timers();
                if super::rx_dispatch::drain_nic_frames(64) == 0 {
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

/// Reads received stream data from the TCP buffer (loopback or wire IRQ-driven RX).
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
    let rx_dl = if timeout_ms == 0 {
        u64::MAX
    } else {
        crate::time::tsc_deadline_ms(timeout_ms)
    };
    let mut drained_once = false;
    loop {
        let mut window_ack = None;
        let mut woke_ooo = false;
        let res = {
            let mut registry = TCP_REGISTRY.lock();
            let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
            if !conn.rx_buffer.is_empty() {
                let to_copy = core::cmp::min(out.len(), conn.rx_buffer.len());
                let (a, b) = conn.rx_buffer.as_slices();
                let first = a.len().min(to_copy);
                out[..first].copy_from_slice(&a[..first]);
                out[first..to_copy].copy_from_slice(&b[..to_copy - first]);
                if !peek {
                    conn.rx_buffer.drain(..to_copy);
                    if !conn.ooo.is_empty() || conn.ooo.fin_seq().is_some() {
                        let rx_cap = conn.rx_capacity();
                        let (drained, fin_reached) = conn.ooo.drain_contiguous(
                            &mut conn.rcv_nxt,
                            &mut conn.rx_buffer,
                            rx_cap,
                            false,
                        );
                        if drained > 0 {
                            conn.bump_rx_epoch();
                            woke_ooo = true;
                            window_ack = Some(Ack::new(conn));
                        }
                        if fin_reached {
                            conn.is_eof = true;
                            conn.bump_rx_epoch();
                            woke_ooo = true;
                            let now_ms = super::tcp_client::tcp_now_ms();
                            match conn.state {
                                TcpState::Established => conn.state = TcpState::CloseWait,
                                TcpState::FinWait1 => {
                                    if conn.snd_una == conn.snd_nxt {
                                        conn.enter_time_wait(now_ms);
                                    } else {
                                        conn.state = TcpState::Closing;
                                    }
                                }
                                TcpState::FinWait2 => conn.enter_time_wait(now_ms),
                                _ => {}
                            }
                            window_ack = Some(Ack::new(conn));
                        }
                    }
                    if window_ack.is_none() && conn.window_update_due() {
                        window_ack = Some(Ack::new(conn));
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
        if let Some(ack) = window_ack {
            ack.send();
        }
        if woke_ooo {
            crate::scheduler::wake_io_waiters();
        }
        if let Some(r) = res {
            return r;
        }
        if nonblock {
            if drained_once {
                return Err(-11); // -EAGAIN
            }
            drained_once = true;
            let _ = super::rx_dispatch::drain_nic_frames(64);
            super::tcp_client::service_tcp_timers();
            continue;
        }
        if crate::scheduler::has_pending_caught_signal()
            || crate::scheduler::has_pending_fatal_signal()
        {
            return Err(-4); // -EINTR
        }
        if rx_dl != u64::MAX && crate::time::tsc_expired(rx_dl) {
            return Err(-11); // -EAGAIN (never fake EOF on timeout)
        }
        let nic_ep = super::hal::irq_epoch();
        super::tcp_client::service_tcp_timers();
        if super::rx_dispatch::drain_nic_frames(64) == 0 {
            let _ = super::rx_dispatch::wait_net_irq_brief(nic_ep, rx_dl);
        }
    }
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
