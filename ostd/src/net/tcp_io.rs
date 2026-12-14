//! Blocking and Non-Blocking TCP Stream Read/Write I/O (`ostd::net::tcp_io`).

use super::arp_ipv4::build_tcp_frame;
use super::tcp_client::{TcpState, TCP_FLAG_ACK, TCP_REGISTRY};
use super::NET_STACK;

/// Transmits a pre-built raw Ethernet frame while holding `NET_STACK` ONLY for the DMA enqueue.
#[inline]
pub(super) fn transmit_raw_frame(frame: &[u8]) -> bool {
    if frame.is_empty() {
        return false;
    }
    NET_STACK.lock().nic.transmit_frame(frame)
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
        let mut window_ack: Option<([u8; 64], usize)> = None;
        let res = {
            let mut registry = TCP_REGISTRY.lock();
            let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
            if !conn.rx_buffer.is_empty() {
                let to_copy = core::cmp::min(out.len(), conn.rx_buffer.len());
                if peek {
                    for (slot, b) in out.iter_mut().zip(conn.rx_buffer.iter().copied()).take(to_copy)
                    {
                        *slot = b;
                    }
                } else {
                    for slot in out.iter_mut().take(to_copy) {
                        *slot = conn.rx_buffer.pop_front().unwrap();
                    }
                    let win = conn.advertised_window_raw();
                    if conn.window_closed
                        && win > 0
                        && matches!(
                            conn.state,
                            TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
                        )
                    {
                        conn.window_closed = false;
                        let mut ack = [0u8; 64];
                        let len = build_tcp_frame(
                            conn.local_mac,
                            conn.remote_mac,
                            conn.local_ip,
                            conn.remote_ip,
                            conn.local_port,
                            conn.remote_port,
                            conn.snd_nxt,
                            conn.rcv_nxt,
                            TCP_FLAG_ACK,
                            win,
                            &[],
                            &mut ack,
                        );
                        window_ack = Some((ack, len));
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
        if let Some((ack, len)) = window_ack {
            let _ = transmit_raw_frame(&ack[..len]);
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
        if super::rx_dispatch::drain_nic_frames(16) == 0 {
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
