//! TCP Orderly Teardown (`FIN_WAIT_1`/`FIN_WAIT_2`/`TIME_WAIT`), Timers, and Poll Readiness.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use super::arp_ipv4::build_tcp_frame;
use super::tcp_client::{
    tcp_now_ms, TcpConnection, TcpState, CLOSING_TIMEOUT_MS, TCP_FLAG_ACK, TCP_FLAG_FIN,
    TCP_FLAG_PSH, TCP_REGISTRY,
};
use super::tcp_io::{Ack, Advertisement};
use super::tcp_proto::RtoAction;

const MAX_ORPHAN_SOCKETS: usize = 128;

fn prepare_fin(conn: &mut TcpConnection, now_ms: u64) -> Option<([u8; 64], usize, Advertisement)> {
    let mut frame = [0u8; 64];
    let seq = conn.snd_nxt;
    let len = build_tcp_frame(
        conn.local_mac,
        conn.remote_mac,
        conn.local_ip,
        conn.remote_ip,
        conn.local_port,
        conn.remote_port,
        seq,
        conn.rcv_nxt,
        TCP_FLAG_FIN | TCP_FLAG_ACK,
        conn.advertised_window_raw(),
        &[],
        &mut frame,
    );
    if !conn.tx.enqueue(seq, &[], true, now_ms) {
        return None;
    }
    conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
    conn.write_shutdown = true;
    conn.close_deadline_ms = now_ms.saturating_add(CLOSING_TIMEOUT_MS);
    conn.state = match conn.state {
        TcpState::Established => TcpState::FinWait1,
        TcpState::CloseWait => TcpState::LastAck,
        other => other,
    };
    conn.bump_tx_epoch();
    Some((frame, len, Advertisement::new(conn)))
}

pub(super) fn shutdown(socket_id: u64, read: bool, write: bool) -> Result<(), i64> {
    if super::loopback::is_loopback_socket(socket_id) {
        return super::loopback::tcp_shutdown(socket_id, read, write);
    }
    let fin_pkt = {
        let mut registry = TCP_REGISTRY.lock();
        let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
        if !matches!(
            conn.state,
            TcpState::Established | TcpState::CloseWait | TcpState::FinWait1 | TcpState::FinWait2
        ) {
            return Err(-107);
        }
        let pkt = if write && !conn.write_shutdown {
            Some(prepare_fin(conn, tcp_now_ms()).ok_or(-12i64)?)
        } else {
            None
        };
        if read {
            conn.read_shutdown = true;
            conn.rx_buffer.clear();
            conn.ooo.clear();
            conn.bump_rx_epoch();
        }
        pkt
    };
    if let Some((frame, len, window)) = fin_pkt {
        window.send(&frame[..len]); // queued for RTO
    }
    crate::scheduler::wake_io_waiters();
    Ok(())
}

pub fn close(socket_id: u64) -> Result<(), i64> {
    super::tcp_server::unbind(socket_id);
    close_transport(socket_id);
    Ok(())
}

pub(super) fn close_transport(socket_id: u64) {
    let now_ms = tcp_now_ms();
    let fin_pkt = {
        let mut registry = TCP_REGISTRY.lock();
        if let Some(conn) = registry.get_mut(&socket_id) {
            conn.user_closed = true;
            conn.read_shutdown = true;
            conn.rx_buffer = VecDeque::new();
            conn.ooo.clear();
            match conn.state {
                TcpState::Closed | TcpState::SynSent => {
                    registry.remove(&socket_id);
                    None
                }
                TcpState::Established | TcpState::CloseWait if !conn.write_shutdown => {
                    let pkt = prepare_fin(conn, now_ms);
                    if pkt.is_none() {
                        registry.remove(&socket_id);
                    }
                    pkt
                }
                TcpState::FinWait1 | TcpState::FinWait2 | TcpState::Closing | TcpState::LastAck => {
                    if conn.close_deadline_ms == 0 {
                        conn.close_deadline_ms = now_ms.saturating_add(CLOSING_TIMEOUT_MS);
                    }
                    None
                }
                TcpState::TimeWait => None,
                _ => {
                    registry.remove(&socket_id);
                    None
                }
            }
        } else {
            drop(registry);
            super::loopback::tcp_close(socket_id);
            return;
        }
    };
    if let Some((frame, len, window)) = fin_pkt {
        window.send(&frame[..len]);
    }
    reap_connections();
}

/// Removes expired `TIME_WAIT` / orphan closing connections and caps orphan table growth.
pub(super) fn reap_connections() {
    let now_ms = tcp_now_ms();
    let Some(mut registry) = TCP_REGISTRY.try_lock() else {
        return;
    };
    registry.retain(|_, c| {
        if c.state == TcpState::Closed && c.user_closed {
            return false;
        }
        if c.state == TcpState::TimeWait && now_ms >= c.close_deadline_ms {
            return !c.user_closed;
        }
        if c.user_closed
            && matches!(
                c.state,
                TcpState::FinWait1 | TcpState::FinWait2 | TcpState::Closing | TcpState::LastAck
            )
            && c.close_deadline_ms != 0
            && now_ms >= c.close_deadline_ms
        {
            return false;
        }
        true
    });
    let orphans: usize = registry.values().filter(|c| c.user_closed).count();
    if orphans > MAX_ORPHAN_SOCKETS {
        let mut to_drop = orphans - MAX_ORPHAN_SOCKETS;
        registry.retain(|_, c| {
            if to_drop > 0 && c.user_closed {
                to_drop -= 1;
                false
            } else {
                true
            }
        });
    }
}

/// Services RFC 6298 RTO timers, `SynSent` retries, window updates, and `TIME_WAIT` timeouts.
pub fn service_tcp_timers() {
    let now_ms = tcp_now_ms();
    let mut retx_frames = Vec::new();
    let mut syn_frames: Vec<([u8; 128], usize, Advertisement)> = Vec::new();
    let mut updates: Vec<Ack> = Vec::new();
    let mut woke_any = false;
    {
        let Some(mut registry) = TCP_REGISTRY.try_lock() else {
            return;
        };
        for conn in registry.values_mut() {
            if conn.state == TcpState::SynSent {
                if conn.syn_deadline_tsc != 0 && crate::time::tsc_expired(conn.syn_deadline_tsc) {
                    conn.reset(110); // ETIMEDOUT
                    woke_any = true;
                } else if conn.syn_next_tx_tsc != 0
                    && crate::time::tsc_expired(conn.syn_next_tx_tsc)
                    && syn_frames.len() < 16
                {
                    let mut frame = [0u8; 128];
                    let len = super::tcp_connect::build_syn_frame(conn, &mut frame);
                    if syn_frames.try_reserve(1).is_ok() {
                        syn_frames.push((frame, len, Advertisement::new(conn)));
                        conn.syn_next_tx_tsc = crate::time::tsc_deadline_ms(1_000);
                    }
                }
                continue;
            }
            // Retry window updates across up to 16 active connections per pass so concurrent
            // streaming tabs never starve each other's flow control.
            if updates.len() < 16 && conn.window_update_due() && updates.try_reserve(1).is_ok() {
                updates.push(Ack::new(conn));
            }
            if conn.state == TcpState::TimeWait && now_ms >= conn.close_deadline_ms {
                conn.state = TcpState::Closed;
                conn.bump_rx_epoch();
                woke_any = true;
                continue;
            }
            if !matches!(
                conn.state,
                TcpState::Established
                    | TcpState::FinWait1
                    | TcpState::Closing
                    | TcpState::CloseWait
                    | TcpState::LastAck
            ) {
                continue;
            }
            match conn.tx.check_rto(now_ms) {
                RtoAction::None => {}
                RtoAction::AbortTimeout => {
                    conn.reset(110); // ETIMEDOUT
                    woke_any = true;
                }
                RtoAction::Retransmit => {
                    if let Some((seq, payload, has_fin)) = conn.tx.head_segment() {
                        let flags = TCP_FLAG_ACK
                            | if !payload.is_empty() { TCP_FLAG_PSH } else { 0 }
                            | if has_fin { TCP_FLAG_FIN } else { 0 };
                        let mut frame = Vec::new();
                        let need = 54 + payload.len();
                        if frame.try_reserve_exact(need).is_ok() {
                            frame.resize(need, 0);
                            let len = build_tcp_frame(
                                conn.local_mac,
                                conn.remote_mac,
                                conn.local_ip,
                                conn.remote_ip,
                                conn.local_port,
                                conn.remote_port,
                                seq,
                                conn.rcv_nxt,
                                flags,
                                conn.advertised_window_raw(),
                                payload,
                                &mut frame,
                            );
                            frame.truncate(len);
                            if retx_frames.try_reserve(1).is_ok() {
                                retx_frames.push((Advertisement::new(conn), frame));
                            }
                        }
                    }
                }
            }
        }
    }
    for ack in updates {
        ack.send();
    }
    for (frame, len, window) in syn_frames {
        window.send(&frame[..len]);
    }
    for (window, frame) in retx_frames {
        window.send(&frame);
    }
    reap_connections();
    if woke_any {
        crate::scheduler::wake_io_waiters();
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
    matches!(
        conn.state,
        TcpState::Established | TcpState::CloseWait | TcpState::FinWait1 | TcpState::FinWait2
    )
    .then_some((conn.remote_ip, conn.remote_port))
}

pub fn poll_readiness_cached(socket_id: u64) -> (u32, [u64; 2]) {
    const POLLIN: u32 = 0x0001;
    const POLLOUT: u32 = 0x0004;
    const POLLERR: u32 = 0x0008;
    const POLLHUP: u32 = 0x0010;
    const POLLRDHUP: u32 = 0x2000;
    let registry = TCP_REGISTRY.lock();
    let Some(c) = registry.get(&socket_id) else {
        return (POLLHUP | POLLERR, [0, 0]);
    };
    let epochs = c.epochs();
    if c.state == TcpState::SynSent {
        return (0, epochs);
    }
    let mut ev = 0u32;
    let rdhup = if c.is_eof || c.read_shutdown { POLLRDHUP } else { 0 };
    match c.state {
        TcpState::Closed => {
            if !c.rx_buffer.is_empty() || c.is_eof {
                ev |= POLLIN;
            }
            ev |= POLLHUP | rdhup;
            if c.rst_received || c.last_error != 0 {
                ev |= POLLERR | POLLOUT;
            }
        }
        TcpState::Established | TcpState::CloseWait => {
            if !c.rx_buffer.is_empty() || c.is_eof || c.read_shutdown {
                ev |= POLLIN;
            }
            if !c.write_shutdown && c.send_window() > 0 {
                ev |= POLLOUT;
            }
            ev |= rdhup;
            if c.is_eof && c.write_shutdown {
                ev |= POLLHUP;
            }
            if c.last_error != 0 {
                ev |= POLLERR;
            }
        }
        TcpState::FinWait1 | TcpState::FinWait2 => {
            if !c.rx_buffer.is_empty() || c.is_eof || c.read_shutdown {
                ev |= POLLIN;
            }
            ev |= rdhup;
            if c.is_eof {
                ev |= POLLHUP;
            }
            if c.last_error != 0 {
                ev |= POLLERR;
            }
        }
        TcpState::Closing | TcpState::TimeWait | TcpState::LastAck => {
            if !c.rx_buffer.is_empty() || c.is_eof {
                ev |= POLLIN;
            }
            ev |= POLLHUP | rdhup;
            if c.last_error != 0 {
                ev |= POLLERR;
            }
        }
        TcpState::SynSent => {}
    }
    (ev, epochs)
}

pub fn poll_readiness(socket_id: u64) -> (u32, [u64; 2]) {
    super::tcp_connect::advance_syn_sent(socket_id);
    service_tcp_timers();
    poll_readiness_cached(socket_id)
}

pub fn poll_events(socket_id: u64) -> u32 {
    poll_readiness(socket_id).0
}

pub fn set_rcv_timeout_ms(socket_id: u64, ms: u64) {
    if super::loopback::is_loopback_socket(socket_id) {
        super::loopback::tcp_set_rcv_timeout_ms(socket_id, ms);
        return;
    }
    if let Some(c) = TCP_REGISTRY.lock().get_mut(&socket_id) {
        c.rcv_timeout_ms = if ms == 0 { 0 } else { ms.clamp(10, 300_000) };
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
