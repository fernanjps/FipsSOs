//! Non-blocking windowed multi-segment TCP transmission & retransmission (`ostd::net::tcp_tx`).

use super::arp_ipv4::build_tcp_frame;
use super::tcp_client::{
    advertised_window, TcpState, TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_REGISTRY,
};
use super::NET_STACK;

/// Safe per-segment TCP payload size (below 1460-byte Ethernet/IPv4 MSS).
pub const TCP_SERVER_MSS: usize = 1400;

/// Snapshot of a TCP connection's send-side progress and health.
#[derive(Debug, Clone, Copy)]
pub struct TcpTxStatus {
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub peer_wnd: u16,
    pub rst_received: bool,
    pub is_eof: bool,
    pub open_for_write: bool,
}

/// Returns current transmit progress `(snd_una, snd_nxt, peer_wnd, rst, eof)` for `socket_id`.
pub fn tx_status(socket_id: u64) -> Option<TcpTxStatus> {
    if super::loopback::is_loopback_socket(socket_id) {
        return Some(TcpTxStatus {
            snd_una: 0,
            snd_nxt: 0,
            peer_wnd: 65535,
            rst_received: false,
            is_eof: false,
            open_for_write: true,
        });
    }
    let registry = TCP_REGISTRY.try_lock()?;
    let conn = registry.get(&socket_id)?;
    Some(TcpTxStatus {
        snd_una: conn.snd_una,
        snd_nxt: conn.snd_nxt,
        peer_wnd: conn.peer_wnd,
        rst_received: conn.rst_received,
        is_eof: conn.is_eof,
        open_for_write: matches!(conn.state, TcpState::Established | TcpState::CloseWait)
            && !conn.rst_received,
    })
}

/// Sends up to one MSS-sized segment (`<= 1400 B`) respecting the peer's advertised window
/// and in-flight unacknowledged byte limit. Returns `Ok(0)` when the send window is full.
pub fn send_segment_windowed(socket_id: u64, data: &[u8]) -> Result<usize, i64> {
    if data.is_empty() {
        return Ok(0);
    }
    if super::loopback::is_loopback_socket(socket_id) {
        return super::loopback::tcp_send(socket_id, data);
    }

    let seg_info = {
        let mut registry = TCP_REGISTRY.lock();
        let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
        if conn.rst_received {
            return Err(-104); // -ECONNRESET
        }
        if !matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
            return Err(-107); // -ENOTCONN
        }
        let eff_wnd = (conn.peer_wnd as usize).clamp(TCP_SERVER_MSS, 16384);
        let in_flight = conn.snd_nxt.wrapping_sub(conn.snd_una) as usize;
        if in_flight >= eff_wnd {
            return Ok(0);
        }
        let avail = eff_wnd.saturating_sub(in_flight).min(TCP_SERVER_MSS).min(data.len());
        if avail == 0 {
            return Ok(0);
        }
        let seq = conn.snd_nxt;
        let lip = if conn.local_ip == [0; 4] {
            super::current_ipv4()
        } else {
            conn.local_ip
        };
        let win = advertised_window(conn.rx_buffer.len());
        (
            conn.local_mac,
            conn.remote_mac,
            lip,
            conn.remote_ip,
            conn.local_port,
            conn.remote_port,
            seq,
            conn.rcv_nxt,
            win,
            avail,
        )
    };

    let (lm, rm, lip, rip, lp, rp, seq, ack, win, avail) = seg_info;
    let mut frame = [0u8; 54 + TCP_SERVER_MSS];
    let wire_len = build_tcp_frame(
        lm,
        rm,
        lip,
        rip,
        lp,
        rp,
        seq,
        ack,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        win,
        &data[..avail],
        &mut frame,
    );
    let sent = {
        let mut guard = NET_STACK.lock();
        guard.nic.transmit_frame(&frame[..wire_len])
    };
    if !sent {
        return Ok(0);
    }

    let mut registry = TCP_REGISTRY.lock();
    if let Some(conn) = registry.get_mut(&socket_id) {
        conn.snd_nxt = conn.snd_nxt.wrapping_add(avail as u32);
        conn.last_activity_tsc = super::read_tsc();
    }
    Ok(avail)
}

/// Retransmits an already-sent unacknowledged segment starting at `seq` without advancing `snd_nxt`.
pub fn retransmit_segment(socket_id: u64, seq: u32, data: &[u8]) -> Result<bool, i64> {
    if data.is_empty() || super::loopback::is_loopback_socket(socket_id) {
        return Ok(false);
    }
    let chunk_len = data.len().min(TCP_SERVER_MSS);
    let seg_info = {
        let registry = TCP_REGISTRY.lock();
        let conn = registry.get(&socket_id).ok_or(-9i64)?;
        if conn.rst_received || !matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
            return Err(-104);
        }
        let lip = if conn.local_ip == [0; 4] {
            super::current_ipv4()
        } else {
            conn.local_ip
        };
        (
            conn.local_mac,
            conn.remote_mac,
            lip,
            conn.remote_ip,
            conn.local_port,
            conn.remote_port,
            conn.rcv_nxt,
            advertised_window(conn.rx_buffer.len()),
        )
    };
    let (lm, rm, lip, rip, lp, rp, ack, win) = seg_info;
    let mut frame = [0u8; 54 + TCP_SERVER_MSS];
    let wire_len = build_tcp_frame(
        lm,
        rm,
        lip,
        rip,
        lp,
        rp,
        seq,
        ack,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        win,
        &data[..chunk_len],
        &mut frame,
    );
    let sent = {
        let mut guard = NET_STACK.lock();
        guard.nic.transmit_frame(&frame[..wire_len])
    };
    Ok(sent)
}
