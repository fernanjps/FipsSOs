//! Non-blocking TCP transmission with bounded retransmission queue, MSS, and AIMD `cwnd`.

use super::arp_ipv4::build_tcp_frame;
use super::tcp_client::{
    tcp_now_ms, TcpConnection, TcpState, TCP_FLAG_ACK, TCP_FLAG_PSH, TCP_REGISTRY,
};
use super::tcp_io::Advertisement;

/// TCP payload ceiling for Ethernet/IPv4 (1460-byte standard MSS; `TCP_SERVER_MSS` preserved for compat).
pub const TCP_SERVER_MSS: usize = 1460;

#[derive(Debug, Clone, Copy)]
pub struct TcpTxStatus {
    pub snd_una: u32,
    pub snd_nxt: u32,
    pub peer_wnd: u16,
    pub rst_received: bool,
    pub is_eof: bool,
    pub open_for_write: bool,
}

pub fn tx_status(socket_id: u64) -> Option<TcpTxStatus> {
    if super::loopback::is_loopback_socket(socket_id) {
        return Some(TcpTxStatus {
            snd_una: 0,
            snd_nxt: 0,
            peer_wnd: u16::MAX,
            rst_received: false,
            is_eof: false,
            open_for_write: true,
        });
    }
    let registry = TCP_REGISTRY.lock();
    let conn = registry.get(&socket_id)?;
    Some(TcpTxStatus {
        snd_una: conn.snd_una,
        snd_nxt: conn.snd_nxt,
        peer_wnd: conn.peer_wnd.min(u32::from(u16::MAX)) as u16,
        rst_received: conn.rst_received,
        is_eof: conn.is_eof,
        open_for_write: check_write(conn).is_ok(),
    })
}

/// Sends up to one MSS-sized segment, queuing it in the retransmission engine before releasing locks.
pub fn send_segment_windowed(socket_id: u64, data: &[u8]) -> Result<usize, i64> {
    if data.is_empty() {
        return Ok(0);
    }
    if super::loopback::is_loopback_socket(socket_id) {
        return super::loopback::tcp_send(socket_id, data);
    }

    let now_ms = tcp_now_ms();
    let mut frame = [0u8; 54 + TCP_SERVER_MSS];
    let (frame_len, payload_len, window) = {
        let mut registry = TCP_REGISTRY.lock();
        let conn = registry.get_mut(&socket_id).ok_or(-9i64)?;
        check_write(conn)?;
        let seg_mss = conn.tx.mss.min(TCP_SERVER_MSS);
        let len = conn.send_window().min(seg_mss).min(data.len());
        if len == 0 {
            return Ok(0);
        }
        let seq = conn.snd_nxt;
        if !conn.tx.enqueue(seq, &data[..len], false, now_ms) {
            return Ok(0);
        }
        let flen = build_data_frame(conn, seq, &data[..len], &mut frame);
        conn.snd_nxt = conn.snd_nxt.wrapping_add(len as u32);
        (flen, len, Advertisement::new(conn))
    };

    // Transmit outside `TCP_REGISTRY`. Even if the NIC TX ring is momentarily saturated,
    // the segment is safely queued in `conn.tx` and will be retransmitted by RTO / Fast Retransmit.
    let _ = window.send(&frame[..frame_len]);
    Ok(payload_len)
}

/// Retransmits only bytes still outstanding and inside the current advertised window.
pub fn retransmit_segment(socket_id: u64, seq: u32, data: &[u8]) -> Result<bool, i64> {
    if data.is_empty() || super::loopback::is_loopback_socket(socket_id) {
        return Ok(false);
    }
    let mut frame = [0u8; 54 + TCP_SERVER_MSS];
    let (frame_len, window) = {
        let registry = TCP_REGISTRY.lock();
        let conn = registry.get(&socket_id).ok_or(-9i64)?;
        check_write(conn)?;
        let offset = seq.wrapping_sub(conn.snd_una) as usize;
        let in_flight = conn.snd_nxt.wrapping_sub(conn.snd_una) as usize;
        let limit = in_flight.min(conn.peer_wnd as usize);
        let len = limit
            .saturating_sub(offset)
            .min(conn.tx.mss.min(TCP_SERVER_MSS))
            .min(data.len());
        if len == 0 {
            return Ok(false);
        }
        (build_data_frame(conn, seq, &data[..len], &mut frame), Advertisement::new(conn))
    };
    Ok(window.send(&frame[..frame_len]))
}

fn check_write(conn: &TcpConnection) -> Result<(), i64> {
    if conn.rst_received {
        return Err(-104);
    }
    if conn.write_shutdown {
        return Err(-32);
    }
    if conn.state == TcpState::SynSent {
        return Err(-11); // -EAGAIN while non-blocking handshake is in progress
    }
    if !matches!(conn.state, TcpState::Established | TcpState::CloseWait) {
        return Err(-107);
    }
    Ok(())
}

fn build_data_frame(conn: &TcpConnection, seq: u32, data: &[u8], frame: &mut [u8]) -> usize {
    build_tcp_frame(
        conn.local_mac,
        conn.remote_mac,
        conn.local_ip,
        conn.remote_ip,
        conn.local_port,
        conn.remote_port,
        seq,
        conn.rcv_nxt,
        TCP_FLAG_PSH | TCP_FLAG_ACK,
        conn.advertised_window_raw(),
        data,
        frame,
    )
}
