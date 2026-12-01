//! Incoming TCP handshake, in-order delivery, and flow-control acknowledgments.

use super::arp_ipv4::{build_tcp_frame, parse_tcp_segment, TcpParsedHeader};
use super::tcp_client::{
    advertised_window, TcpConnection, TcpState, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST,
    TCP_FLAG_SYN, TCP_REGISTRY,
};
use super::NET_STACK;

/// Returns whether to ACK this segment after applying any valid state change.
fn receive_segment(conn: &mut TcpConnection, hdr: TcpParsedHeader, payload: &[u8]) -> bool {
    let ack = hdr.flags & TCP_FLAG_ACK != 0;
    let syn = hdr.flags & TCP_FLAG_SYN != 0;
    let fin = hdr.flags & TCP_FLAG_FIN != 0;
    let rst = hdr.flags & TCP_FLAG_RST != 0;

    conn.last_activity_tsc = super::read_tsc();
    if conn.state == TcpState::SynSent {
        if !ack || hdr.ack_num != conn.snd_nxt {
            return false;
        }
        if rst {
            conn.reset(111); // ECONNREFUSED
        } else if syn && !fin {
            conn.snd_una = hdr.ack_num;
            conn.peer_wnd = hdr.window.max(1460);
            conn.rcv_nxt = hdr.seq_num.wrapping_add(1);
            conn.state = TcpState::Established;
            return true;
        }
        return false;
    }
    if rst {
        if hdr.seq_num == conn.rcv_nxt
            || hdr.seq_num.wrapping_sub(conn.rcv_nxt) < u32::from(advertised_window(conn.rx_buffer.len()))
        {
            conn.reset(104); // ECONNRESET
        }
        return false;
    }
    if !ack || hdr.ack_num.wrapping_sub(conn.snd_nxt) as i32 > 0 {
        return false;
    }
    conn.peer_wnd = hdr.window;
    let ack_delta = hdr.ack_num.wrapping_sub(conn.snd_una) as i32;
    let max_delta = conn.snd_nxt.wrapping_sub(conn.snd_una) as i32;
    if ack_delta > 0 && ack_delta <= max_delta {
        conn.snd_una = hdr.ack_num;
    }
    if syn {
        // A retransmitted SYN-ACK may mean the peer missed our handshake ACK.
        return hdr.seq_num.wrapping_add(1) == conn.rcv_nxt;
    }
    if conn.state == TcpState::Established {
        // Distances within one packet work across u32 wrap. A segment ahead of RCV.NXT
        // has a large backward distance and leaves the receive buffer untouched.
        let overlap = conn.rcv_nxt.wrapping_sub(hdr.seq_num) as usize;
        if let Some(fresh) = payload.get(overlap..) {
            let accepted = if conn.read_shutdown {
                fresh.len()
            } else {
                let len = fresh.len().min(advertised_window(conn.rx_buffer.len()) as usize);
                if conn.rx_buffer.try_reserve(len).is_ok() {
                    conn.rx_buffer.extend(&fresh[..len]);
                    len
                } else {
                    0
                }
            };
            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(accepted as u32);
        }
        if fin && hdr.seq_num.wrapping_add(payload.len() as u32) == conn.rcv_nxt {
            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
            conn.is_eof = true;
            conn.state = TcpState::CloseWait;
        }
    }
    // Repeat the cumulative ACK for out-of-order bytes, retransmissions and FINs.
    fin || !payload.is_empty()
}

/// Dispatches a validated segment to its local and remote IPv4/port tuple.
/// Returns `true` if an active `TcpConnection` matched the 4-tuple.
pub fn feed_client_socket(frame: &[u8]) -> bool {
    let Some((src_ip, dst_ip, src_port, dst_port, hdr, payload)) = parse_tcp_segment(frame) else {
        return false;
    };
    let ack_info = {
        let mut registry = TCP_REGISTRY.lock();
        let Some(conn) = registry.values_mut().find(|conn| {
            conn.state != TcpState::Closed
                && conn.local_port == dst_port && conn.local_ip == dst_ip
                && conn.remote_port == src_port && conn.remote_ip == src_ip
        }) else {
            return false;
        };
        if !receive_segment(conn, hdr, payload) {
            return true;
        }
        let win = advertised_window(conn.rx_buffer.len());
        conn.window_closed = win == 0;
        (conn.local_mac, conn.remote_mac, conn.snd_nxt, conn.rcv_nxt, win)
    };
    let (lm, rm, seq, ack, win) = ack_info;
    let mut ack_frame = [0u8; 64];
    let ack_len = build_tcp_frame(lm, rm, dst_ip, src_ip, dst_port, src_port, seq, ack, TCP_FLAG_ACK, win, &[], &mut ack_frame);
    let _ = NET_STACK.lock().nic.transmit_frame(&ack_frame[..ack_len]);
    true
}
