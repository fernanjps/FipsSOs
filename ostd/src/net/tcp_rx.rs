//! Incoming TCP handshake, in-order delivery, and flow-control acknowledgments.

use super::arp_ipv4::{build_tcp_frame, parse_tcp_segment, TcpSegment};
use super::tcp_client::{
    advertised_window, TcpConnection, TcpState, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST,
    TCP_FLAG_SYN, TCP_REGISTRY,
};
use super::NET_STACK;

/// Returns whether to send a cumulative ACK.
fn receive_segment(conn: &mut TcpConnection, segment: &TcpSegment<'_>) -> bool {
    let hdr = &segment.header;
    let payload = segment.payload;
    let ack = hdr.flags & TCP_FLAG_ACK != 0;
    let syn = hdr.flags & TCP_FLAG_SYN != 0;
    let fin = hdr.flags & TCP_FLAG_FIN != 0;
    let rst = hdr.flags & TCP_FLAG_RST != 0;

    if conn.state == TcpState::SynSent {
        if !ack || hdr.ack_num != conn.snd_nxt {
            return false;
        }
        if rst {
            conn.reset(111); // ECONNREFUSED
        } else if syn && !fin {
            conn.snd_una = hdr.ack_num;
            conn.peer_wnd = hdr.window;
            conn.window_update = (hdr.seq_num, hdr.ack_num);
            conn.rcv_nxt = hdr.seq_num.wrapping_add(1);
            conn.state = TcpState::Established;
            return true;
        }
        return false;
    }

    let seq_delta = hdr.seq_num.wrapping_sub(conn.rcv_nxt);
    let window = u32::from(advertised_window(conn.rx_buffer.len()));
    if rst {
        if seq_delta == 0 {
            conn.reset(104); // ECONNRESET
        }
        return seq_delta != 0 && seq_delta < window;
    }
    if syn {
        // The peer may retransmit its SYN-ACK if our last handshake ACK was lost.
        return ack && hdr.seq_num.wrapping_add(1) == conn.rcv_nxt;
    }

    let overlap = conn.rcv_nxt.wrapping_sub(hdr.seq_num) as usize;
    let seg_len = payload.len() + usize::from(fin);
    let acceptable = if window == 0 {
        seq_delta == 0 && seg_len == 0
    } else {
        seq_delta < window || overlap < seg_len
    };
    if !acceptable || !ack {
        return !acceptable;
    }
    if hdr.ack_num.wrapping_sub(conn.snd_nxt) as i32 > 0 {
        return true;
    }

    let in_flight = conn.snd_nxt.wrapping_sub(conn.snd_una);
    if hdr.ack_num.wrapping_sub(conn.snd_una) <= in_flight {
        conn.snd_una = hdr.ack_num;
        let (last_seq, last_ack) = conn.window_update;
        if hdr.seq_num.wrapping_sub(last_seq) as i32 > 0
            || (hdr.seq_num == last_seq && hdr.ack_num.wrapping_sub(last_ack) as i32 >= 0)
        {
            conn.peer_wnd = hdr.window;
            conn.window_update = (hdr.seq_num, hdr.ack_num);
        }
    }

    if conn.state == TcpState::Established {
        if let Some(fresh) = payload.get(overlap..) {
            let mut accepted = fresh.len().min(window as usize);
            if !conn.read_shutdown {
                if conn.rx_buffer.try_reserve(accepted).is_ok() {
                    conn.rx_buffer.extend(&fresh[..accepted]);
                } else {
                    accepted = 0;
                }
            }
            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(accepted as u32);
        }
        let fin_seq = hdr.seq_num.wrapping_add(payload.len() as u32);
        if fin && fin_seq == conn.rcv_nxt && seq_delta.wrapping_add(payload.len() as u32) < window {
            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
            conn.is_eof = true;
            conn.state = TcpState::CloseWait;
        }
    }
    fin || !payload.is_empty()
}

/// Dispatches a validated segment to its exact local and remote IPv4/port tuple.
pub(super) fn feed_client_segment(segment: &TcpSegment<'_>) -> bool {
    let mut registry = TCP_REGISTRY.lock();
    let Some(conn) = registry.values_mut().find(|conn| conn.matches(segment)) else {
        return false;
    };
    if receive_segment(conn, segment) {
        let win = advertised_window(conn.rx_buffer.len());
        conn.window_closed = win == 0;
        let mut frame = [0u8; 64];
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
            &mut frame,
        );
        let _ = NET_STACK.lock().nic.transmit_frame(&frame[..len]);
    }
    true
}

pub fn feed_client_socket(frame: &[u8]) -> bool {
    parse_tcp_segment(frame).is_some_and(|segment| feed_client_segment(&segment))
}
