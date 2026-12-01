//! Incoming TCP segment reassembly, handshake completion, and flow-control ACK generation (`ostd::net::tcp_rx`).

use super::arp_ipv4::build_tcp_frame;
use super::tcp_client::{
    advertised_window, TcpState, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN,
    TCP_REGISTRY,
};
use super::NET_STACK;

/// Dispatches an incoming TCP packet to any waiting client socket matching `(local_port, remote_ip)`
/// and transmits a TCP `ACK` if handshake completed or new payload bytes / `FIN` arrived.
pub fn feed_client_socket(frame: &[u8]) {
    if frame.len() < 54 {
        return;
    }
    let ip_hdr = &frame[14..];
    let ihl = ((ip_hdr[0] & 0x0F) as usize) * 4;
    if ip_hdr.len() < ihl + 20 {
        return;
    }
    let ip_total_len = (u16::from_be_bytes([ip_hdr[2], ip_hdr[3]]) as usize).min(frame.len() - 14);
    let src_ip = [ip_hdr[12], ip_hdr[13], ip_hdr[14], ip_hdr[15]];
    let tcp_hdr = &ip_hdr[ihl..];
    let src_port = u16::from_be_bytes([tcp_hdr[0], tcp_hdr[1]]);
    let dst_port = u16::from_be_bytes([tcp_hdr[2], tcp_hdr[3]]);
    let seq_num = u32::from_be_bytes([tcp_hdr[4], tcp_hdr[5], tcp_hdr[6], tcp_hdr[7]]);
    let flags = tcp_hdr[13];
    let data_offset = ((tcp_hdr[12] >> 4) as usize) * 4;
    let payload_len = ip_total_len.saturating_sub(ihl + data_offset);

    let mut ack_info = None;
    {
        let mut registry = TCP_REGISTRY.lock();
        for conn in registry.values_mut() {
            if conn.local_port == dst_port
                && (conn.remote_port == src_port || conn.remote_port == 0)
                && (conn.remote_ip == src_ip || conn.remote_ip == [0; 4])
            {
                if (flags & TCP_FLAG_RST) != 0 {
                    conn.rst_received = true;
                    conn.is_eof = true;
                    conn.last_error = if conn.state == TcpState::SynSent { 111 } else { 104 };
                    conn.state = TcpState::Closed;
                    break;
                }
                let mut need_ack = false;
                if conn.state == TcpState::SynSent {
                    if (flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK) {
                        conn.rcv_nxt = seq_num.wrapping_add(1);
                        conn.state = TcpState::Established;
                        need_ack = true;
                    }
                } else {
                    if payload_len > 0 && ihl + data_offset + payload_len <= ip_hdr.len() {
                        let payload = &ip_hdr[ihl + data_offset..ihl + data_offset + payload_len];
                        let diff = seq_num.wrapping_sub(conn.rcv_nxt) as i32;
                        if diff == 0 {
                            if !conn.read_shutdown {
                                conn.rx_buffer.extend(payload.iter().copied());
                            }
                            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(payload_len as u32);
                            need_ack = true;
                        } else if diff < 0 {
                            let overlap = (-diff) as usize;
                            if overlap < payload_len {
                                let fresh = &payload[overlap..];
                                if !conn.read_shutdown {
                                    conn.rx_buffer.extend(fresh.iter().copied());
                                }
                                conn.rcv_nxt = conn.rcv_nxt.wrapping_add(fresh.len() as u32);
                            }
                            need_ack = true;
                        } else {
                            // Out-of-order segment: duplicate ACK requests fast retransmit.
                            need_ack = true;
                        }
                    }
                    if (flags & TCP_FLAG_FIN) != 0 && !conn.is_eof {
                        if seq_num.wrapping_add(payload_len as u32) == conn.rcv_nxt {
                            conn.is_eof = true;
                            conn.state = TcpState::CloseWait;
                            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
                            need_ack = true;
                        }
                    }
                }
                if need_ack && conn.remote_ip != [0; 4] {
                    let lip = if conn.local_ip == [0; 4] { super::current_ipv4() } else { conn.local_ip };
                    let win = advertised_window(conn.rx_buffer.len());
                    conn.window_closed = win < 4096;
                    ack_info = Some((
                        conn.local_mac, conn.remote_mac, lip, conn.remote_ip,
                        conn.local_port, conn.remote_port, conn.snd_nxt, conn.rcv_nxt, win,
                    ));
                }
                break;
            }
        }
    }
    if let Some((lm, rm, lip, rip, lp, rp, seq, ack, win)) = ack_info {
        let mut ack_frame = [0u8; 64];
        let ack_len = build_tcp_frame(lm, rm, lip, rip, lp, rp, seq, ack, TCP_FLAG_ACK, win, &[], &mut ack_frame);
        let mut guard = NET_STACK.lock();
        let _ = guard.nic.transmit_frame(&ack_frame[..ack_len]);
    }
}
