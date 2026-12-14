//! Incoming TCP handshake, Out-of-Order RX reassembly, Fast Retransmit, and RFC 9293 teardown.

use alloc::vec::Vec;

use super::arp_ipv4::{build_tcp_frame, parse_tcp_segment, TcpSegment};
use super::tcp_client::{
    tcp_now_ms, TcpConnection, TcpState, CLOSING_TIMEOUT_MS, TCP_FLAG_ACK, TCP_FLAG_FIN,
    TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_REGISTRY, TIME_WAIT_MS,
};
use super::tcp_io::transmit_raw_frame;
use super::tcp_proto::{
    seq_ge, seq_gt, seq_lt, AckAction, TCP_DEFAULT_MSS, TCP_LOCAL_WSCALE,
};

struct RxOutcome {
    send_ack: bool,
    fast_retx: bool,
    woke: bool,
}

fn build_head_retx_frame(conn: &TcpConnection) -> Option<Vec<u8>> {
    let (seq, payload, has_fin) = conn.tx.head_segment()?;
    let flags = TCP_FLAG_ACK
        | if !payload.is_empty() { TCP_FLAG_PSH } else { 0 }
        | if has_fin { TCP_FLAG_FIN } else { 0 };
    let need = 54 + payload.len();
    let mut frame = Vec::new();
    frame.try_reserve_exact(need).ok()?;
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
    Some(frame)
}

fn receive_segment(conn: &mut TcpConnection, segment: &TcpSegment<'_>, now_ms: u64) -> RxOutcome {
    let hdr = &segment.header;
    let payload = segment.payload;
    let ack = hdr.flags & TCP_FLAG_ACK != 0;
    let syn = hdr.flags & TCP_FLAG_SYN != 0;
    let fin = hdr.flags & TCP_FLAG_FIN != 0;
    let rst = hdr.flags & TCP_FLAG_RST != 0;

    if conn.state == TcpState::SynSent {
        if !ack || hdr.ack_num != conn.snd_nxt {
            return RxOutcome { send_ack: false, fast_retx: false, woke: false };
        }
        if rst {
            conn.reset(111); // ECONNREFUSED
            return RxOutcome { send_ack: false, fast_retx: false, woke: true };
        }
        if syn && !fin {
            let peer_mss = hdr.options.mss.unwrap_or(TCP_DEFAULT_MSS);
            conn.tx.set_mss(usize::from(peer_mss));
            if let Some(ws) = hdr.options.window_scale {
                conn.snd_wscale = ws.min(14);
                conn.rcv_wscale = TCP_LOCAL_WSCALE;
                conn.wscale_enabled = true;
            } else {
                conn.snd_wscale = 0;
                conn.rcv_wscale = 0;
                conn.wscale_enabled = false;
            }
            conn.snd_una = hdr.ack_num;
            // RFC 7323 §2.2: window in SYN-ACK itself is unscaled.
            conn.peer_wnd = u32::from(hdr.window);
            conn.window_update = (hdr.seq_num, hdr.ack_num);
            conn.rcv_nxt = hdr.seq_num.wrapping_add(1);
            conn.state = TcpState::Established;
            conn.bump_tx_epoch();
            return RxOutcome { send_ack: true, fast_retx: false, woke: true };
        }
        return RxOutcome { send_ack: false, fast_retx: false, woke: false };
    }

    if conn.state == TcpState::TimeWait {
        if fin {
            conn.close_deadline_ms = now_ms.saturating_add(TIME_WAIT_MS);
            return RxOutcome { send_ack: true, fast_retx: false, woke: false };
        }
        return RxOutcome { send_ack: false, fast_retx: false, woke: false };
    }

    let window = conn.rcv_window_bytes();
    let seq_delta = hdr.seq_num.wrapping_sub(conn.rcv_nxt);
    if rst {
        if seq_delta == 0 {
            conn.reset(104); // ECONNRESET
            return RxOutcome { send_ack: false, fast_retx: false, woke: true };
        }
        return RxOutcome {
            send_ack: seq_delta < window,
            fast_retx: false,
            woke: false,
        };
    }
    if syn {
        // Peer retransmitted SYN-ACK because our final handshake ACK was lost.
        return RxOutcome {
            send_ack: ack && hdr.seq_num.wrapping_add(1) == conn.rcv_nxt,
            fast_retx: false,
            woke: false,
        };
    }

    let seg_len = (payload.len() as u32).wrapping_add(u32::from(fin));
    let acceptable = if seg_len == 0 {
        if window == 0 {
            hdr.seq_num == conn.rcv_nxt
        } else {
            seq_ge(hdr.seq_num, conn.rcv_nxt) && seq_delta < window
        }
    } else if window == 0 {
        false
    } else {
        let win_end = conn.rcv_nxt.wrapping_add(window);
        let seg_end = hdr.seq_num.wrapping_add(seg_len);
        seq_lt(hdr.seq_num, win_end) && seq_gt(seg_end, conn.rcv_nxt)
    };

    if !acceptable {
        return RxOutcome { send_ack: true, fast_retx: false, woke: false };
    }
    if !ack {
        return RxOutcome { send_ack: false, fast_retx: false, woke: false };
    }
    if seq_gt(hdr.ack_num, conn.snd_nxt) {
        return RxOutcome { send_ack: true, fast_retx: false, woke: false };
    }

    let mut woke = false;
    let mut fast_retx = false;
    let prev_wnd = conn.send_window();
    let ack_action = conn.tx.on_ack(
        hdr.ack_num,
        conn.snd_una,
        conn.snd_nxt,
        !payload.is_empty() || fin,
        now_ms,
    );
    match ack_action {
        AckAction::Advanced(_) => {
            conn.snd_una = hdr.ack_num;
            conn.bump_tx_epoch();
            woke = true;
            if conn.snd_una == conn.snd_nxt {
                match conn.state {
                    TcpState::FinWait1 => {
                        conn.state = TcpState::FinWait2;
                        conn.close_deadline_ms = now_ms.saturating_add(CLOSING_TIMEOUT_MS);
                    }
                    TcpState::Closing => conn.enter_time_wait(now_ms),
                    TcpState::LastAck => {
                        conn.state = TcpState::Closed;
                        conn.bump_rx_epoch();
                    }
                    _ => {}
                }
            }
        }
        AckAction::FastRetransmit => {
            fast_retx = true;
        }
        AckAction::None => {}
    }

    let (last_seq, last_ack) = conn.window_update;
    if seq_gt(hdr.seq_num, last_seq)
        || (hdr.seq_num == last_seq && seq_ge(hdr.ack_num, last_ack))
    {
        conn.peer_wnd = u32::from(hdr.window) << conn.snd_wscale;
        conn.window_update = (hdr.seq_num, hdr.ack_num);
        if prev_wnd == 0 && conn.send_window() > 0 {
            conn.bump_tx_epoch();
            woke = true;
        }
    }

    if matches!(
        conn.state,
        TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2
    ) {
        let drop_data = conn.read_shutdown || conn.user_closed;
        let rx_cap = conn.rx_capacity();
        let mut fin_reached = false;

        if !payload.is_empty() {
            if hdr.seq_num == conn.rcv_nxt && conn.ooo.segment_count() == 0 {
                let mut accepted = payload.len().min(window as usize);
                if !drop_data && accepted > 0 {
                    if conn.rx_buffer.try_reserve(accepted).is_ok() {
                        conn.rx_buffer.extend(&payload[..accepted]);
                    } else {
                        accepted = 0;
                    }
                }
                if accepted > 0 {
                    conn.rcv_nxt = conn.rcv_nxt.wrapping_add(accepted as u32);
                    if !drop_data {
                        conn.bump_rx_epoch();
                        woke = true;
                    }
                }
            } else if conn.ooo.insert_segment(conn.rcv_nxt, window, hdr.seq_num, payload) {
                let (drained, ooo_fin) =
                    conn.ooo
                        .drain_contiguous(&mut conn.rcv_nxt, &mut conn.rx_buffer, rx_cap, drop_data);
                if drained > 0 && !drop_data {
                    conn.bump_rx_epoch();
                    woke = true;
                }
                fin_reached |= ooo_fin;
            }
        }

        if fin {
            let fin_seq = hdr.seq_num.wrapping_add(payload.len() as u32);
            let cur_win = conn.rcv_window_bytes();
            if fin_seq == conn.rcv_nxt && conn.ooo.segment_count() == 0 {
                conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
                fin_reached = true;
            } else {
                conn.ooo.record_fin(fin_seq, conn.rcv_nxt, cur_win);
                let (drained, ooo_fin) =
                    conn.ooo
                        .drain_contiguous(&mut conn.rcv_nxt, &mut conn.rx_buffer, rx_cap, drop_data);
                if drained > 0 && !drop_data {
                    conn.bump_rx_epoch();
                    woke = true;
                }
                fin_reached |= ooo_fin;
            }
        }

        if fin_reached {
            conn.is_eof = true;
            conn.bump_rx_epoch();
            woke = true;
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
        }
    }

    RxOutcome {
        send_ack: fin || !payload.is_empty(),
        fast_retx,
        woke,
    }
}

/// Dispatches a validated segment to its exact local and remote IPv4/port tuple.
pub(super) fn feed_client_segment(segment: &TcpSegment<'_>) -> bool {
    let now_ms = tcp_now_ms();
    let mut ack_pkt: Option<([u8; 64], usize)> = None;
    let mut retx_pkt: Option<Vec<u8>> = None;
    let woke;
    {
        let mut registry = TCP_REGISTRY.lock();
        let Some((&sid, conn)) = registry.iter_mut().find(|(_, c)| c.matches(segment)) else {
            return false;
        };
        let outcome = receive_segment(conn, segment, now_ms);
        woke = outcome.woke;
        if outcome.fast_retx {
            retx_pkt = build_head_retx_frame(conn);
        }
        if outcome.send_ack {
            let win = conn.advertised_window_raw();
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
            ack_pkt = Some((frame, len));
        }
        if conn.state == TcpState::Closed && conn.user_closed {
            registry.remove(&sid);
        }
    }
    if let Some(pkt) = retx_pkt {
        let _ = transmit_raw_frame(&pkt);
    }
    if let Some((frame, len)) = ack_pkt {
        let _ = transmit_raw_frame(&frame[..len]);
    }
    if woke {
        crate::scheduler::wake_io_waiters();
    }
    true
}

pub fn feed_client_socket(frame: &[u8]) -> bool {
    parse_tcp_segment(frame).is_some_and(|segment| feed_client_segment(&segment))
}
