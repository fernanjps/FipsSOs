#![forbid(unsafe_code)]

//! Host unit tests for FipSOs v9.10 pure RFC 9293 / RFC 6298 / RFC 5681 TCP logic (`ostd/src/net/tcp_proto.rs`).

extern crate alloc;

#[path = "../../ostd/src/net/tcp_proto.rs"]
pub mod tcp_proto;

use alloc::collections::VecDeque;
use tcp_proto::{
    encode_syn_options, mix_isn, parse_tcp_options, seq_ge, AckAction, OooBuffer, RtoAction,
    TcpOptions, TcpTxEngine, INITIAL_RTO_MS, MAX_RETX_ATTEMPTS, MAX_RTO_MS, MIN_RTO_MS,
    TCP_DEFAULT_MSS, TCP_LOCAL_MSS, TCP_LOCAL_WSCALE, TCP_RX_BUF_CAP_BASE, TCP_RX_BUF_CAP_SCALED,
};

#[test]
fn tcp_options_encode_and_parse_mss_and_wscale() {
    let mut raw = [0u8; 8];
    let len = encode_syn_options(TCP_LOCAL_MSS, Some(TCP_LOCAL_WSCALE), &mut raw);
    assert_eq!(len, 8);
    let parsed = parse_tcp_options(&raw[..len]);
    assert_eq!(
        parsed,
        TcpOptions {
            mss: Some(1460),
            window_scale: Some(TCP_LOCAL_WSCALE),
        }
    );

    let mut raw_mss_only = [0u8; 8];
    let len2 = encode_syn_options(1200, None, &mut raw_mss_only);
    assert_eq!(len2, 4);
    assert_eq!(
        parse_tcp_options(&raw_mss_only[..len2]),
        TcpOptions {
            mss: Some(1200),
            window_scale: None,
        }
    );

    // Clamp excessive window scale (> 14), skip NOPs and unknown options, stop on EOL or bad length.
    let mixed = [1, 2, 4, 0x05, 0xB4, 4, 2, 3, 3, 20, 0, 2, 4, 0x01, 0x00];
    let p_mixed = parse_tcp_options(&mixed);
    assert_eq!(p_mixed.mss, Some(1460));
    assert_eq!(p_mixed.window_scale, Some(14));

    // Malformed zero-length option must terminate safely without infinite loop.
    let malformed = [2, 0, 5, 5];
    assert_eq!(parse_tcp_options(&malformed), TcpOptions::default());
}

#[test]
fn ooo_reassembles_out_of_order_overlaps_wraparound_and_fin() {
    let mut ooo = OooBuffer::new();
    let mut rx = VecDeque::new();
    let base: u32 = u32::MAX - 4; // Force 32-bit sequence wraparound right in the middle!
    let mut rcv_nxt = base;
    let wnd: u32 = 65_535;

    // Arrive out-of-order: [6..10] = "GHIJ", then [3..7] = "DEFG" (1-byte overlap with "GHIJ").
    assert!(ooo.insert_segment(rcv_nxt, wnd, base.wrapping_add(6), b"GHIJ"));
    assert!(ooo.insert_segment(rcv_nxt, wnd, base.wrapping_add(3), b"DEFG"));
    // Coalesced into one contiguous [3..10] segment!
    assert_eq!(ooo.segment_count(), 1);
    assert_eq!(ooo.len_bytes(), 7);

    // Record out-of-order FIN at seq = base + 10 before [0..3] arrives.
    ooo.record_fin(base.wrapping_add(10), rcv_nxt, wnd);
    assert_eq!(ooo.fin_seq(), Some(base.wrapping_add(10)));
    assert!(seq_ge(base.wrapping_add(10), rcv_nxt));
    let (drained0, fin0) = ooo.drain_contiguous(&mut rcv_nxt, &mut rx, TCP_RX_BUF_CAP_BASE, false);
    assert_eq!(drained0, 0);
    assert!(!fin0);
    assert_eq!(rcv_nxt, base);

    // Arrive old duplicate before rcv_nxt -> ignored cleanly.
    assert!(!ooo.insert_segment(rcv_nxt, wnd, base.wrapping_sub(4), b"OLD!"));

    // Arrive bridging segment overlapping both before rcv_nxt and into [3..5]: seq = base - 2, "xxABCDE".
    assert!(ooo.insert_segment(rcv_nxt, wnd, base.wrapping_sub(2), b"xxABCDE"));
    let (drained1, fin1) =
        ooo.drain_contiguous(&mut rcv_nxt, &mut rx, TCP_RX_BUF_CAP_SCALED, false);
    assert_eq!(drained1, 10);
    assert!(fin1);
    assert_eq!(rcv_nxt, base.wrapping_add(11)); // 10 data bytes + 1 FIN sequence number
    let got: alloc::vec::Vec<u8> = rx.into_iter().collect();
    assert_eq!(&got, b"ABCDEFGHIJ");
    assert_eq!(ooo.segment_count(), 0);
    assert_eq!(ooo.len_bytes(), 0);
    ooo.clear();
}

#[test]
fn tx_retransmission_rto_exponential_backoff_and_karn() {
    let mut tx = TcpTxEngine::new(usize::from(TCP_DEFAULT_MSS));
    tx.set_mss(usize::from(TCP_LOCAL_MSS));
    assert_eq!(tx.rto_ms, INITIAL_RTO_MS);
    let isn: u32 = 10_000;

    // Enqueue 1st segment and verify clean RTT sample adapts RTO downward to MIN_RTO_MS.
    assert!(tx.effective_send_window(isn, isn, 65_535) >= 1000);
    assert!(tx.enqueue(isn, &[0xAA; 1000], false, 100));
    assert_eq!(tx.queued_bytes(), 1000);
    assert_eq!(tx.segment_count(), 1);
    assert_eq!(tx.rto_deadline_ms, Some(100 + INITIAL_RTO_MS));
    assert_eq!(
        tx.on_ack(isn + 1000, isn, isn + 1000, false, 120),
        AckAction::Advanced(1000)
    );
    assert!(tx.is_empty());
    assert_eq!(tx.rto_deadline_ms, None);
    assert_eq!(tx.srtt_ms, Some(20));
    assert_eq!(tx.rto_ms, MIN_RTO_MS); // 20 + 4*10 = 60 -> clamped to 200 ms

    // Enqueue 2nd segment and simulate repeated packet loss triggering exponential backoff.
    let seq2 = isn + 1000;
    assert!(tx.enqueue(seq2, &[0xBB; 1460], false, 200));
    assert_eq!(tx.check_rto(399), RtoAction::None);

    let cwnd_before = tx.cwnd;
    assert_eq!(tx.check_rto(400), RtoAction::Retransmit);
    assert_eq!(tx.retx_count, 1);
    assert_eq!(tx.cwnd, 1460); // Reset to 1 MSS on RTO timeout
    assert_eq!(tx.ssthresh, (cwnd_before / 2).max(2 * 1460));
    assert_eq!(tx.rto_ms, 400); // Doubled: 200 -> 400 ms

    // Karn's algorithm: ACK of retransmitted segment must NOT corrupt srtt_ms.
    let prev_srtt = tx.srtt_ms;
    assert_eq!(
        tx.on_ack(seq2 + 1460, seq2, seq2 + 1460, false, 950),
        AckAction::Advanced(1460)
    );
    assert_eq!(tx.srtt_ms, prev_srtt);

    // Verify bounded retries abort cleanly after MAX_RETX_ATTEMPTS.
    let seq3 = seq2 + 1460;
    assert!(tx.enqueue(seq3, &[0xCC; 500], false, 1000));
    for attempt in 1..=MAX_RETX_ATTEMPTS {
        let now = tx.rto_deadline_ms.expect("active RTO deadline");
        assert_eq!(
            tx.check_rto(now),
            RtoAction::Retransmit,
            "attempt {attempt}"
        );
        assert!(tx.rto_ms <= MAX_RTO_MS);
    }
    let final_dl = tx.rto_deadline_ms.expect("final RTO deadline");
    assert_eq!(tx.check_rto(final_dl), RtoAction::AbortTimeout);
    assert!(tx.max_retx_exceeded);
    tx.clear();
    assert!(tx.is_empty());
}

#[test]
fn tx_fast_retransmit_slow_start_and_aimd() {
    let mut tx = TcpTxEngine::new(1000);
    tx.ssthresh = 6000;
    let init_cwnd = tx.cwnd; // 4000
    assert_eq!(init_cwnd, 4000);

    // Slow Start growth: cwnd < ssthresh grows by acked bytes.
    assert!(tx.enqueue(1000, &[1u8; 1000], false, 10));
    assert!(tx.enqueue(2000, &[2u8; 1000], false, 10));
    assert!(tx.enqueue(3000, &[3u8; 1000], false, 10));
    assert_eq!(
        tx.on_ack(2000, 1000, 4000, false, 25),
        AckAction::Advanced(1000)
    );
    assert_eq!(tx.cwnd, 5000);
    assert_eq!(
        tx.on_ack(3000, 2000, 4000, false, 40),
        AckAction::Advanced(1000)
    );
    assert_eq!(tx.cwnd, 6000); // Reached ssthresh

    // Congestion Avoidance (AIMD): grows by ~MSS^2 / cwnd (< MSS).
    assert!(tx.enqueue(4000, &[4u8; 1000], false, 45));
    assert!(tx.enqueue(5000, &[5u8; 1000], false, 45));
    assert!(tx.enqueue(6000, &[6u8; 1000], false, 45));
    let cwnd_ca_before = tx.cwnd;
    assert_eq!(
        tx.on_ack(4000, 3000, 7000, false, 60),
        AckAction::Advanced(1000)
    );
    assert!(tx.cwnd > cwnd_ca_before && tx.cwnd < cwnd_ca_before + 1000);

    // 3 Duplicate ACKs trigger Fast Retransmit of seq 4000 immediately!
    assert_eq!(tx.on_ack(4000, 4000, 7000, false, 70), AckAction::None);
    assert_eq!(tx.on_ack(4000, 4000, 7000, false, 71), AckAction::None);
    assert_eq!(
        tx.on_ack(4000, 4000, 7000, false, 72),
        AckAction::FastRetransmit
    );
    assert_eq!(tx.fast_retx_count, 1);
    let (head_seq, head_data, _) = tx.head_segment().expect("head segment");
    assert_eq!(head_seq, 4000);
    assert_eq!(head_data.len(), 1000);

    // Partial ACK trims only acknowledged prefix of head segment.
    assert_eq!(
        tx.on_ack(4400, 4000, 7000, false, 90),
        AckAction::Advanced(400)
    );
    let (new_seq, new_data, _) = tx.head_segment().expect("trimmed head");
    assert_eq!(new_seq, 4400);
    assert_eq!(new_data.len(), 600);
}

#[test]
fn isn_mixing_varies_across_tuples_and_secrets() {
    let a = mix_isn([10, 0, 2, 15], 50000, [10, 0, 2, 2], 80, 100, [1; 8]);
    let b = mix_isn([10, 0, 2, 15], 50001, [10, 0, 2, 2], 80, 100, [1; 8]);
    let c = mix_isn([10, 0, 2, 15], 50000, [10, 0, 2, 2], 80, 100, [2; 8]);
    let d = mix_isn([10, 0, 2, 15], 50000, [10, 0, 2, 2], 80, 200, [1; 8]);
    assert_ne!(a, b);
    assert_ne!(a, c);
    assert_eq!(d.wrapping_sub(a), 100);
}

#[test]
fn wrap_partial_ack_fin_and_fast_recovery() {
    let mut tx = TcpTxEngine::new(1200);
    let base = u32::MAX - 2;
    assert!(tx.enqueue(base, b"abcdef", false, 0));
    assert!(tx.enqueue(3, &[], true, 0));
    assert_eq!(tx.effective_send_window(base, 4, 7), 0);
    assert_eq!(tx.effective_send_window(base, 4, 12), 5);
    for bad in [5, base - 1, base.wrapping_add(1 << 31)] {
        assert_eq!(tx.on_ack(bad, base, 4, false, 1), AckAction::None);
    }
    assert_eq!(tx.on_ack(0, base, 4, false, 2), AckAction::Advanced(3));
    assert_eq!(tx.head_segment(), Some((0, &b"def"[..], false)));
    for i in 0..3 {
        let action = tx.on_ack(0, 0, 4, false, 3 + i);
        assert_eq!(action == AckAction::FastRetransmit, i == 2);
    }
    assert_eq!(tx.on_ack(3, 0, 4, false, 9), AckAction::Advanced(3));
    assert_eq!(tx.cwnd, tx.ssthresh);
    assert_eq!(tx.head_segment(), Some((3, &[][..], true)));
    assert_eq!(
        tx.check_rto(tx.rto_deadline_ms.unwrap()),
        RtoAction::Retransmit
    );
    assert_eq!(tx.on_ack(4, 3, 4, false, 2000), AckAction::Advanced(1));
    assert!(tx.is_empty() && tx.rto_deadline_ms.is_none());
}

#[test]
fn full_tx_reserves_fin_and_extreme_rtt_is_bounded() {
    let mut tx = TcpTxEngine::new(1460);
    let limit = tcp_proto::tcp_cong::MAX_RETX_SEGMENTS as u32 - 1;
    for seq in 0..limit {
        assert!(tx.enqueue(seq, b"x", false, 0));
    }
    assert_eq!(tx.effective_send_window(0, limit, u32::MAX), 0);
    assert!(!tx.enqueue(limit, b"x", false, 0));
    assert!(tx.enqueue(limit, &[], true, 0));
    assert_eq!(
        tx.on_ack(limit + 1, 0, limit + 1, false, u64::MAX),
        AckAction::Advanced(limit as usize + 1)
    );
    assert_eq!(tx.rto_ms, MAX_RTO_MS);
}

#[test]
fn ooo_exhaustion_cannot_block_gap_or_consume_data_past_fin() {
    use tcp_proto::{MAX_OOO_BYTES, MAX_OOO_SEGMENTS};
    let mut q = OooBuffer::new();
    let mut rx = VecDeque::new();
    let mut next = u32::MAX;
    let wnd = (MAX_OOO_BYTES + 16) as u32;
    assert!(q.insert_segment(next, wnd, 0, &vec![7; MAX_OOO_BYTES]));
    assert!(!q.insert_segment(next, wnd, MAX_OOO_BYTES as u32, b"x"));
    assert_eq!(
        q.receive(&mut next, wnd, u32::MAX, b"a", &mut rx, wnd as usize, false),
        (MAX_OOO_BYTES + 1, false)
    );
    assert_eq!(rx.pop_front(), Some(b'a'));
    assert!(rx.iter().all(|&b| b == 7));
    rx.clear();
    next = 0;
    for i in 1..=MAX_OOO_SEGMENTS as u32 {
        assert!(q.insert_segment(next, wnd, i * 2, b"x"));
    }
    assert!(!q.insert_segment(next, wnd, MAX_OOO_SEGMENTS as u32 * 2 + 2, b"z"));
    assert_eq!(
        q.receive(&mut next, wnd, 0, b"a", &mut rx, 128, false),
        (1, false)
    );
    assert_eq!(next, 1);
    q.record_fin(9, next, 8);
    assert_eq!(q.fin_seq(), None);
    q.record_fin(5, next, 8);
    assert_eq!(
        q.receive(&mut next, 8, 1, b"bcdefgh", &mut rx, 128, false),
        (4, true)
    );
    assert_eq!(next, 6);
    assert_eq!(rx.make_contiguous(), b"abxdx");
    assert_eq!(
        (q.len_bytes(), q.segment_count(), q.fin_seq()),
        (0, 0, None)
    );
}

#[test]
fn fin_only_reordering_and_window_clip_on_wrap() {
    let mut q = OooBuffer::new();
    let mut rx = VecDeque::new();
    let mut next = u32::MAX - 1;
    q.record_fin(next, next, 0);
    assert!(!q.insert_segment(next, 5, 3, b"out"));
    assert!(q.insert_segment(next, 5, 0, b"cde..."));
    assert!(q.insert_segment(next, 5, 0, b"XXX"));
    assert_eq!(q.len_bytes(), 3);
    q.record_fin(1, next, 5);
    assert_eq!(
        q.receive(&mut next, 5, u32::MAX - 2, b"-ab", &mut rx, 10, false),
        (3, true)
    );
    assert_eq!(rx.make_contiguous(), b"abc");
    assert_eq!(next, 2);
    q.record_fin(4, next, 5);
    assert_eq!(
        q.receive(&mut next, 5, 2, b"de!", &mut rx, 10, false),
        (2, true)
    );
    assert_eq!(next, 5);
}

#[test]
fn malformed_options_and_truncated_prefixes() {
    for opts in [
        &[2][..],
        &[2, 1],
        &[3, 0],
        &[2, 4, 0, 0],
        &[3, 4, 9, 9],
        &[2, 255, 1, 1],
        &[1, 3, 3],
        &[0, 2, 4, 1, 1],
    ] {
        assert_eq!(parse_tcp_options(opts), TcpOptions::default());
    }
    let bytes = [2, 4, 5, 180, 3, 3, 8, 3, 3, 0, 2, 4, 1, 1, 2, 1];
    for end in 0..=bytes.len() {
        let p = parse_tcp_options(&bytes[..end]);
        assert_eq!(p.mss, (end >= 4).then_some(1460));
        assert_eq!(p.window_scale, (end >= 7).then_some(8));
    }
}
