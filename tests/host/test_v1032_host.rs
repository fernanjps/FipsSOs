#![forbid(unsafe_code)]
//! Exercise the actual scheduler publication path and wire TCP receive path.
extern crate alloc;

// Reuse the deterministic clock, captured NIC, and production transport modules.
#[path = "test_v9101_timers.rs"]
pub mod transport;
pub use transport::{arch, scheduler, sync, time};
use transport::{arp_ipv4, last_ack, tcp_client, tcp_io, tcp_proto, tcp_rx, SENT, TX_FULL, WAKES};

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

#[path = "../../ostd/src/scheduler/idle_mask.rs"]
mod idle_mask;

#[test]
fn unicast_coalesces_and_publication_closes_the_sleep_race() {
    use idle_mask::{acknowledge, idle_once, kick};
    let sends = AtomicUsize::new(0);
    let send = |cpu| {
        assert_eq!(cpu, 3);
        sends.fetch_add(1, SeqCst);
        true
    };
    for _ in 0..4096 {
        kick(0, send);
    }
    // Work published before idle must prevent HLT, even without an IPI.
    assert!(!idle_once(3, || true, || panic!("missed queued work")));
    assert_eq!(sends.load(SeqCst), 0);
    idle_once(
        3,
        || false,
        || {
            kick(3, send);
            kick(0, |_| false); // ICR timeout must release the reservation
            assert_eq!(sends.load(SeqCst), 0);
            std::thread::scope(|scope| {
                let barrier = std::sync::Arc::new(std::sync::Barrier::new(16));
                for _ in 0..16 {
                    let gate = barrier.clone();
                    scope.spawn(move || {
                        gate.wait();
                        kick(0, send);
                    });
                }
            });
            assert_eq!(sends.load(SeqCst), 1);
            acknowledge(3);
            kick(0, send); // already in the ISR, no longer idle
        },
    );
    assert_eq!(sends.load(SeqCst), 1);
    idle_once(
        3,
        || false,
        || {
            idle_once(
                63,
                || false,
                || {
                    kick(0, send);
                    assert_eq!(sends.load(SeqCst), 2);
                    kick(0, |cpu| {
                        assert_eq!(cpu, 63);
                        true
                    });
                    acknowledge(63);
                    acknowledge(3);
                },
            );
        },
    );

    // Race enqueue -> kick against publication -> recheck, including the
    // gap between the final empty check and the atomic STI/HLT pair.
    for _ in 0..128 {
        let ready = AtomicBool::new(false);
        let pending = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let waker = scope.spawn(|| {
                ready.store(true, SeqCst);
                kick(0, |cpu| {
                    assert_eq!(cpu, 1);
                    pending.store(true, SeqCst);
                    true
                });
            });
            idle_once(
                1,
                || ready.load(SeqCst),
                || {
                    waker.join().unwrap();
                    assert!(pending.load(SeqCst));
                },
            );
        });
        acknowledge(1);
    }
}

#[test]
fn unscaled_recv_reopens_window_and_rearms_readiness() {
    verify_recv(0, tcp_proto::TCP_RX_BUF_CAP_BASE);
}

#[test]
fn scaled_recv_reopens_window_and_rearms_readiness() {
    verify_recv(
        tcp_proto::TCP_LOCAL_WSCALE,
        tcp_proto::TCP_RX_BUF_CAP_SCALED,
    );
}

fn verify_recv(shift: u8, cap: usize) {
    use tcp_client::{poll_readiness, recv, TCP_FLAG_ACK};
    let mss = usize::from(tcp_proto::TCP_LOCAL_MSS);
    let mut frame = [0; 1514];
    let data = [0xa5; 1460];
    let packet = |seq, payload: &[u8], out: &mut [u8]| {
        arp_ipv4::build_tcp_frame(
            [2; 6],
            [4; 6],
            [192, 0, 2, 2],
            [192, 0, 2, 1],
            12345,
            80,
            seq,
            u32::MAX,
            TCP_FLAG_ACK,
            65535,
            payload,
            out,
        )
    };
    let mut next = u32::MAX;
    let id = transport::accepted_with_scale(shift);
    let count = || SENT.with_borrow(Vec::len);
    let mut buf = vec![0; cap];
    for gap in [0, 512] {
        let before = poll_readiness(id);
        let wakes = WAKES.get();
        assert_eq!(before.0 & 1, 0);
        for offset in (0..cap - gap).step_by(mss) {
            let size = (cap - gap - offset).min(mss);
            let len = packet(next, &data[..size], &mut frame);
            assert!(tcp_rx::feed_client_socket(&frame[..len]));
            next = next.wrapping_add(size as u32);
        }
        let after = poll_readiness(id);
        assert_ne!(after.0 & 1, 0);
        assert_ne!(before.1[0], after.1[0]);
        assert!(WAKES.get() > wakes);
        assert_eq!(last_ack(next) as usize, gap >> shift);
        let sent = count();
        assert_eq!(tcp_io::peek_with_mode(id, &mut buf, true), Ok(cap - gap));
        let small = 2 * mss - gap - 1;
        assert_eq!(recv(id, &mut buf[..small]), Ok(small));
        assert_eq!(count(), sent);
        assert_eq!(recv(id, &mut buf[..1]), Ok(1));
        assert_eq!(count(), sent + 1);
        assert_eq!(last_ack(next) as usize, (2 * mss) >> shift);
        let half = cap / 2;
        assert_eq!(recv(id, &mut buf[..half - 1]), Ok(half - 1));
        assert_eq!(count(), sent + 1);
        TX_FULL.set(true);
        assert_eq!(recv(id, &mut buf[..1]), Ok(1));
        assert_eq!(count(), sent + 1);
        TX_FULL.set(false);
        tcp_client::service_tcp_timers();
        assert_eq!(count(), sent + 2);
        assert_eq!(last_ack(next) as usize, (half + 2 * mss) >> shift);
        assert_eq!(recv(id, &mut buf), Ok(cap - 2 * mss - half));
        assert!(buf[..cap - gap].iter().all(|&b| b == 0xa5));
    }
}
