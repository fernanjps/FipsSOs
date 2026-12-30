#![forbid(unsafe_code)]
//! Exercise production data structures directly, without mocking the decisions.
#[path = "../../linux_abi/src/security_audit.rs"]
mod security_audit;
#[path = "../../ostd/src/net/firewall/rate.rs"]
mod rate;
#[path = "../../ostd/src/scheduler/publication.rs"]
mod publication;
#[path = "../../ostd/src/arch/x86_64/serial_tx.rs"]
mod serial_tx;

use rate::{Decision::*, Limiter, SOURCES};
use security_audit::{Category::*, Ring, CAPACITY, RECENT};

#[test]
fn tty_contention_and_irq_cannot_steal_a_queued_turn() {
    let gate = serial_tx::TxGate::new();
    let mut first = gate.try_acquire();
    assert!(first.is_some());
    let mut serviced = false;
    let second = gate.acquire(|| {
        assert!(!serviced);
        assert!(gate.try_acquire().is_none()); // IRQ inside first writer
        drop(first.take());
        assert!(gate.try_acquire().is_none()); // queued task now owns COM1
        serviced = true;
    });
    assert!(serviced && gate.try_acquire().is_none());
    drop(second);
    assert!(gate.try_acquire().is_some());
}

#[test]
fn last_worker_publishes_once_and_later_sigign_cannot_revoke() {
    use publication::{child_exit_epoch, Publication::*};
    let mut state = Pending;
    let scan = child_exit_epoch();
    assert!(!state.begin_close(true, || panic!("early disposition lookup")));
    assert!(!state.publish());
    assert!(state.begin_close(false, || false));
    assert_eq!(state, Closing { discard: false });
    assert!(!state.begin_close(false, || panic!("second close")));
    assert_eq!(child_exit_epoch(), scan);
    assert!(state.publish());
    assert_ne!(child_exit_epoch(), scan); // sleep::park must retry
    assert_eq!(state, Waitable);
    let notified = child_exit_epoch();
    assert!(!state.begin_close(false, || true));
    assert!(!state.publish());
    assert_eq!(state, Waitable);
    assert_eq!(child_exit_epoch(), notified);
    let mut ignored = Pending;
    assert!(ignored.begin_close(false, || true));
    assert!(ignored.publish());
    assert_eq!(ignored, Discard);
    assert!(!ignored.begin_close(false, || false));
}

#[test]
fn rollover_preserves_order_and_bounds_escaped_actions() {
    let mut r = Ring::near_rollover();
    for _ in 0..RECENT {
        r.push(u64::MAX, u64::MAX, SigreturnAbi, "\"\\\n\u{1f}abcdefghijkéTRUNCATED", i64::MIN);
    }
    let mut snapshot = r.tail::<RECENT>();
    assert_eq!(snapshot.recent()[0].seq, u64::MAX);
    assert_eq!(snapshot.recent()[1].seq, 0);
    assert_eq!(snapshot.recent()[2].seq, 1);
    let mut out = String::new();
    snapshot.write_events(&mut out).unwrap();
    assert_eq!(out.matches(r#"\"\\\u000a\u001fabcdefghijké"#).count(), RECENT);
    assert!(!out.contains("TRUNCATED"));
    assert!(snapshot.discard_oldest());
    assert_eq!(snapshot.recent()[0].seq, 0);
    for _ in 0..RECENT {
        r.push(u64::MAX, u64::MAX, SigreturnAbi, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", i64::MIN);
    }
    out.clear();
    r.tail::<RECENT>().write_events(&mut out).unwrap();
    assert!(out.len() + 1024 < 8192);
    assert_eq!(out.matches("\\u0000").count(), 16 * RECENT);
}

#[test]
fn expired_ban_is_reused_before_a_still_valid_older_window() {
    let mut l = Limiter::new();
    l.configure(1, 20, 2).unwrap();
    let start = u64::MAX - 2;
    for i in 0..SOURCES {
        assert_eq!(l.check([10, 0, 0, i as u8], start, true), Deny);
    }
    let last = [10, 0, 0, (SOURCES - 1) as u8];
    assert_eq!(l.check(last, start + 1, true), Ban);
    assert_eq!(l.check([10, 1, 0, 0], 0, true), Deny);
    for i in 0..SOURCES - 1 {
        let peer = [10, 0, 0, i as u8];
        assert_eq!(l.check(peer, 0, false), Pass);
        assert_eq!(l.check(peer, 0, true), Ban);
    }
    assert_eq!(l.check(last, 0, false), Pass);
    assert_eq!(l.check([127, 255, 255, 255], 0, false), Pass);
}

#[test]
fn invalid_config_preserves_maximal_window_and_history() {
    let mut l = Limiter::new();
    l.configure(32, 360_000, 360_000).unwrap();
    let peer = [192, 0, 2, 33];
    for _ in 0..32 { assert_eq!(l.check(peer, u64::MAX, true), Deny); }
    for cfg in [(usize::MAX, 1, 1), (1, 360_001, 1), (1, 1, 0), (1, 1, 360_001)] {
        assert_eq!(l.configure(cfg.0, cfg.1, cfg.2), Err(-22));
    }
    assert_eq!(l.check(peer, 359_998, false), Pass);
    assert_eq!(l.check(peer, 359_998, true), Ban);
    assert_eq!(l.check(peer, 719_998, false), Pass);
}

#[test]
fn ring_tail_clamps_and_preserves_order() {
    let mut r = Ring::new();
    assert!(r.tail::<RECENT>().recent().is_empty());
    for i in 0..(3 * CAPACITY + 11) {
        r.push(i as u64, 42, MemoryAbi, "EFAULT", -14);
    }
    let full = r.tail::<512>();
    assert_eq!(full.recent().len(), CAPACITY);
    assert_eq!(full.counts[MemoryAbi as usize], full.seq);
    assert_eq!(full.recent()[0].seq, full.seq - 255);
    assert!(r.tail::<0>().recent().is_empty());
    let short = r.tail::<RECENT>();
    for (n, e) in short.recent().iter().rev().enumerate() {
        assert_eq!(e.seq, full.seq - n as u64);
        assert_eq!((e.tick, e.pid, e.category, e.action, e.code),
                   (e.seq - 1, 42, MemoryAbi, "EFAULT", -14));
    }
    r.push(900, 0, Firewall, "AUTO_BAN", 1);
    assert_eq!(short.seq, full.seq);
    assert_eq!(r.tail::<1>().recent()[0].seq, full.seq + 1);
}

#[test]
fn concurrent_writers_publish_complete_snapshots() {
    // The lock lives on the stack. Each producer copies out before inspecting.
    let history = std::sync::Mutex::new(Ring::new());
    std::thread::scope(|scope| {
        for category in [Seccomp, SigreturnAbi, Isolation, MemoryAbi, Firewall] {
            let h = &history;
            scope.spawn(move || {
                for n in 0..1000 {
                    let mut guard = h.lock().unwrap();
                    guard.push(n, category as u64, category, "TEST", n as i64);
                    let snap = guard.tail::<RECENT>();
                    drop(guard);
                    assert_eq!(snap.counts.iter().sum::<u64>(), snap.seq);
                    for (i, e) in snap.recent().iter().rev().enumerate() {
                        assert_eq!((e.seq, e.tick, e.pid), (snap.seq - i as u64, e.code as u64, e.category as u64));
                    }
                }
            });
        }
    });
    assert_eq!(history.lock().unwrap().tail::<1>().counts, [1000; 5]);
}

#[test]
fn exact_window_threshold_and_non_refreshing_expiry() {
    let mut l = Limiter::new();
    let ip = [10, 0, 0, 1];
    l.configure(3, 10, 20).unwrap();
    for tick in [0, 6, 9, 10] {
        assert_eq!(l.check(ip, tick, true), Deny);
    }
    assert_eq!(l.check(ip, 11, false), Pass);
    assert_eq!(l.check(ip, 11, true), Ban);
    assert_eq!(l.check([10, 0, 0, 2], 12, false), Pass);
    assert_eq!(l.check(ip, 15, false), RateDrop);
    assert_eq!(l.check(ip, 30, true), RateDrop);
    assert!(l.is_banned(ip, 30) && !l.is_banned(ip, 31));
    assert_eq!(l.active_bans(30), 1);
    assert_eq!(l.active_bans(31), 0);
    assert_eq!(l.check(ip, 31, false), Pass);
    assert_eq!(l.check(ip, 31, true), Deny);
    assert_eq!((l.auto_bans, l.rate_drops), (1, 2));
}

#[test]
fn table_full_does_not_displace_active_bans() {
    let mut l = Limiter::new();
    l.configure(1, 80, 90).unwrap();
    for i in 0..SOURCES {
        let ip = [10, 1, 0, i as u8];
        assert_eq!(l.check(ip, 1, true), Deny);
        assert_eq!(l.check(ip, 1, true), Ban);
    }
    let other = [10, 1, 1, 1];
    for _ in 0..5 { assert_eq!(l.check(other, 2, true), Deny); }
    assert_eq!(l.active_bans(2), SOURCES);
    assert_eq!(l.check([10, 1, 0, 0], 3, false), RateDrop);
    assert_eq!(l.check(other, 91, true), Deny);
    assert_eq!(l.check(other, 92, true), Ban);
    assert_eq!(l.active_bans(92), 1);
}

#[test]
fn policy_limits_loopback_and_tick_rollover() {
    let mut l = Limiter::new();
    l.configure(1, 10, 10).unwrap();
    for cfg in [(0, 1, 1), (33, 1, 1), (1, 0, 1), (1, 1, u64::MAX)] {
        assert_eq!(l.configure(cfg.0, cfg.1, cfg.2), Err(-22));
    }
    for _ in 0..50 { assert_eq!(l.check([127, 1, 2, 3], 1, true), Deny); }
    assert_eq!(l.active_bans(1), 0);
    let ip = [192, 0, 2, 1];
    assert_eq!(l.check(ip, u64::MAX - 3, true), Deny);
    assert_eq!(l.check(ip, u64::MAX - 1, true), Ban);
    assert_eq!(l.check(ip, 7, false), RateDrop);
    assert_eq!(l.check(ip, 8, false), Pass);
    assert_eq!(l.check(ip, 9, true), Deny);
    assert_eq!(l.check(ip, 10, true), Ban);
    l.clear();
    assert_eq!(l.check(ip, 10, false), Pass);
    assert_eq!(l.auto_bans, 2);
}
