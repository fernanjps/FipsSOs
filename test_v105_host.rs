#![forbid(unsafe_code)]
//! Exercise production data structures directly, without mocking the decisions.
#[path = "linux_abi/src/security_audit.rs"]
mod security_audit;
#[path = "ostd/src/net/firewall/rate.rs"]
mod rate;

use rate::{Decision::*, Limiter, SOURCES};
use security_audit::{Category::*, Ring, CAPACITY, RECENT};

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
