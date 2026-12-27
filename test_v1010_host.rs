#![forbid(unsafe_code)]

//! Host unit tests for FipSOs v10.10.0 streaming & W^X kernel primitives:
//!   1. `ConntrackTable` (512 entries, TTL expiration across wraparound ticks, saturation & deterministic eviction).
//!   2. `OooBuffer` (128 out-of-order segments / 256 KiB reassembly, overlap coalescing, exhaustion).
//!   3. `wx_policy::compute_mprotect_leaf` (strict W^X `PROT_NONE <-> RW <-> RX <-> RO`, capability caps, dirty/frame preservation).

extern crate alloc;

#[path = "ostd/src/net/firewall/conntrack.rs"]
mod conntrack;
#[allow(dead_code, unused_imports)]
#[path = "ostd/src/net/tcp_proto.rs"]
mod tcp_proto;
#[path = "ostd/src/mm/vm_space/wx_policy.rs"]
mod wx_policy;

use alloc::collections::VecDeque;
use conntrack::{ConntrackTable, CONNTRACK_TTL_TICKS, MAX_CONNTRACK_ENTRIES};
use tcp_proto::{OooBuffer, MAX_OOO_BYTES, MAX_OOO_SEGMENTS};
use wx_policy::{
    compute_mprotect_leaf, PTE_CAP_NX, PTE_CAP_RO, PTE_COW, PTE_NX_BIT, PTE_PRESENT,
    PTE_PROT_NONE, PTE_USER, PTE_WRITABLE,
};

#[test]
fn conntrack_512_capacity_saturation_ttl_and_deterministic_eviction() {
    assert_eq!(MAX_CONNTRACK_ENTRIES, 512);
    let mut ct = ConntrackTable::new();
    let local = [10, 0, 2, 15];

    // Zero/broadcast remote IPs are ignored.
    assert!(!ct.track(6, local, 40000, [0, 0, 0, 0], 443, 100));
    assert!(!ct.track(6, local, 40000, [255, 255, 255, 255], 443, 100));
    assert_eq!(ct.active_count(100), 0);

    // Fill all 512 entries with monotonically increasing ticks (entry i at tick 1000 + i).
    for i in 0..MAX_CONNTRACK_ENTRIES {
        let remote = [198, 51, (i >> 8) as u8, (i & 0xFF) as u8];
        let lport = 40000 + i as u16;
        assert!(ct.track(6, local, lport, remote, 443, 1000 + i as u64));
    }
    assert_eq!(ct.active_count(2000), MAX_CONNTRACK_ENTRIES);

    // All 512 replies match cleanly.
    for i in 0..MAX_CONNTRACK_ENTRIES {
        let remote = [198, 51, (i >> 8) as u8, (i & 0xFF) as u8];
        let lport = 40000 + i as u16;
        assert!(ct.matches_reply(6, remote, local, 443, lport, 2000 + i as u64));
    }

    // Saturation: inserting a 513th flow at tick 3000 must deterministically evict the oldest entry (i=0, last_tick=2000).
    let extra = [203, 0, 113, 1];
    assert!(ct.track(6, local, 55000, extra, 443, 3000));
    assert_eq!(ct.active_count(3000), MAX_CONNTRACK_ENTRIES);
    assert!(ct.matches_reply(6, extra, local, 443, 55000, 3001));
    assert!(!ct.matches_reply(6, [198, 51, 0, 0], local, 443, 40000, 3001));
    // Entry 1 is still present.
    assert!(ct.matches_reply(6, [198, 51, 0, 1], local, 443, 40001, 3002));

    // TTL expiry across wraparound boundary.
    ct.clear();
    let near_wrap = u64::MAX - 10;
    assert!(ct.track(17, local, 50001, [1, 1, 1, 1], 53, near_wrap));
    let still_alive = near_wrap.wrapping_add(CONNTRACK_TTL_TICKS);
    assert_eq!(ct.active_count(still_alive), 1);
    let expired = near_wrap.wrapping_add(CONNTRACK_TTL_TICKS + 1);
    assert_eq!(ct.active_count(expired), 0);
    assert!(!ct.matches_reply(17, [1, 1, 1, 1], local, 53, 50001, expired));

    // Same-tick burst saturation rotates tie-breaking deterministically across all 512 slots.
    ct.clear();
    for i in 0..MAX_CONNTRACK_ENTRIES {
        assert!(ct.track(6, local, 42000 + i as u16, [10, 1, (i >> 8) as u8, i as u8], 80, 500));
    }
    assert!(ct.track(6, local, 60000, [10, 2, 0, 1], 80, 500));
    assert!(ct.matches_reply(6, [10, 2, 0, 1], local, 80, 60000, 500));
    assert!(!ct.matches_reply(6, [10, 1, 0, 0], local, 80, 42000, 500));
    assert_eq!(ct.active_count(500), MAX_CONNTRACK_ENTRIES);
}

#[test]
fn tcp_ooo_128_segments_and_256_kib_budget() {
    assert_eq!(MAX_OOO_SEGMENTS, 128);
    assert_eq!(MAX_OOO_BYTES, 256 * 1024);

    // 1. Verify 128 distinct out-of-order segments (1024 B each = 128 KiB) + rejection of 129th.
    let mut ooo = OooBuffer::new();
    let mut rx = VecDeque::new();
    let mut rcv_nxt: u32 = 10_000;
    let wnd: u32 = 512 * 1024;

    for i in 1..=MAX_OOO_SEGMENTS as u32 {
        let seq = rcv_nxt.wrapping_add(i * 2048);
        assert!(ooo.insert_segment(rcv_nxt, wnd, seq, &[i as u8; 1024]));
    }
    assert_eq!(ooo.segment_count(), MAX_OOO_SEGMENTS);
    assert_eq!(ooo.len_bytes(), MAX_OOO_SEGMENTS * 1024);
    assert!(!ooo.insert_segment(
        rcv_nxt,
        wnd,
        rcv_nxt.wrapping_add((MAX_OOO_SEGMENTS as u32 + 2) * 2048),
        b"overflow"
    ));

    // 2. Verify full 256 KiB OOO byte budget and clean drain when gap closes.
    ooo.clear();
    let chunk = vec![0x5Au8; 1460];
    let mut off = 1u32;
    let mut queued = 0usize;
    while queued + chunk.len() <= MAX_OOO_BYTES {
        assert!(ooo.insert_segment(rcv_nxt, wnd, rcv_nxt.wrapping_add(off), &chunk));
        off += chunk.len() as u32;
        queued += chunk.len();
    }
    let rem = MAX_OOO_BYTES - queued;
    if rem > 0 {
        assert!(ooo.insert_segment(rcv_nxt, wnd, rcv_nxt.wrapping_add(off), &vec![0x5Au8; rem]));
        off += rem as u32;
    }
    assert_eq!(ooo.len_bytes(), MAX_OOO_BYTES);
    assert_eq!(ooo.segment_count(), 1); // Coalesced into a single contiguous OOO run
    // 1 extra byte beyond 256 KiB must be rejected.
    assert!(!ooo.insert_segment(rcv_nxt, wnd, rcv_nxt.wrapping_add(off), b"X"));

    // Closing the 1-byte gap drains the entire 256 KiB + 1 byte in order.
    let (drained, fin) = ooo.receive(
        &mut rcv_nxt,
        wnd,
        10_000,
        b"H",
        &mut rx,
        MAX_OOO_BYTES + 16,
        false,
    );
    assert!(!fin);
    assert_eq!(drained, MAX_OOO_BYTES + 1);
    assert_eq!(rx.len(), MAX_OOO_BYTES + 1);
    assert_eq!(rx[0], b'H');
    assert!(rx.iter().skip(1).all(|&b| b == 0x5A));
    assert_eq!(ooo.len_bytes(), 0);
    assert_eq!(ooo.segment_count(), 0);
}

#[test]
fn mprotect_wx_transitions_preserve_frame_and_enforce_invariants() {
    const PTE_DIRTY: u64 = 1 << 6;
    const PTE_ACCESSED: u64 = 1 << 5;
    const FRAME: u64 = 0x0000_0000_1234_5000;
    const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    // Start as a lazy/resident PROT_NONE guard page.
    let mut pte = FRAME | PTE_USER | PTE_PROT_NONE | PTE_NX_BIT;

    // W+X must always be rejected.
    assert!(compute_mprotect_leaf(pte, true, true, true).is_err());

    // PROT_NONE -> RW (JIT code write phase)
    pte = compute_mprotect_leaf(pte, true, true, false).unwrap();
    assert_eq!(pte & PTE_ADDR_MASK, FRAME);
    assert_ne!(pte & PTE_PRESENT, 0);
    assert_ne!(pte & PTE_WRITABLE, 0);
    assert_ne!(pte & PTE_NX_BIT, 0);
    assert_eq!(pte & PTE_PROT_NONE, 0);

    // Simulate CPU setting Accessed+Dirty + CoW bit, then RW -> RX (JIT execute phase)
    pte |= PTE_ACCESSED | PTE_DIRTY | PTE_COW;
    pte = compute_mprotect_leaf(pte, true, false, true).unwrap();
    assert_eq!(pte & PTE_ADDR_MASK, FRAME);
    assert_ne!(pte & PTE_PRESENT, 0);
    assert_eq!(pte & PTE_WRITABLE, 0);
    assert_eq!(pte & PTE_NX_BIT, 0); // Executable!
    assert_eq!(pte & PTE_COW, 0);    // Revoked!
    assert_ne!(pte & (PTE_ACCESSED | PTE_DIRTY), 0);

    // RX -> RW (AutoWritableJitCode patching phase)
    pte = compute_mprotect_leaf(pte, true, true, false).unwrap();
    assert_ne!(pte & PTE_PRESENT, 0);
    assert_ne!(pte & PTE_WRITABLE, 0);
    assert_ne!(pte & PTE_NX_BIT, 0); // Non-executable while writable!

    // RW -> RX -> PROT_NONE (guard / decommit)
    pte = compute_mprotect_leaf(pte, true, false, true).unwrap();
    assert_eq!(pte & (PTE_WRITABLE | PTE_NX_BIT), 0);
    pte = compute_mprotect_leaf(pte, false, false, false).unwrap();
    assert_eq!(pte & PTE_PRESENT, 0);
    assert_eq!(pte & PTE_WRITABLE, 0);
    assert_ne!(pte & PTE_PROT_NONE, 0);
    assert_ne!(pte & PTE_NX_BIT, 0);
    assert_eq!(pte & PTE_ADDR_MASK, FRAME);

    // Capability ceilings PTE_CAP_RO and PTE_CAP_NX cannot be bypassed.
    let ro_cap = FRAME | PTE_PRESENT | PTE_USER | PTE_NX_BIT | PTE_CAP_RO;
    assert!(compute_mprotect_leaf(ro_cap, true, true, false).is_err());
    let nx_cap = FRAME | PTE_PRESENT | PTE_USER | PTE_NX_BIT | PTE_CAP_NX;
    assert!(compute_mprotect_leaf(nx_cap, true, false, true).is_err());
    assert!(compute_mprotect_leaf(0, true, false, false).is_err());
}
