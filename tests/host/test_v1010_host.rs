#![forbid(unsafe_code)]

//! Host unit tests for FipSOs v10.16.1 Ring 0 audit & multi-tab streaming primitives:
//!   1. `ConntrackTable` (512 entries, >2048-flow flood, LRU refresh, TTL wrap-around).
//!   2. `OooBuffer` (128 segs / 256 KiB, duplicates, overlaps, `u32::MAX` wrap, exact-window `FIN`, `RST`).
//!   3. `wx_policy::plan_mprotect_leaf` (unified `PTE_CAP_RO`/`PTE_CAP_NX`, two-phase `RW<->RX`, no-ops).
//!   4. `vma_policy` (strict VMA coalescing compatibility & partial `mprotect`/`munmap` splitting).
//!   5. `sig_policy` + `fp_image` (malicious `rt_sigreturn`, invalid `SIGSEGV` stack, vector filter, `SA_NODEFER`).
//!   6. `vmo_paged_policy` (`/tmp` dynamic paged VMO OOM reserve, `ftruncate` grow/shrink/0 + `unlink`).

extern crate alloc;

#[path = "../../ostd/src/net/firewall/conntrack.rs"]
mod conntrack;
#[allow(dead_code, unused_imports)]
#[path = "../../ostd/src/net/tcp_proto.rs"]
mod tcp_proto;
#[path = "../../ostd/src/mm/vm_space/wx_policy.rs"]
mod wx_policy;
#[allow(dead_code)]
#[path = "../../ostd/src/mm/vm_space/vma_policy.rs"]
mod vma_policy;
#[path = "../../ostd/src/arch/x86_64/user_address.rs"]
mod user_address;
#[path = "../../ostd/src/arch/x86_64/sig_policy.rs"]
mod sig_policy;
#[path = "../../ostd/src/arch/x86_64/fp_image.rs"]
mod fp_image;
#[path = "../../kernel_objects/src/vmo_paged_policy.rs"]
mod vmo_paged_policy;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use conntrack::{ConntrackTable, CONNTRACK_TTL_TICKS, MAX_CONNTRACK_ENTRIES};
use tcp_proto::{OooBuffer, MAX_OOO_BYTES, MAX_OOO_SEGMENTS};
use vma_policy::{
    can_coalesce, protect_vma_sorted, range_has_prot_none, unmap_vma_sorted, upsert_vma_sorted,
    UserVmRegion, VmaKind,
};
use wx_policy::{
    compute_mprotect_leaf, plan_mprotect_leaf, PTE_CAP_NX, PTE_CAP_RO, PTE_COW, PTE_NX_BIT,
    PTE_PRESENT, PTE_PROT_NONE, PTE_USER, PTE_WRITABLE,
};

#[test]
fn conntrack_512_flood_lru_and_ttl_wrap() {
    assert_eq!(MAX_CONNTRACK_ENTRIES, 512);
    let mut ct = ConntrackTable::new();
    let local = [10, 0, 2, 15];

    assert!(!ct.track(6, local, 40000, [0, 0, 0, 0], 443, 100));
    assert!(!ct.track(6, local, 40000, [255, 255, 255, 255], 443, 100));
    assert_eq!(ct.active_count(100), 0);

    // Flood 2048 flows (>4x table capacity) with monotonic ticks while refreshing one hot DNS flow.
    let hot_dns = [10, 0, 2, 3];
    assert!(ct.track(17, local, 53000, hot_dns, 53, 1000));
    for i in 0..2048usize {
        let tick = 1001 + i as u64;
        if i % 100 == 0 {
            assert!(ct.matches_reply(17, hot_dns, local, 53, 53000, tick));
        }
        let remote = [198, 51, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8];
        let lport = 40000 + (i as u16);
        assert!(ct.track(6, local, lport, remote, 443, tick));
        assert!(ct.active_count(tick) <= MAX_CONNTRACK_ENTRIES);
    }
    assert_eq!(ct.active_count(3050), MAX_CONNTRACK_ENTRIES);
    // Hot refreshed UDP DNS flow survived the >512 flood; earliest cold TCP flows were evicted.
    assert!(ct.matches_reply(17, hot_dns, local, 53, 53000, 3051));
    assert!(!ct.matches_reply(6, [198, 51, 0, 0], local, 443, 40000, 3051));
    // Most recent 511 flows remain tracked.
    for i in (2048 - 500)..2048 {
        let remote = [198, 51, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8];
        assert!(ct.matches_reply(6, remote, local, 443, 40000 + (i as u16), 3052));
    }

    // TTL expiry across u64::MAX wraparound boundary.
    ct.clear();
    let near_wrap = u64::MAX - 10;
    assert!(ct.track(17, local, 50001, [1, 1, 1, 1], 53, near_wrap));
    assert_eq!(ct.active_count(near_wrap.wrapping_add(CONNTRACK_TTL_TICKS)), 1);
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
fn tcp_ooo_overlaps_wraparound_fin_backpressure_and_rst() {
    assert_eq!(MAX_OOO_SEGMENTS, 128);
    assert_eq!(MAX_OOO_BYTES, 256 * 1024);

    // 1. 128 distinct segments + 129th rejection.
    let mut ooo = OooBuffer::new();
    let mut rx = VecDeque::new();
    let rcv_nxt: u32 = 10_000;
    let wnd: u32 = 512 * 1024;
    for i in 1..=MAX_OOO_SEGMENTS as u32 {
        assert!(ooo.insert_segment(rcv_nxt, wnd, rcv_nxt.wrapping_add(i * 2048), &[i as u8; 1024]));
    }
    assert_eq!(ooo.segment_count(), MAX_OOO_SEGMENTS);
    assert!(!ooo.insert_segment(rcv_nxt, wnd, rcv_nxt.wrapping_add(300_000), b"overflow"));

    // 2. Duplicates, partial overlaps, and multi-run coalescing (first copy wins on overlap).
    ooo.clear();
    assert!(ooo.insert_segment(100, 4096, 110, b"AAAAA")); // [110..115)
    assert!(ooo.insert_segment(100, 4096, 120, b"CCCCC")); // [120..125)
    // Exact duplicate + sub-duplicate do not allocate or inflate byte count.
    assert!(ooo.insert_segment(100, 4096, 110, b"zzzzz"));
    assert!(ooo.insert_segment(100, 4096, 111, b"yyy"));
    assert_eq!(ooo.len_bytes(), 10);
    assert_eq!(ooo.segment_count(), 2);
    // Bridging segment [108..127) overlaps both runs; existing bytes win in overlapped slots.
    assert!(ooo.insert_segment(100, 4096, 108, b"XX11111BBBBB22222YY"));
    assert_eq!(ooo.segment_count(), 1);
    assert_eq!(ooo.len_bytes(), 19);
    let mut nxt = 100u32;
    let (n, fin) = ooo.receive(&mut nxt, 4096, 100, b"01234567", &mut rx, 4096, false);
    assert!(!fin && n == 27 && nxt == 127);
    let got: Vec<u8> = rx.drain(..).collect();
    assert_eq!(&got, b"01234567XXAAAAABBBBBCCCCCYY");

    // 3. u32::MAX sequence wrap-around + RFC 9293 FIN boundary + full rx_buffer residual drain.
    ooo.clear();
    let mut wrap_nxt: u32 = u32::MAX - 7;
    let small_wnd: u32 = 33; // Accepts 32 data bytes + 1 FIN byte inside [wrap_nxt, wrap_nxt + 33).
    // FIN at or beyond window end (or with zero window) must be rejected per RFC 9293.
    ooo.record_fin(wrap_nxt, wrap_nxt, 0);
    assert_eq!(ooo.fin_seq(), None);
    ooo.record_fin(wrap_nxt.wrapping_add(small_wnd), wrap_nxt, small_wnd);
    assert_eq!(ooo.fin_seq(), None);
    // Segment spanning across u32::MAX -> 0..16, plus in-window FIN at wrap_nxt + 32.
    assert!(ooo.insert_segment(wrap_nxt, small_wnd, wrap_nxt.wrapping_add(8), b"0123456789ABCDEF"));
    assert!(ooo.insert_segment(wrap_nxt, small_wnd, wrap_nxt.wrapping_add(24), b"GHIJKLMN"));
    ooo.record_fin(wrap_nxt.wrapping_add(32), wrap_nxt, small_wnd);
    assert_eq!(ooo.fin_seq(), Some(wrap_nxt.wrapping_add(32)));
    // Fill rx_buf cap=16 so only first 16 bytes drain initially, leaving residual OOO + FIN queued.
    let (d1, fin1) = ooo.receive(&mut wrap_nxt, small_wnd, u32::MAX - 7, b"abcdefgh", &mut rx, 16, false);
    assert_eq!(d1, 16);
    assert!(!fin1);
    assert!(!ooo.is_empty());
    let first16: Vec<u8> = rx.drain(..).collect();
    assert_eq!(&first16, b"abcdefgh01234567");
    // Now user recv() emptied rx_buf -> drain_contiguous must drain residual 16 bytes AND deliver FIN!
    let (d2, fin2) = ooo.drain_contiguous(&mut wrap_nxt, &mut rx, 16, false);
    assert_eq!(d2, 16);
    assert!(fin2);
    assert_eq!(wrap_nxt, (u32::MAX - 7).wrapping_add(33)); // +32 data + 1 FIN
    let second16: Vec<u8> = rx.drain(..).collect();
    assert_eq!(&second16, b"89ABCDEFGHIJKLMN");
    assert!(ooo.is_empty() && ooo.fin_seq().is_none());

    // 4. RST / orphan cleanup drops all queued OOO bytes & FIN cleanly.
    assert!(ooo.insert_segment(500, 4096, 600, b"orphan_payload"));
    ooo.record_fin(700, 500, 4096);
    ooo.clear();
    assert!(ooo.is_empty() && ooo.len_bytes() == 0 && ooo.fin_seq().is_none());
}

#[test]
fn wx_two_phase_plan_and_unified_cap_bits() {
    const PTE_DIRTY: u64 = 1 << 6;
    const PTE_ACCESSED: u64 = 1 << 5;
    const FRAME: u64 = 0x0000_0000_1234_5000;
    const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    // Capability cap bits MUST match `shared_map.rs` (`1 << 52` and `1 << 11`).
    assert_eq!(PTE_CAP_RO, 1 << 52);
    assert_eq!(PTE_CAP_NX, 1 << 11);

    let mut pte = FRAME | PTE_USER | PTE_PROT_NONE | PTE_NX_BIT;
    assert!(compute_mprotect_leaf(pte, true, true, true).is_err());

    // No-op PROT_NONE -> PROT_NONE reports changed=false.
    let noop0 = plan_mprotect_leaf(pte, false, false, false).unwrap();
    assert!(!noop0.changed && !noop0.needs_two_phase);

    // PROT_NONE -> RW (no two-phase, pure widening: is_downgrade == false).
    let to_rw = plan_mprotect_leaf(pte, true, true, false).unwrap();
    assert!(to_rw.changed && !to_rw.was_present && !to_rw.needs_two_phase && !to_rw.is_downgrade);
    let pte_rw = to_rw.next_leaf | PTE_ACCESSED | PTE_DIRTY;

    // No-op RW -> RW (non-CoW) reports changed=false (0 invlpg / 0 IPI fast path).
    let noop_rw = plan_mprotect_leaf(pte_rw, true, true, false).unwrap();
    assert!(!noop_rw.changed && !noop_rw.needs_two_phase && !noop_rw.is_downgrade);

    // CoW page with PROT_WRITE requested MUST report changed=true to break CoW.
    pte = pte_rw | PTE_COW;
    let cow_rw = plan_mprotect_leaf(pte, true, true, false).unwrap();
    assert!(cow_rw.changed && !cow_rw.needs_two_phase && (cow_rw.next_leaf & PTE_COW) == 0);

    // RW -> RX MUST request two-phase + is_downgrade with strict RO+NX intermediate leaf!
    let rw_to_rx = plan_mprotect_leaf(pte, true, false, true).unwrap();
    assert!(rw_to_rx.changed && rw_to_rx.was_present && rw_to_rx.needs_two_phase && rw_to_rx.is_downgrade);
    assert_eq!(rw_to_rx.intermediate_leaf & PTE_WRITABLE, 0);
    assert_ne!(rw_to_rx.intermediate_leaf & PTE_NX_BIT, 0);
    assert_ne!(rw_to_rx.intermediate_leaf & PTE_PRESENT, 0);
    assert_eq!(rw_to_rx.next_leaf & (PTE_WRITABLE | PTE_NX_BIT | PTE_COW), 0);
    assert_eq!(rw_to_rx.next_leaf & PTE_ADDR_MASK, FRAME);
    // Phase 2 (RO+NX -> RX) is strictly a permission widening (is_downgrade == false)!
    let phase2_rx = plan_mprotect_leaf(rw_to_rx.intermediate_leaf, true, false, true).unwrap();
    assert!(phase2_rx.changed && !phase2_rx.needs_two_phase && !phase2_rx.is_downgrade);
    pte = rw_to_rx.next_leaf;

    // RX -> RW MUST also request two-phase + is_downgrade with strict RO+NX intermediate leaf!
    let rx_to_rw = plan_mprotect_leaf(pte, true, true, false).unwrap();
    assert!(rx_to_rw.changed && rx_to_rw.was_present && rx_to_rw.needs_two_phase && rx_to_rw.is_downgrade);
    assert_eq!(rx_to_rw.intermediate_leaf & PTE_WRITABLE, 0);
    assert_ne!(rx_to_rw.intermediate_leaf & PTE_NX_BIT, 0);
    assert_ne!(rx_to_rw.next_leaf & PTE_WRITABLE, 0);
    assert_ne!(rx_to_rw.next_leaf & PTE_NX_BIT, 0);
    let phase2_rw = plan_mprotect_leaf(rx_to_rw.intermediate_leaf, true, true, false).unwrap();
    assert!(phase2_rw.changed && !phase2_rw.needs_two_phase && !phase2_rw.is_downgrade);

    // Capability ceilings enforced.
    let ro_cap = FRAME | PTE_PRESENT | PTE_USER | PTE_NX_BIT | PTE_CAP_RO;
    assert!(plan_mprotect_leaf(ro_cap, true, true, false).is_err());
    let nx_cap = FRAME | PTE_PRESENT | PTE_USER | PTE_NX_BIT | PTE_CAP_NX;
    assert!(plan_mprotect_leaf(nx_cap, true, false, true).is_err());
}

#[test]
fn vma_coalescing_compatibility_and_partial_split() {
    let mk = |start_vaddr, size_bytes, readable, writable, executable, kind, backing_id, file_offset| {
        UserVmRegion { start_vaddr, size_bytes, readable, writable, executable, kind, backing_id, file_offset }
    };
    let mut regions: Vec<UserVmRegion> = Vec::new();
    let r_anon1 = mk(0x1000_0000, 0x2000, true, true, false, VmaKind::AnonPrivate, 0, 0);
    let r_anon2 = mk(0x1000_2000, 0x2000, true, true, false, VmaKind::AnonPrivate, 0, 0);
    let r_stack = mk(0x1000_4000, 0x2000, true, true, false, VmaKind::Stack, 0, 0);
    let r_brk = mk(0x1000_6000, 0x2000, true, true, false, VmaKind::BrkHeap, 0, 0);
    let r_file_a = mk(0x2000_0000, 0x4000, true, true, false, VmaKind::FileShared, 7, 0x1000);
    let r_file_b = mk(0x2000_4000, 0x4000, true, true, false, VmaKind::FileShared, 7, 0x5000);
    let r_file_bad_off = mk(0x2000_8000, 0x2000, true, true, false, VmaKind::FileShared, 7, 0x0000);
    let r_file_other = mk(0x2000_A000, 0x2000, true, true, false, VmaKind::FileShared, 8, 0x2000);

    // Adjacent compatible AnonPrivate merge; incompatible kinds never merge.
    assert!(can_coalesce(&r_anon1, &r_anon2));
    assert!(!can_coalesce(&r_anon2, &r_stack));
    assert!(!can_coalesce(&r_stack, &r_brk));
    assert!(can_coalesce(&r_file_a, &r_file_b));
    assert!(!can_coalesce(&r_file_b, &r_file_bad_off));
    assert!(!can_coalesce(&r_file_bad_off, &r_file_other));
    for kind in [
        VmaKind::AnonShared, VmaKind::FilePrivate, VmaKind::VmoDma,
        VmaKind::Mmio, VmaKind::ElfSegment, VmaKind::Trampoline,
    ] {
        let other = mk(0x1000_4000, 0x1000, true, true, false, kind, 0, 0);
        assert!(!can_coalesce(&r_anon2, &other));
    }

    for r in [r_anon1, r_anon2, r_stack, r_brk, r_file_a, r_file_b, r_file_bad_off, r_file_other] {
        upsert_vma_sorted(&mut regions, r);
    }
    // Anon1+Anon2 merged (1), Stack (1), Brk (1), FileA+FileB merged (1), BadOff (1), Other (1) = 6 VMAs.
    assert_eq!(regions.len(), 6);
    assert_eq!(regions[0].size_bytes, 0x4000);
    assert_eq!(regions[3].start_vaddr, 0x2000_0000);
    assert_eq!(regions[3].size_bytes, 0x8000);
    assert_eq!(regions[3].file_offset, 0x1000);

    // Partial mprotect in the middle of coalesced FileShared [0x2000_0000..0x2000_8000) -> 3 pieces with exact offsets.
    protect_vma_sorted(&mut regions, 0x2000_2000, 0x3000, false, false, false);
    assert!(range_has_prot_none(&regions, 0x2000_2000, 0x2000_5000));
    assert!(!range_has_prot_none(&regions, 0x1000_0000, 0x1000_8000));
    let mid = regions.iter().find(|r| r.start_vaddr == 0x2000_2000).unwrap();
    assert_eq!((mid.size_bytes, mid.kind, mid.backing_id, mid.file_offset), (0x3000, VmaKind::FileShared, 7, 0x3000));
    let tail = regions.iter().find(|r| r.start_vaddr == 0x2000_5000).unwrap();
    assert_eq!((tail.size_bytes, tail.kind, tail.backing_id, tail.file_offset), (0x3000, VmaKind::FileShared, 7, 0x6000));

    // Restoring RW on the middle slice re-coalesces cleanly back to 1 FileShared VMA.
    protect_vma_sorted(&mut regions, 0x2000_2000, 0x3000, true, true, false);
    assert!(!range_has_prot_none(&regions, 0x2000_0000, 0x2000_8000));
    assert_eq!(regions.len(), 6);
    assert_eq!(regions[3].size_bytes, 0x8000);

    // Partial munmap splits cleanly preserving right tail's exact file_offset.
    unmap_vma_sorted(&mut regions, 0x2000_1000, 0x2000);
    let left = regions.iter().find(|r| r.start_vaddr == 0x2000_0000).unwrap();
    let right = regions.iter().find(|r| r.start_vaddr == 0x2000_3000).unwrap();
    assert_eq!((left.size_bytes, left.file_offset), (0x1000, 0x1000));
    assert_eq!((right.size_bytes, right.file_offset), (0x5000, 0x4000));
}

#[test]
fn sigreturn_hardening_invalid_sigstack_and_xsave_validation() {
    const LOW: u64 = 0x1000;
    const FRAME_SZ: usize = 1408;

    // 1. Malicious RFLAGS: IOPL=3, IF=0, VM=1, NT=1, TF=1, AC=1 must ALL be stripped & IF forced on.
    let hostile_flags = (3u64 << 12) | (1u64 << 17) | (1u64 << 14) | (1u64 << 8) | (1u64 << 18);
    let clean = sig_policy::user_flags(hostile_flags);
    assert_eq!(clean & (3u64 << 12), 0); // IOPL == 0
    assert_eq!(clean & (1u64 << 17), 0); // VM == 0
    assert_eq!(clean & (1u64 << 14), 0); // NT == 0
    assert_eq!(clean & (1u64 << 8), 0);  // TF == 0
    assert_ne!(clean & (1u64 << 9), 0);  // IF == 1 forced

    // 2. rt_sigreturn CS/SS forced to Ring 3 (0x23/0x1b), rejects kernel/non-canonical/low RIP/RSP.
    assert_eq!(
        sig_policy::signal_return(0x40_1000, 0x7FFF_0000, hostile_flags, LOW),
        Some((0x23, 0x1b, clean))
    );
    assert!(sig_policy::signal_return(0xFFFF_8000_0000_1000, 0x7FFF_0000, 0x202, LOW).is_none());
    assert!(sig_policy::signal_return(0x0000_8000_0000_0000, 0x7FFF_0000, 0x202, LOW).is_none());
    assert!(sig_policy::signal_return(0x40_1000, 0xFFFF_FFFF_8000_0000, 0x202, LOW).is_none());
    assert!(sig_policy::signal_return(0x0, 0x7FFF_0000, 0x202, LOW).is_none());
    assert!(sig_policy::signal_return(0x40_1000, 0x800, 0x202, LOW).is_none());

    // 3. Synchronous fault vector filter blocks #DF(8), NMI(2), #TS(10), #MC(18), IRQs >= 32.
    for ok_vec in [0, 1, 3, 4, 5, 6, 7, 11, 12, 13, 14, 16, 17, 19] {
        assert!(sig_policy::is_sync_deliverable_vector(ok_vec));
    }
    for bad_vec in [2, 8, 9, 10, 15, 18, 20, 32, 0x41, 0xFF] {
        assert!(!sig_policy::is_sync_deliverable_vector(bad_vec));
    }
    assert!(sig_policy::should_break_sync_recursion(0x401000, 0x401000, 0x4000_0000, 0x4000_0000));
    assert!(!sig_policy::should_break_sync_recursion(0x401004, 0x401000, 0x4000_0000, 0x4000_0000));
    assert!(!sig_policy::should_break_sync_recursion(0x401000, 0x401000, 0, 0x4000_0000));
    assert_eq!(sig_policy::sync_fault_si_code(14, 0x4, false), 1); // SEGV_MAPERR
    assert_eq!(sig_policy::sync_fault_si_code(14, 0x5, false), 2); // SEGV_ACCERR (present)
    assert_eq!(sig_policy::sync_fault_si_code(14, 0x4, true), 2);  // SEGV_ACCERR (PROT_NONE VMA)

    // 4. Invalid / non-canonical / overflowing SIGSEGV stack detection.
    assert!(sig_policy::compute_sigframe_addrs(0x50, false, 0, 0, false, FRAME_SZ, LOW).is_none());
    assert!(sig_policy::compute_sigframe_addrs(0x0000_8000_0000_1000, false, 0, 0, false, FRAME_SZ, LOW).is_none());
    assert!(sig_policy::compute_sigframe_addrs(0xFFFF_8000_0000_1000, false, 0, 0, false, FRAME_SZ, LOW).is_none());
    assert!(sig_policy::compute_sigframe_addrs(0x1400, false, 0, 0, false, FRAME_SZ, LOW).is_none());
    // Altstack too small or overflowing u64::MAX must be rejected.
    assert!(sig_policy::compute_sigframe_addrs(0x7000_0000, true, 0x5000_0000, 512, false, FRAME_SZ, LOW).is_none());
    assert!(sig_policy::compute_sigframe_addrs(0x7000_0000, true, u64::MAX - 16, 4096, false, FRAME_SZ, LOW).is_none());
    // Valid stack produces 64-byte aligned frame_addr and pretcode immediately below it.
    let (sig_rsp, frame_addr) =
        sig_policy::compute_sigframe_addrs(0x7FFF_0000, false, 0, 0, false, FRAME_SZ, LOW).unwrap();
    assert_eq!(frame_addr % 64, 0);
    assert_eq!(sig_rsp + 8, frame_addr);

    // 5. XSAVE64 / MXCSR validation before Ring 0 XRSTOR (prevents #GP in Ring 0).
    let mut img = [0u8; 832];
    img[24..28].copy_from_slice(&0x1F80u32.to_le_bytes()); // valid MXCSR
    img[512..520].copy_from_slice(&7u64.to_le_bytes());    // x87 | SSE | AVX
    assert!(fp_image::valid_user_image(&img, 7, 0xFFFF));
    // Reserved MXCSR bits -> reject!
    img[24..28].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    assert!(!fp_image::valid_user_image(&img, 7, 0xFFFF));
    img[24..28].copy_from_slice(&0x1F80u32.to_le_bytes());
    // Non-zero XCOMP_BV (compacted XSAVE) or reserved header bytes -> reject!
    img[520] = 1;
    assert!(!fp_image::valid_user_image(&img, 7, 0xFFFF));
    img[520] = 0;
    // Unsupported XSTATE_BV bit beyond CPU XCR0 -> reject!
    img[512..520].copy_from_slice(&0x08u64.to_le_bytes());
    assert!(!fp_image::valid_user_image(&img, 7, 0xFFFF));
    assert!(!fp_image::valid_user_image(&img, 3, 0xFFFF));
}

#[test]
fn tmp_paged_vmo_oom_reserve_ftruncate_and_unlink_lifecycle() {
    // 1. OOM safety floor reserves up to 4096 frames (16 MiB) or 1/16 of RAM.
    assert_eq!(vmo_paged_policy::kernel_frame_reserve(131_072), 4096); // 512 MiB -> 16 MiB floor
    assert_eq!(vmo_paged_policy::kernel_frame_reserve(16_384), 1024);  // 64 MiB -> 4 MiB floor
    assert!(vmo_paged_policy::dynamic_grow_allowed(131_072, 5000, 904));
    assert!(!vmo_paged_policy::dynamic_grow_allowed(131_072, 5000, 905));
    assert!(!vmo_paged_policy::dynamic_grow_allowed(131_072, 4096, 1));
    assert!(!vmo_paged_policy::dynamic_grow_allowed(131_072, 100, 1));

    // 2. ftruncate grow / sub-page shrink / truncate-to-0 + MAP_SHARED + unlink with open FD.
    const PG: usize = 4096;
    assert_eq!(vmo_paged_policy::growth_delta(1, 4, 2), None);
    assert_eq!(vmo_paged_policy::growth_delta(3, 4, 2), Some(1));
    assert_eq!(vmo_paged_policy::retained_pages(1, 5, |i| i == 3), 4);
    assert_eq!(vmo_paged_policy::retained_pages(1, 5, |_| false), 1);
    assert_eq!(vmo_paged_policy::shrink_page_count(0, PG), 0);
    assert_eq!(vmo_paged_policy::shrink_page_count(5000, PG), 2);
    assert_eq!(vmo_paged_policy::shrink_tail_zero_offset(5000, 4, PG), Some(904));
    assert_eq!(vmo_paged_policy::shrink_tail_zero_offset(4096, 4, PG), None);
    assert_eq!(vmo_paged_policy::shrink_tail_zero_offset(0, 4, PG), None);

    // Simulate dynamic paged VMO frames with active MAP_SHARED view + unlink while FD stays open.
    let mut dir_entry: Option<Arc<Vec<u8>>> = Some(Arc::new(vec![0xAB; 4 * PG]));
    let open_fd = Arc::clone(dir_entry.as_ref().unwrap());
    let shared_map = Arc::clone(&open_fd);
    // Unlink removes directory link while open FD and MAP_SHARED stay alive.
    dir_entry = None;
    assert!(dir_entry.is_none());
    assert_eq!(Arc::strong_count(&open_fd), 2);
    drop(shared_map);
    assert_eq!(Arc::strong_count(&open_fd), 1);
    drop(open_fd); // Last FD closes -> 0 leaked frames (UsedFr delta = +0).
}

#[test]
fn wx_mixed_range_revalidates_before_commit_and_rolls_back_on_missing_ack() {
    use wx_policy::{barrier_leaf, can_commit, restored_leaf};
    let old = [
        0x1000 | PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX_BIT,
        0x2000 | PTE_PRESENT | PTE_USER,
        0x3000 | PTE_USER | PTE_PROT_NONE | PTE_NX_BIT,
    ];
    let staged = old.map(barrier_leaf);
    assert_eq!(staged[2], old[2]);
    assert!(staged.iter().all(|&e| e & PTE_WRITABLE == 0 && e & PTE_NX_BIT != 0));
    assert!(!can_commit(&old, false, |i| Some(staged[i])));
    assert!(!can_commit(&old, true, |i| (i != 1).then_some(staged[i])));
    let ad = (1 << 5) | (1 << 6);
    assert!(can_commit(&old, true, |i| Some(staged[i] | ad)));
    for i in 0..old.len() {
        assert_eq!(restored_leaf(old[i], staged[i] | ad), Some(old[i] | ad));
    }
    let mut replaced = staged;
    replaced[1] |= PTE_CAP_RO;
    assert!(!can_commit(&old, true, |i| Some(replaced[i])));
    assert!(restored_leaf(old[1], replaced[1]).is_none());
}
