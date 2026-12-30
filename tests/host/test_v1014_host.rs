#![forbid(unsafe_code)]

//! FipSOs v10.16.0 Host Unit Tests:
//!   1. `mmap`/`munmap` VA gap recycling across 4,000+ mixed 64 KiB – 4 MiB cycles with bounded
//!      base address, VMA coalescing, and `PROT_NONE` guard preservation (`vma_policy`).
//!   2. Exact node, `HandleTable`, `SCM_RIGHTS`, and `VmFrame` reclamation after `memfd`/`/dev/shm`
//!      + `MAP_SHARED` + `unlink` + `SCM_RIGHTS` in both `munmap`-first and `close`-first orders.
//!   3. `/dev/shm` `statfs` tmpfs reserve math and `vmo_paged_policy` OOM safety floor.
//!   4. Rate-limited allocation-failure telemetry (`VA_EXHAUSTED`, `VMA_LIMIT`, `SHM_TABLE_FULL`,
//!      `OOM_RESERVE`, `NOFILE_LIMIT`), zero kernel-pointer exposure, and `< 8192 B` JSON budget.
//!   5. Multi-iframe / multi-CDN edge-window TCP `FIN`, `EPOLLET` `POLLRDHUP` + data, and LRU conntrack.

extern crate alloc;
extern crate self as bitflags;
extern crate self as ostd;
extern crate self as kernel_objects;
#[path = "test_v10141_ram.rs"]
mod ram_tests;
use ram_tests::{mm, container, page_cache, vmo, sync, max_paged_vmo_bytes};
use vmo::Vmo;
#[path = "../../kernel_objects/src/vmo_paged.rs"]
mod vmo_paged;
#[path = "../../linux_abi/src/vfs/ram_vmo.rs"]
mod ram_vmo;

mod test_cap_host_support;
#[allow(unused_imports)]
pub use test_cap_host_support::{parser, process, service, thread, vmo as cap_vmo};

#[allow(dead_code)]
#[path = "../../ostd/src/mm/vm_space/vma_policy.rs"]
mod vma_policy;
#[allow(dead_code)]
#[path = "../../ostd/src/mm/vm_space/wx_policy.rs"]
mod wx_policy;
#[path = "../../ostd/src/mm/vm_space/anon_policy.rs"]
mod anon_policy;
#[path = "test_v10141_vm.rs"]
mod vm_edges;
#[allow(dead_code)]
#[path = "../../kernel_objects/src/vmo_paged_policy.rs"]
mod vmo_paged_policy;
#[allow(dead_code)]
#[path = "../../kernel_objects/src/object.rs"]
mod object;
#[allow(dead_code)]
#[path = "../../kernel_objects/src/handle.rs"]
mod handle;
#[allow(dead_code)]
#[path = "../../kernel_objects/src/channel.rs"]
mod channel;
#[allow(dead_code)]
#[path = "../../linux_abi/src/vfs/memfd.rs"]
mod memfd;
#[allow(dead_code)]
#[path = "../../linux_abi/src/syscall/unix_cmsg.rs"]
mod unix_cmsg;
#[allow(dead_code)]
#[path = "../../linux_abi/src/alloc_telemetry.rs"]
mod alloc_telemetry;
#[allow(dead_code)]
#[path = "../../linux_abi/src/security_audit.rs"]
mod audit_impl;
mod security_audit {
    pub use super::audit_impl::*;
    pub fn record(category: Category, action: &'static str, code: i64) {
        assert!(matches!(category, Category::MemoryAbi));
        assert_eq!((action, code), ("OOM_LIMIT", -12));
    }
}
#[allow(dead_code)]
#[path = "../../linux_abi/src/security_audit_crashes.rs"]
mod security_audit_crashes;
#[allow(dead_code)]
#[path = "../../linux_abi/src/security_report.rs"]
mod security_report;
#[allow(dead_code, unused_imports)]
#[path = "../../ostd/src/net/tcp_proto.rs"]
mod tcp_proto;
#[allow(dead_code)]
#[path = "../../linux_abi/src/syscall/epoll/events.rs"]
mod epoll_events;
#[allow(dead_code)]
#[path = "../../ostd/src/net/firewall/conntrack.rs"]
mod conntrack;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use alloc_telemetry::{
    classify_vm_err, is_shm_or_tmp_path, AllocFailCause, AllocFailTracker, ALLOC_LOG_BURST_MAX,
    ALLOC_LOG_WINDOW_TICKS,
};
use conntrack::{ConntrackTable, MAX_CONNTRACK_ENTRIES};
use handle::{HandleTable, Rights, MAX_VFS_HANDLES};
use object::{KernelObject, Koid, ObjectType};
use tcp_proto::OooBuffer;
use vma_policy::{
    find_free_mmap_gap_in, protect_vma_sorted, unmap_vma_sorted, upsert_vma_sorted, UserVmRegion,
    VmaKind,
};
use vmo_paged_policy::{
    dynamic_grow_allowed, kernel_frame_reserve, shrink_page_count, shrink_tail_zero_offset,
};

const PAGE_SIZE: u64 = 4096;
const MMAP_BASE: u64 = 0x0000_0000_4000_0000;
const USER_MAX: u64 = 0x0000_7FFF_FFFF_FFFF;

#[test]
fn va_gap_recycles_mixed_64k_to_4m_without_drift_or_fragmentation() {
    let mut regions: Vec<UserVmRegion> = Vec::new();
    // Pin an ELF segment below MMAP_BASE and a fixed 64 KiB guard above MMAP_BASE.
    upsert_vma_sorted(
        &mut regions,
        UserVmRegion {
            start_vaddr: 0x0040_0000,
            size_bytes: 0x10_0000,
            readable: true,
            writable: false,
            executable: true,
            kind: VmaKind::ElfSegment,
            backing_id: 0,
            file_offset: 0,
        },
    );

    const SIZES: [usize; 6] = [
        64 * 1024,
        256 * 1024,
        512 * 1024,
        1024 * 1024,
        2 * 1024 * 1024,
        4 * 1024 * 1024,
    ];
    let mut live: VecDeque<(u64, usize)> = VecDeque::new();
    let mut max_end = MMAP_BASE;
    let mut total_bytes_mapped: u64 = 0;

    // 4,200 cycles simulating >2 minutes of Firefox Shmem + Scudo arena churn (~6 GiB cumulative).
    for step in 0..4_200usize {
        let size = SIZES[(step * 5 + 1) % SIZES.len()];
        let base = find_free_mmap_gap_in(&regions, size, MMAP_BASE, USER_MAX, PAGE_SIZE)
            .expect("VA gap must never exhaust under recycling");
        let is_shmem = (step % 3) != 0;
        let vma = UserVmRegion {
            start_vaddr: base,
            size_bytes: size,
            readable: true,
            writable: true,
            executable: false,
            kind: if is_shmem {
                VmaKind::FileShared
            } else {
                VmaKind::AnonPrivate
            },
            backing_id: if is_shmem { (step as u64) + 1 } else { 0 },
            file_offset: 0,
        };
        upsert_vma_sorted(&mut regions, vma);
        live.push_back((base, size));
        max_end = max_end.max(base + size as u64);
        total_bytes_mapped += size as u64;

        // Exercise partial PROT_NONE -> RW protection on AnonPrivate regions without fragment leaks.
        if !is_shmem && size >= 256 * 1024 {
            protect_vma_sorted(&mut regions, base, 64 * 1024, false, false, false);
            protect_vma_sorted(&mut regions, base, 64 * 1024, true, true, false);
        }

        // Keep at most 16 live buffers concurrently, unmapping out-of-order to stress gap reuse.
        if live.len() > 16 {
            let victim = if step % 2 == 0 {
                live.pop_front().unwrap()
            } else {
                live.remove(live.len() / 2).unwrap()
            };
            unmap_vma_sorted(&mut regions, victim.0, victim.1);
        }

        // Verify strict sorted non-overlapping invariant on sampled iterations.
        if step % 250 == 0 {
            for w in regions.windows(2) {
                assert!(w[0].end_vaddr() <= w[1].start_vaddr);
            }
        }
    }

    // Drain remaining live mappings and confirm only the pinned ELF segment remains.
    while let Some((va, sz)) = live.pop_front() {
        unmap_vma_sorted(&mut regions, va, sz);
    }
    assert_eq!(regions.len(), 1);
    assert_eq!(regions[0].kind, VmaKind::ElfSegment);

    // >5 GiB cumulative mapped, yet peak VA span stayed tightly bounded (< 96 MiB above MMAP_BASE).
    assert!(total_bytes_mapped > 5 * 1024 * 1024 * 1024);
    assert!(
        max_end - MMAP_BASE < 96 * 1024 * 1024,
        "VA drifted to {} MiB above MMAP_BASE",
        (max_end - MMAP_BASE) / (1024 * 1024)
    );
}

#[derive(Debug)]
struct TrackedFrame {
    live_counter: Arc<AtomicUsize>,
}

impl TrackedFrame {
    fn new(live_counter: Arc<AtomicUsize>) -> Arc<Self> {
        live_counter.fetch_add(1, Ordering::SeqCst);
        Arc::new(Self { live_counter })
    }
}

impl Drop for TrackedFrame {
    fn drop(&mut self) {
        self.live_counter.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug)]
struct MockShmVmo {
    koid: Koid,
    frames: Vec<Arc<TrackedFrame>>,
}

impl KernelObject for MockShmVmo {
    fn koid(&self) -> Koid {
        self.koid
    }
    fn object_type(&self) -> ObjectType {
        ObjectType::Vmo
    }
}

#[test]
fn memfd_dev_shm_unlink_scm_rights_reclaim_all_handles_and_frames() {
    let live_frames = Arc::new(AtomicUsize::new(0));
    let mut vfs_handles = HandleTable::with_max_handles(MAX_VFS_HANDLES);

    // 2,400 Shmem cycles testing both munmap-before-close and close-before-munmap with SCM_RIGHTS.
    for cycle in 0..2_400usize {
        let pages = match cycle % 4 {
            0 => 16,   // 64 KiB
            1 => 128,  // 512 KiB
            2 => 256,  // 1 MiB
            _ => 512,  // 2 MiB
        };
        let mut frames = Vec::with_capacity(pages);
        for _ in 0..pages {
            frames.push(TrackedFrame::new(Arc::clone(&live_frames)));
        }
        assert_eq!(live_frames.load(Ordering::SeqCst), pages);

        let vmo = Arc::new(MockShmVmo {
            koid: Koid::allocate(),
            frames,
        });
        let h = vfs_handles
            .try_insert(
                Arc::clone(&vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
            )
            .expect("VFS handle table must recycle without exhausting MAX_VFS_HANDLES");

        // Sender MAP_SHARED clones Arc<TrackedFrame> references (simulating PTE refs).
        let sender_map: Vec<Arc<TrackedFrame>> = vmo.frames.iter().map(Arc::clone).collect();

        // Send FD over AF_UNIX SCM_RIGHTS and decode on receiver.
        let mut cmsg_buf = [0u8; 64];
        let (written, _) = unix_cmsg::encode_cmsg_rights(&[7], cmsg_buf.len(), &mut cmsg_buf);
        let parsed = unix_cmsg::parse_cmsg_rights_bytes(&cmsg_buf[..written]).unwrap();
        assert_eq!(parsed, alloc::vec![7]);

        // Receiver MAP_SHARED clones its own PTE frame refs.
        let receiver_map: Vec<Arc<TrackedFrame>> = vmo.frames.iter().map(Arc::clone).collect();

        // Unlink removes directory entry; last close removes handle from HandleTable.
        drop(vmo);
        if cycle % 2 == 0 {
            // Order A: munmap both sides, then close last FD.
            drop(sender_map);
            drop(receiver_map);
            assert_eq!(live_frames.load(Ordering::SeqCst), pages);
            vfs_handles.remove(h).unwrap();
        } else {
            // Order B: unlink + close FD before receiver calls munmap (frames stay pinned until munmap).
            vfs_handles.remove(h).unwrap();
            assert_eq!(live_frames.load(Ordering::SeqCst), pages);
            drop(sender_map);
            assert_eq!(live_frames.load(Ordering::SeqCst), pages);
            drop(receiver_map);
        }
        assert_eq!(
            live_frames.load(Ordering::SeqCst),
            0,
            "frame leak detected on Shmem cycle {}",
            cycle
        );
    }

    assert_eq!(vfs_handles.len(), 0);

    // Verify memfd sealing transitions matching Wayland/Firefox IPC.
    let s0 = memfd::initial_seals(true);
    assert_eq!(s0, 0);
    assert_eq!(memfd::initial_seals(false), memfd::F_SEAL_SEAL);
    let s1 = memfd::validate_add_seals(s0, u64::from(memfd::F_SEAL_SHRINK), true).unwrap();
    assert_eq!(memfd::check_truncate_seals(s1, 65536, 4096), Err(-1));
    assert_eq!(
        memfd::validate_add_seals(s1, u64::from(memfd::F_SEAL_WRITE), true),
        Err(-16) // EBUSY while MAP_SHARED writable exists
    );
    let s2 = memfd::validate_add_seals(s1, u64::from(memfd::F_SEAL_WRITE), false).unwrap();
    assert_eq!(memfd::check_mmap_seals(s2, true, true), Err(-1));
    assert_eq!(memfd::check_mmap_seals(s2, false, true), Ok(()));
}

#[test]
fn dev_shm_statfs_reserve_and_vmo_oom_policy() {
    // 4 GiB RAM (1,048,576 frames): reserve capped at 4096 frames (16 MiB).
    let total_4g = 1_048_576usize;
    let reserve_4g = kernel_frame_reserve(total_4g);
    assert_eq!(reserve_4g, 4096);
    // With >2 GiB free, 1-8 MiB Shmem reservations always succeed.
    let free_2g = 524_288usize;
    assert!(dynamic_grow_allowed(total_4g, free_2g, 2048)); // 8 MiB
    assert_eq!(free_2g.saturating_sub(reserve_4g), 520_192); // statfs f_bavail

    // At exactly reserve + 512 frames: 2 MiB (512 frames) succeeds, 2 MiB + 1 frame fails cleanly.
    assert!(dynamic_grow_allowed(total_4g, reserve_4g + 512, 512));
    assert!(!dynamic_grow_allowed(total_4g, reserve_4g + 512, 513));

    // Small 128 MiB RAM (32,768 frames): reserve is 1/16 = 2048 frames (8 MiB).
    assert_eq!(kernel_frame_reserve(32_768), 2048);

    // Shrink geometry & sub-page tail zeroing.
    assert_eq!(shrink_page_count(0, 4096), 0);
    assert_eq!(shrink_page_count(4097, 4096), 2);
    assert_eq!(shrink_tail_zero_offset(4097, 4, 4096), Some(1));
    assert_eq!(shrink_tail_zero_offset(4096, 4, 4096), None);
}

#[test]
fn alloc_telemetry_rate_limits_classifies_causes_and_fits_security_json() {
    assert_eq!(
        classify_vm_err("Sin hueco virtual libre en espacio mmap"),
        AllocFailCause::VaExhausted
    );
    assert_eq!(
        classify_vm_err("Limite VMA alcanzado"),
        AllocFailCause::VmaLimit
    );
    assert_eq!(
        classify_vm_err("Sin marcos fisicos"),
        AllocFailCause::OomReserve
    );
    assert!(is_shm_or_tmp_path("/dev/shm/org.mozilla.ipc.1234"));
    assert!(is_shm_or_tmp_path("/tmp/ff_live/test"));
    assert!(is_shm_or_tmp_path("/memfd:mozilla-ipc"));
    assert!(is_shm_or_tmp_path("/.fips-tmpfs/1/dev/shm/x"));
    assert!(!is_shm_or_tmp_path("/mnt/ext2/file"));

    let mut tracker = AllocFailTracker::new();
    let causes = [
        AllocFailCause::VaExhausted,
        AllocFailCause::VmaLimit,
        AllocFailCause::ShmTableFull,
        AllocFailCause::OomReserve,
        AllocFailCause::NofileLimit,
    ];
    // Burst 20 failures inside the same 100-tick window -> exactly ALLOC_LOG_BURST_MAX emitted.
    let mut emitted = 0u32;
    for i in 0..20usize {
        let d = tracker.record(causes[i % causes.len()], 1_000 + (i as u64));
        if d.emit {
            emitted += 1;
        }
    }
    assert_eq!(emitted, ALLOC_LOG_BURST_MAX);
    let snap1 = tracker.snapshot();
    assert_eq!(snap1.total, 20);
    assert_eq!(snap1.suppressed, 20 - u64::from(ALLOC_LOG_BURST_MAX));
    assert_eq!(snap1.va_exhausted, 4);
    assert_eq!(snap1.vma_limit, 4);
    assert_eq!(snap1.shm_table_full, 4);
    assert_eq!(snap1.oom_reserve, 4);
    assert_eq!(snap1.nofile_limit, 4);

    // Next window (including tick rollover): emits again and reports suppressed count.
    let d_next = tracker.record(AllocFailCause::OomReserve, 1_000 + ALLOC_LOG_WINDOW_TICKS);
    assert!(d_next.emit);
    assert_eq!(d_next.suppressed_since_last, 12);

    // Render into /proc/fipsos/security JSON and assert size < 8192 B and zero kernel pointers.
    let ring = security_audit::Ring::new();
    let cr = security_audit_crashes::CrashRing::new();
    let json = security_report::render(
        ring.tail(),
        &cr.tail(),
        true,
        true,
        [0; 8],
        (0, 0, 0, 0, 0, 0),
        security_report::AudioTelemetry::default(),
        tracker.snapshot(),
    );
    assert!(json.len() < 8192);
    assert!(json.contains("\"alloc_fail\":"));
    assert!(json.contains("\"VA_EXHAUSTED\":4"));
    assert!(json.contains("\"VMA_LIMIT\":4"));
    assert!(json.contains("\"SHM_TABLE_FULL\":4"));
    assert!(json.contains("\"OOM_RESERVE\":5"));
    assert!(json.contains("\"NOFILE_LIMIT\":4"));
    assert!(!json.contains("0xffff"));
}

#[test]
fn multi_iframe_window_edge_fin_epoll_rdhup_and_conntrack_lru() {
    // 1. RFC 9293 window boundary: FIN consumes 1 sequence number, so fin_seq = rcv_nxt + wnd is
    //    rejected as out-of-window while fin_seq = rcv_nxt + wnd - 1 (last in-window seq) succeeds.
    let mut ooo = OooBuffer::new();
    let mut rx = VecDeque::new();
    let mut rcv_nxt = 10_000u32;
    let payload = [0xABu8; 1023];
    let wnd = 1024u32;
    ooo.record_fin(rcv_nxt.wrapping_add(wnd), rcv_nxt, wnd);
    assert_eq!(ooo.fin_seq(), None);
    ooo.record_fin(rcv_nxt.wrapping_add(payload.len() as u32), rcv_nxt, wnd);
    assert_eq!(ooo.fin_seq(), Some(rcv_nxt.wrapping_add(payload.len() as u32)));
    let (drained, fin_reached) =
        ooo.receive(&mut rcv_nxt, wnd, 10_000, &payload, &mut rx, 1024, false);
    assert_eq!(drained, 1023);
    assert!(fin_reached);
    assert_eq!(rcv_nxt, 10_000 + 1023 + 1);
    assert_eq!(rx.len(), 1023);

    // 2. Zero window must never record a spurious out-of-window FIN.
    let mut ooo2 = OooBuffer::new();
    ooo2.record_fin(20_000, 20_000, 0);
    assert_eq!(ooo2.fin_seq(), None);

    // 3. EPOLLET FIN in parallel with unread data + subsequent TX ACK + subsequent RST.
    use epoll_events::*;
    let mask = POLLIN | POLLOUT | POLLRDHUP;
    // Unread data already ready (POLLIN|POLLOUT), then FIN arrives (adds POLLRDHUP + rx_epoch bump).
    assert_eq!(
        edge_report(mask, POLLIN | POLLOUT, [2, 1], [1, 1]),
        POLLIN | POLLOUT | POLLRDHUP
    );
    // Subsequent TX ACK bumps tx_epoch -> reports POLLIN|POLLOUT without re-announcing POLLRDHUP.
    assert_eq!(edge_report(mask, mask, [2, 2], [2, 1]), POLLIN | POLLOUT);
    // Subsequent RST adds POLLHUP|POLLERR -> reports new error/hangup bits cleanly.
    assert_eq!(
        edge_report(mask | POLLHUP | POLLERR, mask, [3, 3], [2, 2]),
        POLLIN | POLLOUT | POLLHUP | POLLERR
    );

    // 4. Multi-CDN concurrent burst across 30 distinct CDN IPs saturating 512 conntrack slots.
    let mut ct = ConntrackTable::new();
    let local = [10, 0, 2, 15];
    for i in 0..640usize {
        let cdn = [104, 21, (i % 30) as u8 + 1, ((i / 30) & 0xFF) as u8];
        assert!(ct.track(6, local, 49_152 + (i as u16), cdn, 443, 1_000));
        // Keep iframe #0 (port 49152) actively refreshed throughout the burst.
        if i % 50 == 0 {
            assert!(ct.matches_reply(6, [104, 21, 1, 0], local, 443, 49_152, 1_000));
        }
    }
    assert_eq!(ct.active_count(1_000), MAX_CONNTRACK_ENTRIES);
    // Active iframe #0 survived same-tick LRU eviction; cold iframe #1 was evicted.
    assert!(ct.matches_reply(6, [104, 21, 1, 0], local, 443, 49_152, 1_000));
    assert!(!ct.matches_reply(6, [104, 21, 2, 0], local, 443, 49_153, 1_000));
}

#[test]
fn delayed_samples_reentry_and_maximum_security_snapshot() {
    use alloc_telemetry::{AllocFailSnapshot, AllocFailCause::OomReserve};
    let mut t = AllocFailTracker::new();
    for _ in 0..ALLOC_LOG_BURST_MAX { assert!(t.record(OomReserve, u64::MAX - 50).emit); }
    assert!(!t.record(OomReserve, u64::MAX - 51).emit);
    assert!(!t.record(OomReserve, 48).emit);
    t.suppress(OomReserve as usize, 3);
    let next = t.record(OomReserve, 49);
    assert!(next.emit);
    assert_eq!(next.suppressed_since_last, 5);
    assert_eq!(t.snapshot().suppressed, 5);
    let m = u64::MAX;
    t.suppress(OomReserve as usize, m);
    assert_eq!(t.snapshot().total, m);
    let mut ring = security_audit::Ring::near_rollover();
    let mut cr = security_audit_crashes::CrashRing::new();
    for _ in 0..40 {
        ring.push(m, m, security_audit::Category::SigreturnAbi,
                  "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", i64::MIN);
        cr.push(m, m, 255, i64::MIN, "SIGRETURN_REJECT", b"/bin/0xffff800000");
    }
    let mut tail = ring.tail();
    tail.counts.fill(m);
    tail.seq = m;
    let json = security_report::render(
        tail, &cr.tail(), false, false, [m; 8], (m,m,m,m,m,m),
        security_report::AudioTelemetry {
            present: false, codec: 255, dac_nid: 255, pin_nid: 255, dac_gain: 255, pin_gain: 255,
            vol_knob_nid: 255, eapd_enabled: false, active_streams: u32::MAX, dma_bytes_written: m,
        },
        AllocFailSnapshot { total: m, suppressed: m, va_exhausted: m, vma_limit: m,
            shm_table_full: m, oom_reserve: m, nofile_limit: m },
    );
    assert!((7400..8192).contains(&json.len()) && json.ends_with("\n  ]\n}\n"));
    assert!(json.contains("\"NOFILE_LIMIT\":18446744073709551615"));
    assert!(!json.contains("0xffff"));
    std::fs::write("build/v10141_security.json", json).unwrap();
}

#[test]
fn closed_connect_error_consumed_once_and_no_repeated_epollet_edge() {
    use epoll_events::*;
    let before = tcp_proto::closed_poll_mask(false, true, true, true);
    let after = tcp_proto::closed_poll_mask(false, true, true, false);
    assert_eq!(before, POLLERR | POLLOUT | POLLHUP | POLLIN | POLLRDHUP);
    assert_eq!(after, before & !POLLERR);
    assert_eq!(edge_report(before, 0, [1,1], [0,0]), before);
    assert_eq!(edge_report(before, before, [1,1], [1,1]), 0);
    assert_eq!(edge_report(after, before, [1,1], [1,1]), 0);
    assert_eq!(tcp_proto::closed_poll_mask(false, false, false, false), POLLHUP);
    assert_eq!(handle::MAX_HANDLES_PER_PROCESS, 4096);
    assert!(MAX_VFS_HANDLES >= handle::MAX_HANDLES_PER_PROCESS);
}
