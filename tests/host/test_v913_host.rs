#![forbid(unsafe_code)]

//! Host unit tests for FipSOs v9.13 (Layers 1–2 audit closure — direct production module coverage):
//!   1. `linux_abi/src/fat32/lfn.rs`: 8.3 short-name generator across 150 identical-prefix names (0 collisions).
//!   2. `linux_abi/src/fat32/fat_table.rs`: O(N) cycle detection on large acyclic chains, cycles, BAD & OOB clusters.
//!   3. `linux_abi/src/container_binds.rs`: confined relative symlink resolution inside `-v` bind mounts.
//!   4. `linux_abi/src/container_cgroup.rs`: lock-free atomic memory cgroup accounting (VM + extra pages, concurrency).

extern crate alloc;
extern crate self as ostd;
extern crate self as bitflags;

mod test_cap_host_support;
pub use test_cap_host_support::{parser, process, service, sync, thread, vmo};

#[allow(dead_code)]
#[path = "../../kernel_objects/src/object.rs"]
mod object;
#[allow(dead_code)]
#[path = "../../kernel_objects/src/channel.rs"]
mod channel;
#[allow(dead_code)]
#[path = "../../kernel_objects/src/handle.rs"]
mod handle;
#[path = "../../kernel_objects/src/vmo_quota.rs"]
mod vmo_quota;
#[allow(dead_code)]
#[path = "../../linux_abi/src/vfs/pty_ldisc.rs"]
mod pty_ldisc;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use std::collections::BTreeMap;

// --- Minimal safe host shims so real production kernel modules compile verbatim ---

pub mod time {
    pub fn realtime_ns() -> u64 {
        1_770_000_000_000_000_000u64
    }
}

pub mod scheduler {
    pub const MAX_PROCESS_SLOTS: usize = 64;
    pub mod reap {
        pub fn set_deferred_reap_pending(_p: bool) {}
    }
}

pub mod container {
    use alloc::string::String;
    use alloc::vec::Vec;
    pub const MAX_CONTAINERS: usize = 64;

    #[derive(Clone)]
    pub struct BindMount {
        pub host_path: String,
        pub container_path: String,
    }
    pub struct DummySlot {
        pub active: bool,
        pub pending_remove: bool,
        pub allow_fb_devices: bool,
        pub allow_wayland: bool,
        pub id: u32,
        pub root_path: String,
        pub binds: Vec<BindMount>,
    }
    pub struct DummyTable {
        pub slots: Vec<DummySlot>,
    }
    pub struct DummyLock;
    impl DummyLock {
        pub fn lock(&self) -> DummyTable {
            DummyTable { slots: Vec::new() }
        }
    }
    pub static CONTAINERS: DummyLock = DummyLock;
}

pub mod container_config {
    use alloc::string::String;
    pub fn checked_absolute_path(raw: &str) -> Result<String, i64> {
        if raw.starts_with('/') {
            Ok(String::from(raw))
        } else {
            Err(-22)
        }
    }
}

pub mod syscall {
    pub struct DummyVfs;
    impl DummyVfs {
        pub fn is_directory(&self, _p: &str) -> bool {
            true
        }
    }
    pub struct DummyVfsLock;
    impl DummyVfsLock {
        pub fn lock(&self) -> DummyVfs {
            DummyVfs
        }
    }
    pub static GLOBAL_VFS: DummyVfsLock = DummyVfsLock;
}

pub mod vfs {
    pub mod fb_dev {
        pub const PATH_FB0: &str = "/dev/fb0";
    }
    pub mod links {
        pub const MAX_SYMLINK_DEPTH: usize = 8;
        pub fn reject_symlink_ancestors(_p: &str) -> Result<(), i64> {
            Ok(())
        }
    }
}

pub mod partition {
    #[derive(Debug, Clone, Copy)]
    pub struct Fat32Partition;
    use std::sync::Mutex;

    pub static FAT: Mutex<[[u8; 512]; 2]> = Mutex::new([[0; 512]; 2]);
    pub static FAIL_NEXT: Mutex<Option<u64>> = Mutex::new(None);

    pub fn read_part_sector(_: &Fat32Partition, lba: u64, dst: &mut [u8; 512]) -> Result<(), &'static str> {
        *dst = *FAT.lock().unwrap().get(lba as usize).ok_or("bad LBA")?;
        Ok(())
    }

    pub fn write_part_sector(_: &Fat32Partition, lba: u64, src: &[u8; 512]) -> Result<(), &'static str> {
        let mut fail = FAIL_NEXT.lock().unwrap();
        if *fail == Some(lba) {
            *fail = None;
            return Err("injected mirror I/O error");
        }
        *FAT.lock().unwrap().get_mut(lba as usize).ok_or("bad LBA")? = *src;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Fat32Volume {
    pub partition: partition::Fat32Partition,
    pub fat_begin_lba: u64,
    pub num_fats: u8,
    pub fat_size_sectors: u32,
    pub fsinfo_sector: u16,
    pub total_clusters: u32,
}

pub mod dir_walk {
    use alloc::string::String;
    pub const ATTR_LONG_NAME: u8 = 0x0F;
    #[derive(Debug, Clone)]
    pub struct Fat32Entry {
        pub name: String,
        pub short_name: String,
    }
}

#[allow(dead_code)]
#[path = "../../linux_abi/src/fat32/lfn.rs"]
mod lfn;

#[allow(dead_code)]
#[path = "../../linux_abi/src/fat32/fat_table.rs"]
mod fat_table;

#[allow(dead_code)]
#[path = "../../linux_abi/src/container_binds.rs"]
mod container_binds;

#[allow(dead_code)]
#[path = "../../linux_abi/src/container_cgroup.rs"]
mod container_cgroup;

// ================================ 1. FAT32 LFN 8.3 Unique Generator (150 files, 0 collisions) ================================

#[test]
fn fat32_lfn_short_name_150_similar_prefix_zero_collisions() {
    use lfn::{decode_short_name, dos_date_time_from_unix, generate_unique_short_name_83};

    let mut seen_short = BTreeSet::<String>::new();
    let mut seen_long = BTreeSet::<String>::new();

    for i in 0..150usize {
        let long_name = format!("very_long_shared_prefix_document_artifact_{i:03}.txt");
        let raw83 = generate_unique_short_name_83(&long_name, |cand| {
            let lower = cand.to_ascii_lowercase();
            seen_short.contains(&lower) || seen_long.contains(&lower)
        });

        // Validate 8.3 structure: uppercase ASCII / space padded, valid extension "TXT".
        assert_eq!(&raw83[8..11], b"TXT");
        for &b in &raw83 {
            assert!(
                b == b' ' || b.is_ascii_uppercase() || b.is_ascii_digit() || b"!#$%&'()-@^_{}~".contains(&b),
                "invalid 8.3 byte {b:#x}"
            );
        }
        let decoded = decode_short_name(&raw83);
        assert_ne!(decoded, "fips~99.txt", "must never collapse to legacy FIPS~99 at index {i}");
        assert!(
            seen_short.insert(decoded.clone()),
            "short-name collision '{decoded}' at index {i} for '{long_name}'"
        );
        seen_long.insert(long_name.to_ascii_lowercase());
    }
    assert_eq!(seen_short.len(), 150);

    // Also verify DOS timestamp encoding for 2026-02-01 00:00:00 UTC (epoch 1769904000).
    let (dos_date, dos_time) = dos_date_time_from_unix(1_769_904_000);
    let year = ((dos_date >> 9) & 0x7F) + 1980;
    let month = (dos_date >> 5) & 0x0F;
    let day = dos_date & 0x1F;
    assert_eq!((year, month, day, dos_time), (2026, 2, 1, 0));
}

// ================================ 2. FAT32 O(N) Cycle Detection ================================

#[test]
fn fat32_table_on_cycle_detection_and_bounds() {
    use fat_table::{collect_chain_with, FAT32_BAD, FAT32_EOC_WRITE};

    // 1. Large acyclic chain (20,000 clusters) traverses in O(N) without hitting quadratic blowup.
    let n: u32 = 20_000;
    let chain = collect_chain_with(2, n + 10, |c| {
        if c < n + 1 {
            Ok(c + 1)
        } else {
            Ok(FAT32_EOC_WRITE)
        }
    })
    .expect("20,000-cluster acyclic chain must succeed");
    assert_eq!(chain.len(), n as usize);
    assert_eq!(chain[0], 2);
    assert_eq!(*chain.last().unwrap(), n + 1);

    // 2. Direct self-loop (cluster 5 -> 5).
    let err_self = collect_chain_with(5, 100, |_| Ok(5));
    assert!(err_self.is_err(), "self-loop must be rejected");

    // 3. Deep cycle (cluster 5000 loops back to cluster 1234).
    let err_deep = collect_chain_with(2, 10_000, |c| {
        if c == 5_000 {
            Ok(1_234)
        } else {
            Ok(c + 1)
        }
    });
    assert!(err_deep.is_err(), "deep cycle must be rejected");

    // 4. BAD cluster marker and out-of-range cluster are rejected.
    assert!(collect_chain_with(2, 100, |c| Ok(if c == 4 { FAT32_BAD } else { c + 1 })).is_err());
    assert!(collect_chain_with(2, 10, |c| Ok(if c == 6 { 50 } else { c + 1 })).is_err());
}

// ================================ 3. Confined Relative Symlinks in Bind Mounts ================================

#[test]
fn container_bind_mount_relative_symlink_confinement() {
    use container_binds::resolve_bind_symlink_confined;

    let mut symlinks = BTreeMap::<String, String>::new();
    symlinks.insert(String::from("/host/vol/link_ok"), String::from("sub/target.txt"));
    symlinks.insert(String::from("/host/vol/sub/rel_parent"), String::from("../other.txt"));
    symlinks.insert(String::from("/host/vol/escape"), String::from("../../etc/shadow"));
    symlinks.insert(String::from("/host/vol/sub/escape2"), String::from("../../etc/passwd"));
    symlinks.insert(String::from("/host/vol/abs_escape"), String::from("/etc/passwd"));
    symlinks.insert(String::from("/host/vol/loop_a"), String::from("loop_b"));
    symlinks.insert(String::from("/host/vol/loop_b"), String::from("loop_a"));

    symlinks.insert("/host/vol/nested".into(), "sub/../sub/escape2".into());
    symlinks.insert("/host/vol/sub/back".into(), "../abs_escape".into());
    let lookup = |p: &str| symlinks.get(p).cloned();
    for name in ["nested", "nested/file", "sub/back", "sub/back/leaf"] {
        assert_eq!(resolve_bind_symlink_confined("/host/vol", name, true, lookup), Err(-13));
    }

    // Legitimate relative symlinks staying inside /host/vol succeed.
    assert_eq!(
        resolve_bind_symlink_confined("/host/vol", "link_ok", true, lookup),
        Ok(String::from("/host/vol/sub/target.txt"))
    );
    assert_eq!(
        resolve_bind_symlink_confined("/host/vol", "sub/rel_parent", true, lookup),
        Ok(String::from("/host/vol/other.txt"))
    );
    // With follow_final=false, lstat/readlink on the symlink itself stays confined without dereferencing.
    assert_eq!(
        resolve_bind_symlink_confined("/host/vol", "escape", false, lookup),
        Ok(String::from("/host/vol/escape"))
    );

    // Any relative `..` escape or absolute symlink target is rejected with -EACCES (-13).
    assert_eq!(
        resolve_bind_symlink_confined("/host/vol", "escape", true, lookup),
        Err(-13)
    );
    assert_eq!(
        resolve_bind_symlink_confined("/host/vol", "sub/escape2", true, lookup),
        Err(-13)
    );
    assert_eq!(
        resolve_bind_symlink_confined("/host/vol", "abs_escape", true, lookup),
        Err(-13)
    );
    assert_eq!(
        resolve_bind_symlink_confined("/host/vol", "../outside", true, lookup),
        Err(-13)
    );

    // Symlink cycle is rejected with -ELOOP (-40).
    assert_eq!(
        resolve_bind_symlink_confined("/host/vol", "loop_a", true, lookup),
        Err(-40)
    );
}

// ================================ 4. Atomic Memory Cgroup Accounting ================================

#[test]
fn container_atomic_cgroup_accounting_and_cas_concurrency() {
    use container_cgroup::{
        charge_extra_pages_for, charge_vm_pages_for, cow_cgroup_charge_hook, enqueue_deferred_exit,
        init_cgroup_slot, pop_deferred_exit, release_cgroup_slot_by_cid, set_slot_container_id,
        snapshot_usage, sync_live_vm_pages, uncharge_extra_pages_for,
    };
    use std::sync::{Arc, Barrier};

    init_cgroup_slot(0, 7, 100); // cid=7, 100 pages limit (400 KiB)
    set_slot_container_id(5, 7);

    // Charge 40 VM pages (file_mmap/brk) + 40 extra pages (VMO / /tmp RAM file).
    assert_eq!(charge_vm_pages_for(7, 40), Ok(40));
    assert_eq!(charge_extra_pages_for(7, 40), Ok(80));
    assert_eq!(snapshot_usage(7), Some((80, 80)));

    // Attempting to charge 21 more pages exceeds limit 100 -> -ENOMEM (-12), counter unchanged!
    assert_eq!(charge_extra_pages_for(7, 21), Err(-12));
    assert_eq!(charge_vm_pages_for(7, 21), Err(-12));
    assert_eq!(snapshot_usage(7), Some((80, 80)));

    // Exact boundary charge (+19 + 1 via CoW fault hook -> 100) succeeds; next CoW fault fails.
    assert_eq!(charge_vm_pages_for(7, 19), Ok(99));
    assert!(!cow_cgroup_charge_hook(5, 2));
    assert!(cow_cgroup_charge_hook(5, 1));
    assert!(cow_cgroup_charge_hook(5, -1));
    assert!(cow_cgroup_charge_hook(5, 1));
    assert!(!cow_cgroup_charge_hook(5, 1));
    assert_eq!(charge_extra_pages_for(7, 1), Err(-12));
    assert_eq!(snapshot_usage(7), Some((100, 100)));

    // Uncharging 30 extra pages frees quota, and sync_live_vm_pages preserves extra pages (10).
    uncharge_extra_pages_for(7, 30);
    assert_eq!(snapshot_usage(7), Some((70, 100)));
    assert_eq!(sync_live_vm_pages(7, 25), (35, 100)); // 25 live VM + 10 extra = 35
    assert_eq!(charge_extra_pages_for(7, 65), Ok(100));
    assert_eq!(charge_vm_pages_for(7, 1), Err(-12));

    // Deferred ISR-safe exit queue round-trip.
    enqueue_deferred_exit(7, 42);
    assert_eq!(pop_deferred_exit(), Some((7, 42)));
    assert_eq!(pop_deferred_exit(), None);

    set_slot_container_id(5, 0);
    release_cgroup_slot_by_cid(7);
    assert_eq!(snapshot_usage(7), None);

    // Concurrent multi-thread CAS race: 4 threads try 100 charges of 1 page each against limit 128.
    init_cgroup_slot(1, 9, 128);
    let gate = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for t in 0..4 {
        let g = Arc::clone(&gate);
        handles.push(std::thread::spawn(move || {
            let mut ok = 0u64;
            g.wait();
            for _ in 0..100 {
                let res = if t % 2 == 0 {
                    charge_extra_pages_for(9, 1)
                } else {
                    charge_vm_pages_for(9, 1)
                };
                if res.is_ok() {
                    ok += 1;
                }
            }
            ok
        }));
    }
    let total_ok: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(total_ok, 128, "CAS must admit exact limit (128) with zero TOCTOU over-admission");
    assert_eq!(snapshot_usage(9), Some((128, 128)));
    release_cgroup_slot_by_cid(9);
}

#[test]
fn charged_backing_survives_unlink_and_refunds_each_owner_once() {
    use container_cgroup::*;
    use std::sync::Arc;
    for cid in [30, 31] { init_cgroup_slot(cid as usize, cid, 32); }
    charge_vm_pages_for(30, 4).unwrap();
    let file = Arc::new(vmo_quota::VmoQuota::new());
    charge_extra_pages_for(30, 8).unwrap();
    file.record(30, 0, 8, uncharge_extra_pages_for);
    let fd = file.clone();
    drop(file); // unlink or replacement while still open
    assert_eq!(snapshot_usage(30), Some((12, 12)));
    charge_extra_pages_for(31, 3).unwrap();
    fd.record(31, 8, 11, uncharge_extra_pages_for);
    fd.shrink(9);
    fd.shrink(9);
    assert_eq!(snapshot_usage(31), Some((1, 3)));
    fd.shrink(1);
    assert_eq!(snapshot_usage(30), Some((5, 12)));
    assert_eq!(snapshot_usage(31), Some((0, 3)));
    drop(fd);
    assert_eq!(snapshot_usage(30), Some((4, 12)));
    uncharge_extra_pages_for(30, usize::MAX);
    assert_eq!(snapshot_usage(30), Some((4, 12)));
    assert_eq!(charge_vm_pages_for(30, usize::MAX), Err(-12));
    for cid in [30, 31] { release_cgroup_slot_by_cid(cid); }
}

#[test]
fn receive_rollback_preserves_fifo_handles_depth_and_quota() {
    use channel::{Channel, ChannelError, MessagePacket, MAX_CHANNEL_QUEUE_DEPTH, global_channel_bytes_in_flight};
    use handle::{HandleTable, Rights};
    use object::KernelObject;
    let baseline = global_channel_bytes_in_flight();
    let (tx, rx) = Channel::create_pair();
    let (cap, _other) = Channel::create_pair();
    let koid = cap.koid();
    let mut send = HandleTable::new();
    let id = send.insert(cap, Rights::ALL);
    tx.send_transferred(&mut send, vec![0, 7], &[(id, None)]).unwrap();
    assert!(send.is_empty());
    for i in 1..MAX_CHANNEL_QUEUE_DEPTH {
        tx.write_msg(MessagePacket::new(vec![i as u8], vec![])).unwrap();
    }
    let full = baseline + MAX_CHANNEL_QUEUE_DEPTH + 1;
    let (retry, _other_retry) = Channel::create_pair();
    let retry_koid = retry.koid();
    let retry_id = send.insert(retry, Rights::ALL);
    assert_eq!(
        tx.send_transferred(&mut send, vec![9], &[(retry_id, Some(Rights::READ))]),
        Err(channel::ChannelTransferError::Channel(ChannelError::QueueFull))
    );
    assert_eq!(send.get(retry_id, Rights::ALL).unwrap().koid(), retry_koid);
    assert_eq!(global_channel_bytes_in_flight(), full);
    assert_eq!(rx.try_pop_packet_checked(1, 1), Err(ChannelError::PayloadTooLarge(2)));
    assert_eq!(rx.try_pop_packet_checked(2, 0), Err(ChannelError::TooManyHandles(1)));
    let mut recv = HandleTable::new();
    for err in [-14, -24] {
        let result = rx.receive_with(2, 1, |p| {
            assert_eq!(p.data, [0, 7]);
            let staged = recv.stage(p.transferred[0].clone()).unwrap();
            assert!(recv.get(staged, Rights::READ).is_err());
            assert!(recv.remove(staged).is_err());
            assert!(recv.clone_for_fork().is_empty());
            std::thread::scope(|s| {
                s.spawn(|| {
                    assert_eq!(rx.try_read_msg(), Ok(None));
                    assert_eq!(tx.write_msg(MessagePacket::new(vec![9], vec![])), Err(ChannelError::QueueFull));
                    assert_eq!(global_channel_bytes_in_flight(), full);
                });
            });
            recv.finish_staged(&[staged], false);
            Err::<(), _>(err)
        });
        assert_eq!(result, Ok(Some(Err(err))));
        assert!(recv.is_empty());
        assert_eq!(global_channel_bytes_in_flight(), full);
    }
    let (data, _, ids) = rx.recv_transferred(&mut recv).unwrap().unwrap();
    assert_eq!(data, [0, 7]);
    assert_eq!(ids.len(), 1);
    assert_eq!(recv.get(ids[0], Rights::ALL).unwrap().koid(), koid);
    for i in 1..MAX_CHANNEL_QUEUE_DEPTH {
        assert_eq!(rx.try_read_msg().unwrap().unwrap().data, [i as u8]);
    }
    assert_eq!(global_channel_bytes_in_flight(), baseline);
}

#[test]
fn accept_rollback_keeps_fifo_and_namespace() {
    use service::{ServiceListener, MAX_SERVICE_BACKLOG};
    let srv = ServiceListener::register_in_namespace(7, "test", false).unwrap();
    assert!(ServiceListener::connect_in_namespace(8, "test", 999).is_err());
    let clients: Vec<_> = (1..=MAX_SERVICE_BACKLOG).map(|pid|
        ServiceListener::connect_in_namespace(7, "test", pid as u64).unwrap()
    ).collect();
    assert_eq!(srv.accept_with(|_, pid| {
        assert_eq!(pid, 1);
        assert!(srv.try_accept().is_none());
        assert!(ServiceListener::connect_in_namespace(7, "test", 999).is_err());
        Err::<(), _>(-14)
    }), Some(Err(-14)));
    for pid in 1..=clients.len() {
        assert_eq!(srv.try_accept().unwrap().1, pid as u64);
    }
    assert!(srv.try_accept().is_none());
}

#[test]
fn vsusp_obeys_isig_and_raw_mode() {
    use pty_ldisc::*;
    let mut line = LineDiscipline::new();
    assert_eq!(line.feed_from_master(&[26]), (1, Some(20)));
    line.termios.c_lflag &= !(ISIG | ICANON);
    assert_eq!(line.feed_from_master(&[26]), (1, None));
    assert_eq!(line.in_queue.pop(), Some(26));
}

#[test]
fn fat_mirror_write_failure_and_full_disk_restore_old_chain() {
    use fat_table::*;
    let vol = Fat32Volume {
        partition: partition::Fat32Partition, fat_begin_lba: 0, num_fats: 2,
        fat_size_sectors: 1, fsinfo_sector: 0, total_clusters: 4,
    };
    write_fat_entry(&vol, 2, FAT32_EOC_WRITE).unwrap();
    write_fat_entry(&vol, 4, FAT32_EOC_WRITE).unwrap();
    let before = *partition::FAT.lock().unwrap();
    *partition::FAIL_NEXT.lock().unwrap() = Some(1);
    assert!(ensure_chain_len(&vol, 2, 2).is_err());
    assert_eq!(*partition::FAT.lock().unwrap(), before);
    assert!(ensure_chain_len(&vol, 2, 4).is_err());
    assert_eq!(*partition::FAT.lock().unwrap(), before);
    let (chain, old) = ensure_chain_len(&vol, 2, 3).unwrap();
    assert_eq!((chain, old), (vec![2, 3, 5], 1));
    truncate_chain(&vol, 2, 1).unwrap();
    assert_eq!(*partition::FAT.lock().unwrap(), before);
    for invalid in [0, 1, 0x0fff_fff0, FAT32_BAD] {
        assert!(collect_chain_with(2, 4, |_| Ok(invalid)).is_err());
    }
}

#[test]
fn reconciliation_retries_a_racing_charge() {
    use container_cgroup::*;
    let calls = std::cell::Cell::new(0);
    init_cgroup_slot(32, 32, 8);
    let usage = reconcile_usage(32, || {
        calls.set(calls.get() + 1);
        if calls.get() == 1 {
            charge_vm_pages_for(32, 1).unwrap();
            (0, 1)
        } else {
            (1, 1)
        }
    });
    assert_eq!(calls.get(), 2);
    assert_eq!(usage, (1, 1, 1));
    release_cgroup_slot_by_cid(32);
}

#[test]
fn vm_sampling_never_delays_a_quota_check() {
    use container_cgroup::*;
    init_cgroup_slot(33, 33, 0);
    assert_eq!((0..64).filter(|_| vm_refresh_due(33)).count(), 2);
    assert!(try_claim_unbounded_refresh(33, 50, 100));
    assert!(!try_claim_unbounded_refresh(33, 120, 100));
    assert!(try_claim_unbounded_refresh(33, 150, 100));
    let calls = std::cell::Cell::new(0);
    let usage = reconcile_usage(33, || {
        calls.set(calls.get() + 1);
        // Simulate concurrent /tmp RAM growth while walking page tables.
        charge_extra_pages_for(33, 5).unwrap();
        (77, 2)
    });
    assert_eq!(calls.get(), 1, "unbounded sync_vm_pages must never livelock on extra growth");
    assert_eq!(usage, (82, 82, 2));
    release_cgroup_slot_by_cid(33);
    init_cgroup_slot(33, 33, 4);
    assert!((0..64).all(|_| vm_refresh_due(33)));
    assert!(try_claim_unbounded_refresh(33, 50, 100));
    assert!(try_claim_unbounded_refresh(33, 51, 100));
    assert_eq!(charge_vm_pages_for(33, 5), Err(-12));
    release_cgroup_slot_by_cid(33);
}
