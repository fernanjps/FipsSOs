#![forbid(unsafe_code)]

//! Host unit tests for FipSOs v9.13 (Layers 1–2 audit closure — direct production module coverage):
//!   1. `linux_abi/src/fat32/lfn.rs`: 8.3 short-name generator across 150 identical-prefix names (0 collisions).
//!   2. `linux_abi/src/fat32/fat_table.rs`: O(N) cycle detection on large acyclic chains, cycles, BAD & OOB clusters.
//!   3. `linux_abi/src/container_binds.rs`: confined relative symlink resolution inside `-v` bind mounts.
//!   4. `linux_abi/src/container_cgroup.rs`: lock-free atomic memory cgroup accounting (VM + extra pages, concurrency).

extern crate alloc;
extern crate self as ostd;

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
    pub fn read_part_sector(_p: &Fat32Partition, _lba: u64, _dst: &mut [u8; 512]) -> Result<(), &'static str> {
        Err("mock")
    }
    pub fn write_part_sector(_p: &Fat32Partition, _lba: u64, _src: &[u8; 512]) -> Result<(), &'static str> {
        Err("mock")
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
#[path = "linux_abi/src/fat32/lfn.rs"]
mod lfn;

#[allow(dead_code)]
#[path = "linux_abi/src/fat32/fat_table.rs"]
mod fat_table;

#[allow(dead_code)]
#[path = "linux_abi/src/container_binds.rs"]
mod container_binds;

#[allow(dead_code)]
#[path = "linux_abi/src/container_cgroup.rs"]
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

    let lookup = |p: &str| symlinks.get(p).cloned();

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
    assert!(cow_cgroup_charge_hook(5));
    assert!(!cow_cgroup_charge_hook(5));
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
