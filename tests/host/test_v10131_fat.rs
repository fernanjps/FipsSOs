#![forbid(unsafe_code)]

//! Real FAT, LFN, mutation and inode code over a deterministic 64-sector device.
use crate::sync::SpinLock;
#[path = "../../linux_abi/src/vfs/paths.rs"]
mod vfs_paths;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

#[path = "../../linux_abi/src/fat32/paths.rs"]
mod paths;
use paths::split_mount_path;
#[path = "../../linux_abi/src/fat32/dir_walk.rs"]
mod dir_walk;
use dir_walk::Fat32Entry;
#[path = "../../linux_abi/src/fat32/dir_mut.rs"]
mod dir_mut;
#[path = "../../linux_abi/src/fat32/fat_table.rs"]
mod fat_table;
#[path = "../../linux_abi/src/fat32/lfn.rs"]
mod lfn;
#[path = "../../linux_abi/src/fat32/open.rs"]
mod open;

#[derive(Clone, Copy)]
struct Fat32Volume {
    partition: (),
    sectors_per_cluster: u8,
    num_fats: u8,
    fat_size_sectors: u32,
    fsinfo_sector: u16,
    fat_begin_lba: u64,
    cluster_begin_lba: u64,
    root_cluster: u32,
    total_clusters: u32,
}

const VOL: Fat32Volume = Fat32Volume {
    partition: (), sectors_per_cluster: 1, num_fats: 2, fat_size_sectors: 1,
    fsinfo_sector: 0, fat_begin_lba: 1, cluster_begin_lba: 3, root_cluster: 2, total_clusters: 60,
};
static IO: SpinLock<()> = SpinLock::new(());
fn lock_fat32_io() -> impl Drop { IO.lock() }
fn volume_at(idx: usize) -> Option<Fat32Volume> { (idx == 2).then_some(VOL) }
static RO: AtomicBool = AtomicBool::new(false);
fn writable(vol: Fat32Volume) -> Result<Fat32Volume, &'static str> {
    if RO.load(SeqCst) { Err("EROFS") } else { Ok(vol) }
}

mod partition {
    use super::*;
    static DISK: SpinLock<[[u8; 512]; 64]> = SpinLock::new([[0; 512]; 64]);
    pub static FAIL: AtomicUsize = AtomicUsize::new(0);
    pub static READS: AtomicUsize = AtomicUsize::new(0);
    pub static WRITES: AtomicUsize = AtomicUsize::new(0);
    pub fn read_part_sector(_: &(), lba: u64, dst: &mut [u8; 512]) -> Result<(), &'static str> {
        READS.fetch_add(1, SeqCst);
        *dst = DISK.lock()[lba as usize];
        Ok(())
    }
    pub fn write_part_sector(_: &(), lba: u64, src: &[u8; 512]) -> Result<(), &'static str> {
        WRITES.fetch_add(1, SeqCst);
        if FAIL.load(SeqCst) != 0 && FAIL.fetch_sub(1, SeqCst) == 1 { return Err("injected"); }
        DISK.lock()[lba as usize] = *src;
        Ok(())
    }
}

#[test]
fn inode_normalizes_and_never_uses_cluster_or_zero() {
    assert_eq!(open::entry_ino("///", 0), 2);
    let ino = open::entry_ino("/fOO//Db///Cookies.sqlite/", 0);
    assert_eq!(ino, open::entry_ino("Foo/db/cookies.SQLITE", 500));
    assert!((3..=i64::MAX as u64).contains(&ino));
    assert_ne!(ino, open::entry_ino("fooDb/cookies.sqlite", 0));
    assert!(vfs_paths::internal_fat("//mnt///./nvme0/dir"));
    assert!(vfs_paths::internal_fat("/mnt/fat0"));
    for invalid in ["/mnt/usb0", "/mnt/nvme01", "/mnt/fat0_fake", "mnt/fat0"] {
        assert!(!vfs_paths::internal_fat(invalid));
    }
    assert!(open::path_id("/mnt/usb0_fake/a").is_none());
}

#[test]
fn fat_rename_rollback_open_unlink_reuse_and_grow_only() {
    use open::{open, rename};
    use partition::{FAIL, READS, WRITES};
    let src = "/mnt/usb0/file.tmp";
    let dst = "/mnt/usb0/db.sqlite";
    fat_table::write_fat_entry(&VOL, 2, fat_table::FAT32_EOC_WRITE).unwrap();
    dir_mut::create_empty_file(&VOL, "file.tmp").unwrap();
    dir_mut::create_empty_file(&VOL, "db.sqlite").unwrap();
    let a = open(src).unwrap();
    let b = open(dst).unwrap();
    let alias = open("/mnt/usb0///DB.Sqlite").unwrap();
    assert_eq!(b.ino, alias.ino);
    assert_eq!(open::path_id("/mnt/usb0///DB.Sqlite"), Some(b.cache_id()));
    a.write(0, b"new", false).unwrap();
    b.write(0, b"old", false).unwrap();
    assert_eq!(alias.size(), 3);
    assert_eq!(alias.resize(1024, true), Ok((3, 1024)));
    assert_eq!(b.resize(64, true), Ok((1024, 1024)));
    assert_eq!(b.size(), 1024);
    READS.store(0, SeqCst);
    assert_eq!(fat_table::collect_chain(&VOL, 4).unwrap(), [4, 5]);
    assert_eq!(READS.load(SeqCst), 1); // both links are in the same FAT sector
    dir_mut::write_file_range(&VOL, "db.sqlite", 1024, b"x", false).unwrap();
    READS.store(0, SeqCst);
    assert_eq!(b.stat(), Ok((1025, true))); // a path write changed the backing metadata
    assert_eq!(READS.load(SeqCst), 2); // parent chain and exact slot, independent of path depth
    assert_eq!(alias.resize(1024, false), Ok((1025, 1024)));
    assert!(b.resize(u32::MAX as usize + 1, true).is_err());
    assert_eq!(fat_table::free_clusters(&VOL), Ok(56));
    let before = WRITES.load(SeqCst);
    RO.store(true, SeqCst);
    assert_eq!(b.resize(2048, true), Err("EROFS"));
    assert_eq!(rename(src, dst), Err("EROFS"));
    RO.store(false, SeqCst);
    assert_eq!(WRITES.load(SeqCst), before);
    FAIL.store(2, SeqCst); // destination committed, retiring source fails
    assert_eq!(rename(src, dst), Err("injected"));
    let data = |file: &open::OpenFile| {
        let mut buf = [0; 3];
        assert_eq!(file.read(0, &mut buf), Ok(3));
        buf
    };
    assert_eq!(data(&open(src).unwrap()), *b"new");
    assert_eq!(data(&open(dst).unwrap()), *b"old");
    rename(src, dst).unwrap();
    assert!(open(src).is_err());
    assert_eq!(open(dst).unwrap().ino, a.ino);
    assert_eq!(b.stat(), Ok((1024, false)));
    alias.write(0, b"old", true).unwrap();
    assert_eq!(data(&a), *b"new");
    a.write(0, b"one", false).unwrap();
    assert_eq!(data(&open(dst).unwrap()), *b"one");
    dir_mut::create_empty_file(&VOL, "file.tmp").unwrap();
    assert_ne!(open(src).unwrap().ino, a.ino);
    open::unlink(2, &VOL, "db.sqlite").unwrap();
    dir_mut::create_empty_file(&VOL, "db.sqlite").unwrap();
    let c = open(dst).unwrap();
    assert_ne!(a.ino, c.ino);
    assert_eq!(a.stat(), Ok((3, false)));
    assert_eq!(data(&a), *b"one");
    assert_eq!(data(&b), *b"old");
    assert_eq!(c.stat(), Ok((0, true)));
    drop((a, b, alias));
    open::reap().unwrap();
    for cluster in 3..=5 { assert_eq!(fat_table::read_fat_entry(&VOL, cluster), Ok(0)); }
    assert_eq!(fat_table::free_clusters(&VOL), Ok(59));
    // Corruption or reuse of a live directory slot must not redirect a write.
    let (_, _, slot) = dir_walk::resolve_parent_and_entry(&VOL, "db.sqlite").unwrap();
    let slot = slot.unwrap();
    dir_mut::mark_slots_deleted(&VOL, 2, slot.start_slot_idx, slot.slot_count).unwrap();
    let writes = WRITES.load(SeqCst);
    assert_eq!(c.write(0, b"no", false), Err("ESTALE"));
    assert_eq!(WRITES.load(SeqCst), writes);
    open::unmount(2);
    assert_eq!(c.stat(), Err("ESTALE"));
    assert_eq!(c.resize(1, true), Err("ESTALE"));
}
