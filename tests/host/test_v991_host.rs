#![forbid(unsafe_code)]

// Compile the kernel's ext2 implementation against a sparse, fault-injectable disk.
extern crate alloc;
extern crate self as ostd;

#[path = "../../linux_abi/src/ext2"]
pub mod ext2 {
    pub mod alloc;
    pub mod block_map;
    pub mod runs;
    pub mod dir;
    pub mod inode;
    pub mod inode_raw;
    pub mod superblock;
    pub mod truncate;
}

pub mod syscall {
    pub mod fs_entries {
        pub const PATH_MAX: usize = 4096;
    }
}

pub mod arch {
    pub mod x86_64 {
        pub mod rtc_power {
            pub fn read_rtc() -> i64 {
                1_760_000_000
            }
            pub fn rtc_to_unix_timestamp(t: &i64) -> i64 {
                *t
            }
        }
    }
}

pub mod storage {
    use alloc::collections::BTreeMap;
    use core::cell::RefCell;
    pub const BLOCK_SECTOR_SIZE: usize = 512;

    #[derive(Debug, Clone, Copy)]
    pub struct BlockDeviceId;

    #[derive(Default)]
    pub struct Disk {
        pub blocks: BTreeMap<u64, Vec<u8>>,
        pub fail_write: Option<usize>,
        pub fail_read: Option<u64>,
    }

    thread_local! { pub static DISK: RefCell<Disk> = RefCell::default(); }

    pub fn read_device_sectors_cached(
        _: BlockDeviceId,
        lba: u64,
        n: usize,
        buf: &mut [u8],
    ) -> Result<(), &'static str> {
        assert_eq!((lba % 8, n, buf.len()), (0, 8, 4096));
        DISK.with_borrow_mut(|d| {
            if d.fail_read == Some(lba) {
                d.fail_read = None;
                return Err("EIO");
            }
            match d.blocks.get(&lba) {
                Some(bytes) => buf.copy_from_slice(bytes),
                None => buf.fill(0),
            }
            Ok(())
        })
    }

    pub fn write_device_sectors_writeback(
        _: BlockDeviceId,
        lba: u64,
        n: usize,
        buf: &[u8],
    ) -> Result<(), &'static str> {
        assert_eq!((lba % 8, n, buf.len()), (0, 8, 4096));
        DISK.with_borrow_mut(|d| {
            if let Some(remaining) = d.fail_write {
                d.fail_write = remaining.checked_sub(1);
                if remaining == 0 {
                    return Err("EIO");
                }
            }
            if buf.iter().all(|&v| v == 0) {
                d.blocks.remove(&lba);
            } else {
                d.blocks.insert(lba, buf.to_vec());
            }
            Ok(())
        })
    }

    pub fn flush_device_cache(_: BlockDeviceId) -> Result<(), &'static str> {
        Ok(())
    }
}

use ext2::{block_map::*, inode_raw::*, superblock::*};
use storage::{BlockDeviceId, DISK};

const TRIPLE: usize = (12 + 1024 + 1024 * 1024) * 4096;

fn block(span: &Ext2PartSpan, num: u32) -> Vec<u8> {
    let mut data = vec![0; 4096];
    read_block(span, num, 4096, &mut data).unwrap();
    data
}

fn format_fs(blocks: u64) -> Ext2Fs {
    DISK.with_borrow_mut(|d| *d = Default::default());
    let span = Ext2PartSpan {
        dev: BlockDeviceId,
        part_index: 1,
        start_lba: 0,
        total_sectors: blocks * 8,
    };
    mkfs_ext2(&span).unwrap();
    let sb = Ext2Superblock::from_bytes(&block(&span, 0)[1024..2048]).unwrap();
    let count = sb.s_blocks_count.div_ceil(sb.s_blocks_per_group) as usize;
    let mut groups = Vec::new();
    for i in 0..count.div_ceil(128) {
        let page = block(&span, 1 + i as u32);
        groups.extend(
            page.chunks_exact(32)
                .take(count - groups.len())
                .map(Ext2GroupDesc::from_bytes),
        );
    }
    Ext2Fs {
        span,
        sb,
        groups,
        read_only: false,
    }
}

fn file() -> (Ext2Fs, u32, Ext2Inode) {
    let mut fs = format_fs(2048);
    let ino = ext2::alloc::alloc_inode(&mut fs, false).unwrap();
    let node = Ext2Inode {
        i_mode: EXT2_S_IFREG | 0o644,
        i_links_count: 1,
        ..Default::default()
    };
    write_inode(&fs, ino, &node).unwrap();
    (fs, ino, node)
}

fn metadata(fs: &Ext2Fs, ino: u32) -> Vec<Vec<u8>> {
    let gd = &fs.groups[0];
    [0, 1, gd.bg_block_bitmap, gd.bg_inode_table + (ino - 1) / 16]
        .map(|id| block(&fs.span, id))
        .into()
}

#[test]
fn gdt_second_page_and_sparse_backups() {
    let mut fs = format_fs(128 * 32768 + 1024);
    assert_eq!((fs.groups.len(), fs.gdt_blocks()), (129, 2));
    assert_eq!(fs.groups[128].bg_block_bitmap, 128 * 32768);
    for group in [1, 3, 5, 7, 9, 25, 49, 125] {
        for page in 1..=2 {
            assert_eq!(block(&fs.span, page), block(&fs.span, group * 32768 + page));
        }
    }
    fs.groups[128].bg_free_blocks_count -= 1;
    fs.sync_meta().unwrap();
    assert_eq!(
        le16(&block(&fs.span, 2), 12),
        fs.groups[128].bg_free_blocks_count
    );
    fs.sb.s_feature_ro_compat |= 0x8000;
    fs.read_only = fs.sb.has_unsupported_ro_compat();
    assert!(fs.sync_meta().is_err());
    assert_eq!(ext2::alloc::alloc_block(&mut fs), Err(-30));
}

#[test]
fn inode_rmw_and_deletion_time() {
    let (mut fs, ino, mut node) = file();
    let tbl = fs.groups[0].bg_inode_table + (ino - 1) / 16;
    let mut bytes = block(&fs.span, tbl);
    let off = ((ino - 1) % 16) as usize * 256;
    bytes[off + 130..off + 256].fill(0xa5);
    write_block(&fs.span, tbl, 4096, &bytes).unwrap();
    node.i_generation = 71;
    node.i_file_acl = 101;
    node.set_size(TRIPLE as u64);
    write_inode(&fs, ino, &node).unwrap();
    let n = read_inode(&fs, ino).unwrap();
    assert_eq!(
        (n.i_generation, n.i_file_acl, n.full_size()),
        (71, 101, TRIPLE as u64)
    );
    assert_eq!(&block(&fs.span, tbl)[off + 130..off + 256], &[0xa5; 126]);
    ext2::alloc::free_inode(&mut fs, ino, false).unwrap();
    assert!(read_inode(&fs, ino).unwrap().i_dtime > 0);
}

#[test]
fn failed_directory_insert_does_not_publish_a_child() {
    for fail in 0..2 {
        let (mut fs, ino, _) = file();
        DISK.with_borrow_mut(|d| d.fail_write = Some(fail));
        assert_eq!(
            ext2::dir::dir_add_entry(&mut fs, 2, ino, "edge", EXT2_FT_REG_FILE),
            Err(-5)
        );
        assert_eq!(ext2::dir::dir_lookup(&fs, 2, "edge"), Ok(None));
    }
}

#[test]
fn enospc_at_each_level() {
    for available in 0..4 {
        let (mut fs, ino, mut node) = file();
        fs.sb.s_free_blocks_count = available;
        let saved = metadata(&fs, ino);
        assert_eq!(
            write_inode_data(&mut fs, ino, &mut node, TRIPLE, b"x"),
            Err(-28)
        );
        assert_eq!(fs.sb.s_free_blocks_count, available);
        assert_eq!(metadata(&fs, ino), saved);
        assert_eq!(node.i_block[14], 0);
    }
}

#[test]
fn eio_on_each_write_including_inode_superblock_and_gdt() {
    for truncate in [false, true] {
        let mut tested = 0;
        for fail in 0..32 {
            let (mut fs, ino, mut node) = file();
            if truncate {
                write_inode_data(&mut fs, ino, &mut node, TRIPLE, b"x").unwrap();
            }
            let saved = metadata(&fs, ino);
            let free = fs.sb.s_free_blocks_count;
            DISK.with_borrow_mut(|d| d.fail_write = Some(fail));
            let result = if truncate {
                truncate_inode_blocks(&mut fs, ino, &mut node)
            } else {
                write_inode_data(&mut fs, ino, &mut node, TRIPLE, b"x").map(|_| ())
            };
            if result.is_ok() {
                break;
            }
            assert_eq!(result, Err(-5));
            assert_eq!(fs.sb.s_free_blocks_count, free);
            assert_eq!(saved, metadata(&fs, ino));
            assert!(!fs.read_only);
            tested += 1;
        }
        assert!((7..32).contains(&tested));
    }
}

#[test]
fn unreadable_triple_root_preserves_direct_data() {
    let (mut fs, ino, mut node) = file();
    write_inode_data(&mut fs, ino, &mut node, 0, b"a").unwrap();
    write_inode_data(&mut fs, ino, &mut node, TRIPLE, b"z").unwrap();
    let saved = metadata(&fs, ino);
    DISK.with_borrow_mut(|d| d.fail_read = Some(u64::from(node.i_block[14]) * 8));
    assert_eq!(truncate_inode_blocks(&mut fs, ino, &mut node), Err(-5));
    assert_eq!(metadata(&fs, ino), saved);
    for (at, expected) in [(0, b'a'), (TRIPLE, b'z')] {
        let mut data = [0];
        assert_eq!(read_inode_data(&fs, &node, at, &mut data), Ok(1));
        assert_eq!(data[0], expected);
    }
}

mod block {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum BlockDeviceId {
        Sata0,
        Nvme0n1,
        Usb0,
    }
    pub const BLOCK_SECTOR_SIZE: usize = 512;
}

#[path = "../../ostd/src/storage/cache"]
mod cache {
    mod store;
    use super::block::BlockDeviceId::{self, *};
    use core::sync::atomic::{AtomicU64, Ordering};
    use store::*;

    const BLOCK_CACHE_SLOTS: usize = 4096;
    const HASH_BUCKETS: usize = 8192;
    const EMPTY_BUCKET: u16 = u16::MAX;
    static CACHE_DIRTY_SLOTS: AtomicU64 = AtomicU64::new(0);
    static CACHE_USED_SLOTS: AtomicU64 = AtomicU64::new(0);
    static CACHE_EVICTIONS: AtomicU64 = AtomicU64::new(0);
    fn dev_key(dev: BlockDeviceId) -> u8 {
        dev as u8
    }

    fn verify(cache: &BlockCache) {
        let mut n = 0;
        for (i, s) in cache.slots.iter().enumerate().filter(|(_, s)| s.valid) {
            assert_eq!(cache.lookup(dev_key(s.dev), s.lba), Some(i));
            n += 1;
        }
        assert_eq!(CACHE_USED_SLOTS.load(Ordering::Relaxed), n);
    }

    #[test]
    fn eviction_wraparound_and_stale_completion() {
        let mut cache = BlockCache::new();
        cache.install_storage(allocate_empty_slots(), allocate_empty_buckets());
        assert!(cache.is_initialized());
        for i in 0..16384 {
            let dev = [Sata0, Nvme0n1, Usb0][i % 3];
            let lba = (i / 3) as u64;
            let data = [i as u8; 512];
            assert!(cache
                .claim_slot_clean(dev, lba, &data, false, true, None)
                .is_ok());
            match cache.claim_slot_clean(dev, lba, &data, false, false, None) {
                Err(ClaimErr::AlreadyPresent(bytes)) => assert_eq!(bytes, data),
                _ => panic!("lost key"),
            }
            if i % 1024 == 1023 {
                verify(&cache);
            }
        }
        assert_eq!(CACHE_EVICTIONS.load(Ordering::Relaxed), 12288);
        for slot in &mut cache.slots {
            if slot.dev == Usb0 {
                slot.valid = false;
            }
        }
        cache.rebuild_buckets();
        cache.sync_counters();
        verify(&cache);
        for i in 0..4096 {
            assert!(cache
                .claim_slot_clean(Sata0, i, &[7; 512], true, true, None)
                .is_ok());
        }
        match cache.claim_slot_clean(Nvme0n1, 1, &[8; 512], true, true, None) {
            Err(ClaimErr::NeedFlush(dev, lba, bytes, generation)) => {
                assert_eq!((dev, bytes), (Sata0, [7; 512]));
                let next = cache
                    .claim_slot_clean(dev, lba, &[9; 512], true, true, None)
                    .ok()
                    .unwrap();
                assert!(!cache.complete_flush_slot(dev, lba, generation, true));
                assert!(!cache.complete_flush_slot(dev, lba, next, false));
                assert_eq!(cache.dirty_count, 4096);
                assert!(cache.complete_flush_slot(dev, lba, next, true));
                assert_eq!(cache.dirty_count, 4095);
            }
            _ => panic!("evicted dirty data"),
        }
        verify(&cache);
    }
}
