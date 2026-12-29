#![forbid(unsafe_code)]

//! Linux `statfs`/`fstatfs` populating standard 120-byte `struct statfs` with `TMPFS_MAGIC` (`0x01021994`)
//! on `/tmp`, `/dev/shm`, `/run`, `/run/user/0`, and `memfd` (host and containers).

pub const TMPFS_MAGIC: i64 = 0x0102_1994;

fn is_tmpfs_rel(p: &str) -> bool {
    p == "/tmp"
        || p.starts_with("/tmp/")
        || p == "/dev/shm"
        || p.starts_with("/dev/shm/")
        || p == "/run"
        || p.starts_with("/run/")
        || p.starts_with("/memfd:")
}

fn is_tmpfs_path(path: &str) -> bool {
    if is_tmpfs_rel(path) || path.starts_with("/.fips-tmpfs/")
        || ((path == "/disk" || path.starts_with("/disk/")) && crate::diskfs::is_protected_mode())
    {
        return true;
    }
    let root = crate::vfs::get_process_root(ostd::scheduler::active_slot());
    if !root.is_empty() && root != "/" {
        if let Some(rel) = path.strip_prefix(root.as_str()) {
            if is_tmpfs_rel(rel) {
                return true;
            }
        }
    }
    false
}

/// Helper function to populate a 120-byte standard Linux `struct statfs`.
pub fn fill_statfs(path: &str, buf_addr: u64, fat_epoch: Option<u64>) -> i64 {
    let mut fat_ro = false;
    let mut buf = [0u8; 120];
    let mut ext2_files = 10000i64;
    let mut ext2_ffree = 9900i64;
    let (f_type, bsize, blocks, bfree, bavail) = if is_tmpfs_path(path) {
        let stats = ostd::mm::memory_stats();
        let bsize = 4096i64;
        let blocks = stats.total_usable_frames as i64;
        let bfree = stats.free_frames as i64;
        let reserve = kernel_objects::kernel_frame_reserve(stats.total_usable_frames);
        let bavail = stats.free_frames.saturating_sub(reserve) as i64;
        (TMPFS_MAGIC, bsize, blocks, bfree, bavail)
    } else if crate::ext2::split_ext2_path(path).is_some() {
        if let Some((tb, fb, ti, fi)) = crate::ext2::statfs_info() {
            ext2_files = ti as i64;
            ext2_ffree = fi as i64;
            (0xef53i64, 4096i64, tb as i64, fb as i64, fb as i64)
        } else {
            (0xef53i64, 4096i64, 16384i64, 14000i64, 14000i64)
        }
    } else if crate::fat32::is_fat32_path(path) {
        let (unit, total, free, ro) = match crate::fat32::space(path, fat_epoch) {
            Ok(stats) => stats,
            Err(e) => return e,
        };
        fat_ro = ro;
        // FAT allocates directory slots dynamically and has no fixed inode pool.
        ext2_files = 0;
        ext2_ffree = 0;
        (0x4d44i64, unit, total, free, free)
    } else if path == "/disk" || path.starts_with("/disk/") {
        (0xef53i64, 4096i64, 8192i64, 8000i64, 8000i64)
    } else {
        let stats = ostd::mm::memory_stats();
        let bsize = 4096i64;
        let blocks = (stats.total_bytes() / 4096) as i64;
        let bfree = (stats.free_bytes() / 4096) as i64;
        (TMPFS_MAGIC, bsize, blocks, bfree, bfree)
    };

    let files = ext2_files;
    let ffree = ext2_ffree;
    let namelen = 255i64;
    let frsize = bsize;
    // Linux ST_RDONLY refers to the resolved filesystem, including bind mounts
    // and internal Live RO FAT32 partitions (/mnt/fat0, /mnt/nvme0), while
    // keeping mounted removable USB storage (/mnt/usb0) writable.
    let is_ro = (crate::ext2::split_ext2_path(path).is_some() && crate::ext2::is_read_only())
        || (f_type == 0x4d44
            && (fat_ro
                || (!ostd::boot::internal_rw() && crate::vfs::paths::internal_fat(path))));
    let flags = i64::from(is_ro);

    buf[0..8].copy_from_slice(&f_type.to_le_bytes());
    buf[8..16].copy_from_slice(&bsize.to_le_bytes());
    buf[16..24].copy_from_slice(&blocks.to_le_bytes());
    buf[24..32].copy_from_slice(&bfree.to_le_bytes());
    buf[32..40].copy_from_slice(&bavail.to_le_bytes());
    buf[40..48].copy_from_slice(&files.to_le_bytes());
    buf[48..56].copy_from_slice(&ffree.to_le_bytes());
    buf[64..72].copy_from_slice(&namelen.to_le_bytes());
    buf[72..80].copy_from_slice(&frsize.to_le_bytes());
    buf[80..88].copy_from_slice(&flags.to_le_bytes());

    if ostd::arch::syscall::write_user_bytes(buf_addr, &buf).is_err() {
        return -14i64; // -EFAULT
    }
    0
}
