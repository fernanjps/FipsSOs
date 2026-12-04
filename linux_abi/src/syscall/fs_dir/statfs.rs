#![forbid(unsafe_code)]

/// Helper function to populate a 120-byte standard Linux `struct statfs`.
pub fn fill_statfs(path: &str, buf_addr: u64) -> i64 {
    let mut buf = [0u8; 120];
    let mut ext2_files = 10000i64;
    let mut ext2_ffree = 9900i64;
    let (f_type, bsize, blocks, bfree, bavail) = if crate::ext2::split_ext2_path(path).is_some() {
        if let Some((tb, fb, ti, fi)) = crate::ext2::statfs_info() {
            ext2_files = ti as i64;
            ext2_ffree = fi as i64;
            (0xef53i64, 4096i64, tb as i64, fb as i64, fb as i64)
        } else {
            (0xef53i64, 4096i64, 16384i64, 14000i64, 14000i64)
        }
    } else if crate::fat32::is_fat32_path(path) {
        (0x4d44i64, 4096i64, 32768i64, 28000i64, 28000i64)
    } else if path.starts_with("/disk") {
        // SATA AHCI DiskFS: ~32MB volume (8192 blocks of 4096 bytes)
        (0xef53i64, 4096i64, 8192i64, 8000i64, 8000i64)
    } else {
        // RootFS (RAM/Initramfs)
        let stats = ostd::mm::memory_stats();
        let bsize = 4096i64;
        let blocks = (stats.total_bytes() / 4096) as i64;
        let bfree = (stats.free_bytes() / 4096) as i64;
        (0x01021994i64, bsize, blocks, bfree, bfree)
    };

    let files = ext2_files;
    let ffree = ext2_ffree;
    let namelen = 255i64;
    let frsize = bsize;
    let flags = 0i64;

    buf[0..8].copy_from_slice(&f_type.to_le_bytes());
    buf[8..16].copy_from_slice(&bsize.to_le_bytes());
    buf[16..24].copy_from_slice(&blocks.to_le_bytes());
    buf[24..32].copy_from_slice(&bfree.to_le_bytes());
    buf[32..40].copy_from_slice(&bavail.to_le_bytes());
    buf[40..48].copy_from_slice(&files.to_le_bytes());
    buf[48..56].copy_from_slice(&ffree.to_le_bytes());
    // f_fsid (56..64)
    buf[64..72].copy_from_slice(&namelen.to_le_bytes());
    buf[72..80].copy_from_slice(&frsize.to_le_bytes());
    buf[80..88].copy_from_slice(&flags.to_le_bytes());

    if ostd::arch::syscall::write_user_bytes(buf_addr, &buf).is_err() {
        return -14i64; // -EFAULT
    }
    0
}
