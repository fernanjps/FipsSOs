#![forbid(unsafe_code)]

//! Exclusión mutua (`DISKFS_LOCK`) y asignación Copy-on-Write de sectores para DiskFS (`L12-21`).
//!
//! Orden estricto de locks: `GLOBAL_VFS` -> `DISKFS_LOCK`. Ninguna función de `diskfs`
//! toma jamás `GLOBAL_VFS`, eliminando cualquier posibilidad de inversión de locks.

use alloc::vec;
use ostd::sync::{IoMutex, SpinLockGuard};

use super::inode::{
    bitmap_allocate_sectors, bitmap_free_sectors, DISKFS_MAGIC, DISKFS_MAX_FILE_BYTES,
};

static DISKFS_LOCK: IoMutex<()> = IoMutex::new(());

#[inline]
pub(crate) fn lock_diskfs() -> SpinLockGuard<'static, (), false> {
    DISKFS_LOCK.lock()
}

/// Validates that LBA 0 holds a valid `DISKFS_MAGIC` superblock. Never formats on I/O errors.
pub(crate) fn validate_superblock_or_eio() -> Result<[u8; 512], &'static str> {
    let mut sb_buf = [0u8; 512];
    ostd::storage::read_sectors(0, 1, &mut sb_buf)
        .map_err(|_| "EIO: fallo al leer superbloque DiskFS")?;
    if &sb_buf[0..16] != DISKFS_MAGIC {
        return Err("EIO: superbloque DiskFS invalido o corrupto (sin auto-formateo)");
    }
    Ok(sb_buf)
}

/// Copy-on-Write sector allocation + data write: allocates fresh sectors WITHOUT releasing
/// any previous extent yet, writes the full payload, and rolls back bitmap bits on I/O error.
pub(crate) fn alloc_and_write_cow(bitmap: &mut [u8], data: &[u8]) -> Result<(u32, u32), &'static str> {
    if data.len() > DISKFS_MAX_FILE_BYTES {
        return Err("Archivo excede limite maximo de DiskFS (64 KiB)");
    }
    if data.is_empty() {
        return Ok((0, 0));
    }
    let needed_sectors = data.len().div_ceil(512) as u32;
    let new_lba = bitmap_allocate_sectors(bitmap, needed_sectors).ok_or("Disco SATA lleno")?;

    let total_bytes = (needed_sectors as usize) * 512;
    let mut sector_data = vec![0u8; total_bytes];
    sector_data[..data.len()].copy_from_slice(data);
    if ostd::storage::write_sectors(new_lba as u64, needed_sectors as usize, &sector_data).is_err() {
        bitmap_free_sectors(bitmap, new_lba, needed_sectors);
        return Err("Fallo al escribir sectores de datos en disco SATA");
    }
    Ok((new_lba, needed_sectors))
}
