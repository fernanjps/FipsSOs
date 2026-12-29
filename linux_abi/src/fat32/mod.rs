#![forbid(unsafe_code)]

//! Driver Nativo FAT32 Multi-Volumen para FipSOs (`/mnt/fat0` SATA + `/mnt/nvme0` NVMe GPT + `/mnt/usb0`).
//!
//! Protege tanto lectores como escritores bajo `FAT32_IO_LOCK` (`IoMutex`) sin retener el
//! `SpinLock` de la tabla de volúmenes durante E/S de disco para que las interrupciones MSI
//! puedan despertar esperas de almacenamiento sin bloqueos.

use alloc::vec::Vec;

pub mod dir_mut;
pub mod dir_ops;
pub mod dir_walk;
pub mod fat_table;
pub mod format;
pub mod lfn;
pub mod partition;
mod paths;
pub mod volumes;

pub use dir_ops::Fat32Entry;
pub use partition::{Fat32Partition, PartitionScheme};
pub use volumes::{
    device_for_path, is_fat32_path, is_mounted, is_nvme_mounted, is_usb_mounted,
    is_volume_mounted_for_path, mount_or_init, mount_or_init_nvme_gpt, mount_usb_fat32,
    unmount_device, volume_index_for_path, Fat32Volume, FAT32_MOUNT_POINT, NVME_MOUNT_POINT,
    USB_MOUNT_POINT,
};

use volumes::{lock_fat32_io, split_mount_path, try_volume_at, volume_at};

pub(crate) use dir_ops::BOOTCFG_RESERVED;

pub(crate) mod open;
pub use open::{entry_ino, OpenFile};

pub fn is_dir(vfs_path: &str) -> bool {
    let _io = lock_fat32_io();
    let Some((idx, rel)) = split_mount_path(vfs_path) else {
        return false;
    };
    let Some(vol) = volume_at(idx) else {
        return false;
    };
    if rel.is_empty() {
        return true;
    }
    matches!(dir_walk::resolve_parent_and_entry(&vol, rel), Ok((_, _, Some(e))) if e.is_dir)
}

/// Devuelve `(is_dir, size, first_cluster, volume_idx)` para una ruta FAT32 bajo `FAT32_IO_LOCK`.
pub fn stat_entry(vfs_path: &str) -> Option<(bool, usize, u32, usize)> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path)?;
    let vol = volume_at(idx)?;
    if rel.is_empty() {
        return Some((true, 4096, vol.root_cluster.max(2), idx));
    }
    match dir_walk::resolve_parent_and_entry(&vol, rel) {
        Ok((_, _, Some(e))) => Some((e.is_dir, e.size as usize, e.first_cluster, idx)),
        _ => None,
    }
}

pub fn stat_path_ino(vfs_path: &str) -> Option<(bool, usize, u64)> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path)?;
    let vol = volume_at(idx)?;
    if rel.is_empty() {
        return Some((true, 4096, entry_ino("", vol.root_cluster.max(2))));
    }
    let mut path = alloc::string::String::new();
    match dir_walk::resolve_canonical(&vol, rel, Some(&mut path)) {
        Ok((_, _, Some(e))) => Some((e.is_dir, e.size as usize, open::ino(idx, &path))),
        _ => None,
    }
}

pub fn stat_path(vfs_path: &str) -> Option<(bool, usize)> {
    stat_path_ino(vfs_path).map(|(is_dir, sz, _)| (is_dir, sz))
}

pub fn list_dir(vfs_path: &str) -> Vec<Fat32Entry> {
    list_canonical_dir(vfs_path).1
}

pub(crate) fn list_canonical_dir(vfs_path: &str) -> (alloc::string::String, Vec<Fat32Entry>) {
    let _io = lock_fat32_io();
    let Some((idx, rel)) = split_mount_path(vfs_path) else { return Default::default() };
    let Some(vol) = volume_at(idx) else { return Default::default() };
    let mut path = alloc::string::String::new();
    let Ok((_, _, Some(dir))) = dir_walk::resolve_canonical(&vol, rel, Some(&mut path)) else {
        return Default::default();
    };
    if !dir.is_dir { return Default::default(); }
    let target = if (2..0x0FFF_FFF8).contains(&dir.first_cluster) {
        dir.first_cluster
    } else { vol.root_cluster };
    let entries = dir_walk::list_cluster_entries(&vol, target)
        .map(|(_, entries)| entries).unwrap_or_default();
    (path, entries)
}

pub fn read_file(vfs_path: &str) -> Result<Vec<u8>, &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = volume_at(idx).ok_or("Volumen FAT32 no montado")?;
    dir_walk::read_file_bytes(&vol, rel, false)
}

/// Lectura directa por rango de bytes/clúster sin cargar el archivo completo.
/// Devuelve `(bytes_leidos, first_cluster, file_size)`.
pub fn read_range(
    vfs_path: &str,
    offset: usize,
    dst: &mut [u8],
) -> Result<(usize, u32, usize), &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = volume_at(idx).ok_or("Volumen FAT32 no montado")?;
    dir_walk::read_file_range(&vol, rel, offset, dst)
}

pub(crate) fn read_small_file(path: &str, dst: &mut [u8]) -> Result<usize, &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = try_volume_at(idx)?;
    dir_walk::read_small_file(&vol, rel, dst)
}

pub(crate) fn try_read_http_file(vfs_path: &str) -> Result<Vec<u8>, &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = try_volume_at(idx)?;
    dir_walk::read_file_bytes(&vol, rel, true)
}

pub(crate) fn space(path: &str, expected: Option<u64>) -> Result<(i64, i64, i64, bool), i64> {
    let _io = lock_fat32_io();
    let idx = volume_index_for_path(path).ok_or(-2i64)?;
    if expected.is_some_and(|e| e != open::epoch(idx)) { return Err(-116); }
    let vol = volume_at(idx).ok_or(-2i64)?;
    let free = fat_table::free_clusters(&vol).map_err(|_| -5i64)?;
    Ok((i64::from(vol.sectors_per_cluster) * 512, vol.total_clusters.into(), free.into(), read_only(path)))
}

pub fn read_only(path: &str) -> bool {
    device_for_path(path).is_some_and(|dev| ostd::storage::check_write(dev).is_err())
}

fn writable(vol: Fat32Volume) -> Result<Fat32Volume, &'static str> {
    ostd::storage::check_write(vol.partition.dev).map_err(|_| "EROFS")?;
    Ok(vol)
}

/// Crea un archivo vacío (0 bytes) bajo `FAT32_IO_LOCK`. Devuelve `(first_cluster, volume_idx)`.
pub fn create_empty_file(vfs_path: &str) -> Result<(u32, usize), &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = writable(volume_at(idx).ok_or("Volumen FAT32 no montado")?)?;
    let entry = dir_mut::create_empty_file(&vol, rel)?;
    Ok((entry.first_cluster, idx))
}

/// Escritura directa por rango/clúster (sin límite artificial de +64 KiB).
/// Devuelve `(bytes_escritos, first_cluster, nuevo_tamano)`.
pub fn write_range(
    vfs_path: &str,
    offset: usize,
    src: &[u8],
) -> Result<(usize, u32, usize), &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = writable(volume_at(idx).ok_or("Volumen FAT32 no montado")?)?;
    dir_mut::write_file_range(&vol, rel, offset, src, false)
}

/// Trunca o extiende un archivo FAT32 directamente por clúster. Devuelve `first_cluster` final.
pub fn truncate_file(vfs_path: &str, new_len: usize) -> Result<u32, &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = writable(volume_at(idx).ok_or("Volumen FAT32 no montado")?)?;
    dir_mut::truncate_file_size(&vol, rel, new_len)
}

pub fn write_file(vfs_path: &str, data: &[u8]) -> Result<(), &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = writable(volume_at(idx).ok_or("Volumen FAT32 no montado")?)?;
    dir_mut::write_file_bytes(&vol, rel, data, false)
}

pub fn try_write_file(vfs_path: &str, data: &[u8]) -> Result<(), &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = writable(try_volume_at(idx)?)?;
    dir_mut::write_file_bytes(&vol, rel, data, false)
}

pub(crate) fn try_write_http_file(vfs_path: &str, data: &[u8]) -> Result<(), &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = writable(try_volume_at(idx)?)?;
    dir_mut::write_file_bytes(&vol, rel, data, true)
}

pub fn mkdir(vfs_path: &str) -> Result<(), &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = writable(volume_at(idx).ok_or("Volumen FAT32 no montado")?)?;
    dir_mut::create_directory(&vol, rel)
}

pub fn unlink(vfs_path: &str) -> Result<(), &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = writable(volume_at(idx).ok_or("Volumen FAT32 no montado")?)?;
    open::unlink(idx, &vol, rel)
}

pub fn rmdir(vfs_path: &str) -> Result<(), &'static str> {
    let _io = lock_fat32_io();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = writable(volume_at(idx).ok_or("Volumen FAT32 no montado")?)?;
    dir_mut::remove_entry(&vol, rel, true)
}
