#![forbid(unsafe_code)]

//! E/S directa por clúster en FAT32 sin VMO temporal (+64 KiB) ni *last-close-wins* (`L12-19`).
//!
//! Coherente con `page_cache` (`MAP_SHARED`) y con claves persistentes `(vol_idx, first_cluster)`
//! en `flock(2)`/`fcntl(F_SETLK)` sin reservar frames físicos de memoria para buffers de archivo.

use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use kernel_objects::HandleId;

use super::fd_table::VfsDeviceNode;
use super::CapabilityVfs;

#[inline]
fn map_fat32_err(err: &'static str) -> i64 {
    if err.contains("no encontrado") || err.contains("no montado") || err.contains("desconectado") {
        -2 // -ENOENT
    } else if err.contains("Es un directorio") {
        -21 // -EISDIR
    } else if err.contains("Sin espacio libre") {
        -28 // -ENOSPC
    } else if err.contains("excede limite") {
        -27 // -EFBIG
    } else if err.contains("reservado") {
        -13 // -EACCES
    } else {
        -5 // -EIO
    }
}

/// Abre directamente una ruta sobre cualquier volumen FAT32 montado (`/mnt/fat0`, `/mnt/nvme0`
/// o `/mnt/usb0`) comprobando el volumen específico sin allocar ningún VMO temporal.
pub fn open_fat32_direct(
    vfs: &mut CapabilityVfs,
    path: &str,
    flags: u64,
) -> Result<u64, i64> {
    const O_ACCMODE: u64 = 3;
    const O_CREAT: u64 = 0x40;
    const O_EXCL: u64 = 0x80;
    const O_TRUNC: u64 = 0x200;
    const O_APPEND: u64 = 0x400;
    const O_DIRECTORY: u64 = 0x10000;

    if !crate::fat32::is_volume_mounted_for_path(path) {
        return Err(-2); // -ENOENT (verifica el volumen concreto, no solo /mnt/fat0)
    }

    let _io = super::page_cache::lock_fat_io();
    let (file_size, first_cluster, vol_idx) = match crate::fat32::stat_entry(path) {
        Some((true, _, _, _)) => {
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17); // -EEXIST
            }
            if (flags & O_ACCMODE) != 0 || (flags & O_TRUNC) != 0 {
                return Err(-21); // -EISDIR
            }
            let fd = vfs.alloc_fd();
            let mut node = VfsDeviceNode::new_dir(fd, String::from(path));
            node.flags = flags;
            vfs.devices_insert(fd, node);
            return Ok(fd);
        }
        Some((false, size, first_clus, vidx)) => {
            if (flags & O_DIRECTORY) != 0 {
                return Err(-20); // -ENOTDIR
            }
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17); // -EEXIST
            }
            if (flags & O_TRUNC) != 0 {
                if (flags & O_ACCMODE) == 0 {
                    return Err(-13); // -EACCES
                }
                crate::fat32::truncate_file(path, 0).map_err(map_fat32_err)?;
                super::page_cache::invalidate_fat_path(path);
                (0usize, 0u32, vidx)
            } else {
                (size, first_clus, vidx)
            }
        }
        None => {
            if (flags & O_CREAT) != 0 && (flags & O_DIRECTORY) == 0 {
                let (clus, vidx) = crate::fat32::create_empty_file(path).map_err(map_fat32_err)?;
                (0usize, clus, vidx)
            } else {
                return Err(-2); // -ENOENT
            }
        }
    };

    let fd = vfs.alloc_fd();
    let mut node = VfsDeviceNode::new_vmo(fd, String::from(path), HandleId::null(), file_size, false);
    node.flags = flags;
    node.fat32_vol = Some(vol_idx as u32);
    node.fat32_cluster = Some(Arc::new(AtomicU32::new(first_cluster)));
    node.fat_generation = super::page_cache::fat_path_generation(path)
        .map(|gen| Arc::new(AtomicU64::new(gen)));
    node.seek_to(if (flags & O_APPEND) != 0 { file_size } else { 0 });
    vfs.devices_insert(fd, node);
    Ok(fd)
}

#[inline]
pub fn is_direct_fat32_node(node: &VfsDeviceNode) -> bool {
    node.fat32_vol.is_some()
        || (!node.is_device
            && !node.is_dir
            && node.handle == HandleId::null()
            && crate::fat32::is_fat32_path(&node.path))
}

/// Lectura directa streaming desde FAT32 + superposición coherente de `page_cache`.
pub fn read_fat32_node(node: &mut VfsDeviceNode, dst: &mut [u8]) -> Result<usize, i64> {
    if (node.flags & 3) == 1 {
        return Err(-9); // -EBADF (O_WRONLY)
    }
    if dst.is_empty() {
        return Ok(0);
    }
    let _io = super::page_cache::lock_fat_io();
    if node.stale_fat_path() {
        return Err(-116); // -ESTALE
    }
    let off = node.position();
    let (n, first_clus, live_size) =
        crate::fat32::read_range(&node.path, off, dst).map_err(map_fat32_err)?;
    node.file_size = live_size;
    if first_clus >= 2 {
        if let Some(ref c) = node.fat32_cluster {
            if c.load(Ordering::Acquire) < 2 {
                c.store(first_clus, Ordering::Release);
            }
        }
    }
    if n > 0 {
        super::page_cache::overlay_read(&node.path, off, &mut dst[..n]);
        node.seek_to(off.saturating_add(n));
    }
    Ok(n)
}

/// Escritura directa streaming hacia FAT32 + propagación coherente a `page_cache` y actualización
/// de clave `flock` si un archivo inicialmente vacío adquiere su primer clúster.
pub fn write_fat32_node(node: &mut VfsDeviceNode, src: &[u8]) -> Result<usize, i64> {
    if (node.flags & 3) == 0 {
        return Err(-9); // -EBADF (O_RDONLY)
    }
    let _io = super::page_cache::lock_fat_io();
    if node.stale_fat_path() {
        return Err(-116); // -ESTALE
    }
    if (node.status_flags() & 0x400) != 0 {
        let live_sz = crate::fat32::stat_entry(&node.path)
            .map(|(_, sz, _, _)| sz)
            .unwrap_or(node.file_size);
        node.seek_to(live_sz);
    }
    let off = node.position();
    let limit = crate::container_log::bounded_write(&node.path, off, src.len())?;
    if limit == 0 {
        return Ok(0);
    }

    let prev_cluster = node
        .fat32_cluster
        .as_ref()
        .map_or(0, |c| c.load(Ordering::Acquire));
    let (w, first_clus, new_size) =
        crate::fat32::write_range(&node.path, off, &src[..limit]).map_err(map_fat32_err)?;
    if w > 0 {
        super::page_cache::overlay_write(&node.path, off, &src[..w]);
        node.seek_to(off.saturating_add(w));
        node.file_size = new_size;
    }
    if prev_cluster < 2 && first_clus >= 2 {
        if let Some(ref c) = node.fat32_cluster {
            c.store(first_clus, Ordering::Release);
        }
        if let Some(vol_idx) = node.fat32_vol {
            super::flock::upgrade_fat32_key(vol_idx, &node.path, first_clus);
        }
    }
    Ok(w)
}

/// Trunca o extiende un descriptor abierto FAT32 directamente por clúster (`ftruncate`).
pub fn truncate_fat32_node(node: &VfsDeviceNode, new_len: usize) -> Result<(), i64> {
    crate::container_log::check_size(&node.path, new_len)?;
    let _io = super::page_cache::lock_fat_io();
    if node.stale_fat_path() {
        return Err(-116); // -ESTALE
    }
    let prev_cluster = node
        .fat32_cluster
        .as_ref()
        .map_or(0, |c| c.load(Ordering::Acquire));
    let first_clus = crate::fat32::truncate_file(&node.path, new_len).map_err(map_fat32_err)?;
    super::page_cache::invalidate_fat_path(&node.path);
    if let (Some(gen), Some(current)) = (
        &node.fat_generation,
        super::page_cache::fat_path_generation(&node.path),
    ) {
        gen.store(current, Ordering::Release);
    }
    if let Some(ref c) = node.fat32_cluster {
        c.store(first_clus, Ordering::Release);
    }
    if prev_cluster < 2 && first_clus >= 2 {
        if let Some(vol_idx) = node.fat32_vol {
            super::flock::upgrade_fat32_key(vol_idx, &node.path, first_clus);
        }
    }
    Ok(())
}

/// Trunca o extiende un archivo FAT32 por ruta (`truncate`).
pub fn truncate_fat32_path(path: &str, new_len: usize) -> Result<(), i64> {
    crate::container_log::check_size(path, new_len)?;
    let _io = super::page_cache::lock_fat_io();
    let first_clus = crate::fat32::truncate_file(path, new_len).map_err(map_fat32_err)?;
    super::page_cache::invalidate_fat_path(path);
    if first_clus >= 2 {
        if let Some(vol_idx) = crate::fat32::volume_index_for_path(path) {
            super::flock::upgrade_fat32_key(vol_idx as u32, path, first_clus);
        }
    }
    Ok(())
}
