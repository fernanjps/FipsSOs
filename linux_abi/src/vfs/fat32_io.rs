#![forbid(unsafe_code)]

//! E/S directa por clúster en FAT32 sin VMO temporal (+64 KiB) ni *last-close-wins* (`L12-19`).
//!
//! Open descriptions, page mappings and record locks share one FAT identity.

use alloc::string::String;
use kernel_objects::HandleId;

use super::fd_table::VfsDeviceNode;
use super::CapabilityVfs;

#[inline]
pub(crate) fn map_fat32_err(err: &'static str) -> i64 {
    if err == "ESTALE" { return -116; }
    if err == "EXDEV" { return -18; }
    if err == "EROFS" { return -30; }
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
    match crate::fat32::stat_entry(path) {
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
        Some((false, ..)) => {
            if (flags & O_DIRECTORY) != 0 {
                return Err(-20); // -ENOTDIR
            }
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17); // -EEXIST
            }
            if flags & O_TRUNC != 0 && flags & O_ACCMODE == 0 {
                return Err(-13); // -EACCES
            }
        }
        None if flags & O_CREAT != 0 && flags & O_DIRECTORY == 0 => {
            crate::fat32::create_empty_file(path).map_err(map_fat32_err)?;
        }
        None => return Err(-2),
    }

    let file = crate::fat32::open::open(path).map_err(map_fat32_err)?;
    if flags & O_TRUNC != 0 {
        file.resize(0, false).map_err(map_fat32_err)?;
        super::page_cache::resize_fat(file.cache_id(), 0);
    }
    let file_size = file.size();
    let fd = vfs.alloc_fd();
    let mut node = VfsDeviceNode::new_vmo(fd, String::from(path), HandleId::null(), file_size, false);
    node.flags = flags;
    node.fat_file = Some(file);
    node.seek_to(if (flags & O_APPEND) != 0 { file_size } else { 0 });
    vfs.devices_insert(fd, node);
    Ok(fd)
}

#[inline]
pub fn is_direct_fat32_node(node: &VfsDeviceNode) -> bool {
    node.fat_file.is_some()
}

pub fn read_fat32_node(node: &mut VfsDeviceNode, dst: &mut [u8]) -> Result<usize, i64> {
    if node.flags & 3 == 1 { return Err(-9); }
    if dst.is_empty() { return Ok(0); }
    let _io = super::page_cache::lock_fat_io();
    let file = node.fat_file.as_ref().ok_or(-9i64)?;
    let off = node.position();
    let n = file.read(off, dst).map_err(map_fat32_err)?;
    node.file_size = file.size();
    super::page_cache::overlay_read_fat(file, off, &mut dst[..n]);
    node.seek_to(off.saturating_add(n));
    Ok(n)
}

pub fn write_fat32_node(node: &mut VfsDeviceNode, src: &[u8]) -> Result<usize, i64> {
    if node.flags & 3 == 0 { return Err(-9); }
    let _io = super::page_cache::lock_fat_io();
    let file = node.fat_file.as_ref().ok_or(-9i64)?;
    let off = if node.status_flags() & 0x400 != 0 {
        file.stat().map_err(map_fat32_err)?.0
    } else { node.position() };
    let limit = crate::container_log::bounded_write(&node.path, off, src.len())?;
    if limit == 0 { return Ok(0); }
    let n = file.write(off, &src[..limit], false).map_err(map_fat32_err)?;
    super::page_cache::overlay_write_fat(file, off, &src[..n]);
    node.seek_to(off.saturating_add(n));
    node.file_size = file.size();
    Ok(n)
}

fn resize_locked(file: &crate::fat32::OpenFile, len: usize, grow_only: bool) -> Result<(), i64> {
    let (old, new) = file.resize(len, grow_only).map_err(map_fat32_err)?;
    if old != new { super::page_cache::resize_fat(file.cache_id(), old.min(new)); }
    Ok(())
}

pub fn resize_node(node: &VfsDeviceNode, len: usize, grow_only: bool) -> Result<(), i64> {
    crate::container_log::check_size(&node.path, len)?;
    let _io = super::page_cache::lock_fat_io();
    resize_locked(node.fat_file.as_ref().ok_or(-9i64)?, len, grow_only)
}

pub fn truncate_fat32_node(node: &VfsDeviceNode, new_len: usize) -> Result<(), i64> {
    resize_node(node, new_len, false)
}

pub fn truncate_fat32_path(path: &str, new_len: usize) -> Result<(), i64> {
    crate::container_log::check_size(path, new_len)?;
    let _io = super::page_cache::lock_fat_io();
    let file = crate::fat32::open::open(path).map_err(map_fat32_err)?;
    resize_locked(&file, new_len, false)
}
