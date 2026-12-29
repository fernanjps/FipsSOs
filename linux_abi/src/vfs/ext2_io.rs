#![forbid(unsafe_code)]

//! Acceso directo streaming en disco para nodos regulares en `ext2` y dispositivos virtuales POSIX.

use alloc::string::String;
use kernel_objects::HandleId;

use super::devfs_sysfs::{
    PATH_DEV_NULL, PATH_DEV_RANDOM, PATH_DEV_TTY, PATH_DEV_URANDOM, PATH_DEV_ZERO,
};
use super::fd_table::VfsDeviceNode;
use super::CapabilityVfs;

/// Checks if a confined/host path refers to a root virtual POSIX character device (`/dev/null`, etc.).
#[inline]
pub fn is_virtual_dev(path: &str, suffix: &str) -> bool {
    if path == suffix {
        return true;
    }
    let root = super::get_process_root(ostd::scheduler::active_slot());
    super::paths::guest_path(path, &root) == suffix
}

#[inline]
pub fn is_virtual_null(path: &str) -> bool {
    is_virtual_dev(path, PATH_DEV_NULL)
}

#[inline]
pub fn is_virtual_zero(path: &str) -> bool {
    is_virtual_dev(path, PATH_DEV_ZERO)
}

#[inline]
pub fn is_virtual_urandom(path: &str) -> bool {
    is_virtual_dev(path, PATH_DEV_URANDOM) || is_virtual_dev(path, PATH_DEV_RANDOM)
}

#[inline]
pub fn is_virtual_tty(path: &str) -> bool {
    is_virtual_dev(path, PATH_DEV_TTY)
        || is_virtual_dev(path, "/dev/tty0")
        || is_virtual_dev(path, "/dev/tty1")
}

#[inline]
pub fn is_virtual_byte_dev(path: &str) -> bool {
    is_virtual_null(path) || is_virtual_zero(path) || is_virtual_urandom(path)
}

#[inline]
pub fn is_virtual_audio(path: &str) -> bool {
    if !path.ends_with("/audio") { return false; }
    let root = super::get_process_root(ostd::scheduler::active_slot());
    super::paths::is_virtual_audio_path(path, &root)
}

#[inline]
pub fn is_any_virtual_char_dev(path: &str) -> bool {
    is_virtual_byte_dev(path) || is_virtual_tty(path)
}

/// Fills `dst` for virtual character devices (`/dev/null`, `/dev/zero`, `/dev/urandom`, `/dev/random`).
/// Returns `None` if `path` is not one of those byte-stream devices.
pub fn try_read_virtual_char_dev(path: &str, dst: &mut [u8]) -> Option<Result<usize, i64>> {
    if is_virtual_null(path) {
        return Some(Ok(0));
    }
    if is_virtual_zero(path) {
        dst.fill(0);
        return Some(Ok(dst.len()));
    }
    if is_virtual_urandom(path) {
        return Some(match ostd::arch::entropy::fill_bytes(dst) {
            Ok(()) => Ok(dst.len()),
            Err(()) => Err(-11), // -EAGAIN
        });
    }
    None
}

/// Validates and opens an `/mnt/ext2/...` path directly against `ext2` without copying whole files into RAM VMOs.
pub fn open_ext2_direct(
    vfs: &mut CapabilityVfs,
    path: &str,
    flags: u64,
    mode: u64,
) -> Result<u64, i64> {
    const O_ACCMODE: u64 = 3;
    const O_CREAT: u64 = 0x40;
    const O_EXCL: u64 = 0x80;
    const O_TRUNC: u64 = 0x200;
    const O_APPEND: u64 = 0x400;
    const O_DIRECTORY: u64 = 0x10000;
    const O_NOFOLLOW: u64 = 0x20000;

    if !crate::ext2::is_mounted() {
        return Err(-2); // -ENOENT
    }
    if is_any_virtual_char_dev(path) {
        let fd = vfs.alloc_fd();
        let mut node = VfsDeviceNode::new_vmo(fd, String::from(path), HandleId::null(), 0, true);
        node.flags = flags;
        vfs.devices_insert(fd, node);
        return Ok(fd);
    }
    if crate::ext2::is_read_only()
        && ((flags & O_ACCMODE) != 0 || (flags & (O_CREAT | O_TRUNC)) != 0)
    {
        crate::security_audit::record(crate::security_audit::Category::Isolation, "LIVE_RO", -30);
        return Err(-30); // -EROFS
    }

    let existing = crate::ext2::stat_path(path);
    let file_size = match existing {
        Ok(st) => {
            if st.mode & 0xF000 == 0xA000 && flags & O_NOFOLLOW != 0 {
                return Err(-40); // ELOOP
            }
            if (st.mode & 0xF000) == 0x4000 {
                if (flags & O_ACCMODE) != 0 {
                    return Err(-21); // -EISDIR
                }
                let fd = vfs.alloc_fd();
                let mut node = VfsDeviceNode::new_dir(fd, String::from(path));
                node.ext2_inode = Some(crate::ext2::OpenInode::open(path)?);
                node.flags = flags;
                vfs.devices_insert(fd, node);
                return Ok(fd);
            }
            if (flags & O_DIRECTORY) != 0 {
                return Err(-20); // -ENOTDIR
            }
            if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                return Err(-17); // -EEXIST
            }
            if (flags & O_TRUNC) != 0 && (flags & O_ACCMODE) != 0 {
                0usize
            } else {
                st.size as usize
            }
        }
        Err(e) if e != -2 => return Err(e),
        Err(_) => {
            if (flags & O_CREAT) != 0 && (flags & O_DIRECTORY) == 0 {
                let perm = if mode == 0 { 0o644 } else { (mode & 0o777) as u16 };
                crate::ext2::write_file_with_mode(path, 0, &[], true, false, perm)?;
                0usize
            } else {
                return Err(-2); // -ENOENT
            }
        }
    };

    let fd = vfs.alloc_fd();
    let mut node = VfsDeviceNode::new_vmo(fd, String::from(path), HandleId::null(), file_size, false);
    node.ext2_inode = Some(crate::ext2::OpenInode::open(path)?);
    node.flags = flags;
    node.seek_to(if (flags & O_APPEND) != 0 { file_size } else { 0 });
    if flags & O_TRUNC != 0 && flags & O_ACCMODE != 0 {
        truncate_ext2_inode(path, node.ext2_inode.as_ref().ok_or(-9i64)?, 0)?;
    }
    vfs.devices_insert(fd, node);
    Ok(fd)
}

/// Streams a read directly from `ext2` + Page Cache coherency overlay, advancing `node.position()`.
pub fn read_ext2_node(node: &mut VfsDeviceNode, dst: &mut [u8]) -> Result<usize, i64> {
    const O_ACCMODE: u64 = 3;
    const O_WRONLY: u64 = 1;
    if (node.flags & O_ACCMODE) == O_WRONLY {
        return Err(-9); // -EBADF
    }
    if let Some(res) = try_read_virtual_char_dev(&node.path, dst) {
        return res;
    }
    let off = node.position();
    let inode = node.ext2_inode.as_ref().ok_or(-9i64)?;
    let _coh = super::page_cache::lock_io_coherence(
        super::page_cache::DEV_EXT2,
        u64::from(inode.number()),
    );
    let n = inode.read(off, dst)?;
    if n > 0 {
        super::page_cache::overlay_read_ext2(inode, off, &mut dst[..n]);
        node.seek_to(off.saturating_add(n));
    }
    Ok(n)
}

/// Streams a write directly to `ext2` + Page Cache coherency overlay, serialized against `flush_keys`.
pub fn write_ext2_node(node: &mut VfsDeviceNode, src: &[u8]) -> Result<usize, i64> {
    const O_ACCMODE: u64 = 3;
    const O_RDONLY: u64 = 0;
    const O_APPEND: u64 = 0x400;
    if (node.flags & O_ACCMODE) == O_RDONLY {
        return Err(-9); // -EBADF
    }
    if is_virtual_byte_dev(&node.path) {
        return Ok(src.len());
    }
    if is_virtual_tty(&node.path) {
        if let Ok(text) = core::str::from_utf8(src) {
            ostd::early_print!("{}", text);
            ostd::fb_print!("{}", text);
        }
        return Ok(src.len());
    }
    let inode = node.ext2_inode.as_ref().ok_or(-9i64)?;
    let _coh = super::page_cache::lock_io_coherence(
        super::page_cache::DEV_EXT2,
        u64::from(inode.number()),
    );
    if node.status_flags() & O_APPEND != 0 {
        node.seek_to(inode.stat()?.size as usize);
    }
    let off = node.position();
    let limit = crate::container_log::bounded_write(&node.path, off, src.len())?;
    let w = inode.write(off, &src[..limit], false)?;
    if w > 0 {
        super::page_cache::overlay_write_ext2(inode, off, &src[..w]);
        node.seek_to(off.saturating_add(w));
        node.file_size = node.file_size.max(node.position());
    }
    Ok(w)
}

pub fn truncate_ext2_inode(path: &str, inode: &crate::ext2::OpenInode, len: usize) -> Result<(), i64> {
    resize_ext2_inode(path, inode, len, false)
}

pub fn resize_ext2_inode(path: &str, inode: &crate::ext2::OpenInode, len: usize, grow_only: bool) -> Result<(), i64> {
    crate::container_log::check_size(path, len)?;
    let _coh = super::page_cache::lock_io_coherence(
        super::page_cache::DEV_EXT2,
        u64::from(inode.number()),
    );
    let old = inode.stat()?.size as usize;
    if grow_only && len <= old { return Ok(()); }
    inode.truncate(len as u64)?;
    super::page_cache::resize_ext2(inode, old.min(len));
    Ok(())
}
