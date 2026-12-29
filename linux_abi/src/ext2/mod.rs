#![forbid(unsafe_code)]

//! Sistema de Archivos `ext2` Lectura/Escritura Multigrupo sobre Particiones UEFI GPT
//! (`linux_abi::ext2`).

use ::alloc::string::String;
use ::alloc::vec::Vec;
use ostd::storage::BlockDeviceId;
use ostd::sync::IoMutex;

pub mod alloc;
pub mod block_map;
pub(crate) mod runs;
pub mod dir;
pub mod inode;
pub mod inode_raw;
pub mod mount;
pub mod ops_dir;
pub mod superblock;
mod truncate;

pub use self::mount::init_ext2_mount;
pub use self::ops_dir::*;

use self::alloc::{alloc_inode, free_inode};
use self::dir::{dir_add_entry, dir_list, dir_lookup};
use self::inode::{
    read_inode, read_inode_data, truncate_inode_blocks, write_inode, write_inode_data, Ext2Inode,
};
use self::superblock::{
    ext2_now_secs, Ext2Fs, EXT2_FT_REG_FILE, EXT2_ROOT_INO, EXT2_S_IFDIR, EXT2_S_IFREG,
};

pub const EXT2_MOUNT_POINT: &str = "/mnt/ext2";

pub(super) static EXT2_FS: IoMutex<Option<Ext2Fs>> = IoMutex::new(None);

#[derive(Debug, Clone, Copy)]
pub struct Ext2Stat {
    pub ino: u32,
    pub mode: u16,
    pub nlink: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub blocks: u32,
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
}

#[derive(Debug, Clone)]
pub struct Ext2LsEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub ino: u32,
    pub nlink: u16,
}

#[inline]
pub fn is_mounted() -> bool {
    EXT2_FS.lock().is_some()
}

#[inline]
pub fn is_read_only() -> bool {
    EXT2_FS.lock().as_ref().is_some_and(|fs| fs.read_only)
}

pub fn unmount_if_on(dev: BlockDeviceId) {
    let mut guard = EXT2_FS.lock();
    if guard.as_ref().is_some_and(|fs| fs.span.dev == dev) {
        *guard = None;
        crate::vfs::page_cache::clear_private_device(crate::vfs::page_cache::DEV_EXT2);
    }
}

pub fn mount_dev_name() -> String {
    if let Some(fs) = EXT2_FS.lock().as_ref() {
        mount::part_dev_path(fs.span.dev, fs.span.part_index)
    } else {
        String::from("/dev/nvme0n1p2")
    }
}

pub fn mounted_block_device() -> Option<BlockDeviceId> {
    EXT2_FS.lock().as_ref().map(|fs| fs.span.dev)
}

/// Strips `/mnt/ext2` prefix if this path targets ext2; returns `None` otherwise.
pub fn split_ext2_path(vfs_path: &str) -> Option<&str> {
    if vfs_path == EXT2_MOUNT_POINT {
        Some("")
    } else if let Some(rest) = vfs_path.strip_prefix("/mnt/ext2/") {
        Some(rest.trim_matches('/'))
    } else {
        None
    }
}

pub(super) fn walk_ino(fs: &Ext2Fs, rel: &str) -> Result<u32, i64> {
    let mut cur = EXT2_ROOT_INO;
    for comp in rel.split('/').filter(|s| !s.is_empty() && *s != ".") {
        let (next, _) = dir_lookup(fs, cur, comp)?.ok_or(-2i64)?;
        cur = next;
    }
    Ok(cur)
}

pub(super) fn split_parent_leaf(fs: &Ext2Fs, rel: &str) -> Result<(u32, String), i64> {
    let trimmed = rel.trim_matches('/');
    if trimmed.is_empty() {
        return Err(-22);
    }
    if let Some(pos) = trimmed.rfind('/') {
        let parent_rel = &trimmed[..pos];
        let name = &trimmed[pos + 1..];
        if name.is_empty() {
            return Err(-22);
        }
        let parent_ino = walk_ino(fs, parent_rel)?;
        Ok((parent_ino, String::from(name)))
    } else {
        Ok((EXT2_ROOT_INO, String::from(trimmed)))
    }
}

pub(super) fn inode_stat(ino: u32, n: &Ext2Inode) -> Ext2Stat {
    Ext2Stat {
        ino,
        mode: n.i_mode,
        nlink: n.i_links_count,
        uid: n.full_uid(),
        gid: n.full_gid(),
        size: n.full_size(),
        blocks: n.i_blocks,
        atime: n.i_atime,
        mtime: n.i_mtime,
        ctime: n.i_ctime,
    }
}

pub fn stat_path(vfs_path: &str) -> Result<Ext2Stat, i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let guard = EXT2_FS.lock();
    let fs = guard.as_ref().ok_or(-19i64)?;
    let ino = walk_ino(fs, rel)?;
    let node = read_inode(fs, ino)?;
    Ok(inode_stat(ino, &node))
}

pub fn is_dir(vfs_path: &str) -> bool {
    stat_path(vfs_path)
        .map(|st| (st.mode & superblock::EXT2_S_IFMT) == EXT2_S_IFDIR)
        .unwrap_or(false)
}

pub fn list_dir(vfs_path: &str) -> Result<Vec<Ext2LsEntry>, i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let guard = EXT2_FS.lock();
    let fs = guard.as_ref().ok_or(-19i64)?;
    let ino = walk_ino(fs, rel)?;
    let entries = dir_list(fs, ino)?;
    let mut out = Vec::new();
    for e in entries {
        if e.name == "." || e.name == ".." {
            continue;
        }
        if let Ok(st) = read_inode(fs, e.ino) {
            out.push(Ext2LsEntry {
                name: e.name,
                is_dir: st.is_dir(),
                is_symlink: st.is_symlink(),
                size: st.full_size(),
                ino: e.ino,
                nlink: st.i_links_count,
            });
        }
    }
    Ok(out)
}

pub fn read_file(vfs_path: &str, offset: usize, dst: &mut [u8]) -> Result<usize, i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let guard = EXT2_FS.lock();
    let fs = guard.as_ref().ok_or(-19i64)?;
    let ino = walk_ino(fs, rel)?;
    let node = read_inode(fs, ino)?;
    if node.is_dir() {
        return Err(-21); // -EISDIR
    }
    read_inode_data(fs, &node, offset, dst)
}

pub fn read_file_all(vfs_path: &str) -> Result<Vec<u8>, i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let guard = EXT2_FS.lock();
    let fs = guard.as_ref().ok_or(-19i64)?;
    let ino = walk_ino(fs, rel)?;
    let node = read_inode(fs, ino)?;
    if node.is_dir() {
        return Err(-21);
    }
    let sz = usize::try_from(node.full_size()).map_err(|_| -27i64)?;
    let mut out = Vec::new();
    out.try_reserve_exact(sz).map_err(|_| -12i64)?;
    out.resize(sz, 0);
    let n = read_inode_data(fs, &node, 0, &mut out)?;
    out.truncate(n);
    Ok(out)
}

pub fn write_file(
    vfs_path: &str,
    offset: usize,
    data: &[u8],
    create: bool,
    truncate: bool,
) -> Result<usize, i64> {
    write_file_with_mode(vfs_path, offset, data, create, truncate, 0o644)
}

pub fn write_file_with_mode(
    vfs_path: &str,
    offset: usize,
    data: &[u8],
    create: bool,
    truncate: bool,
    mode: u16,
) -> Result<usize, i64> {
    let data = &data[..crate::container_log::bounded_write(vfs_path, offset, data.len())?];
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;
    if fs.read_only {
        crate::security_audit::record(crate::security_audit::Category::Isolation, "LIVE_RO", -30);
        return Err(-30); // -EROFS
    }

    let perm = if mode == 0 { 0o644 } else { mode & 0o777 };
    let (ino, mut node) = match walk_ino(fs, rel) {
        Ok(existing_ino) => {
            crate::vfs::page_cache::invalidate_private(crate::vfs::page_cache::DEV_EXT2, existing_ino.into());
            let mut n = read_inode(fs, existing_ino)?;
            if n.is_dir() {
                return Err(-21);
            }
            if truncate {
                truncate_inode_blocks(fs, existing_ino, &mut n)?;
            }
            (existing_ino, n)
        }
        Err(_) if create => {
            let (parent_ino, name) = split_parent_leaf(fs, rel)?;
            let new_ino = alloc_inode(fs, false)?;
            let now = ext2_now_secs();
            let mut fresh = Ext2Inode {
                i_mode: EXT2_S_IFREG | perm,
                i_atime: now,
                i_ctime: now,
                i_mtime: now,
                i_links_count: 1,
                ..Default::default()
            };
            write_inode(fs, new_ino, &fresh)?;
            if let Err(e) = dir_add_entry(fs, parent_ino, new_ino, &name, EXT2_FT_REG_FILE) {
                let _ = truncate_inode_blocks(fs, new_ino, &mut fresh);
                let _ = free_inode(fs, new_ino, false);
                return Err(e);
            }
            (new_ino, fresh)
        }
        Err(e) => return Err(e),
    };

    if data.is_empty() {
        return Ok(0);
    }
    write_inode_data(fs, ino, &mut node, offset, data)
}

mod open_inode;
pub use open_inode::{drain_deferred_open_inodes, OpenInode};

/// Returns `(total_blocks, free_blocks, total_inodes, free_inodes)` from live `ext2` superblock.
pub fn statfs_info() -> Option<(u64, u64, u64, u64)> {
    let guard = EXT2_FS.lock();
    let fs = guard.as_ref()?;
    Some((
        fs.sb.s_blocks_count as u64,
        fs.sb.s_free_blocks_count as u64,
        fs.sb.s_inodes_count as u64,
        fs.sb.s_free_inodes_count as u64,
    ))
}
