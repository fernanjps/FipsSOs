#![forbid(unsafe_code)]

//! Operaciones de Directorio, Enlaces y Renombrado Atómico para `ext2` (`linux_abi::ext2::ops_dir`).

use ::alloc::string::String;
use ostd::storage::flush_device_cache;

use super::alloc::{alloc_inode, free_inode};
use super::dir::{
    dir_add_entry, dir_is_empty, dir_lookup, dir_remove_entry, dir_update_dotdot,
    init_empty_dir_block,
};
use super::inode::{
    read_inode, read_symlink_target, truncate_inode_blocks, write_inode, write_symlink_target,
    Ext2Inode,
};
use super::superblock::{
    ext2_now_secs, Ext2Fs, EXT2_FT_DIR, EXT2_FT_REG_FILE, EXT2_FT_SYMLINK, EXT2_ROOT_INO,
    EXT2_S_IFDIR, EXT2_S_IFLNK,
};
use super::{split_ext2_path, split_parent_leaf, walk_ino, EXT2_FS};

#[inline]
fn require_writable(fs: &Ext2Fs) -> Result<(), i64> {
    if fs.read_only {
        crate::security_audit::record(crate::security_audit::Category::Isolation, "LIVE_RO", -30);
        return Err(-30); // -EROFS
    }
    Ok(())
}

pub fn mkdir(vfs_path: &str, mode: u16) -> Result<(), i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;
    if walk_ino(fs, rel).is_ok() {
        return Err(-17); // -EEXIST (POSIX: existing dir precedes -EROFS so `mkdir -p` works on RO rootfs)
    }
    require_writable(fs)?;
    let (parent_ino, name) = split_parent_leaf(fs, rel)?;
    let new_ino = alloc_inode(fs, true)?;
    let perm = if mode == 0 { 0o755 } else { mode & 0o777 };
    let now = ext2_now_secs();
    let mut child = Ext2Inode {
        i_mode: EXT2_S_IFDIR | perm,
        i_atime: now,
        i_ctime: now,
        i_mtime: now,
        i_links_count: 2,
        ..Default::default()
    };
    if let Err(e) = init_empty_dir_block(fs, new_ino, &mut child, parent_ino) {
        let _ = free_inode(fs, new_ino, true);
        return Err(e);
    }
    if let Err(e) = dir_add_entry(fs, parent_ino, new_ino, &name, EXT2_FT_DIR) {
        let _ = truncate_inode_blocks(fs, new_ino, &mut child);
        let _ = free_inode(fs, new_ino, true);
        return Err(e);
    }
    let mut parent = read_inode(fs, parent_ino)?;
    parent.i_links_count = parent.i_links_count.saturating_add(1);
    write_inode(fs, parent_ino, &parent)
}

pub fn rmdir(vfs_path: &str) -> Result<(), i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;
    require_writable(fs)?;
    let (parent_ino, name) = split_parent_leaf(fs, rel)?;
    let dir_ino = walk_ino(fs, rel)?;
    let mut dir_node = read_inode(fs, dir_ino)?;
    if !dir_node.is_dir() {
        return Err(-20);
    }
    if !dir_is_empty(fs, dir_ino)? {
        return Err(-39); // -ENOTEMPTY
    }
    dir_remove_entry(fs, parent_ino, &name)?;
    dir_node.i_links_count = 0;
    super::open_inode::remove_unlinked_inode(fs, dir_ino, &mut dir_node)?;
    let mut parent = read_inode(fs, parent_ino)?;
    parent.i_links_count = parent.i_links_count.saturating_sub(1);
    write_inode(fs, parent_ino, &parent)
}

pub fn unlink(vfs_path: &str) -> Result<(), i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;
    require_writable(fs)?;
    let (parent_ino, name) = split_parent_leaf(fs, rel)?;
    let target_ino = dir_lookup(fs, parent_ino, &name)?.ok_or(-2i64)?.0;
    let mut target = read_inode(fs, target_ino)?;
    if target.is_dir() {
        return Err(-21);
    }
    dir_remove_entry(fs, parent_ino, &name)?;
    target.i_links_count = target.i_links_count.saturating_sub(1);
    super::open_inode::remove_unlinked_inode(fs, target_ino, &mut target)
}

pub fn link(old_vfs_path: &str, new_vfs_path: &str) -> Result<(), i64> {
    let old_rel = split_ext2_path(old_vfs_path).ok_or(-18i64)?; // -EXDEV
    let new_rel = split_ext2_path(new_vfs_path).ok_or(-18i64)?;
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;
    require_writable(fs)?;
    if walk_ino(fs, new_rel).is_ok() {
        return Err(-17); // -EEXIST
    }
    let target_ino = walk_ino(fs, old_rel)?;
    let mut target = read_inode(fs, target_ino)?;
    if target.is_dir() {
        return Err(-1); // -EPERM
    }
    let ftype = if target.is_symlink() {
        EXT2_FT_SYMLINK
    } else {
        EXT2_FT_REG_FILE
    };
    let (new_parent, new_name) = split_parent_leaf(fs, new_rel)?;
    target.i_links_count = target.i_links_count.checked_add(1).ok_or(-31i64)?;
    dir_add_entry(fs, new_parent, target_ino, &new_name, ftype)?;
    if let Err(e) = write_inode(fs, target_ino, &target) {
        let _ = dir_remove_entry(fs, new_parent, &new_name);
        return Err(e);
    }
    Ok(())
}

pub fn symlink(target_str: &str, link_vfs_path: &str) -> Result<(), i64> {
    let rel = split_ext2_path(link_vfs_path).ok_or(-18i64)?;
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;
    require_writable(fs)?;
    if walk_ino(fs, rel).is_ok() {
        return Err(-17);
    }
    let (parent_ino, name) = split_parent_leaf(fs, rel)?;
    let new_ino = alloc_inode(fs, false)?;
    let now = ext2_now_secs();
    let mut node = Ext2Inode {
        i_mode: EXT2_S_IFLNK | 0o777,
        i_atime: now,
        i_ctime: now,
        i_mtime: now,
        i_links_count: 1,
        ..Default::default()
    };
    if let Err(e) = write_symlink_target(fs, new_ino, &mut node, target_str.as_bytes()) {
        let _ = truncate_inode_blocks(fs, new_ino, &mut node);
        let _ = free_inode(fs, new_ino, false);
        return Err(e);
    }
    if let Err(e) = dir_add_entry(fs, parent_ino, new_ino, &name, EXT2_FT_SYMLINK) {
        let _ = truncate_inode_blocks(fs, new_ino, &mut node);
        let _ = free_inode(fs, new_ino, false);
        return Err(e);
    }
    Ok(())
}

pub fn readlink(vfs_path: &str) -> Result<String, i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let guard = EXT2_FS.lock();
    let fs = guard.as_ref().ok_or(-19i64)?;
    let ino = walk_ino(fs, rel)?;
    let node = read_inode(fs, ino)?;
    read_symlink_target(fs, &node)
}

fn is_descendant_dir(fs: &Ext2Fs, start_dir: u32, ancestor: u32) -> Result<bool, i64> {
    let mut cur = start_dir;
    for _ in 0..fs.sb.s_inodes_count {
        if cur == ancestor {
            return Ok(true);
        }
        if cur <= EXT2_ROOT_INO {
            return Ok(false);
        }
        cur = dir_lookup(fs, cur, "..")?.ok_or(-5i64)?.0;
    }
    Err(-5)
}

fn inode_file_type(inode: &Ext2Inode) -> u8 {
    if inode.is_dir() {
        EXT2_FT_DIR
    } else if inode.is_symlink() {
        EXT2_FT_SYMLINK
    } else {
        EXT2_FT_REG_FILE
    }
}

pub fn rename(old_vfs_path: &str, new_vfs_path: &str) -> Result<(), i64> {
    let old_rel = split_ext2_path(old_vfs_path).ok_or(-18i64)?;
    let new_rel = split_ext2_path(new_vfs_path).ok_or(-18i64)?;
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;
    require_writable(fs)?;
    let (old_parent, old_name) = split_parent_leaf(fs, old_rel)?;
    let (new_parent, new_name) = split_parent_leaf(fs, new_rel)?;
    let (ino, _) = dir_lookup(fs, old_parent, &old_name)?.ok_or(-2i64)?;
    let mut source = read_inode(fs, ino)?;
    let ftype = inode_file_type(&source);

    if ftype == EXT2_FT_DIR && is_descendant_dir(fs, new_parent, ino)? {
        return Err(-22); // -EINVAL (cycle)
    }

    let mut replaced: Option<(u32, Ext2Inode, u8)> = None;
    if let Some((existing_ino, _)) = dir_lookup(fs, new_parent, &new_name)? {
        if existing_ino == ino {
            return Ok(());
        }
        let ex = read_inode(fs, existing_ino)?;
        if ex.is_dir() && ftype != EXT2_FT_DIR {
            return Err(-21); // -EISDIR
        }
        if !ex.is_dir() && ftype == EXT2_FT_DIR {
            return Err(-20); // -ENOTDIR
        }
        if ex.is_dir() && !dir_is_empty(fs, existing_ino)? {
            return Err(-39);
        }
        let ex_ft = inode_file_type(&ex);
        replaced = Some((existing_ino, ex, ex_ft));
    }

    // Crash-safe link-count guard: bump i_links_count BEFORE adding the new entry,
    // and decrement it ONLY AFTER removing the old directory entry.
    let now = ext2_now_secs();
    source.i_links_count = source.i_links_count.checked_add(1).ok_or(-31i64)?;
    source.i_ctime = now;
    write_inode(fs, ino, &source)?;

    let insert_res = if replaced.is_some() {
        super::dir::dir_replace_entry(fs, new_parent, &new_name, ino, ftype)
    } else {
        dir_add_entry(fs, new_parent, ino, &new_name, ftype)
    };
    if let Err(e) = insert_res {
        source.i_links_count = source.i_links_count.saturating_sub(1);
        let _ = write_inode(fs, ino, &source);
        return Err(e);
    }
    if let Err(e) = dir_remove_entry(fs, old_parent, &old_name) {
        if let Some((ex_ino, _, ex_ft)) = replaced {
            let _ = super::dir::dir_replace_entry(fs, new_parent, &new_name, ex_ino, ex_ft);
        } else {
            let _ = dir_remove_entry(fs, new_parent, &new_name);
        }
        source.i_links_count = source.i_links_count.saturating_sub(1);
        let _ = write_inode(fs, ino, &source);
        return Err(e);
    }

    source.i_links_count = source.i_links_count.saturating_sub(1);
    source.i_ctime = ext2_now_secs();
    write_inode(fs, ino, &source)?;

    if let Some((ex_ino, mut ex, _)) = replaced {
        let was_dir = ex.is_dir();
        ex.i_links_count = ex.i_links_count.saturating_sub(if was_dir { 2 } else { 1 });
        super::open_inode::remove_unlinked_inode(fs, ex_ino, &mut ex)?;
        if was_dir {
            let mut np = read_inode(fs, new_parent)?;
            np.i_links_count = np.i_links_count.saturating_sub(1);
            write_inode(fs, new_parent, &np)?;
        }
    }

    if ftype == EXT2_FT_DIR && old_parent != new_parent {
        dir_update_dotdot(fs, ino, new_parent)?;
        let mut op = read_inode(fs, old_parent)?;
        op.i_links_count = op.i_links_count.saturating_sub(1);
        write_inode(fs, old_parent, &op)?;
        let mut np = read_inode(fs, new_parent)?;
        np.i_links_count = np.i_links_count.saturating_add(1);
        write_inode(fs, new_parent, &np)?;
    }
    Ok(())
}

pub fn chmod(vfs_path: &str, mode: u16) -> Result<(), i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;
    require_writable(fs)?;
    let ino = walk_ino(fs, rel)?;
    let mut node = read_inode(fs, ino)?;
    let ftype = node.i_mode & super::superblock::EXT2_S_IFMT;
    node.i_mode = ftype | (mode & 0o7777);
    node.i_ctime = ext2_now_secs();
    write_inode(fs, ino, &node)
}

pub fn chown(vfs_path: &str, uid: u32, gid: u32) -> Result<(), i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;
    require_writable(fs)?;
    let ino = walk_ino(fs, rel)?;
    if uid == u32::MAX && gid == u32::MAX {
        return Ok(());
    }
    let mut node = read_inode(fs, ino)?;
    if uid != u32::MAX {
        node.set_uid(uid);
    }
    if gid != u32::MAX {
        node.set_gid(gid);
    }
    node.i_ctime = ext2_now_secs();
    write_inode(fs, ino, &node)
}

pub fn utimens(vfs_path: &str, atime: Option<u32>, mtime: Option<u32>) -> Result<(), i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;
    require_writable(fs)?;
    let ino = walk_ino(fs, rel)?;
    if atime.is_none() && mtime.is_none() {
        return Ok(());
    }
    let mut node = read_inode(fs, ino)?;
    if let Some(at) = atime {
        node.i_atime = at;
    }
    if let Some(mt) = mtime {
        node.i_mtime = mt;
    }
    node.i_ctime = ext2_now_secs();
    write_inode(fs, ino, &node)
}

pub fn mknod(vfs_path: &str, full_mode: u16) -> Result<(), i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;
    require_writable(fs)?;
    if walk_ino(fs, rel).is_ok() {
        return Err(-17); // -EEXIST
    }
    let ftype_mode = full_mode & 0o170000;
    let dir_ft = match ftype_mode {
        0o100000 => EXT2_FT_REG_FILE,
        0o010000 => 5u8, // EXT2_FT_FIFO
        _ => return Err(-22),
    };
    let (parent_ino, name) = split_parent_leaf(fs, rel)?;
    let new_ino = alloc_inode(fs, false)?;
    let now = ext2_now_secs();
    let node = Ext2Inode {
        i_mode: full_mode,
        i_atime: now,
        i_ctime: now,
        i_mtime: now,
        i_links_count: 1,
        ..Default::default()
    };
    if let Err(e) = write_inode(fs, new_ino, &node) {
        let _ = free_inode(fs, new_ino, false);
        return Err(e);
    }
    if let Err(e) = dir_add_entry(fs, parent_ino, new_ino, &name, dir_ft) {
        let _ = free_inode(fs, new_ino, false);
        return Err(e);
    }
    Ok(())
}

pub fn flush() -> Result<(), &'static str> {
    super::drain_deferred_open_inodes();
    let guard = EXT2_FS.lock();
    if let Some(fs) = guard.as_ref() {
        if !fs.read_only {
            fs.sync_meta()?;
            flush_device_cache(fs.span.dev)?;
        }
    }
    Ok(())
}
