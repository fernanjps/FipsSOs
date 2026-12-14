#![forbid(unsafe_code)]

//! Operaciones de Directorio `ext2` (`lookup`, `list`, `read_from_offset`, `add_entry`,
//! `remove_entry`, `replace_entry`, actualización `mtime`/`ctime`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::inode::{
    get_or_alloc_data_block, map_data_block, read_inode, write_inode, Ext2Inode,
};
use super::superblock::{
    ext2_now_secs, le16, le32, put_le16, put_le32, read_block, write_block, Ext2Fs,
    EXT2_FEATURE_INCOMPAT_FILETYPE, EXT2_FT_DIR, EXT2_FT_REG_FILE, EXT2_FT_SYMLINK,
    EXT2_FT_UNKNOWN,
};

fn disk_file_type(fs: &Ext2Fs, file_type: u8) -> u8 {
    if fs.sb.s_feature_incompat & EXT2_FEATURE_INCOMPAT_FILETYPE != 0 {
        file_type
    } else {
        0
    }
}

#[derive(Debug, Clone)]
pub struct Ext2DirEntry {
    pub ino: u32,
    pub file_type: u8,
    pub name: String,
}

#[inline]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

pub fn dir_list(fs: &Ext2Fs, dir_ino: u32) -> Result<Vec<Ext2DirEntry>, i64> {
    let items = dir_read_from_offset(fs, dir_ino, 0, usize::MAX)?;
    Ok(items.into_iter().map(|(_, e)| e).collect())
}

/// Reads directory entries starting at on-disk byte offset `start_off`, returning
/// `(next_byte_offset, Ext2DirEntry)` pairs so `getdents64` remains stable across
/// concurrent `unlink` calls (entries never shift backward on disk).
pub fn dir_read_from_offset(
    fs: &Ext2Fs,
    dir_ino: u32,
    start_off: u64,
    max_entries: usize,
) -> Result<Vec<(u64, Ext2DirEntry)>, i64> {
    let dir_inode = read_inode(fs, dir_ino)?;
    if !dir_inode.is_dir() {
        return Err(-20); // -ENOTDIR
    }
    let dir_size = dir_inode.full_size();
    if start_off >= dir_size || max_entries == 0 {
        return Ok(Vec::new());
    }
    let bs = fs.block_size();
    let num_blks = (dir_size as usize).div_ceil(bs) as u32;
    let start_lblk = (start_off / bs as u64) as u32;
    let first_in_blk = (start_off % bs as u64) as usize;
    let mut blk = vec![0u8; bs];
    let mut entries = Vec::new();

    for lblk in start_lblk..num_blks {
        let Some(pblk) = map_data_block(fs, &dir_inode, lblk)? else {
            continue;
        };
        read_block(&fs.span, pblk, bs, &mut blk).map_err(|_| -5i64)?;
        let min_off = if lblk == start_lblk { first_in_blk } else { 0 };
        let blk_base = u64::from(lblk) * (bs as u64);
        let mut off = 0usize;
        while off + 8 <= bs {
            let ino = le32(&blk, off);
            let rec_len = le16(&blk, off + 4) as usize;
            let name_len = blk[off + 6] as usize;
            let mut ftype = disk_file_type(fs, blk[off + 7]);
            if rec_len < 8 || off + rec_len > bs {
                break;
            }
            let next_off = off + rec_len;
            if off >= min_off && ino != 0 && name_len > 0 && 8 + name_len <= rec_len {
                if let Ok(name) = core::str::from_utf8(&blk[off + 8..off + 8 + name_len]) {
                    if ftype == EXT2_FT_UNKNOWN {
                        if let Ok(child) = read_inode(fs, ino) {
                            ftype = if child.is_dir() {
                                EXT2_FT_DIR
                            } else if child.is_symlink() {
                                EXT2_FT_SYMLINK
                            } else {
                                EXT2_FT_REG_FILE
                            };
                        }
                    }
                    let next_cursor = blk_base + (next_off as u64);
                    entries.push((
                        next_cursor,
                        Ext2DirEntry {
                            ino,
                            file_type: ftype,
                            name: String::from(name),
                        },
                    ));
                    if entries.len() >= max_entries {
                        return Ok(entries);
                    }
                }
            }
            off = next_off;
        }
    }
    Ok(entries)
}

pub fn dir_lookup(fs: &Ext2Fs, dir_ino: u32, name: &str) -> Result<Option<(u32, u8)>, i64> {
    let dir_inode = read_inode(fs, dir_ino)?;
    if !dir_inode.is_dir() {
        return Err(-20);
    }
    let bs = fs.block_size();
    let num_blks = (dir_inode.full_size() as usize).div_ceil(bs) as u32;
    let mut blk = vec![0u8; bs];
    let target = name.as_bytes();

    for lblk in 0..num_blks {
        let Some(pblk) = map_data_block(fs, &dir_inode, lblk)? else {
            continue;
        };
        read_block(&fs.span, pblk, bs, &mut blk).map_err(|_| -5i64)?;
        let mut off = 0usize;
        while off + 8 <= bs {
            let ino = le32(&blk, off);
            let rec_len = le16(&blk, off + 4) as usize;
            let name_len = blk[off + 6] as usize;
            let ftype = disk_file_type(fs, blk[off + 7]);
            if rec_len < 8 || off + rec_len > bs {
                break;
            }
            if ino != 0 && name_len == target.len() && 8 + name_len <= rec_len
                && &blk[off + 8..off + 8 + name_len] == target
            {
                return Ok(Some((ino, ftype)));
            }
            off += rec_len;
        }
    }
    Ok(None)
}

pub fn dir_is_empty(fs: &Ext2Fs, dir_ino: u32) -> Result<bool, i64> {
    let items = dir_list(fs, dir_ino)?;
    Ok(items.iter().all(|e| e.name == "." || e.name == ".."))
}

pub fn dir_add_entry(
    fs: &mut Ext2Fs,
    dir_ino: u32,
    child_ino: u32,
    name: &str,
    file_type: u8,
) -> Result<(), i64> {
    if fs.read_only {
        return Err(-30);
    }
    let name_bytes = name.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() > 255 {
        return Err(-36); // -ENAMETOOLONG
    }
    let needed = align4(8 + name_bytes.len());
    let file_type = disk_file_type(fs, file_type);
    let mut dir_inode = read_inode(fs, dir_ino)?;
    if !dir_inode.is_dir() {
        return Err(-20);
    }

    let bs = fs.block_size();
    let num_blks = (dir_inode.full_size() as usize).div_ceil(bs) as u32;
    let mut blk = vec![0u8; bs];

    for lblk in 0..num_blks {
        let Some(pblk) = map_data_block(fs, &dir_inode, lblk)? else {
            continue;
        };
        read_block(&fs.span, pblk, bs, &mut blk).map_err(|_| -5i64)?;
        let mut off = 0usize;
        while off + 8 <= bs {
            let ino = le32(&blk, off);
            let rec_len = le16(&blk, off + 4) as usize;
            let nlen = blk[off + 6] as usize;
            if rec_len < 8 || off + rec_len > bs {
                break;
            }
            let actual_len = if ino == 0 { 0 } else { align4(8 + nlen) };
            let slack = rec_len.saturating_sub(actual_len);
            if slack >= needed {
                let new_off = off + actual_len;
                let new_rec_len = rec_len - actual_len;
                if ino != 0 {
                    put_le16(&mut blk, off + 4, actual_len as u16);
                }
                put_le32(&mut blk, new_off, child_ino);
                put_le16(&mut blk, new_off + 4, new_rec_len as u16);
                blk[new_off + 6] = name_bytes.len() as u8;
                blk[new_off + 7] = file_type;
                blk[new_off + 8..new_off + 8 + name_bytes.len()].copy_from_slice(name_bytes);
                write_block(&fs.span, pblk, bs, &blk).map_err(|_| -5i64)?;
                let now = ext2_now_secs();
                dir_inode.i_mtime = now;
                dir_inode.i_ctime = now;
                return write_inode(fs, dir_ino, &dir_inode);
            }
            off += rec_len;
        }
    }

    let new_lblk = num_blks;
    let new_pblk = get_or_alloc_data_block(fs, &mut dir_inode, new_lblk)?;
    blk.fill(0);
    put_le32(&mut blk, 0, child_ino);
    put_le16(&mut blk, 4, bs as u16);
    blk[6] = name_bytes.len() as u8;
    blk[7] = file_type;
    blk[8..8 + name_bytes.len()].copy_from_slice(name_bytes);
    write_block(&fs.span, new_pblk, bs, &blk).map_err(|_| -5i64)?;

    let now = ext2_now_secs();
    dir_inode.i_size = (new_lblk + 1) * (bs as u32);
    dir_inode.i_mtime = now;
    dir_inode.i_ctime = now;
    write_inode(fs, dir_ino, &dir_inode)
}

pub fn dir_remove_entry(fs: &mut Ext2Fs, dir_ino: u32, name: &str) -> Result<u32, i64> {
    if fs.read_only {
        return Err(-30);
    }
    let mut dir_inode = read_inode(fs, dir_ino)?;
    if !dir_inode.is_dir() {
        return Err(-20);
    }
    let bs = fs.block_size();
    let num_blks = (dir_inode.full_size() as usize).div_ceil(bs) as u32;
    let mut blk = vec![0u8; bs];

    for lblk in 0..num_blks {
        let Some(pblk) = map_data_block(fs, &dir_inode, lblk)? else {
            continue;
        };
        read_block(&fs.span, pblk, bs, &mut blk).map_err(|_| -5i64)?;
        let mut off = 0usize;
        let mut prev_off: Option<usize> = None;

        while off + 8 <= bs {
            let ino = le32(&blk, off);
            let rec_len = le16(&blk, off + 4) as usize;
            let nlen = blk[off + 6] as usize;
            if rec_len < 8 || off + rec_len > bs {
                break;
            }
            if ino != 0 && off + 8 + nlen <= bs && &blk[off + 8..off + 8 + nlen] == name.as_bytes()
            {
                if let Some(p_off) = prev_off {
                    let prev_len = le16(&blk, p_off + 4) as usize;
                    put_le16(&mut blk, p_off + 4, (prev_len + rec_len) as u16);
                } else {
                    put_le32(&mut blk, off, 0);
                }
                write_block(&fs.span, pblk, bs, &blk).map_err(|_| -5i64)?;
                let now = ext2_now_secs();
                dir_inode.i_mtime = now;
                dir_inode.i_ctime = now;
                write_inode(fs, dir_ino, &dir_inode)?;
                return Ok(ino);
            }
            prev_off = Some(off);
            off += rec_len;
        }
    }
    Err(-2) // -ENOENT
}

pub fn init_empty_dir_block(
    fs: &mut Ext2Fs,
    dir_ino: u32,
    dir_inode: &mut Ext2Inode,
    parent_ino: u32,
) -> Result<(), i64> {
    let bs = fs.block_size();
    let pblk = get_or_alloc_data_block(fs, dir_inode, 0)?;
    let mut blk = vec![0u8; bs];
    put_le32(&mut blk, 0, dir_ino);
    put_le16(&mut blk, 4, 12);
    blk[6] = 1;
    blk[7] = disk_file_type(fs, EXT2_FT_DIR);
    blk[8] = b'.';

    put_le32(&mut blk, 12, parent_ino);
    put_le16(&mut blk, 16, (bs - 12) as u16);
    blk[18] = 2;
    blk[19] = disk_file_type(fs, EXT2_FT_DIR);
    blk[20] = b'.';
    blk[21] = b'.';

    write_block(&fs.span, pblk, bs, &blk).map_err(|_| -5i64)?;
    dir_inode.i_size = bs as u32;
    write_inode(fs, dir_ino, dir_inode)
}

pub fn dir_update_dotdot(fs: &Ext2Fs, dir_ino: u32, new_parent_ino: u32) -> Result<(), i64> {
    dir_replace_entry(fs, dir_ino, "..", new_parent_ino, EXT2_FT_DIR)
}

pub fn dir_replace_entry(
    fs: &Ext2Fs,
    dir_ino: u32,
    name: &str,
    child_ino: u32,
    file_type: u8,
) -> Result<(), i64> {
    if fs.read_only {
        return Err(-30);
    }
    let mut dir = read_inode(fs, dir_ino)?;
    if !dir.is_dir() {
        return Err(-20);
    }
    let bs = fs.block_size();
    let mut blk = vec![0u8; bs];
    for lblk in 0..(dir.full_size() as usize).div_ceil(bs) as u32 {
        let Some(pblk) = map_data_block(fs, &dir, lblk)? else {
            continue;
        };
        read_block(&fs.span, pblk, bs, &mut blk).map_err(|_| -5i64)?;
        let mut off = 0;
        while off + 8 <= bs {
            let rec_len = le16(&blk, off + 4) as usize;
            let name_len = blk[off + 6] as usize;
            if rec_len < 8 || off + rec_len > bs {
                break;
            }
            if le32(&blk, off) != 0
                && 8 + name_len <= rec_len
                && &blk[off + 8..off + 8 + name_len] == name.as_bytes()
            {
                put_le32(&mut blk, off, child_ino);
                blk[off + 7] = disk_file_type(fs, file_type);
                write_block(&fs.span, pblk, bs, &blk).map_err(|_| -5i64)?;
                let now = ext2_now_secs();
                dir.i_mtime = now;
                dir.i_ctime = now;
                return write_inode(fs, dir_ino, &dir);
            }
            off += rec_len;
        }
    }
    Err(-2)
}
