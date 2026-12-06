#![forbid(unsafe_code)]

//! Operaciones de Directorio `ext2` (`lookup`, `list`, `add_entry`, `remove_entry`, `..`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::inode::{
    get_or_alloc_data_block, map_data_block, read_inode, write_inode, Ext2Inode,
};
use super::superblock::{
    le16, le32, put_le16, put_le32, read_block, write_block, Ext2Fs,
    EXT2_FEATURE_INCOMPAT_FILETYPE, EXT2_FT_DIR,
};

fn disk_file_type(fs: &Ext2Fs, file_type: u8) -> u8 {
    if fs.sb.s_feature_incompat & EXT2_FEATURE_INCOMPAT_FILETYPE != 0 { file_type } else { 0 }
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
    let dir_inode = read_inode(fs, dir_ino)?;
    if !dir_inode.is_dir() {
        return Err(-20); // -ENOTDIR
    }
    let bs = fs.block_size();
    let num_blks = (dir_inode.i_size as usize).div_ceil(bs) as u32;
    let mut blk = vec![0u8; bs];
    let mut entries = Vec::new();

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
            if ino != 0 && name_len > 0 && 8 + name_len <= rec_len {
                if let Ok(name) = core::str::from_utf8(&blk[off + 8..off + 8 + name_len]) {
                    entries.push(Ext2DirEntry {
                        ino,
                        file_type: ftype,
                        name: String::from(name),
                    });
                }
            }
            off += rec_len;
        }
    }
    Ok(entries)
}

pub fn dir_lookup(fs: &Ext2Fs, dir_ino: u32, name: &str) -> Result<Option<(u32, u8)>, i64> {
    let items = dir_list(fs, dir_ino)?;
    for item in items {
        if item.name == name {
            return Ok(Some((item.ino, item.file_type)));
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
    let num_blks = (dir_inode.i_size as usize).div_ceil(bs) as u32;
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
                return write_block(&fs.span, pblk, bs, &blk).map_err(|_| -5i64);
            }
            off += rec_len;
        }
    }

    // Allocate a new block for this directory
    let new_lblk = num_blks;
    let new_pblk = get_or_alloc_data_block(fs, &mut dir_inode, new_lblk)?;
    blk.fill(0);
    put_le32(&mut blk, 0, child_ino);
    put_le16(&mut blk, 4, bs as u16);
    blk[6] = name_bytes.len() as u8;
    blk[7] = file_type;
    blk[8..8 + name_bytes.len()].copy_from_slice(name_bytes);
    write_block(&fs.span, new_pblk, bs, &blk).map_err(|_| -5i64)?;

    dir_inode.i_size = (new_lblk + 1) * (bs as u32);
    write_inode(fs, dir_ino, &dir_inode)
}

pub fn dir_remove_entry(fs: &mut Ext2Fs, dir_ino: u32, name: &str) -> Result<u32, i64> {
    let dir_inode = read_inode(fs, dir_ino)?;
    if !dir_inode.is_dir() {
        return Err(-20);
    }
    let bs = fs.block_size();
    let num_blks = (dir_inode.i_size as usize).div_ceil(bs) as u32;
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
    let dir = read_inode(fs, dir_ino)?;
    if !dir.is_dir() {
        return Err(-20);
    }
    let bs = fs.block_size();
    let mut blk = vec![0u8; bs];
    for lblk in 0..(dir.i_size as usize).div_ceil(bs) as u32 {
        let Some(pblk) = map_data_block(fs, &dir, lblk)? else { continue; };
        read_block(&fs.span, pblk, bs, &mut blk).map_err(|_| -5i64)?;
        let mut off = 0;
        while off + 8 <= bs {
            let rec_len = le16(&blk, off + 4) as usize;
            let name_len = blk[off + 6] as usize;
            if rec_len < 8 || off + rec_len > bs {
                break;
            }
            if le32(&blk, off) != 0 && 8 + name_len <= rec_len
                && &blk[off + 8..off + 8 + name_len] == name.as_bytes()
            {
                put_le32(&mut blk, off, child_ino);
                blk[off + 7] = disk_file_type(fs, file_type);
                return write_block(&fs.span, pblk, bs, &blk).map_err(|_| -5i64);
            }
            off += rec_len;
        }
    }
    Err(-2)
}
