#![forbid(unsafe_code)]

use super::alloc::free_block_deferred;
use super::block_map::map_data_block;
use super::inode_raw::{write_inode, Ext2Inode};
use super::superblock::{
    ext2_now_secs, le32, put_le32, read_block, write_block, Ext2Fs,
    EXT2_FEATURE_RO_COMPAT_LARGE_FILE,
};
use alloc::{collections::BTreeMap, vec, vec::Vec};

// EXT2_FS excludes concurrent allocators. Only save touched bitmaps, the
// partial tail and retained pointer blocks, never the discarded file data.
#[derive(Default)]
struct TruncateUndo {
    bitmaps: BTreeMap<usize, (Vec<u8>, u16)>,
    modified: Vec<(u32, Vec<u8>)>,
    freed: u32,
}

impl TruncateUndo {
    fn free(&mut self, fs: &mut Ext2Fs, blk: u32) -> Result<(), i64> {
        if blk == 0 || blk >= fs.sb.s_blocks_count {
            return Err(-5);
        }
        let index = ((blk - fs.sb.s_first_data_block) / fs.sb.s_blocks_per_group) as usize;
        let gd = fs.groups.get(index).ok_or(-5i64)?;
        if let alloc::collections::btree_map::Entry::Vacant(e) = self.bitmaps.entry(index) {
            let mut buf = vec![0; fs.block_size()];
            read_block(&fs.span, gd.bg_block_bitmap, buf.len(), &mut buf).map_err(|_| -5i64)?;
            e.insert((buf, gd.bg_free_blocks_count));
        }
        let before = fs.sb.s_free_blocks_count;
        free_block_deferred(fs, blk)?;
        if before == fs.sb.s_free_blocks_count {
            return Err(-5);
        }
        self.freed += 1;
        Ok(())
    }

    fn replace(&mut self, fs: &Ext2Fs, blk: u32, data: &[u8]) -> Result<(), i64> {
        let mut old = vec![0; fs.block_size()];
        read_block(&fs.span, blk, old.len(), &mut old).map_err(|_| -5i64)?;
        self.modified.push((blk, old));
        write_block(&fs.span, blk, data.len(), data).map_err(|_| -5i64)
    }

    fn restore(self, fs: &mut Ext2Fs, ino: u32, inode: &Ext2Inode) -> Result<(), i64> {
        fs.sb.s_free_blocks_count -= self.freed;
        for (idx, (data, count)) in self.bitmaps {
            let gd = &mut fs.groups[idx];
            gd.bg_free_blocks_count = count;
            write_block(&fs.span, gd.bg_block_bitmap, data.len(), &data).map_err(|_| -5i64)?;
        }
        for (blk, data) in self.modified.into_iter().rev() {
            write_block(&fs.span, blk, data.len(), &data).map_err(|_| -5i64)?;
        }
        write_inode(fs, ino, inode)?;
        fs.sync_meta().map_err(|_| -5i64)
    }
}

pub fn truncate_inode_blocks(fs: &mut Ext2Fs, ino: u32, inode: &mut Ext2Inode) -> Result<(), i64> {
    truncate_inode_to_len(fs, ino, inode, 0)
}

fn prune_indirect_tree(
    fs: &mut Ext2Fs,
    blk_no: u32,
    depth: u8,
    base_lblk: u64,
    first_drop: u64,
    undo: &mut TruncateUndo,
) -> Result<bool, i64> {
    let bs = fs.block_size();
    let p = (bs / 4) as u64;
    let span = match depth {
        1 => p,
        2 => p * p,
        _ => p * p * p,
    };
    let child_span = span / p;
    if base_lblk + span <= first_drop {
        return Ok(false);
    }
    let mut blk = vec![0u8; bs];
    read_block(&fs.span, blk_no, bs, &mut blk).map_err(|_| -5i64)?;
    let mut modified = false;
    let mut any_live = false;

    for idx in 0..(bs / 4) {
        let child = le32(&blk, idx * 4);
        if child == 0 {
            continue;
        }
        let child_base = base_lblk + (idx as u64) * child_span;
        if child_base + child_span <= first_drop {
            any_live = true;
            continue;
        }
        if depth == 1 {
            undo.free(fs, child)?;
            put_le32(&mut blk, idx * 4, 0);
            modified = true;
        } else if prune_indirect_tree(fs, child, depth - 1, child_base, first_drop, undo)? {
            put_le32(&mut blk, idx * 4, 0);
            modified = true;
        } else {
            any_live = true;
        }
    }

    if !any_live {
        undo.free(fs, blk_no)?;
        Ok(true)
    } else {
        if modified {
            undo.replace(fs, blk_no, &blk)?;
        }
        Ok(false)
    }
}

/// Resizes an inode to `new_len` without large heap buffers (sparse extension / block pruning).
pub fn truncate_inode_to_len(
    fs: &mut Ext2Fs,
    ino: u32,
    inode: &mut Ext2Inode,
    new_len: u64,
) -> Result<(), i64> {
    if fs.read_only {
        return Err(-30);
    }
    let p = (fs.block_size() / 4) as u64;
    if new_len > (12 + p + p * p + p * p * p) * fs.block_size() as u64 {
        return Err(-27);
    }
    let saved = *inode;
    let features = fs.sb.s_feature_ro_compat;
    let mut undo = TruncateUndo::default();
    if let Err(e) = resize(fs, ino, inode, new_len, &mut undo) {
        *inode = saved;
        fs.sb.s_feature_ro_compat = features;
        if undo.restore(fs, ino, inode).is_err() {
            fs.read_only = true;
        }
        return Err(e);
    }
    Ok(())
}

fn resize(
    fs: &mut Ext2Fs,
    ino: u32,
    inode: &mut Ext2Inode,
    new_len: u64,
    undo: &mut TruncateUndo,
) -> Result<(), i64> {
    if inode.is_symlink() && inode.i_blocks == 0 {
        if new_len != 0 {
            return Err(-22);
        }
        inode.set_size(0);
        inode.i_block.fill(0);
        return write_inode(fs, ino, inode);
    }
    let bs = fs.block_size();
    let cur_size = inode.full_size();

    if new_len != 0 && new_len >= cur_size {
        // Zero any stale bytes past old EOF inside the existing last block, then sparse-extend i_size.
        let tail_in_blk = (cur_size % bs as u64) as usize;
        if tail_in_blk != 0 {
            let last_lblk = u32::try_from(cur_size / bs as u64).map_err(|_| -27i64)?;
            if let Some(pblk) = map_data_block(fs, inode, last_lblk)? {
                let mut blk = vec![0u8; bs];
                read_block(&fs.span, pblk, bs, &mut blk).map_err(|_| -5i64)?;
                blk[tail_in_blk..].fill(0);
                undo.replace(fs, pblk, &blk)?;
            }
        }
        inode.set_size(new_len);
        let mut sync_sb = false;
        if new_len > i32::MAX as u64 && inode.is_reg() {
            fs.sb.s_feature_ro_compat |= EXT2_FEATURE_RO_COMPAT_LARGE_FILE;
            sync_sb = true;
        }
        let now = ext2_now_secs();
        inode.i_mtime = now;
        inode.i_ctime = now;
        write_inode(fs, ino, inode)?;
        if sync_sb {
            fs.sync_meta().map_err(|_| -5i64)?;
        }
        return Ok(());
    }

    // Shrinking: zero tail of the new last block (if partial & allocated), then prune trailing blocks.
    let new_tail = (new_len % bs as u64) as usize;
    if new_tail != 0 {
        let keep_lblk = u32::try_from(new_len / bs as u64).map_err(|_| -27i64)?;
        if let Some(pblk) = map_data_block(fs, inode, keep_lblk)? {
            let mut blk = vec![0u8; bs];
            read_block(&fs.span, pblk, bs, &mut blk).map_err(|_| -5i64)?;
            blk[new_tail..].fill(0);
            undo.replace(fs, pblk, &blk)?;
        }
    }

    let first_drop = new_len.div_ceil(bs as u64);

    for slot in 0..12usize {
        if (slot as u64) >= first_drop && inode.i_block[slot] != 0 {
            undo.free(fs, inode.i_block[slot])?;
            inode.i_block[slot] = 0;
        }
    }
    let p = (bs / 4) as u64;
    let bases = [
        (12usize, 1u8, 12u64),
        (13usize, 2u8, 12 + p),
        (14usize, 3u8, 12 + p + p * p),
    ];
    for (slot, depth, base) in bases {
        let blk_no = inode.i_block[slot];
        if blk_no != 0 && prune_indirect_tree(fs, blk_no, depth, base, first_drop, undo)? {
            inode.i_block[slot] = 0;
        }
    }

    let freed_sectors = undo.freed.saturating_mul((bs / 512) as u32);
    inode.i_blocks = inode.i_blocks.saturating_sub(freed_sectors);
    inode.set_size(new_len);
    let now = ext2_now_secs();
    inode.i_mtime = now;
    inode.i_ctime = now;
    write_inode(fs, ino, inode)?;
    if undo.freed > 0 {
        fs.sync_meta().map_err(|_| -5i64)?;
    }
    Ok(())
}
