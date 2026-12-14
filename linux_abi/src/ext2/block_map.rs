#![forbid(unsafe_code)]

//! Mapeo de Bloques `ext2` (Directo, Indirecto Simple, Doble y Triple `i_block[14]`),
//! Escritura con Rollback ante `-ENOSPC`/`-EIO` y Truncado Disperso (`linux_abi::ext2::block_map`).

use alloc::vec;

use super::alloc::{alloc_block_deferred, free_block_deferred};
use super::inode_raw::{write_inode, Ext2Inode};
use super::superblock::{
    ext2_now_secs, le32, put_le32, read_block, write_block, Ext2Fs,
    EXT2_FEATURE_RO_COMPAT_LARGE_FILE,
};

#[derive(Clone, Copy, Default)]
struct StepAlloc {
    parent: Option<(u32, usize)>,
    blk: u32,
}

#[derive(Default)]
struct StepJournal {
    entries: [StepAlloc; 4],
    len: usize,
}

impl StepJournal {
    fn push(&mut self, parent: Option<(u32, usize)>, blk: u32) {
        if self.len < self.entries.len() {
            self.entries[self.len] = StepAlloc { parent, blk };
            self.len += 1;
        }
    }

    fn rollback(&self, fs: &mut Ext2Fs, inode: &mut Ext2Inode, saved: &Ext2Inode) {
        let bs = fs.block_size();
        let mut buf = vec![0u8; bs];
        for i in (0..self.len).rev() {
            let e = self.entries[i];
            if let Some((pblk, off)) = e.parent {
                if read_block(&fs.span, pblk, bs, &mut buf).is_ok() {
                    put_le32(&mut buf, off, 0);
                    let _ = write_block(&fs.span, pblk, bs, &buf);
                }
            }
            let _ = free_block_deferred(fs, e.blk);
        }
        *inode = *saved;
    }
}

/// Resolves logical block `lblk` using direct (`0..12`), single (`12`), double (`13`),
/// and triple (`14`) indirect pointers.
pub fn map_data_block(fs: &Ext2Fs, inode: &Ext2Inode, lblk: u32) -> Result<Option<u32>, i64> {
    let bs = fs.block_size();
    let p = (bs / 4) as u64;
    let lb = u64::from(lblk);
    if lb < 12 {
        let blk = inode.i_block[lb as usize];
        return Ok((blk != 0).then_some(blk));
    }

    let mut cur = lb - 12;
    let mut blk = vec![0u8; bs];
    if cur < p {
        let ind = inode.i_block[12];
        if ind == 0 {
            return Ok(None);
        }
        read_block(&fs.span, ind, bs, &mut blk).map_err(|_| -5i64)?;
        let dp = le32(&blk, (cur as usize) * 4);
        return Ok((dp != 0).then_some(dp));
    }

    cur -= p;
    let p2 = p * p;
    if cur < p2 {
        let dind = inode.i_block[13];
        if dind == 0 {
            return Ok(None);
        }
        read_block(&fs.span, dind, bs, &mut blk).map_err(|_| -5i64)?;
        let l1 = le32(&blk, ((cur / p) as usize) * 4);
        if l1 == 0 {
            return Ok(None);
        }
        read_block(&fs.span, l1, bs, &mut blk).map_err(|_| -5i64)?;
        let dp = le32(&blk, ((cur % p) as usize) * 4);
        return Ok((dp != 0).then_some(dp));
    }

    cur -= p2;
    let p3 = p2.saturating_mul(p);
    if cur < p3 {
        let tind = inode.i_block[14];
        if tind == 0 {
            return Ok(None);
        }
        read_block(&fs.span, tind, bs, &mut blk).map_err(|_| -5i64)?;
        let l1 = le32(&blk, ((cur / p2) as usize) * 4);
        if l1 == 0 {
            return Ok(None);
        }
        read_block(&fs.span, l1, bs, &mut blk).map_err(|_| -5i64)?;
        let l2 = le32(&blk, (((cur / p) % p) as usize) * 4);
        if l2 == 0 {
            return Ok(None);
        }
        read_block(&fs.span, l2, bs, &mut blk).map_err(|_| -5i64)?;
        let dp = le32(&blk, ((cur % p) as usize) * 4);
        return Ok((dp != 0).then_some(dp));
    }

    Err(-27) // -EFBIG
}

fn ensure_indirect_entry(
    fs: &mut Ext2Fs,
    inode: &mut Ext2Inode,
    parent_blk: u32,
    entry_idx: usize,
    zero_fill: bool,
    journal: &mut StepJournal,
) -> Result<u32, i64> {
    let bs = fs.block_size();
    let sectors_per_blk = (bs / 512) as u32;
    let mut buf = vec![0u8; bs];
    read_block(&fs.span, parent_blk, bs, &mut buf).map_err(|_| -5i64)?;
    let off = entry_idx * 4;
    let cur = le32(&buf, off);
    if cur != 0 {
        return Ok(cur);
    }
    let child = alloc_block_deferred(fs, zero_fill)?;
    put_le32(&mut buf, off, child);
    if write_block(&fs.span, parent_blk, bs, &buf).is_err() {
        let _ = free_block_deferred(fs, child);
        return Err(-5);
    }
    journal.push(Some((parent_blk, off)), child);
    inode.i_blocks = inode.i_blocks.saturating_add(sectors_per_blk);
    Ok(child)
}

fn ensure_root_indirect(
    fs: &mut Ext2Fs,
    inode: &mut Ext2Inode,
    slot: usize,
    journal: &mut StepJournal,
) -> Result<u32, i64> {
    if inode.i_block[slot] != 0 {
        return Ok(inode.i_block[slot]);
    }
    let sectors_per_blk = (fs.block_size() / 512) as u32;
    let blk = alloc_block_deferred(fs, true)?;
    inode.i_block[slot] = blk;
    inode.i_blocks = inode.i_blocks.saturating_add(sectors_per_blk);
    journal.push(None, blk);
    Ok(blk)
}

/// Maps or allocates physical block for `lblk` (direct, single, double, or triple indirect),
/// recording allocations in `journal` for atomic rollback and deferring `sync_meta()`.
fn get_or_alloc_tracked(
    fs: &mut Ext2Fs,
    inode: &mut Ext2Inode,
    lblk: u32,
    zero_fill: bool,
    journal: &mut StepJournal,
) -> Result<u32, i64> {
    if fs.read_only {
        return Err(-30);
    }
    let bs = fs.block_size();
    let sectors_per_blk = (bs / 512) as u32;
    let p = (bs / 4) as u64;
    let lb = u64::from(lblk);

    if lb < 12 {
        let cur = inode.i_block[lb as usize];
        if cur != 0 {
            return Ok(cur);
        }
        let new_blk = alloc_block_deferred(fs, zero_fill)?;
        inode.i_block[lb as usize] = new_blk;
        inode.i_blocks = inode.i_blocks.saturating_add(sectors_per_blk);
        journal.push(None, new_blk);
        return Ok(new_blk);
    }

    let mut cur = lb - 12;
    if cur < p {
        let ind = ensure_root_indirect(fs, inode, 12, journal)?;
        return ensure_indirect_entry(fs, inode, ind, cur as usize, zero_fill, journal);
    }

    cur -= p;
    let p2 = p * p;
    if cur < p2 {
        let dind = ensure_root_indirect(fs, inode, 13, journal)?;
        let l1 = ensure_indirect_entry(fs, inode, dind, (cur / p) as usize, true, journal)?;
        return ensure_indirect_entry(fs, inode, l1, (cur % p) as usize, zero_fill, journal);
    }

    cur -= p2;
    let p3 = p2.saturating_mul(p);
    if cur < p3 {
        let tind = ensure_root_indirect(fs, inode, 14, journal)?;
        let l1 = ensure_indirect_entry(fs, inode, tind, (cur / p2) as usize, true, journal)?;
        let l2 = ensure_indirect_entry(fs, inode, l1, ((cur / p) % p) as usize, true, journal)?;
        return ensure_indirect_entry(fs, inode, l2, (cur % p) as usize, zero_fill, journal);
    }

    Err(-27)
}

/// Maps or allocates physical block for `lblk` and immediately syncs metadata.
pub fn get_or_alloc_data_block(
    fs: &mut Ext2Fs,
    inode: &mut Ext2Inode,
    lblk: u32,
) -> Result<u32, i64> {
    let saved = *inode;
    let mut journal = StepJournal::default();
    match get_or_alloc_tracked(fs, inode, lblk, true, &mut journal) {
        Ok(pblk) => {
            if journal.len > 0 {
                fs.sync_meta().map_err(|_| -5i64)?;
            }
            Ok(pblk)
        }
        Err(e) => {
            journal.rollback(fs, inode, &saved);
            Err(e)
        }
    }
}

pub fn read_inode_data(
    fs: &Ext2Fs,
    inode: &Ext2Inode,
    offset: usize,
    dst: &mut [u8],
) -> Result<usize, i64> {
    let file_size = inode.full_size();
    let off_u64 = offset as u64;
    if off_u64 >= file_size || dst.is_empty() {
        return Ok(0);
    }
    let avail = (file_size - off_u64).min(dst.len() as u64) as usize;
    let bs = fs.block_size();
    let mut blk = vec![0u8; bs];
    let mut done = 0usize;

    while done < avail {
        let pos = off_u64 + done as u64;
        let lblk = u32::try_from(pos / bs as u64).map_err(|_| -27i64)?;
        let in_blk = (pos % bs as u64) as usize;
        let take = (avail - done).min(bs - in_blk);
        if let Some(pblk) = map_data_block(fs, inode, lblk)? {
            read_block(&fs.span, pblk, bs, &mut blk).map_err(|_| -5i64)?;
            dst[done..done + take].copy_from_slice(&blk[in_blk..in_blk + take]);
        } else {
            dst[done..done + take].fill(0);
        }
        done += take;
    }
    Ok(done)
}

/// Writes `src` at `offset`, rolling back newly allocated blocks on step failure
/// (`-ENOSPC`/`-EIO`), persisting valid prior progress if `done > 0`, and batching
/// `fs.sync_meta()` once at the end of the write.
pub fn write_inode_data(
    fs: &mut Ext2Fs,
    ino: u32,
    inode: &mut Ext2Inode,
    offset: usize,
    src: &[u8],
) -> Result<usize, i64> {
    if fs.read_only {
        return Err(-30);
    }
    let bs = fs.block_size();
    let mut blk = vec![0u8; bs];
    let mut done = 0usize;
    let mut allocated_any = false;
    let mut write_err: Option<i64> = None;

    while done < src.len() {
        let pos = (offset as u64).saturating_add(done as u64);
        let lblk = match u32::try_from(pos / bs as u64) {
            Ok(b) => b,
            Err(_) => {
                write_err = Some(-27);
                break;
            }
        };
        let in_blk = (pos % bs as u64) as usize;
        let put = (src.len() - done).min(bs - in_blk);

        let saved_step = *inode;
        let mut journal = StepJournal::default();
        let pblk = match get_or_alloc_tracked(fs, inode, lblk, in_blk != 0 || put < bs, &mut journal) {
            Ok(b) => b,
            Err(e) => {
                journal.rollback(fs, inode, &saved_step);
                write_err = Some(e);
                break;
            }
        };

        let io_res = (|| -> Result<(), i64> {
            if in_blk != 0 || put < bs {
                read_block(&fs.span, pblk, bs, &mut blk).map_err(|_| -5i64)?;
            }
            blk[in_blk..in_blk + put].copy_from_slice(&src[done..done + put]);
            write_block(&fs.span, pblk, bs, &blk).map_err(|_| -5i64)
        })();

        if let Err(e) = io_res {
            journal.rollback(fs, inode, &saved_step);
            write_err = Some(e);
            break;
        }
        if journal.len > 0 {
            allocated_any = true;
        }
        done += put;
    }

    if done > 0 {
        let end_size = (offset as u64).saturating_add(done as u64);
        if end_size > inode.full_size() {
            inode.set_size(end_size);
            if end_size > u64::from(u32::MAX) && inode.is_reg() {
                fs.sb.s_feature_ro_compat |= EXT2_FEATURE_RO_COMPAT_LARGE_FILE;
                allocated_any = true;
            }
        }
        let now = ext2_now_secs();
        inode.i_mtime = now;
        inode.i_ctime = now;
        write_inode(fs, ino, inode)?;
        if allocated_any {
            fs.sync_meta().map_err(|_| -5i64)?;
        }
        return Ok(done);
    }

    if allocated_any {
        let _ = fs.sync_meta();
    }
    match write_err {
        Some(e) => Err(e),
        None => Ok(0),
    }
}

fn free_indirect_tree(fs: &mut Ext2Fs, blk_no: u32, depth: u8) -> Result<(), i64> {
    if blk_no == 0 {
        return Ok(());
    }
    let bs = fs.block_size();
    let mut blk = vec![0u8; bs];
    if read_block(&fs.span, blk_no, bs, &mut blk).is_ok() {
        for idx in 0..(bs / 4) {
            let child = le32(&blk, idx * 4);
            if child != 0 {
                if depth > 1 {
                    free_indirect_tree(fs, child, depth - 1)?;
                } else {
                    free_block_deferred(fs, child)?;
                }
            }
        }
    }
    free_block_deferred(fs, blk_no)
}

/// Frees all blocks of an inode including triple-indirect (`i_block[14]`) with batched `sync_meta()`.
pub fn truncate_inode_blocks(
    fs: &mut Ext2Fs,
    ino: u32,
    inode: &mut Ext2Inode,
) -> Result<(), i64> {
    if fs.read_only {
        return Err(-30);
    }
    if inode.is_symlink() && inode.i_blocks == 0 {
        inode.set_size(0);
        inode.i_block = [0u32; 15];
        return write_inode(fs, ino, inode);
    }

    for slot in 0..12 {
        let b = inode.i_block[slot];
        if b != 0 {
            free_block_deferred(fs, b)?;
            inode.i_block[slot] = 0;
        }
    }
    for (slot, depth) in [(12usize, 1u8), (13usize, 2u8), (14usize, 3u8)] {
        let b = inode.i_block[slot];
        if b != 0 {
            free_indirect_tree(fs, b, depth)?;
            inode.i_block[slot] = 0;
        }
    }

    inode.set_size(0);
    inode.i_blocks = 0;
    let now = ext2_now_secs();
    inode.i_mtime = now;
    inode.i_ctime = now;
    write_inode(fs, ino, inode)?;
    fs.sync_meta().map_err(|_| -5i64)
}

/// Prunes all data blocks with logical index `>= first_drop` in an indirect subtree.
/// Returns `Ok(true)` if the entire subtree became empty and was freed.
fn prune_indirect_tree(
    fs: &mut Ext2Fs,
    blk_no: u32,
    depth: u8,
    base_lblk: u64,
    first_drop: u64,
    freed_blocks: &mut u32,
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
            free_block_deferred(fs, child)?;
            *freed_blocks = freed_blocks.saturating_add(1);
            put_le32(&mut blk, idx * 4, 0);
            modified = true;
        } else if prune_indirect_tree(fs, child, depth - 1, child_base, first_drop, freed_blocks)? {
            put_le32(&mut blk, idx * 4, 0);
            modified = true;
        } else {
            any_live = true;
        }
    }

    if !any_live {
        free_block_deferred(fs, blk_no)?;
        *freed_blocks = freed_blocks.saturating_add(1);
        Ok(true)
    } else {
        if modified {
            write_block(&fs.span, blk_no, bs, &blk).map_err(|_| -5i64)?;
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
    if new_len == 0 {
        return truncate_inode_blocks(fs, ino, inode);
    }
    let bs = fs.block_size();
    let cur_size = inode.full_size();

    if new_len >= cur_size {
        // Zero any stale bytes past old EOF inside the existing last block, then sparse-extend i_size.
        let tail_in_blk = (cur_size % bs as u64) as usize;
        if tail_in_blk != 0 {
            let last_lblk = u32::try_from(cur_size / bs as u64).map_err(|_| -27i64)?;
            if let Some(pblk) = map_data_block(fs, inode, last_lblk)? {
                let mut blk = vec![0u8; bs];
                read_block(&fs.span, pblk, bs, &mut blk).map_err(|_| -5i64)?;
                blk[tail_in_blk..].fill(0);
                write_block(&fs.span, pblk, bs, &blk).map_err(|_| -5i64)?;
            }
        }
        inode.set_size(new_len);
        let mut sync_sb = false;
        if new_len > u64::from(u32::MAX) && inode.is_reg() {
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
            write_block(&fs.span, pblk, bs, &blk).map_err(|_| -5i64)?;
        }
    }

    let first_drop = new_len.div_ceil(bs as u64);
    let mut freed_blocks = 0u32;
    for slot in 0..12usize {
        if (slot as u64) >= first_drop && inode.i_block[slot] != 0 {
            free_block_deferred(fs, inode.i_block[slot])?;
            inode.i_block[slot] = 0;
            freed_blocks = freed_blocks.saturating_add(1);
        }
    }
    let p = (bs / 4) as u64;
    let bases = [(12usize, 1u8, 12u64), (13usize, 2u8, 12 + p), (14usize, 3u8, 12 + p + p * p)];
    for (slot, depth, base) in bases {
        let blk_no = inode.i_block[slot];
        if blk_no != 0 && prune_indirect_tree(fs, blk_no, depth, base, first_drop, &mut freed_blocks)? {
            inode.i_block[slot] = 0;
        }
    }

    let freed_sectors = freed_blocks.saturating_mul((bs / 512) as u32);
    inode.i_blocks = inode.i_blocks.saturating_sub(freed_sectors);
    inode.set_size(new_len);
    let now = ext2_now_secs();
    inode.i_mtime = now;
    inode.i_ctime = now;
    write_inode(fs, ino, inode)?;
    if freed_blocks > 0 {
        fs.sync_meta().map_err(|_| -5i64)?;
    }
    Ok(())
}
