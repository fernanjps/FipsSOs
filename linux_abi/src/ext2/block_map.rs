#![forbid(unsafe_code)]

//! Mapeo de Bloques `ext2` (Directo, Indirecto Simple, Doble y Triple `i_block[14]`),
//! Escritura con Rollback ante `-ENOSPC`/`-EIO` y Truncado Disperso (`linux_abi::ext2::block_map`).

use alloc::vec;
pub use super::truncate::{truncate_inode_blocks, truncate_inode_to_len};

use super::alloc::{alloc_block_deferred, free_block_deferred};
use super::inode_raw::{write_inode, Ext2Inode};
use super::superblock::{
    ext2_now_secs, le32, put_le32, read_block, read_blocks_contiguous, write_block, Ext2Fs,
    EXT2_FEATURE_RO_COMPAT_LARGE_FILE,
};

#[derive(Clone, Copy, Default)]
struct StepAlloc {
    parent: Option<(u32, usize)>,
    blk: u32,
}

#[derive(Default)]
struct StepJournal {
    entries: alloc::vec::Vec<StepAlloc>,
}

impl StepJournal {
    fn push(&mut self, parent: Option<(u32, usize)>, blk: u32) {
        self.entries.push(StepAlloc { parent, blk });
    }

    // Undo in reverse order. Never free a child still reachable through a
    // parent whose pointer could not be restored.
    fn rollback(&mut self, fs: &mut Ext2Fs, checkpoint: usize) -> Result<(), i64> {
        if self.entries.len() == checkpoint { return Ok(()); }
        let bs = fs.block_size();
        let mut buf = vec![0u8; bs];
        for e in self.entries.drain(checkpoint..).rev() {
            if let Some((pblk, off)) = e.parent {
                read_block(&fs.span, pblk, bs, &mut buf).map_err(|_| -5i64)?;
                put_le32(&mut buf, off, 0);
                write_block(&fs.span, pblk, bs, &buf).map_err(|_| -5i64)?;
            }
            free_block_deferred(fs, e.blk)?;
        }
        Ok(())
    }

    fn revert(&mut self, fs: &mut Ext2Fs, checkpoint: usize) -> Result<(), i64> {
        self.rollback(fs, checkpoint).map_err(|e| {
            fs.read_only = true;
            e
        })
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
    journal.push(Some((parent_blk, off)), child);
    write_block(&fs.span, parent_blk, bs, &buf).map_err(|_| -5i64)?;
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
            if !journal.entries.is_empty() && fs.sync_meta().is_err() {
                *inode = saved;
                journal.revert(fs, 0)?;
                if fs.sync_meta().is_err() { fs.read_only = true; }
                return Err(-5);
            }
            Ok(pblk)
        }
        Err(e) => {
            *inode = saved;
            journal.revert(fs, 0)?;
            Err(e)
        }
    }
}

struct ReadBlockCache {
    ind_buf: alloc::vec::Vec<u8>,
    dind_l0: alloc::vec::Vec<u8>,
    dind_l1_blk: u32,
    dind_l1: alloc::vec::Vec<u8>,
}

impl ReadBlockCache {
    fn new() -> Self {
        Self {
            ind_buf: alloc::vec::Vec::new(),
            dind_l0: alloc::vec::Vec::new(),
            dind_l1_blk: 0,
            dind_l1: alloc::vec::Vec::new(),
        }
    }

    fn resolve(&mut self, fs: &Ext2Fs, inode: &Ext2Inode, lblk: u32) -> Result<Option<u32>, i64> {
        let bs = fs.block_size();
        let p = (bs / 4) as u64;
        let lb = u64::from(lblk);
        if lb < 12 {
            let blk = inode.i_block[lb as usize];
            return Ok((blk != 0).then_some(blk));
        }
        let mut cur = lb - 12;
        if cur < p {
            let ind = inode.i_block[12];
            if ind == 0 {
                return Ok(None);
            }
            if self.ind_buf.is_empty() {
                self.ind_buf.resize(bs, 0);
                read_block(&fs.span, ind, bs, &mut self.ind_buf).map_err(|_| -5i64)?;
            }
            let dp = le32(&self.ind_buf, (cur as usize) * 4);
            return Ok((dp != 0).then_some(dp));
        }
        cur -= p;
        let p2 = p * p;
        if cur < p2 {
            let dind = inode.i_block[13];
            if dind == 0 {
                return Ok(None);
            }
            if self.dind_l0.is_empty() {
                self.dind_l0.resize(bs, 0);
                read_block(&fs.span, dind, bs, &mut self.dind_l0).map_err(|_| -5i64)?;
            }
            let l1 = le32(&self.dind_l0, ((cur / p) as usize) * 4);
            if l1 == 0 {
                return Ok(None);
            }
            if self.dind_l1_blk != l1 {
                if self.dind_l1.is_empty() {
                    self.dind_l1.resize(bs, 0);
                }
                read_block(&fs.span, l1, bs, &mut self.dind_l1).map_err(|_| -5i64)?;
                self.dind_l1_blk = l1;
            }
            let dp = le32(&self.dind_l1, ((cur % p) as usize) * 4);
            return Ok((dp != 0).then_some(dp));
        }
        map_data_block(fs, inode, lblk)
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
    let mut cache = ReadBlockCache::new();
    let mut blk = alloc::vec::Vec::new();
    let mut done = 0usize;

    while done < avail {
        let pos = off_u64 + done as u64;
        let lblk = u32::try_from(pos / bs as u64).map_err(|_| -27i64)?;
        let in_blk = (pos % bs as u64) as usize;
        let rem = avail - done;
        if in_blk == 0 && rem >= bs {
            if let Some(pblk) = cache.resolve(fs, inode, lblk)? {
                let max_run = (rem / bs).min(16);
                let mut run = 1usize;
                while run < max_run {
                    let Some(next_lblk) = lblk.checked_add(run as u32) else {
                        break;
                    };
                    if cache.resolve(fs, inode, next_lblk)? == pblk.checked_add(run as u32) {
                        run += 1;
                    } else {
                        break;
                    }
                }
                let bytes = run * bs;
                read_blocks_contiguous(&fs.span, pblk, run, bs, &mut dst[done..done + bytes])
                    .map_err(|_| -5i64)?;
                done += bytes;
            } else {
                dst[done..done + bs].fill(0);
                done += bs;
            }
            continue;
        }
        let take = rem.min(bs - in_blk);
        if let Some(pblk) = cache.resolve(fs, inode, lblk)? {
            if blk.is_empty() {
                blk.resize(bs, 0);
            }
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
    let saved = *inode;
    let features = fs.sb.s_feature_ro_compat;
    let mut journal = StepJournal::default();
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
        let checkpoint = journal.entries.len();
        if journal.entries.try_reserve(4).is_err() {
            write_err = Some(-12);
            break;
        }
        let pblk = match get_or_alloc_tracked(fs, inode, lblk, in_blk != 0 || put < bs, &mut journal) {
            Ok(b) => b,
            Err(e) => {
                *inode = saved_step;
                journal.revert(fs, checkpoint)?;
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
            *inode = saved_step;
            journal.revert(fs, checkpoint)?;
            write_err = Some(e);
            break;
        }
        done += put;
    }

    if done > 0 {
        let end_size = (offset as u64).saturating_add(done as u64);
        if end_size > inode.full_size() {
            inode.set_size(end_size);
            if end_size > i32::MAX as u64 && inode.is_reg() {
                fs.sb.s_feature_ro_compat |= EXT2_FEATURE_RO_COMPAT_LARGE_FILE;
            }
        }
        let now = ext2_now_secs();
        inode.i_mtime = now;
        inode.i_ctime = now;
        let sync = !journal.entries.is_empty() || features != fs.sb.s_feature_ro_compat;
        if write_inode(fs, ino, inode).is_err() || (sync && fs.sync_meta().is_err()) {
            *inode = saved;
            fs.sb.s_feature_ro_compat = features;
            if write_inode(fs, ino, &saved).is_err() || journal.revert(fs, 0).is_err()
                || (sync && fs.sync_meta().is_err()) {
                fs.read_only = true;
            }
            return Err(-5);
        }
        return Ok(done);
    }

    match write_err {
        Some(e) => Err(e),
        None => Ok(0),
    }
}
