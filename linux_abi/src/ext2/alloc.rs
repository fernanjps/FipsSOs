#![forbid(unsafe_code)]

//! Asignador y Liberador Atómico de Bloques e Inodos sobre Bitmaps `ext2` (`linux_abi::ext2::alloc`).

use alloc::vec;
use core::sync::atomic::{AtomicU32, Ordering};

use super::superblock::{read_block, write_block, Ext2Fs};

static NEXT_BLK_HINT: AtomicU32 = AtomicU32::new(0);
static NEXT_INO_HINT: AtomicU32 = AtomicU32::new(0);

/// Reserves one free data/indirect block in disk bitmaps, zeroes its 4 KiB contents, and syncs metadata.
pub fn alloc_block(fs: &mut Ext2Fs) -> Result<u32, i64> {
    alloc_block_raw(fs, true)
}

/// Reserves one free data block and syncs metadata immediately.
pub fn alloc_block_raw(fs: &mut Ext2Fs, zero_fill: bool) -> Result<u32, i64> {
    let blk = alloc_block_deferred(fs, zero_fill)?;
    if fs.sync_meta().is_err() {
        if free_block_deferred(fs, blk).is_err() || fs.sync_meta().is_err() { fs.read_only = true; }
        return Err(-5);
    }
    Ok(blk)
}

/// Reserves one free data block updating its bitmap & in-memory counters WITHOUT syncing
/// superblock/GDT on every 4 KiB block (caller batches `fs.sync_meta()` at end of operation).
pub fn alloc_block_deferred(fs: &mut Ext2Fs, zero_fill: bool) -> Result<u32, i64> {
    if fs.read_only {
        return Err(-30); // -EROFS
    }
    if fs.sb.s_free_blocks_count == 0 {
        return Err(-28); // -ENOSPC
    }
    let bs = fs.block_size();
    let mut bmap = vec![0u8; bs];
    let first_data = fs.sb.s_first_data_block;
    let bpg = fs.sb.s_blocks_per_group;

    for (g_idx, gd) in fs.groups.iter_mut().enumerate() {
        if gd.bg_free_blocks_count == 0 {
            continue;
        }
        read_block(&fs.span, gd.bg_block_bitmap, bs, &mut bmap).map_err(|_| -5i64)?;
        let group_start = first_data.saturating_add((g_idx as u32).saturating_mul(bpg));
        let group_limit = bpg.min(fs.sb.s_blocks_count.saturating_sub(group_start));
        if group_limit == 0 {
            continue;
        }
        let start_bit = NEXT_BLK_HINT.load(Ordering::Relaxed) % group_limit;

        for offset in 0..group_limit {
            let bit = (start_bit + offset) % group_limit;
            let byte_idx = (bit / 8) as usize;
            let mask = 1u8 << (bit % 8);
            if byte_idx >= bs {
                continue;
            }
            if (bmap[byte_idx] & mask) == 0 {
                let phys_blk = group_start + bit;

                if zero_fill {
                    let zero = vec![0u8; bs];
                    write_block(&fs.span, phys_blk, bs, &zero).map_err(|_| -5i64)?;
                }
                bmap[byte_idx] |= mask;
                if write_block(&fs.span, gd.bg_block_bitmap, bs, &bmap).is_err() {
                    bmap[byte_idx] &= !mask;
                    if write_block(&fs.span, gd.bg_block_bitmap, bs, &bmap).is_err() { fs.read_only = true; }
                    return Err(-5);
                }

                NEXT_BLK_HINT.store(bit.saturating_add(1), Ordering::Relaxed);
                gd.bg_free_blocks_count = gd.bg_free_blocks_count.saturating_sub(1);
                fs.sb.s_free_blocks_count = fs.sb.s_free_blocks_count.saturating_sub(1);
                return Ok(phys_blk);
            }
        }
    }

    Err(-28)
}

/// Frees physical block `phys_blk` in its bitmap without immediate `sync_meta()` (for batching).
pub fn free_block_deferred(fs: &mut Ext2Fs, phys_blk: u32) -> Result<(), i64> {
    if fs.read_only {
        return Err(-30);
    }
    if phys_blk < fs.sb.s_first_data_block || phys_blk >= fs.sb.s_blocks_count {
        return Ok(());
    }
    let rel = phys_blk - fs.sb.s_first_data_block;
    let g_idx = (rel / fs.sb.s_blocks_per_group) as usize;
    let bit = rel % fs.sb.s_blocks_per_group;
    if g_idx >= fs.groups.len() {
        return Ok(());
    }

    let bs = fs.block_size();
    let mut bmap = vec![0u8; bs];
    let bmap_blk = fs.groups[g_idx].bg_block_bitmap;
    read_block(&fs.span, bmap_blk, bs, &mut bmap).map_err(|_| -5i64)?;

    let byte_idx = (bit / 8) as usize;
    let mask = 1u8 << (bit % 8);
    if byte_idx < bs && (bmap[byte_idx] & mask) != 0 {
        bmap[byte_idx] &= !mask;
        write_block(&fs.span, bmap_blk, bs, &bmap).map_err(|_| -5i64)?;
        if bit < NEXT_BLK_HINT.load(Ordering::Relaxed) {
            NEXT_BLK_HINT.store(bit, Ordering::Relaxed);
        }
        fs.groups[g_idx].bg_free_blocks_count =
            fs.groups[g_idx].bg_free_blocks_count.saturating_add(1);
        fs.sb.s_free_blocks_count = fs.sb.s_free_blocks_count.saturating_add(1);
    }
    Ok(())
}

/// Frees physical block `phys_blk` in its group's block bitmap and syncs metadata.
pub fn free_block(fs: &mut Ext2Fs, phys_blk: u32) -> Result<(), i64> {
    free_block_deferred(fs, phys_blk)?;
    fs.sync_meta().map_err(|_| -5i64)
}

/// Reserves a free inode (`>= EXT2_FIRST_INO` / `s_first_ino`) across all block groups.
pub fn alloc_inode(fs: &mut Ext2Fs, is_dir: bool) -> Result<u32, i64> {
    if fs.read_only {
        return Err(-30);
    }
    if fs.sb.s_free_inodes_count == 0 {
        return Err(-28); // -ENOSPC
    }
    let bs = fs.block_size();
    let mut imap = vec![0u8; bs];
    let ipg = fs.sb.s_inodes_per_group;
    let min_ino = fs.sb.s_first_ino.max(11);

    for g_idx in 0..fs.groups.len() {
        let gd = fs.groups[g_idx];
        if gd.bg_free_inodes_count == 0 {
            continue;
        }
        read_block(&fs.span, gd.bg_inode_bitmap, bs, &mut imap).map_err(|_| -5i64)?;
        let group_inos = ipg.min(
            fs.sb
                .s_inodes_count
                .saturating_sub((g_idx as u32).saturating_mul(ipg)),
        );
        if group_inos == 0 {
            continue;
        }
        let start_bit = NEXT_INO_HINT.load(Ordering::Relaxed) % group_inos;

        for offset in 0..group_inos {
            let bit = (start_bit + offset) % group_inos;
            let ino = (g_idx as u32) * ipg + bit + 1;
            if ino < min_ino {
                continue;
            }
            let byte_idx = (bit / 8) as usize;
            let mask = 1u8 << (bit % 8);
            if byte_idx >= bs {
                continue;
            }
            if (imap[byte_idx] & mask) == 0 {
                super::inode_raw::init_inode_slot(fs, ino)?;
                imap[byte_idx] |= mask;
                write_block(&fs.span, gd.bg_inode_bitmap, bs, &imap).map_err(|_| -5i64)?;
                NEXT_INO_HINT.store(bit.saturating_add(1), Ordering::Relaxed);
                let gd = &mut fs.groups[g_idx];
                gd.bg_free_inodes_count = gd.bg_free_inodes_count.saturating_sub(1);
                if is_dir {
                    gd.bg_used_dirs_count = gd.bg_used_dirs_count.saturating_add(1);
                }
                fs.sb.s_free_inodes_count = fs.sb.s_free_inodes_count.saturating_sub(1);
                if fs.sync_meta().is_err() {
                    if free_inode(fs, ino, is_dir).is_err() { fs.read_only = true; }
                    return Err(-5);
                }
                return Ok(ino);
            }
        }
    }

    Err(-28)
}

/// Releases inode `ino` back into its group's inode bitmap when `i_links_count == 0`.
pub fn free_inode(fs: &mut Ext2Fs, ino: u32, is_dir: bool) -> Result<(), i64> {
    if fs.read_only {
        return Err(-30);
    }
    if ino == 0 || ino > fs.sb.s_inodes_count {
        return Ok(());
    }
    let ipg = fs.sb.s_inodes_per_group;
    let g_idx = ((ino - 1) / ipg) as usize;
    let bit = (ino - 1) % ipg;
    if g_idx >= fs.groups.len() {
        return Ok(());
    }

    let bs = fs.block_size();
    let mut imap = vec![0u8; bs];
    let imap_blk = fs.groups[g_idx].bg_inode_bitmap;
    read_block(&fs.span, imap_blk, bs, &mut imap).map_err(|_| -5i64)?;

    let byte_idx = (bit / 8) as usize;
    let mask = 1u8 << (bit % 8);
    if byte_idx < bs && (imap[byte_idx] & mask) != 0 {
        // Stamp non-zero deletion time (i_dtime) so e2fsck recognizes cleanly freed inodes.
        {
            let mut raw = super::inode_raw::read_inode(fs, ino)?;
            raw.i_links_count = 0;
            raw.i_dtime = super::superblock::ext2_now_secs().max(1);
            raw.i_size = 0;
            raw.i_size_high = 0;
            raw.i_blocks = 0;
            raw.i_block = [0u32; 15];
            super::inode_raw::write_inode(fs, ino, &raw)?;
        }
        imap[byte_idx] &= !mask;
        write_block(&fs.span, imap_blk, bs, &imap).map_err(|_| -5i64)?;
        fs.groups[g_idx].bg_free_inodes_count =
            fs.groups[g_idx].bg_free_inodes_count.saturating_add(1);
        if is_dir {
            fs.groups[g_idx].bg_used_dirs_count =
                fs.groups[g_idx].bg_used_dirs_count.saturating_sub(1);
        }
        fs.sb.s_free_inodes_count = fs.sb.s_free_inodes_count.saturating_add(1);
        fs.sync_meta().map_err(|_| -5i64)?;
    }
    Ok(())
}
