#![forbid(unsafe_code)]

//! Gestión de Inodos `ext2`, Punteros Directos/Indirecto Simple, Lectura/Escritura y Symlinks (`linux_abi::ext2::inode`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::alloc::{alloc_block, alloc_block_raw, free_block};
use super::superblock::{
    ext2_now_secs, le16, le32, put_le16, put_le32, read_block, write_block, Ext2Fs, EXT2_S_IFDIR,
    BASE_INODE_SIZE, EXT2_S_IFLNK, EXT2_S_IFMT, EXT2_S_IFREG,
};

pub const MAX_FAST_SYMLINK_LEN: usize = 60;

#[derive(Debug, Clone, Copy, Default)]
pub struct Ext2Inode {
    pub i_mode: u16,
    pub i_uid: u16,
    pub i_size: u32,
    pub i_atime: u32,
    pub i_ctime: u32,
    pub i_mtime: u32,
    pub i_dtime: u32,
    pub i_gid: u16,
    pub i_links_count: u16,
    pub i_blocks: u32, // 512-byte sectors count
    pub i_flags: u32,
    pub i_block: [u32; 15],
    pub i_uid_high: u16,
    pub i_gid_high: u16,
}

impl Ext2Inode {
    pub fn from_bytes(b: &[u8]) -> Self {
        let mut i_block = [0u32; 15];
        for (i, slot) in i_block.iter_mut().enumerate() {
            *slot = le32(b, 40 + i * 4);
        }
        Self {
            i_mode: le16(b, 0),
            i_uid: le16(b, 2),
            i_size: le32(b, 4),
            i_atime: le32(b, 8),
            i_ctime: le32(b, 12),
            i_mtime: le32(b, 16),
            i_dtime: le32(b, 20),
            i_gid: le16(b, 24),
            i_links_count: le16(b, 26),
            i_blocks: le32(b, 28),
            i_flags: le32(b, 32),
            i_block,
            i_uid_high: le16(b, 120),
            i_gid_high: le16(b, 122),
        }
    }

    pub fn encode(&self, b: &mut [u8]) {
        b[..128].fill(0);
        put_le16(b, 0, self.i_mode);
        put_le16(b, 2, self.i_uid);
        put_le32(b, 4, self.i_size);
        put_le32(b, 8, self.i_atime);
        put_le32(b, 12, self.i_ctime);
        put_le32(b, 16, self.i_mtime);
        put_le32(b, 20, self.i_dtime);
        put_le16(b, 24, self.i_gid);
        put_le16(b, 26, self.i_links_count);
        put_le32(b, 28, self.i_blocks);
        put_le32(b, 32, self.i_flags);
        for (i, &w) in self.i_block.iter().enumerate() {
            put_le32(b, 40 + i * 4, w);
        }
        put_le16(b, 120, self.i_uid_high);
        put_le16(b, 122, self.i_gid_high);
    }

    #[inline]
    pub fn full_uid(&self) -> u32 {
        (u32::from(self.i_uid_high) << 16) | u32::from(self.i_uid)
    }

    #[inline]
    pub fn full_gid(&self) -> u32 {
        (u32::from(self.i_gid_high) << 16) | u32::from(self.i_gid)
    }

    #[inline]
    pub fn set_uid(&mut self, uid: u32) {
        self.i_uid = (uid & 0xFFFF) as u16;
        self.i_uid_high = (uid >> 16) as u16;
    }

    #[inline]
    pub fn set_gid(&mut self, gid: u32) {
        self.i_gid = (gid & 0xFFFF) as u16;
        self.i_gid_high = (gid >> 16) as u16;
    }

    #[inline]
    pub fn is_dir(&self) -> bool {
        (self.i_mode & EXT2_S_IFMT) == EXT2_S_IFDIR
    }

    #[inline]
    pub fn is_reg(&self) -> bool {
        (self.i_mode & EXT2_S_IFMT) == EXT2_S_IFREG
    }

    #[inline]
    pub fn is_symlink(&self) -> bool {
        (self.i_mode & EXT2_S_IFMT) == EXT2_S_IFLNK
    }

    pub fn inline_bytes(&self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for &word in &self.i_block {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    pub fn set_inline_bytes(&mut self, src: &[u8]) {
        self.i_block = [0u32; 15];
        for (idx, chunk) in src.chunks(4).take(15).enumerate() {
            let mut word = [0u8; 4];
            word[..chunk.len()].copy_from_slice(chunk);
            self.i_block[idx] = u32::from_le_bytes(word);
        }
    }
}

fn inode_location(fs: &Ext2Fs, ino: u32) -> Result<(u32, usize, usize), i64> {
    if ino == 0 || ino > fs.sb.s_inodes_count {
        return Err(-2); // -ENOENT
    }
    let ipg = fs.sb.s_inodes_per_group;
    let g_idx = ((ino - 1) / ipg) as usize;
    let local_idx = ((ino - 1) % ipg) as usize;
    if g_idx >= fs.groups.len() {
        return Err(-2);
    }
    let bs = fs.block_size();
    let isz = usize::from(fs.sb.s_inode_size);
    let byte_off = local_idx.checked_mul(isz).ok_or(-5i64)?;
    let block_offset = u32::try_from(byte_off / bs).map_err(|_| -5i64)?;
    let blk_no = fs.groups[g_idx]
        .bg_inode_table
        .checked_add(block_offset)
        .ok_or(-5i64)?;
    let in_blk_off = byte_off % bs;
    if isz < BASE_INODE_SIZE || blk_no >= fs.sb.s_blocks_count || in_blk_off + isz > bs {
        return Err(-5); // -EIO
    }
    Ok((blk_no, in_blk_off, isz))
}

pub fn read_inode(fs: &Ext2Fs, ino: u32) -> Result<Ext2Inode, i64> {
    let (blk_no, off, _) = inode_location(fs, ino)?;
    let bs = fs.block_size();
    let mut blk = vec![0u8; bs];
    read_block(&fs.span, blk_no, bs, &mut blk).map_err(|_| -5i64)?;
    Ok(Ext2Inode::from_bytes(&blk[off..off + BASE_INODE_SIZE]))
}

pub fn write_inode(fs: &Ext2Fs, ino: u32, inode: &Ext2Inode) -> Result<(), i64> {
    let (blk_no, off, _) = inode_location(fs, ino)?;
    let bs = fs.block_size();
    let mut blk = vec![0u8; bs];
    read_block(&fs.span, blk_no, bs, &mut blk).map_err(|_| -5i64)?;
    inode.encode(&mut blk[off..off + BASE_INODE_SIZE]);
    write_block(&fs.span, blk_no, bs, &blk).map_err(|_| -5i64)
}

/// Zeroes the full `s_inode_size` slot (128B or 256B+) for a freshly allocated inode.
pub fn init_inode_slot(fs: &Ext2Fs, ino: u32) -> Result<(), i64> {
    let (blk_no, off, isz) = inode_location(fs, ino)?;
    let bs = fs.block_size();
    let mut blk = vec![0u8; bs];
    read_block(&fs.span, blk_no, bs, &mut blk).map_err(|_| -5i64)?;
    let slot = &mut blk[off..off + isz];
    slot.fill(0);
    if isz >= 256 {
        put_le16(slot, BASE_INODE_SIZE, 32); // i_extra_isize
    }
    write_block(&fs.span, blk_no, bs, &blk).map_err(|_| -5i64)
}

/// Resolves logical block `lblk` using direct (`0..12`), single-indirect (`12`), and double-indirect (`13`).
pub fn map_data_block(fs: &Ext2Fs, inode: &Ext2Inode, lblk: u32) -> Result<Option<u32>, i64> {
    let bs = fs.block_size();
    let ptrs_per_blk = (bs / 4) as u32;
    if lblk < 12 {
        let p = inode.i_block[lblk as usize];
        return Ok(if p != 0 { Some(p) } else { None });
    }
    let ind_idx = lblk - 12;
    if ind_idx < ptrs_per_blk {
        let ind_blk = inode.i_block[12];
        if ind_blk == 0 {
            return Ok(None);
        }
        let mut blk = vec![0u8; bs];
        read_block(&fs.span, ind_blk, bs, &mut blk).map_err(|_| -5i64)?;
        let p = le32(&blk, (ind_idx as usize) * 4);
        return Ok(if p != 0 { Some(p) } else { None });
    }
    let dind_rel = ind_idx - ptrs_per_blk;
    let dind_cap = ptrs_per_blk.saturating_mul(ptrs_per_blk);
    if dind_rel < dind_cap {
        let dind_blk = inode.i_block[13];
        if dind_blk == 0 {
            return Ok(None);
        }
        let mut blk = vec![0u8; bs];
        read_block(&fs.span, dind_blk, bs, &mut blk).map_err(|_| -5i64)?;
        let outer_idx = (dind_rel / ptrs_per_blk) as usize;
        let inner_blk = le32(&blk, outer_idx * 4);
        if inner_blk == 0 {
            return Ok(None);
        }
        read_block(&fs.span, inner_blk, bs, &mut blk).map_err(|_| -5i64)?;
        let inner_idx = (dind_rel % ptrs_per_blk) as usize;
        let p = le32(&blk, inner_idx * 4);
        return Ok(if p != 0 { Some(p) } else { None });
    }
    Err(-27) // -EFBIG (triple indirect unsupported)
}

/// Maps or allocates physical block for `lblk` (direct `0..11`, single indirect `12`, double indirect `13`).
pub fn get_or_alloc_data_block(
    fs: &mut Ext2Fs,
    inode: &mut Ext2Inode,
    lblk: u32,
) -> Result<u32, i64> {
    get_or_alloc_data_block_raw(fs, inode, lblk, true)
}

fn get_or_alloc_data_block_raw(
    fs: &mut Ext2Fs,
    inode: &mut Ext2Inode,
    lblk: u32,
    zero_fill: bool,
) -> Result<u32, i64> {
    let bs = fs.block_size();
    let sectors_per_blk = (bs / 512) as u32;
    let ptrs_per_blk = (bs / 4) as u32;

    if lblk < 12 {
        let cur = inode.i_block[lblk as usize];
        if cur != 0 {
            return Ok(cur);
        }
        let new_blk = alloc_block_raw(fs, zero_fill)?;
        inode.i_block[lblk as usize] = new_blk;
        inode.i_blocks = inode.i_blocks.saturating_add(sectors_per_blk);
        return Ok(new_blk);
    }

    let ind_idx = lblk - 12;
    let mut blk = vec![0u8; bs];
    if ind_idx < ptrs_per_blk {
        if inode.i_block[12] == 0 {
            let ind_blk = alloc_block(fs)?;
            inode.i_block[12] = ind_blk;
            inode.i_blocks = inode.i_blocks.saturating_add(sectors_per_blk);
        }
        let ind_blk = inode.i_block[12];
        read_block(&fs.span, ind_blk, bs, &mut blk).map_err(|_| -5i64)?;
        let off = (ind_idx as usize) * 4;
        let cur = le32(&blk, off);
        if cur != 0 {
            return Ok(cur);
        }
        let new_blk = alloc_block_raw(fs, zero_fill)?;
        put_le32(&mut blk, off, new_blk);
        write_block(&fs.span, ind_blk, bs, &blk).map_err(|_| -5i64)?;
        inode.i_blocks = inode.i_blocks.saturating_add(sectors_per_blk);
        return Ok(new_blk);
    }

    let dind_rel = ind_idx - ptrs_per_blk;
    let dind_cap = ptrs_per_blk.saturating_mul(ptrs_per_blk);
    if dind_rel >= dind_cap {
        return Err(-27); // -EFBIG
    }
    if inode.i_block[13] == 0 {
        let dind_blk = alloc_block(fs)?;
        inode.i_block[13] = dind_blk;
        inode.i_blocks = inode.i_blocks.saturating_add(sectors_per_blk);
    }
    let dind_blk = inode.i_block[13];
    read_block(&fs.span, dind_blk, bs, &mut blk).map_err(|_| -5i64)?;
    let outer_off = ((dind_rel / ptrs_per_blk) as usize) * 4;
    let mut inner_blk = le32(&blk, outer_off);
    if inner_blk == 0 {
        inner_blk = alloc_block(fs)?;
        put_le32(&mut blk, outer_off, inner_blk);
        write_block(&fs.span, dind_blk, bs, &blk).map_err(|_| -5i64)?;
        inode.i_blocks = inode.i_blocks.saturating_add(sectors_per_blk);
    }
    read_block(&fs.span, inner_blk, bs, &mut blk).map_err(|_| -5i64)?;
    let inner_off = ((dind_rel % ptrs_per_blk) as usize) * 4;
    let cur = le32(&blk, inner_off);
    if cur != 0 {
        return Ok(cur);
    }
    let new_blk = alloc_block_raw(fs, zero_fill)?;
    put_le32(&mut blk, inner_off, new_blk);
    write_block(&fs.span, inner_blk, bs, &blk).map_err(|_| -5i64)?;
    inode.i_blocks = inode.i_blocks.saturating_add(sectors_per_blk);
    Ok(new_blk)
}

pub fn read_inode_data(
    fs: &Ext2Fs,
    inode: &Ext2Inode,
    offset: usize,
    dst: &mut [u8],
) -> Result<usize, i64> {
    let file_size = inode.i_size as usize;
    if offset >= file_size || dst.is_empty() {
        return Ok(0);
    }
    let avail = (file_size - offset).min(dst.len());
    let bs = fs.block_size();
    let mut blk = vec![0u8; bs];
    let mut done = 0usize;

    while done < avail {
        let pos = offset + done;
        let lblk = (pos / bs) as u32;
        let in_blk = pos % bs;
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

pub fn write_inode_data(
    fs: &mut Ext2Fs,
    ino: u32,
    inode: &mut Ext2Inode,
    offset: usize,
    src: &[u8],
) -> Result<usize, i64> {
    let end_u64 = (offset as u64).saturating_add(src.len() as u64);
    if end_u64 > (u32::MAX as u64) {
        return Err(-27); // -EFBIG (ext2 32-bit i_size limit)
    }
    let bs = fs.block_size();
    let mut blk = vec![0u8; bs];
    let mut done = 0usize;

    while done < src.len() {
        let pos = offset + done;
        let lblk = (pos / bs) as u32;
        let in_blk = pos % bs;
        let put = (src.len() - done).min(bs - in_blk);
        let pblk = get_or_alloc_data_block_raw(fs, inode, lblk, in_blk != 0 || put < bs)?;
        if in_blk != 0 || put < bs {
            read_block(&fs.span, pblk, bs, &mut blk).map_err(|_| -5i64)?;
        }
        blk[in_blk..in_blk + put].copy_from_slice(&src[done..done + put]);
        write_block(&fs.span, pblk, bs, &blk).map_err(|_| -5i64)?;
        done += put;
    }

    let end_size = offset.saturating_add(done) as u32;
    if end_size > inode.i_size {
        inode.i_size = end_size;
    }
    let now = ext2_now_secs();
    inode.i_mtime = now;
    inode.i_ctime = now;
    write_inode(fs, ino, inode)?;
    Ok(done)
}

pub fn truncate_inode_blocks(
    fs: &mut Ext2Fs,
    ino: u32,
    inode: &mut Ext2Inode,
) -> Result<(), i64> {
    if inode.is_symlink() && inode.i_blocks == 0 {
        inode.i_size = 0;
        inode.i_block = [0u32; 15];
        return write_inode(fs, ino, inode);
    }

    for slot in 0..12 {
        let b = inode.i_block[slot];
        if b != 0 {
            free_block(fs, b)?;
            inode.i_block[slot] = 0;
        }
    }
    let bs = fs.block_size();
    let mut blk = vec![0u8; bs];
    let ind_blk = inode.i_block[12];
    if ind_blk != 0 {
        if read_block(&fs.span, ind_blk, bs, &mut blk).is_ok() {
            for idx in 0..(bs / 4) {
                let p = le32(&blk, idx * 4);
                if p != 0 {
                    free_block(fs, p)?;
                }
            }
        }
        free_block(fs, ind_blk)?;
        inode.i_block[12] = 0;
    }
    let dind_blk = inode.i_block[13];
    if dind_blk != 0 {
        let mut inner = vec![0u8; bs];
        if read_block(&fs.span, dind_blk, bs, &mut blk).is_ok() {
            for outer_idx in 0..(bs / 4) {
                let ind_p = le32(&blk, outer_idx * 4);
                if ind_p != 0 {
                    if read_block(&fs.span, ind_p, bs, &mut inner).is_ok() {
                        for inner_idx in 0..(bs / 4) {
                            let dp = le32(&inner, inner_idx * 4);
                            if dp != 0 {
                                free_block(fs, dp)?;
                            }
                        }
                    }
                    free_block(fs, ind_p)?;
                }
            }
        }
        free_block(fs, dind_blk)?;
        inode.i_block[13] = 0;
    }
    inode.i_size = 0;
    inode.i_blocks = 0;
    let now = ext2_now_secs();
    inode.i_mtime = now;
    inode.i_ctime = now;
    write_inode(fs, ino, inode)
}

pub fn read_symlink_target(fs: &Ext2Fs, inode: &Ext2Inode) -> Result<String, i64> {
    if !inode.is_symlink() {
        return Err(-22); // -EINVAL
    }
    let len = inode.i_size as usize;
    if len == 0 {
        return Ok(String::new());
    }
    let bytes = if len <= MAX_FAST_SYMLINK_LEN && inode.i_blocks == 0 {
        inode.inline_bytes(len)
    } else {
        let mut buf = vec![0u8; len];
        let n = read_inode_data(fs, inode, 0, &mut buf)?;
        buf.truncate(n);
        buf
    };
    String::from_utf8(bytes).map_err(|_| -5i64)
}

pub fn write_symlink_target(
    fs: &mut Ext2Fs,
    ino: u32,
    inode: &mut Ext2Inode,
    target: &[u8],
) -> Result<(), i64> {
    inode.i_size = target.len() as u32;
    if target.len() <= MAX_FAST_SYMLINK_LEN {
        inode.i_blocks = 0;
        inode.set_inline_bytes(target);
        write_inode(fs, ino, inode)
    } else {
        inode.i_size = 0;
        write_inode_data(fs, ino, inode, 0, target)?;
        Ok(())
    }
}
