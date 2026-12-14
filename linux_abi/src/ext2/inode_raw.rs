#![forbid(unsafe_code)]

//! Serialización Read-Modify-Write de Inodos `ext2` (128 B / 256 B) y Symlinks
//! (`linux_abi::ext2::inode_raw`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::block_map::{read_inode_data, write_inode_data};
use super::superblock::{
    le16, le32, put_le16, put_le32, read_block, write_block, Ext2Fs, BASE_INODE_SIZE,
    EXT2_S_IFDIR, EXT2_S_IFLNK, EXT2_S_IFMT, EXT2_S_IFREG,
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
    pub i_generation: u32,
    pub i_file_acl: u32,
    pub i_size_high: u32, // i_dir_acl on dirs, high 32 bits of size on rev1 regular files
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
            i_generation: le32(b, 100),
            i_file_acl: le32(b, 104),
            i_size_high: le32(b, 108),
            i_uid_high: le16(b, 120),
            i_gid_high: le16(b, 122),
        }
    }

    /// Read-modify-write encoder: updates managed fields in place WITHOUT zeroing
    /// untouched bytes (`i_osd1`, `i_faddr`, `i_osd2`, or `128..inode_size` extension).
    pub fn encode_in_place(&self, b: &mut [u8]) {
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
        put_le32(b, 100, self.i_generation);
        put_le32(b, 104, self.i_file_acl);
        put_le32(b, 108, self.i_size_high);
        put_le16(b, 120, self.i_uid_high);
        put_le16(b, 122, self.i_gid_high);
    }

    #[inline]
    pub fn full_size(&self) -> u64 {
        if self.is_reg() {
            (u64::from(self.i_size_high) << 32) | u64::from(self.i_size)
        } else {
            u64::from(self.i_size)
        }
    }

    #[inline]
    pub fn set_size(&mut self, size: u64) {
        self.i_size = size as u32;
        if self.is_reg() {
            self.i_size_high = (size >> 32) as u32;
        }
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

/// Performs read-modify-write on the inode table block, preserving untouched fields
/// (`i_generation`, `i_file_acl`, `i_size_high`, `i_osd*`, and `128..inode_size` extension).
pub fn write_inode(fs: &Ext2Fs, ino: u32, inode: &Ext2Inode) -> Result<(), i64> {
    if fs.read_only {
        return Err(-30); // -EROFS
    }
    let (blk_no, off, _) = inode_location(fs, ino)?;
    let bs = fs.block_size();
    let mut blk = vec![0u8; bs];
    read_block(&fs.span, blk_no, bs, &mut blk).map_err(|_| -5i64)?;
    inode.encode_in_place(&mut blk[off..off + BASE_INODE_SIZE]);
    write_block(&fs.span, blk_no, bs, &blk).map_err(|_| -5i64)
}

/// Zeroes the full `s_inode_size` slot (128B or 256B+) for a freshly allocated inode.
pub fn init_inode_slot(fs: &Ext2Fs, ino: u32) -> Result<(), i64> {
    if fs.read_only {
        return Err(-30);
    }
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

pub fn read_symlink_target(fs: &Ext2Fs, inode: &Ext2Inode) -> Result<String, i64> {
    if !inode.is_symlink() {
        return Err(-22); // -EINVAL
    }
    let len = inode.i_size as usize;
    if len >= crate::syscall::fs_entries::PATH_MAX { return Err(-36); }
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
        if write_inode_data(fs, ino, inode, 0, target)? != target.len() {
            return Err(-28);
        }
        Ok(())
    }
}
