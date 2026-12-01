#![forbid(unsafe_code)]

//! Superbloque, Descriptores de Grupo y Formateo `mkfs_ext2` (`linux_abi::ext2::superblock`).

use alloc::vec;
use alloc::vec::Vec;
use ostd::storage::{
    flush_device_cache, read_device_sectors_cached, write_device_sectors_writeback, BlockDeviceId,
    BLOCK_SECTOR_SIZE,
};

pub const EXT2_MAGIC: u16 = 0xEF53;
pub const EXT2_VALID_FS: u16 = 1;
pub const EXT2_ERROR_FS: u16 = 2;
pub const EXT2_ROOT_INO: u32 = 2;
pub const EXT2_FIRST_INO: u32 = 11;
pub const EXT2_GOOD_OLD_REV: u32 = 0;
pub const EXT2_DYNAMIC_REV: u32 = 1;
pub const EXT2_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;

pub const EXT2_S_IFMT: u16 = 0xF000;
pub const EXT2_S_IFLNK: u16 = 0xA000;
pub const EXT2_S_IFREG: u16 = 0x8000;
pub const EXT2_S_IFDIR: u16 = 0x4000;

pub const EXT2_FT_UNKNOWN: u8 = 0;
pub const EXT2_FT_REG_FILE: u8 = 1;
pub const EXT2_FT_DIR: u8 = 2;
pub const EXT2_FT_SYMLINK: u8 = 7;

pub const DEFAULT_BLOCK_SIZE: usize = 4096;
pub const DEFAULT_INODE_SIZE: u16 = 256;
pub const DEFAULT_INODES_PER_GROUP: u32 = 2048;

#[inline]
pub(crate) fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
pub(crate) fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
pub(crate) fn put_le16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
pub(crate) fn put_le32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[derive(Debug, Clone, Copy)]
pub struct Ext2PartSpan {
    pub dev: BlockDeviceId,
    pub part_index: u8,
    pub start_lba: u64,
    pub total_sectors: u64,
}

impl Ext2PartSpan {
    pub(super) fn sector_lba(&self, relative: u64, count: usize) -> Result<u64, &'static str> {
        if relative.checked_add(count as u64).is_none_or(|end| end > self.total_sectors) {
            return Err("Rango ext2 fuera de particion");
        }
        self.start_lba.checked_add(relative).ok_or("LBA ext2 invalido")
    }
}

#[derive(Debug, Clone)]
pub struct Ext2Superblock {
    pub s_inodes_count: u32,
    pub s_blocks_count: u32,
    pub s_r_blocks_count: u32,
    pub s_free_blocks_count: u32,
    pub s_free_inodes_count: u32,
    pub s_first_data_block: u32,
    pub s_log_block_size: u32,
    pub s_blocks_per_group: u32,
    pub s_inodes_per_group: u32,
    pub s_magic: u16,
    pub s_state: u16,
    pub s_rev_level: u32,
    pub s_first_ino: u32,
    pub s_inode_size: u16,
    pub s_feature_incompat: u32,
}

impl Ext2Superblock {
    pub fn block_size(&self) -> usize {
        (1024usize).checked_shl(self.s_log_block_size).unwrap_or(DEFAULT_BLOCK_SIZE)
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, &'static str> {
        if buf.len() < 1024 {
            return Err("Superbloque ext2 truncado");
        }
        let magic = le16(buf, 56);
        if magic != EXT2_MAGIC {
            return Err("Firma ext2 (0xEF53) ausente");
        }
        let log_bs = le32(buf, 24);
        if log_bs > 3 {
            return Err("Tamano de bloque ext2 no soportado");
        }
        let block_size = (1024usize).checked_shl(log_bs).ok_or("Tamano de bloque ext2 invalido")?;
        let rev_level = le32(buf, 76);
        let first_ino = if rev_level >= EXT2_DYNAMIC_REV { le32(buf, 84).max(11) } else { 11 };
        let inode_size = if rev_level >= EXT2_DYNAMIC_REV {
            let raw = le16(buf, 88);
            if raw < 128 || !raw.is_power_of_two() || (raw as usize) > block_size {
                return Err("s_inode_size ext2 invalido");
            }
            raw
        } else {
            128
        };
        let s_blocks_count = le32(buf, 4);
        let s_inodes_count = le32(buf, 0);
        let s_blocks_per_group = le32(buf, 32);
        let s_inodes_per_group = le32(buf, 40);
        let max_bits_per_group = (block_size * 8) as u32;
        if s_blocks_count == 0
            || s_inodes_count < EXT2_ROOT_INO
            || s_blocks_per_group == 0
            || s_blocks_per_group > max_bits_per_group
            || s_inodes_per_group == 0
            || s_inodes_per_group > max_bits_per_group
        {
            return Err("Superbloque ext2 con geometria invalida");
        }
        Ok(Self {
            s_inodes_count,
            s_blocks_count,
            s_r_blocks_count: le32(buf, 8),
            s_free_blocks_count: le32(buf, 12),
            s_free_inodes_count: le32(buf, 16),
            s_first_data_block: le32(buf, 20),
            s_log_block_size: log_bs,
            s_blocks_per_group,
            s_inodes_per_group,
            s_magic: magic,
            s_state: le16(buf, 58),
            s_rev_level: rev_level,
            s_first_ino: first_ino,
            s_inode_size: inode_size,
            s_feature_incompat: le32(buf, 96),
        })
    }

    pub fn encode(&self, out: &mut [u8; 1024]) {
        out.fill(0);
        put_le32(out, 0, self.s_inodes_count);
        put_le32(out, 4, self.s_blocks_count);
        put_le32(out, 8, self.s_r_blocks_count);
        put_le32(out, 12, self.s_free_blocks_count);
        put_le32(out, 16, self.s_free_inodes_count);
        put_le32(out, 20, self.s_first_data_block);
        put_le32(out, 24, self.s_log_block_size);
        put_le32(out, 28, self.s_log_block_size);
        put_le32(out, 32, self.s_blocks_per_group);
        put_le32(out, 36, self.s_blocks_per_group);
        put_le32(out, 40, self.s_inodes_per_group);
        put_le16(out, 50, 0xFFFF);
        put_le16(out, 56, EXT2_MAGIC);
        put_le16(out, 58, self.s_state);
        put_le16(out, 60, 1);
        put_le32(out, 72, 3); // Linux
        put_le32(out, 76, self.s_rev_level);
        put_le32(out, 84, self.s_first_ino);
        put_le16(out, 88, self.s_inode_size);
        put_le32(out, 96, self.s_feature_incompat);
        out[120..131].copy_from_slice(b"FIPSOS_EXT2");
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Ext2GroupDesc {
    pub bg_block_bitmap: u32,
    pub bg_inode_bitmap: u32,
    pub bg_inode_table: u32,
    pub bg_free_blocks_count: u16,
    pub bg_free_inodes_count: u16,
    pub bg_used_dirs_count: u16,
}

impl Ext2GroupDesc {
    pub fn from_bytes(b: &[u8]) -> Self {
        Self {
            bg_block_bitmap: le32(b, 0),
            bg_inode_bitmap: le32(b, 4),
            bg_inode_table: le32(b, 8),
            bg_free_blocks_count: le16(b, 12),
            bg_free_inodes_count: le16(b, 14),
            bg_used_dirs_count: le16(b, 16),
        }
    }

    pub fn encode(&self, b: &mut [u8]) {
        b[..32].fill(0);
        put_le32(b, 0, self.bg_block_bitmap);
        put_le32(b, 4, self.bg_inode_bitmap);
        put_le32(b, 8, self.bg_inode_table);
        put_le16(b, 12, self.bg_free_blocks_count);
        put_le16(b, 14, self.bg_free_inodes_count);
        put_le16(b, 16, self.bg_used_dirs_count);
    }
}

pub struct Ext2Fs {
    pub span: Ext2PartSpan,
    pub sb: Ext2Superblock,
    pub groups: Vec<Ext2GroupDesc>,
}

impl Ext2Fs {
    pub fn block_size(&self) -> usize {
        self.sb.block_size()
    }

    pub fn sync_meta(&self) -> Result<(), &'static str> {
        let bs = self.block_size();
        let mut blk = vec![0u8; bs];
        let patch_sb = |sb: &Ext2Superblock, buf: &mut [u8]| {
            if le16(buf, 56) == EXT2_MAGIC {
                put_le32(buf, 12, sb.s_free_blocks_count);
                put_le32(buf, 16, sb.s_free_inodes_count);
                put_le16(buf, 58, sb.s_state);
            } else if buf.len() >= 1024 {
                let mut raw = [0u8; 1024];
                sb.encode(&mut raw);
                buf[..1024].copy_from_slice(&raw);
            }
        };
        if bs == 1024 {
            let mut sb_raw = [0u8; 1024];
            read_block(&self.span, 1, 1024, &mut sb_raw)?;
            patch_sb(&self.sb, &mut sb_raw);
            write_block(&self.span, 1, bs, &sb_raw)?;
            blk.fill(0);
            for (i, g) in self.groups.iter().enumerate() {
                if (i + 1) * 32 <= bs {
                    g.encode(&mut blk[i * 32..(i + 1) * 32]);
                }
            }
            write_block(&self.span, 2, bs, &blk)?;
        } else {
            read_block(&self.span, 0, bs, &mut blk)?;
            patch_sb(&self.sb, &mut blk[1024..2048]);
            write_block(&self.span, 0, bs, &blk)?;
            blk.fill(0);
            for (i, g) in self.groups.iter().enumerate() {
                if (i + 1) * 32 <= bs {
                    g.encode(&mut blk[i * 32..(i + 1) * 32]);
                }
            }
            write_block(&self.span, 1, bs, &blk)?;
        }
        Ok(())
    }
}

pub fn read_block(
    span: &Ext2PartSpan,
    block_no: u32,
    block_size: usize,
    dst: &mut [u8],
) -> Result<(), &'static str> {
    if dst.len() < block_size || block_size == 0 || (block_size % BLOCK_SECTOR_SIZE) != 0 {
        return Err("Buffer o tamano de bloque ext2 invalido");
    }
    let sectors_per_blk = block_size / BLOCK_SECTOR_SIZE;
    let rel_lba = u64::from(block_no).checked_mul(sectors_per_blk as u64).ok_or("LBA ext2 invalido")?;
    read_device_sectors_cached(
        span.dev,
        span.sector_lba(rel_lba, sectors_per_blk)?,
        sectors_per_blk,
        &mut dst[..block_size],
    )
}

pub fn write_block(
    span: &Ext2PartSpan,
    block_no: u32,
    block_size: usize,
    src: &[u8],
) -> Result<(), &'static str> {
    if src.len() < block_size || block_size == 0 || (block_size % BLOCK_SECTOR_SIZE) != 0 {
        return Err("Buffer o tamano de bloque ext2 invalido");
    }
    let sectors_per_blk = block_size / BLOCK_SECTOR_SIZE;
    let rel_lba = u64::from(block_no).checked_mul(sectors_per_blk as u64).ok_or("LBA ext2 invalido")?;
    write_device_sectors_writeback(
        span.dev,
        span.sector_lba(rel_lba, sectors_per_blk)?,
        sectors_per_blk,
        &src[..block_size],
    )
}

/// Returns the current Unix epoch timestamp in seconds from CMOS RTC.
#[inline]
pub fn ext2_now_secs() -> u32 {
    let dt = ostd::arch::x86_64::rtc_power::read_rtc();
    ostd::arch::x86_64::rtc_power::rtc_to_unix_timestamp(&dt).max(0) as u32
}

/// Formatea un volumen `ext2` real de 4 KiB por bloque (inodos de 256 B) sobre la partición `span`.
pub fn mkfs_ext2(span: &Ext2PartSpan) -> Result<(), &'static str> {
    let bs = DEFAULT_BLOCK_SIZE;
    let sectors_per_blk = (bs / BLOCK_SECTOR_SIZE) as u64;
    let total_blocks = (span.total_sectors / sectors_per_blk).min(8 * bs as u64) as u32;
    if total_blocks < 256 {
        return Err("Particion demasiado pequena para ext2 (min 1 MiB)");
    }

    let inodes_per_group = DEFAULT_INODES_PER_GROUP;
    let inode_table_blocks = (inodes_per_group * DEFAULT_INODE_SIZE as u32) / (bs as u32); // 128
    let gdt_block = 1u32;
    let bmap_block = 2u32;
    let imap_block = 3u32;
    let itable_start = 4u32;
    let root_data_block = itable_start + inode_table_blocks; // 132
    let used_blocks = root_data_block + 1;
    let reserved_inos = EXT2_FIRST_INO - 1; // 1..=10

    let sb = Ext2Superblock {
        s_inodes_count: inodes_per_group,
        s_blocks_count: total_blocks,
        s_r_blocks_count: total_blocks / 20,
        s_free_blocks_count: total_blocks - used_blocks,
        s_free_inodes_count: inodes_per_group - reserved_inos,
        s_first_data_block: 0,
        s_log_block_size: 2, // 4096 bytes
        s_blocks_per_group: 8 * bs as u32,
        s_inodes_per_group: inodes_per_group,
        s_magic: EXT2_MAGIC,
        s_state: EXT2_VALID_FS,
        s_rev_level: EXT2_DYNAMIC_REV,
        s_first_ino: EXT2_FIRST_INO,
        s_inode_size: DEFAULT_INODE_SIZE,
        s_feature_incompat: EXT2_FEATURE_INCOMPAT_FILETYPE,
    };

    let gd = Ext2GroupDesc {
        bg_block_bitmap: bmap_block,
        bg_inode_bitmap: imap_block,
        bg_inode_table: itable_start,
        bg_free_blocks_count: (total_blocks - used_blocks) as u16,
        bg_free_inodes_count: (inodes_per_group - reserved_inos) as u16,
        bg_used_dirs_count: 1,
    };

    let mut blk = vec![0u8; bs];
    let mut sb_raw = [0u8; 1024];
    sb.encode(&mut sb_raw);
    blk[1024..2048].copy_from_slice(&sb_raw);
    write_block(span, 0, bs, &blk)?;

    blk.fill(0);
    gd.encode(&mut blk[0..32]);
    write_block(span, gdt_block, bs, &blk)?;

    blk.fill(0xFF);
    for b in used_blocks..total_blocks {
        let byte_idx = (b / 8) as usize;
        blk[byte_idx] &= !(1u8 << (b % 8));
    }
    write_block(span, bmap_block, bs, &blk)?;

    blk.fill(0xFF);
    for i in reserved_inos..inodes_per_group {
        let byte_idx = (i / 8) as usize;
        blk[byte_idx] &= !(1u8 << (i % 8));
    }
    write_block(span, imap_block, bs, &blk)?;

    blk.fill(0);
    for t in 0..inode_table_blocks {
        write_block(span, itable_start + t, bs, &blk)?;
    }

    // Root inode 2 sits at slot 1 inside `itable_start` block (offset `DEFAULT_INODE_SIZE`).
    let mut it0 = vec![0u8; bs];
    let now = ext2_now_secs();
    let root_off = (EXT2_ROOT_INO as usize - 1) * (DEFAULT_INODE_SIZE as usize);
    let r = &mut it0[root_off..root_off + (DEFAULT_INODE_SIZE as usize)];
    put_le16(r, 0, EXT2_S_IFDIR | 0o755);
    put_le32(r, 4, bs as u32);
    put_le32(r, 8, now);
    put_le32(r, 12, now);
    put_le32(r, 16, now);
    put_le16(r, 26, 2); // i_links_count (. and ..)
    put_le32(r, 28, (bs / 512) as u32); // i_blocks (512B units)
    put_le32(r, 40, root_data_block);
    if DEFAULT_INODE_SIZE >= 256 {
        put_le16(r, 128, 32); // i_extra_isize
    }
    write_block(span, itable_start, bs, &it0)?;

    // Root directory data block: "." and ".."
    blk.fill(0);
    put_le32(&mut blk, 0, EXT2_ROOT_INO);
    put_le16(&mut blk, 4, 12);
    blk[6] = 1;
    blk[7] = EXT2_FT_DIR;
    blk[8] = b'.';

    put_le32(&mut blk, 12, EXT2_ROOT_INO);
    put_le16(&mut blk, 16, (bs - 12) as u16);
    blk[18] = 2;
    blk[19] = EXT2_FT_DIR;
    blk[20] = b'.';
    blk[21] = b'.';
    write_block(span, root_data_block, bs, &blk)?;

    flush_device_cache(span.dev)?;
    Ok(())
}
