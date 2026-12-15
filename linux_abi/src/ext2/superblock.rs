#![forbid(unsafe_code)]

//! Superbloque, Descriptores de Grupo Multibloque y Formateo `mkfs_ext2` Multigrupo
//! (`linux_abi::ext2::superblock`).

use alloc::vec;
use alloc::vec::Vec;
use ostd::storage::{
    flush_device_cache, read_device_sectors_cached, write_device_sectors_writeback, BlockDeviceId,
    BLOCK_SECTOR_SIZE,
};

pub const EXT2_MAGIC: u16 = 0xEF53;
pub const EXT2_VALID_FS: u16 = 1;
pub const EXT2_ROOT_INO: u32 = 2;
pub const EXT2_FIRST_INO: u32 = 11;
pub const EXT2_GOOD_OLD_REV: u32 = 0;
pub const EXT2_DYNAMIC_REV: u32 = 1;
pub const EXT2_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
pub const EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER: u32 = 0x0001;
pub const EXT2_FEATURE_RO_COMPAT_LARGE_FILE: u32 = 0x0002;
pub const EXT2_SUPPORTED_RO_COMPAT: u32 =
    EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER | EXT2_FEATURE_RO_COMPAT_LARGE_FILE;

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
pub const DEFAULT_INODES_PER_GROUP: u32 = 8192;
pub const BASE_INODE_SIZE: usize = 128;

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

/// Returns `true` if block group `group` carries a superblock and GDT copy.
pub fn has_superblock_backup(group: u32, sparse_super: bool) -> bool {
    if !sparse_super || group <= 1 {
        return true;
    }
    for base in [3u32, 5u32, 7u32] {
        let mut n = group;
        while n % base == 0 {
            n /= base;
        }
        if n == 1 {
            return true;
        }
    }
    false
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
    pub s_feature_ro_compat: u32,
}

impl Ext2Superblock {
    pub fn block_size(&self) -> usize {
        (1024usize).checked_shl(self.s_log_block_size).unwrap_or(DEFAULT_BLOCK_SIZE)
    }

    pub fn has_unsupported_ro_compat(&self) -> bool {
        (self.s_feature_ro_compat & !EXT2_SUPPORTED_RO_COMPAT) != 0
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
        if rev_level > EXT2_DYNAMIC_REV {
            return Err("Revision ext2 no soportada");
        }
        let incompat = if rev_level == EXT2_GOOD_OLD_REV { 0 } else { le32(buf, 96) };
        if incompat & !EXT2_FEATURE_INCOMPAT_FILETYPE != 0 {
            return Err("Caracteristicas incompatibles con ext2");
        }
        let ro_compat = if rev_level == EXT2_GOOD_OLD_REV { 0 } else { le32(buf, 100) };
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
        let s_first_data_block = le32(buf, 20);
        let s_inodes_count = le32(buf, 0);
        let s_blocks_per_group = le32(buf, 32);
        let s_inodes_per_group = le32(buf, 40);
        let max_bits_per_group = (block_size * 8) as u32;
        if s_first_data_block != u32::from(block_size == 1024)
            || s_blocks_count <= s_first_data_block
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
            s_first_data_block,
            s_log_block_size: log_bs,
            s_blocks_per_group,
            s_inodes_per_group,
            s_magic: magic,
            s_state: le16(buf, 58),
            s_rev_level: rev_level,
            s_first_ino: first_ino,
            s_inode_size: inode_size,
            s_feature_incompat: incompat,
            s_feature_ro_compat: ro_compat,
        })
    }

    pub fn encode(&self, out: &mut [u8; 1024], now: u32, block_group_nr: u16) {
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
        put_le32(out, 48, now); // s_wtime
        put_le16(out, 54, 0xFFFF); // s_max_mnt_count
        put_le16(out, 56, EXT2_MAGIC);
        put_le16(out, 58, self.s_state);
        put_le16(out, 60, 1); // s_errors = continue
        put_le32(out, 76, self.s_rev_level);
        put_le32(out, 84, self.s_first_ino);
        put_le16(out, 88, self.s_inode_size);
        put_le16(out, 90, block_group_nr);
        put_le32(out, 96, self.s_feature_incompat);
        put_le32(out, 100, self.s_feature_ro_compat);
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
        self.update_counters(b);
    }

    fn update_counters(&self, b: &mut [u8]) {
        put_le16(b, 12, self.bg_free_blocks_count);
        put_le16(b, 14, self.bg_free_inodes_count);
        put_le16(b, 16, self.bg_used_dirs_count);
    }
}

pub struct Ext2Fs {
    pub span: Ext2PartSpan,
    pub sb: Ext2Superblock,
    pub groups: Vec<Ext2GroupDesc>,
    pub read_only: bool,
}

impl Ext2Fs {
    pub fn block_size(&self) -> usize {
        self.sb.block_size()
    }

    pub fn gdt_blocks(&self) -> usize {
        let entries_per_blk = self.block_size() / 32;
        self.groups.len().div_ceil(entries_per_blk)
    }

    /// Persists primary superblock free counters and the complete multi-block GDT (>16 GiB).
    pub fn sync_meta(&self) -> Result<(), &'static str> {
        if self.read_only {
            return Err("Volumen ext2 montado en solo lectura");
        }
        let bs = self.block_size();
        let mut blk = vec![0u8; bs];
        let sb_block = self.sb.s_first_data_block;
        let gdt_start = sb_block + 1;

        read_block(&self.span, sb_block, bs, &mut blk)?;
        let sb = &mut blk[1024 % bs..][..1024];
        if le16(sb, 56) != EXT2_MAGIC {
            return Err("Superbloque ext2 perdido durante sync");
        }
        put_le32(sb, 12, self.sb.s_free_blocks_count);
        put_le32(sb, 16, self.sb.s_free_inodes_count);
        put_le32(sb, 48, ext2_now_secs());
        put_le32(sb, 100, self.sb.s_feature_ro_compat);
        write_block(&self.span, sb_block, bs, &blk)?;

        let entries_per_blk = bs / 32;
        let gdt_blks = self.groups.len().div_ceil(entries_per_blk);
        for gb in 0..gdt_blks {
            let gdt_blk_no = gdt_start + gb as u32;
            read_block(&self.span, gdt_blk_no, bs, &mut blk)?;
            let start = gb * entries_per_blk;
            let end = (start + entries_per_blk).min(self.groups.len());
            for (g, raw) in self.groups[start..end].iter().zip(blk.chunks_exact_mut(32)) {
                g.update_counters(raw);
            }
            write_block(&self.span, gdt_blk_no, bs, &blk)?;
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
    read_blocks_contiguous(span, block_no, 1, block_size, dst)
}

pub fn read_blocks_contiguous(
    span: &Ext2PartSpan,
    start_block: u32,
    block_count: usize,
    block_size: usize,
    dst: &mut [u8],
) -> Result<(), &'static str> {
    let total_bytes = block_count.checked_mul(block_size).ok_or("Tamano ext2 overflow")?;
    if block_count == 0 || dst.len() < total_bytes || block_size == 0 || (block_size % BLOCK_SECTOR_SIZE) != 0 {
        return Err("Buffer o tamano de bloque ext2 invalido");
    }
    let sectors_per_blk = block_size / BLOCK_SECTOR_SIZE;
    let total_sectors = block_count.checked_mul(sectors_per_blk).ok_or("Sectores ext2 overflow")?;
    let rel_lba = u64::from(start_block).checked_mul(sectors_per_blk as u64).ok_or("LBA ext2 invalido")?;
    read_device_sectors_cached(
        span.dev,
        span.sector_lba(rel_lba, total_sectors)?,
        total_sectors,
        &mut dst[..total_bytes],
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
    ostd::arch::x86_64::rtc_power::rtc_to_unix_timestamp(&dt).clamp(0, i64::from(u32::MAX)) as u32
}

/// Formatea un volumen `ext2` multigrupo dinámico (4 KiB/bloque, inodos 256 B, `SPARSE_SUPER`,
/// GDT multibloque) escalando grupos e inodos al tamaño real de la partición sin tope de 128 MiB.
pub fn mkfs_ext2(span: &Ext2PartSpan) -> Result<(), &'static str> {
    let bs = DEFAULT_BLOCK_SIZE;
    let sectors_per_blk = (bs / BLOCK_SECTOR_SIZE) as u64;
    let bpg = (8 * bs) as u32; // 32768 blocks = 128 MiB per block group
    let raw_blocks = (span.total_sectors / sectors_per_blk).min(u32::MAX as u64) as u32;
    if raw_blocks < 256 {
        return Err("Particion demasiado pequena para ext2 (min 1 MiB)");
    }

    // Scale inodes dynamically: ~1 inode per 16 KiB (4 blocks), >= 8192/group on >= 128 MiB volumes.
    let inodes_per_group = if raw_blocks >= bpg {
        DEFAULT_INODES_PER_GROUP
    } else {
        let target = (raw_blocks / 4).clamp(128, DEFAULT_INODES_PER_GROUP);
        ((target / 16).max(8)) * 16
    };
    let inode_table_blocks = (u64::from(inodes_per_group) * u64::from(DEFAULT_INODE_SIZE))
        .div_ceil(bs as u64) as u32;

    let mut groups = raw_blocks.div_ceil(bpg);
    let mut total_blocks = raw_blocks;
    let mut gdt_blocks = ((groups as u64) * 32).div_ceil(bs as u64) as u32;
    if groups > 1 {
        let last_start = (groups - 1) * bpg;
        let last_super = if has_superblock_backup(groups - 1, true) { 1 + gdt_blocks } else { 0 };
        if total_blocks - last_start < last_super + 2 + inode_table_blocks + 16 {
            groups -= 1;
            total_blocks = groups * bpg;
            gdt_blocks = ((groups as u64) * 32).div_ceil(bs as u64) as u32;
        }
    }
    if 1 + gdt_blocks + 2 + inode_table_blocks + 16 >= total_blocks.min(bpg) {
        return Err("Geometria de grupo ext2 insuficiente");
    }

    let now = ext2_now_secs();
    let reserved_inos = EXT2_FIRST_INO - 1;
    let mut gds: Vec<Ext2GroupDesc> = Vec::with_capacity(groups as usize);
    let mut total_free_blocks = 0u32;
    let mut total_free_inodes = 0u32;
    let mut root_data_block = 0u32;
    let mut g0_itable = 0u32;
    let mut blk = vec![0u8; bs];

    for g in 0..groups {
        let g_start = g * bpg;
        let g_end = g_start.saturating_add(bpg).min(total_blocks);
        let g_blocks = g_end - g_start;
        let super_blks = if has_superblock_backup(g, true) { 1 + gdt_blocks } else { 0 };
        let bmap_blk = g_start + super_blks;
        let imap_blk = bmap_blk + 1;
        let itable_blk = bmap_blk + 2;
        let meta_used = super_blks + 2 + inode_table_blocks;
        let used_blks = if g == 0 {
            g0_itable = itable_blk;
            root_data_block = itable_blk + inode_table_blocks;
            meta_used + 1
        } else {
            meta_used
        };
        let used_inos = if g == 0 { reserved_inos } else { 0 };
        let free_blks = g_blocks - used_blks;
        let free_inos = inodes_per_group - used_inos;
        total_free_blocks = total_free_blocks.saturating_add(free_blks);
        total_free_inodes = total_free_inodes.saturating_add(free_inos);

        gds.push(Ext2GroupDesc {
            bg_block_bitmap: bmap_blk,
            bg_inode_bitmap: imap_blk,
            bg_inode_table: itable_blk,
            bg_free_blocks_count: free_blks as u16,
            bg_free_inodes_count: free_inos as u16,
            bg_used_dirs_count: if g == 0 { 1 } else { 0 },
        });

        blk.fill(0xFF);
        for b in used_blks..g_blocks {
            blk[(b / 8) as usize] &= !(1u8 << (b % 8));
        }
        write_block(span, bmap_blk, bs, &blk)?;

        blk.fill(0xFF);
        for i in used_inos..inodes_per_group {
            blk[(i / 8) as usize] &= !(1u8 << (i % 8));
        }
        write_block(span, imap_blk, bs, &blk)?;

        blk.fill(0);
        for t in 0..inode_table_blocks {
            write_block(span, itable_blk + t, bs, &blk)?;
        }
    }

    // Root inode 2 inside group 0's first inode table block.
    blk.fill(0);
    let root_off = (EXT2_ROOT_INO as usize - 1) * (DEFAULT_INODE_SIZE as usize);
    let r = &mut blk[root_off..root_off + (DEFAULT_INODE_SIZE as usize)];
    put_le16(r, 0, EXT2_S_IFDIR | 0o755);
    put_le32(r, 4, bs as u32);
    put_le32(r, 8, now);
    put_le32(r, 12, now);
    put_le32(r, 16, now);
    put_le16(r, 26, 2);
    put_le32(r, 28, (bs / 512) as u32);
    put_le32(r, 40, root_data_block);
    if DEFAULT_INODE_SIZE >= 256 {
        put_le16(r, 128, 32);
    }
    write_block(span, g0_itable, bs, &blk)?;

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

    let sb = Ext2Superblock {
        s_inodes_count: groups.saturating_mul(inodes_per_group),
        s_blocks_count: total_blocks,
        s_r_blocks_count: total_blocks / 20,
        s_free_blocks_count: total_free_blocks,
        s_free_inodes_count: total_free_inodes,
        s_first_data_block: 0,
        s_log_block_size: 2,
        s_blocks_per_group: bpg,
        s_inodes_per_group: inodes_per_group,
        s_magic: EXT2_MAGIC,
        s_state: EXT2_VALID_FS,
        s_rev_level: EXT2_DYNAMIC_REV,
        s_first_ino: EXT2_FIRST_INO,
        s_inode_size: DEFAULT_INODE_SIZE,
        s_feature_incompat: EXT2_FEATURE_INCOMPAT_FILETYPE,
        s_feature_ro_compat: EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER,
    };

    // Serialize primary + SPARSE_SUPER backup superblocks and multi-block GDT copies.
    let entries_per_blk = bs / 32;
    let mut sb_raw = [0u8; 1024];
    for g in 0..groups {
        if !has_superblock_backup(g, true) {
            continue;
        }
        let g_start = g * bpg;
        sb.encode(&mut sb_raw, now, g as u16);
        blk.fill(0);
        if g == 0 {
            blk[1024..2048].copy_from_slice(&sb_raw);
        } else {
            blk[0..1024].copy_from_slice(&sb_raw);
        }
        write_block(span, g_start, bs, &blk)?;

        for gb in 0..gdt_blocks {
            blk.fill(0);
            let s_idx = (gb as usize) * entries_per_blk;
            let e_idx = (s_idx + entries_per_blk).min(gds.len());
            for (gd, slot) in gds[s_idx..e_idx].iter().zip(blk.chunks_exact_mut(32)) {
                gd.encode(slot);
            }
            write_block(span, g_start + 1 + gb, bs, &blk)?;
        }
    }

    flush_device_cache(span.dev)?;
    Ok(())
}
