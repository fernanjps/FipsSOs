#![forbid(unsafe_code)]

//! Sistema de Archivos `ext2` Lectura/Escritura sobre Particiones UEFI GPT (`linux_abi::ext2`).

use ::alloc::format;
use ::alloc::string::String;
use ::alloc::vec;
use ::alloc::vec::Vec;
use ostd::storage::{read_device_sectors_cached, BlockDeviceId, BLOCK_SECTOR_SIZE};
use ostd::sync::IoMutex;

pub mod alloc;
pub mod dir;
pub mod inode;
pub mod ops_dir;
pub mod superblock;

pub use self::ops_dir::*;

use self::alloc::{alloc_inode, free_inode};
use self::dir::{dir_add_entry, dir_list, dir_lookup};
use self::inode::{read_inode, read_inode_data, truncate_inode_blocks, write_inode, write_inode_data, Ext2Inode};
use self::superblock::{
    ext2_now_secs, mkfs_ext2, read_block, Ext2Fs, Ext2GroupDesc, Ext2PartSpan, Ext2Superblock,
    EXT2_FT_REG_FILE, EXT2_MAGIC, EXT2_ROOT_INO, EXT2_S_IFDIR, EXT2_S_IFREG, EXT2_VALID_FS,
};

pub const EXT2_MOUNT_POINT: &str = "/mnt/ext2";

pub(super) static EXT2_FS: IoMutex<Option<Ext2Fs>> = IoMutex::new(None);

#[derive(Debug, Clone, Copy)]
pub struct Ext2Stat {
    pub ino: u32,
    pub mode: u16,
    pub nlink: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u32,
    pub blocks: u32,
    pub atime: u32,
    pub mtime: u32,
    pub ctime: u32,
}

#[derive(Debug, Clone)]
pub struct Ext2LsEntry {
    pub name: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u32,
    pub ino: u32,
    pub nlink: u16,
}

fn try_mount_span(span: Ext2PartSpan) -> Result<Ext2Fs, &'static str> {
    let mut sb_buf = [0u8; 1024];
    read_device_sectors_cached(span.dev, span.sector_lba(2, 2)?, 2, &mut sb_buf)?;
    let sb = Ext2Superblock::from_bytes(&sb_buf)?;
    let bs = sb.block_size();
    let groups_count = (sb.s_blocks_count - sb.s_first_data_block)
        .div_ceil(sb.s_blocks_per_group) as usize;
    let inode_table_blocks = (u64::from(sb.s_inodes_per_group) * u64::from(sb.s_inode_size))
        .div_ceil(bs as u64);
    if u64::from(sb.s_blocks_count) > span.total_sectors / (bs / BLOCK_SECTOR_SIZE) as u64
        || groups_count > bs / 32
        || sb.s_inodes_count.div_ceil(sb.s_inodes_per_group) as usize != groups_count
    {
        return Err("Geometria ext2 fuera de los limites admitidos");
    }
    let gdt_blk = sb.s_first_data_block + 1;
    let mut gdt_buf = vec![0u8; bs];
    read_block(&span, gdt_blk, bs, &mut gdt_buf)?;

    let groups: Vec<Ext2GroupDesc> = gdt_buf
        .chunks_exact(32)
        .take(groups_count)
        .map(Ext2GroupDesc::from_bytes)
        .collect();
    for (i, gd) in groups.iter().enumerate() {
        let start = u64::from(sb.s_first_data_block) + i as u64 * u64::from(sb.s_blocks_per_group);
        let end = (start + u64::from(sb.s_blocks_per_group)).min(u64::from(sb.s_blocks_count));
        let first_metadata = if i == 0 { u64::from(gdt_blk) + 1 } else { start };
        let blocks = first_metadata..end;
        let inode_start = u64::from(gd.bg_inode_table);
        let inode_end = inode_start + inode_table_blocks;
        let inode_table = inode_start..inode_end;
        let block_bitmap = u64::from(gd.bg_block_bitmap);
        let inode_bitmap = u64::from(gd.bg_inode_bitmap);
        if !blocks.contains(&inode_start) || inode_end > end
            || !blocks.contains(&block_bitmap) || !blocks.contains(&inode_bitmap)
            || block_bitmap == inode_bitmap
            || inode_table.contains(&block_bitmap) || inode_table.contains(&inode_bitmap)
        {
            return Err("Descriptor de grupo ext2 fuera de rango");
        }
    }
    Ok(Ext2Fs { span, sb, groups })
}

fn is_blank_sector_pair(span: &Ext2PartSpan) -> bool {
    let mut s = [0u8; BLOCK_SECTOR_SIZE];
    for rel in [0u64, 2u64, 3u64] {
        let Ok(lba) = span.sector_lba(rel, 1) else { return false };
        if read_device_sectors_cached(span.dev, lba, 1, &mut s).is_err() {
            return false;
        }
        if !s.iter().all(|&b| b == 0) {
            return false;
        }
    }
    true
}

fn part_dev_path(dev: BlockDeviceId, index: u8) -> String {
    match dev {
        BlockDeviceId::Nvme0n1 => format!("/dev/nvme0n1p{}", index),
        BlockDeviceId::Sata0 => format!("/dev/sda{}", index),
        BlockDeviceId::Usb0 => format!("/dev/usb0p{}", index),
    }
}

fn try_mount_or_format_part(part: ostd::storage::gpt::BlockPartition, allow_mkfs: bool) -> Option<Ext2Fs> {
    let span = Ext2PartSpan {
        dev: part.dev,
        part_index: part.index,
        start_lba: part.start_lba,
        total_sectors: part.total_sectors,
    };
    let dev_path = part_dev_path(part.dev, part.index);
    match try_mount_span(span) {
        Ok(existing) => {
            ostd::early_println!(
                "[ext2] Superbloque existente 0x{:04X} detectado en {}",
                existing.sb.s_magic,
                dev_path
            );
            Some(existing)
        }
        Err(_) if allow_mkfs => {
            if !is_blank_sector_pair(&span) {
                ostd::early_println!(
                    "[ext2] Particion {} contiene datos no-ext2: formateo omitido",
                    dev_path
                );
                return None;
            }
            if let Err(e) = mkfs_ext2(&span) {
                ostd::early_println!("[ext2] mkfs_ext2 error en {}: {}", dev_path, e);
                return None;
            }
            match try_mount_span(span) {
                Ok(created) => Some(created),
                Err(e) => {
                    ostd::early_println!("[ext2] Fallo al montar {} tras mkfs_ext2: {}", dev_path, e);
                    None
                }
            }
        }
        Err(_) => None,
    }
}

/// Initializes/mounts a Linux `ext2` partition (GPT or MBR) from PCIe NVMe or SATA AHCI at `/mnt/ext2`.
pub fn init_ext2_mount() -> bool {
    let all_parts = ostd::storage::gpt::list_partitions();
    let mut mounted: Option<Ext2Fs> = None;

    // 1. Prefer existing or blank Linux FS partitions (NVMe first, then SATA AHCI GPT/MBR).
    'outer: for dev in [BlockDeviceId::Nvme0n1, BlockDeviceId::Sata0] {
        if !ostd::storage::is_device_ready(dev) {
            continue;
        }
        for part in all_parts
            .iter()
            .copied()
            .filter(|p| p.dev == dev && p.type_guid == ostd::storage::gpt::GUID_LINUX_FS)
        {
            if let Some(fs) = try_mount_or_format_part(part, true) {
                mounted = Some(fs);
                break 'outer;
            }
        }
    }

    // 2. Fallback: probe any other GPT/MBR partition that already holds an ext2 superblock (0xEF53).
    if mounted.is_none() {
        'probe: for dev in [BlockDeviceId::Nvme0n1, BlockDeviceId::Sata0] {
            if !ostd::storage::is_device_ready(dev) {
                continue;
            }
            for part in all_parts
                .iter()
                .copied()
                .filter(|p| p.dev == dev && p.type_guid != ostd::storage::gpt::GUID_LINUX_FS)
            {
                if let Some(fs) = try_mount_or_format_part(part, false) {
                    mounted = Some(fs);
                    break 'probe;
                }
            }
        }
    }

    // 3. Last resort: append a new GPT Linux FS partition if unallocated GPT space exists (>= 16 MiB).
    if mounted.is_none() {
        for dev in [BlockDeviceId::Nvme0n1, BlockDeviceId::Sata0] {
            if !ostd::storage::is_device_ready(dev) {
                continue;
            }
            if let Ok(Some(part)) = ostd::storage::gpt::ensure_linux_fs_partition(dev) {
                if let Some(fs) = try_mount_or_format_part(part, true) {
                    mounted = Some(fs);
                    break;
                }
            }
        }
    }

    let Some(fs) = mounted else {
        return false;
    };

    let dev_path = part_dev_path(fs.span.dev, fs.span.part_index);
    let blocks_mb = ((fs.sb.s_blocks_count as u64) * (fs.block_size() as u64)) / (1024 * 1024);
    let state_str = if fs.sb.s_state == EXT2_VALID_FS {
        "clean"
    } else {
        ostd::early_println!(
            "[ext2] AVISO: superbloque sucio/dirty (s_state=0x{:04X}) en {}",
            fs.sb.s_state,
            dev_path
        );
        "dirty"
    };
    ostd::early_println!(
        "[ext2] Montado {} en {} ({} MiB, bs={} B, inode_size={} B, inodes={}, bpg={}, state={}, magic=0x{:04X})",
        dev_path,
        EXT2_MOUNT_POINT,
        blocks_mb,
        fs.block_size(),
        fs.sb.s_inode_size,
        fs.sb.s_inodes_count,
        fs.sb.s_blocks_per_group,
        state_str,
        EXT2_MAGIC
    );
    ostd::fb_println!(
        "[ext2] {} montado en {} ({} MiB R/W)",
        dev_path,
        EXT2_MOUNT_POINT,
        blocks_mb
    );
    *EXT2_FS.lock() = Some(fs);
    true
}

#[inline]
pub fn is_mounted() -> bool {
    EXT2_FS.lock().is_some()
}

pub fn mount_dev_name() -> String {
    if let Some(fs) = EXT2_FS.lock().as_ref() {
        part_dev_path(fs.span.dev, fs.span.part_index)
    } else {
        String::from("/dev/nvme0n1p2")
    }
}

pub fn mounted_block_device() -> Option<BlockDeviceId> {
    EXT2_FS.lock().as_ref().map(|fs| fs.span.dev)
}

/// Strips `/mnt/ext2` prefix if this path targets ext2; returns `None` otherwise.
pub fn split_ext2_path(vfs_path: &str) -> Option<&str> {
    if vfs_path == EXT2_MOUNT_POINT {
        Some("")
    } else if let Some(rest) = vfs_path.strip_prefix("/mnt/ext2/") {
        Some(rest.trim_matches('/'))
    } else {
        None
    }
}

pub(super) fn walk_ino(fs: &Ext2Fs, rel: &str) -> Result<u32, i64> {
    let mut cur = EXT2_ROOT_INO;
    for comp in rel.split('/').filter(|s| !s.is_empty() && *s != ".") {
        let (next, _) = dir_lookup(fs, cur, comp)?.ok_or(-2i64)?;
        cur = next;
    }
    Ok(cur)
}

pub(super) fn split_parent_leaf(fs: &Ext2Fs, rel: &str) -> Result<(u32, String), i64> {
    let trimmed = rel.trim_matches('/');
    if trimmed.is_empty() {
        return Err(-22);
    }
    if let Some(pos) = trimmed.rfind('/') {
        let parent_rel = &trimmed[..pos];
        let name = &trimmed[pos + 1..];
        if name.is_empty() {
            return Err(-22);
        }
        let parent_ino = walk_ino(fs, parent_rel)?;
        Ok((parent_ino, String::from(name)))
    } else {
        Ok((EXT2_ROOT_INO, String::from(trimmed)))
    }
}

fn inode_stat(ino: u32, n: &Ext2Inode) -> Ext2Stat {
    Ext2Stat {
        ino,
        mode: n.i_mode,
        nlink: n.i_links_count,
        uid: n.full_uid(),
        gid: n.full_gid(),
        size: n.i_size,
        blocks: n.i_blocks,
        atime: n.i_atime,
        mtime: n.i_mtime,
        ctime: n.i_ctime,
    }
}

pub fn stat_path(vfs_path: &str) -> Result<Ext2Stat, i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let guard = EXT2_FS.lock();
    let fs = guard.as_ref().ok_or(-19i64)?;
    let ino = walk_ino(fs, rel)?;
    let node = read_inode(fs, ino)?;
    Ok(inode_stat(ino, &node))
}

pub fn is_dir(vfs_path: &str) -> bool {
    stat_path(vfs_path)
        .map(|st| (st.mode & superblock::EXT2_S_IFMT) == EXT2_S_IFDIR)
        .unwrap_or(false)
}

pub fn list_dir(vfs_path: &str) -> Result<Vec<Ext2LsEntry>, i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let guard = EXT2_FS.lock();
    let fs = guard.as_ref().ok_or(-19i64)?;
    let ino = walk_ino(fs, rel)?;
    let entries = dir_list(fs, ino)?;
    let mut out = Vec::new();
    for e in entries {
        if e.name == "." || e.name == ".." {
            continue;
        }
        if let Ok(st) = read_inode(fs, e.ino) {
            out.push(Ext2LsEntry {
                name: e.name,
                is_dir: st.is_dir(),
                is_symlink: st.is_symlink(),
                size: st.i_size,
                ino: e.ino,
                nlink: st.i_links_count,
            });
        }
    }
    Ok(out)
}

pub fn read_file(vfs_path: &str, offset: usize, dst: &mut [u8]) -> Result<usize, i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let guard = EXT2_FS.lock();
    let fs = guard.as_ref().ok_or(-19i64)?;
    let ino = walk_ino(fs, rel)?;
    let node = read_inode(fs, ino)?;
    if node.is_dir() {
        return Err(-21); // -EISDIR
    }
    read_inode_data(fs, &node, offset, dst)
}

pub fn read_file_all(vfs_path: &str) -> Result<Vec<u8>, i64> {
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let guard = EXT2_FS.lock();
    let fs = guard.as_ref().ok_or(-19i64)?;
    let ino = walk_ino(fs, rel)?;
    let node = read_inode(fs, ino)?;
    if node.is_dir() {
        return Err(-21);
    }
    let mut out = vec![0u8; node.i_size as usize];
    let n = read_inode_data(fs, &node, 0, &mut out)?;
    out.truncate(n);
    Ok(out)
}

pub fn write_file(
    vfs_path: &str,
    offset: usize,
    data: &[u8],
    create: bool,
    truncate: bool,
) -> Result<usize, i64> {
    write_file_with_mode(vfs_path, offset, data, create, truncate, 0o644)
}

pub fn write_file_with_mode(
    vfs_path: &str,
    offset: usize,
    data: &[u8],
    create: bool,
    truncate: bool,
    mode: u16,
) -> Result<usize, i64> {
    let data = &data[..crate::container_log::bounded_write(vfs_path, offset, data.len())?];
    let rel = split_ext2_path(vfs_path).ok_or(-2i64)?;
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;

    let perm = if mode == 0 { 0o644 } else { mode & 0o777 };
    let (ino, mut node) = match walk_ino(fs, rel) {
        Ok(existing_ino) => {
            let mut n = read_inode(fs, existing_ino)?;
            if n.is_dir() {
                return Err(-21);
            }
            if truncate {
                truncate_inode_blocks(fs, existing_ino, &mut n)?;
            }
            (existing_ino, n)
        }
        Err(_) if create => {
            let (parent_ino, name) = split_parent_leaf(fs, rel)?;
            let new_ino = alloc_inode(fs, false)?;
            let now = ext2_now_secs();
            let mut fresh = Ext2Inode {
                i_mode: EXT2_S_IFREG | perm,
                i_atime: now,
                i_ctime: now,
                i_mtime: now,
                i_links_count: 1,
                ..Default::default()
            };
            write_inode(fs, new_ino, &fresh)?;
            if let Err(e) = dir_add_entry(fs, parent_ino, new_ino, &name, EXT2_FT_REG_FILE) {
                let _ = truncate_inode_blocks(fs, new_ino, &mut fresh);
                let _ = free_inode(fs, new_ino, false);
                return Err(e);
            }
            (new_ino, fresh)
        }
        Err(e) => return Err(e),
    };

    if data.is_empty() {
        return Ok(0);
    }
    write_inode_data(fs, ino, &mut node, offset, data)
}

/// Writes directly to an existing `ext2` inode ID without resolving directory paths.
pub fn write_inode_data_by_ino(ino: u32, offset: usize, data: &[u8]) -> Result<usize, i64> {
    if ino == 0 {
        return Err(-2);
    }
    let mut guard = EXT2_FS.lock();
    let fs = guard.as_mut().ok_or(-19i64)?;
    let mut node = read_inode(fs, ino)?;
    if node.is_dir() {
        return Err(-21);
    }
    if node.i_links_count == 0 && node.i_mode == 0 {
        return Err(-2);
    }
    if data.is_empty() {
        return Ok(0);
    }
    write_inode_data(fs, ino, &mut node, offset, data)
}

/// Returns `(total_blocks, free_blocks, total_inodes, free_inodes)` from live `ext2` superblock.
pub fn statfs_info() -> Option<(u64, u64, u64, u64)> {
    let guard = EXT2_FS.lock();
    let fs = guard.as_ref()?;
    Some((
        fs.sb.s_blocks_count as u64,
        fs.sb.s_free_blocks_count as u64,
        fs.sb.s_inodes_count as u64,
        fs.sb.s_free_inodes_count as u64,
    ))
}
