#![forbid(unsafe_code)]

//! Montaje `ext2` con GDT Multibloque (>16 GiB) y Validación `s_feature_ro_compat`
//! (`linux_abi::ext2::mount`).

use ::alloc::format;
use ::alloc::string::String;
use ::alloc::vec;
use ::alloc::vec::Vec;
use ostd::storage::{read_device_sectors_cached, BlockDeviceId, BLOCK_SECTOR_SIZE};

use super::superblock::{
    mkfs_ext2, read_block, Ext2Fs, Ext2GroupDesc, Ext2PartSpan, Ext2Superblock, EXT2_MAGIC,
    EXT2_VALID_FS,
};
use super::{EXT2_FS, EXT2_MOUNT_POINT};

const MAX_EXT2_GROUPS: usize = 262_144; // Up to 32 TiB with 128 MiB groups

pub(super) fn try_mount_span(span: Ext2PartSpan) -> Result<Ext2Fs, &'static str> {
    let mut sb_buf = [0u8; 1024];
    read_device_sectors_cached(span.dev, span.sector_lba(2, 2)?, 2, &mut sb_buf)?;
    let sb = Ext2Superblock::from_bytes(&sb_buf)?;
    let bs = sb.block_size();
    let groups_count = (sb.s_blocks_count - sb.s_first_data_block)
        .div_ceil(sb.s_blocks_per_group) as usize;
    let inode_table_blocks = (u64::from(sb.s_inodes_per_group) * u64::from(sb.s_inode_size))
        .div_ceil(bs as u64);
    let entries_per_blk = bs / 32;
    let gdt_blocks = groups_count.div_ceil(entries_per_blk);

    if u64::from(sb.s_blocks_count) > span.total_sectors / (bs / BLOCK_SECTOR_SIZE) as u64
        || groups_count == 0
        || groups_count > MAX_EXT2_GROUPS
        || gdt_blocks as u32 >= sb.s_blocks_per_group
        || sb.s_inodes_count.div_ceil(sb.s_inodes_per_group) as usize != groups_count
    {
        return Err("Geometria ext2 fuera de los limites admitidos");
    }

    let gdt_blk = sb.s_first_data_block + 1;
    let mut gdt_page = vec![0u8; bs];
    let mut groups: Vec<Ext2GroupDesc> = Vec::with_capacity(groups_count);
    for gb in 0..gdt_blocks {
        read_block(&span, gdt_blk + gb as u32, bs, &mut gdt_page)?;
        let rem = groups_count - groups.len();
        for raw in gdt_page.chunks_exact(32).take(rem) {
            groups.push(Ext2GroupDesc::from_bytes(raw));
        }
    }

    for (i, gd) in groups.iter().enumerate() {
        let start = u64::from(sb.s_first_data_block) + i as u64 * u64::from(sb.s_blocks_per_group);
        let end = (start + u64::from(sb.s_blocks_per_group)).min(u64::from(sb.s_blocks_count));
        let sparse = sb.s_feature_ro_compat & super::superblock::EXT2_FEATURE_RO_COMPAT_SPARSE_SUPER != 0;
        let first_metadata = if super::superblock::has_superblock_backup(i as u32, sparse) {
            start + 1 + gdt_blocks as u64
        } else {
            start
        };
        let blocks = first_metadata..end;
        let inode_start = u64::from(gd.bg_inode_table);
        let inode_end = inode_start + inode_table_blocks;
        let inode_table = inode_start..inode_end;
        let block_bitmap = u64::from(gd.bg_block_bitmap);
        let inode_bitmap = u64::from(gd.bg_inode_bitmap);
        if !blocks.contains(&inode_start)
            || inode_end > end
            || !blocks.contains(&block_bitmap)
            || !blocks.contains(&inode_bitmap)
            || block_bitmap == inode_bitmap
            || inode_table.contains(&block_bitmap)
            || inode_table.contains(&inode_bitmap)
        {
            return Err("Descriptor de grupo ext2 fuera de rango");
        }
    }

    let read_only = sb.has_unsupported_ro_compat();
    Ok(Ext2Fs {
        span,
        sb,
        groups,
        read_only,
    })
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

pub(super) fn part_dev_path(dev: BlockDeviceId, index: u8) -> String {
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
                "[ext2] Superbloque existente 0x{:04X} detectado en {} (groups={}, ro_compat={:#x})",
                existing.sb.s_magic,
                dev_path,
                existing.groups.len(),
                existing.sb.s_feature_ro_compat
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
pub fn init_ext2_mount(boot_disk: Option<BlockDeviceId>) -> bool {
    let all_parts = ostd::storage::gpt::list_partitions();
    let mut mounted: Option<Ext2Fs> = None;

    'outer: for dev in [BlockDeviceId::Nvme0n1, BlockDeviceId::Sata0] {
        if boot_disk.is_some_and(|boot| boot != dev) || !ostd::storage::is_device_ready(dev) {
            continue;
        }
        for part in all_parts
            .iter()
            .copied()
            .filter(|p| p.dev == dev && p.type_guid == ostd::storage::gpt::GUID_LINUX_FS)
        {
            if let Some(fs) = try_mount_or_format_part(part, boot_disk.is_none()) {
                mounted = Some(fs);
                break 'outer;
            }
        }
    }

    if mounted.is_none() && boot_disk.is_none() {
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

    if mounted.is_none() && boot_disk.is_none() {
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
    let mode_str = if fs.read_only {
        ostd::early_println!(
            "[ext2] AVISO: s_feature_ro_compat={:#x} no soportado para escritura -> montado SOLO LECTURA (RO)",
            fs.sb.s_feature_ro_compat
        );
        "RO"
    } else {
        "R/W"
    };
    ostd::early_println!(
        "[ext2] Montado {} en {} ({} MiB, {} grupos, gdt_blks={}, bs={} B, inode_size={} B, inodes={}, bpg={}, {}, state={}, magic=0x{:04X})",
        dev_path,
        EXT2_MOUNT_POINT,
        blocks_mb,
        fs.groups.len(),
        fs.gdt_blocks(),
        fs.block_size(),
        fs.sb.s_inode_size,
        fs.sb.s_inodes_count,
        fs.sb.s_blocks_per_group,
        mode_str,
        state_str,
        EXT2_MAGIC
    );
    ostd::fb_println!(
        "[ext2] {} montado en {} ({} MiB {}, {} grp)",
        dev_path,
        EXT2_MOUNT_POINT,
        blocks_mb,
        mode_str,
        fs.groups.len()
    );
    *EXT2_FS.lock() = Some(fs);
    true
}
