#![forbid(unsafe_code)]

//! Driver Nativo FAT32 Multi-Volumen para FipSOs (`/mnt/fat0` SATA + `/mnt/nvme0` NVMe GPT).
//!
//! Libera el SpinLock de tabla antes de invocar E/S en caché o DMA hardware para que las
//! interrupciones MSI (`0x42`/`0x43`) puedan despertar esperas de disco sin bloqueo.

use alloc::vec::Vec;
use ostd::storage::BlockDeviceId;
use ostd::sync::SpinLock;

pub mod dir_ops;
pub mod fat_table;
pub mod format;
pub mod lfn;
pub mod partition;

pub use dir_ops::Fat32Entry;
pub use partition::{Fat32Partition, PartitionScheme};

pub const FAT32_MOUNT_POINT: &str = "/mnt/fat0";
pub const NVME_MOUNT_POINT: &str = "/mnt/nvme0";
pub const USB_MOUNT_POINT: &str = "/mnt/usb0";

/// Parámetros BPB calculados para un volumen FAT32 montado.
#[derive(Debug, Clone, Copy)]
pub struct Fat32Volume {
    pub partition: Fat32Partition,
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub fat_size_sectors: u32,
    pub root_cluster: u32,
    pub fsinfo_sector: u16,
    pub fat_begin_lba: u64,
    pub cluster_begin_lba: u64,
    pub total_clusters: u32,
}

static FAT32_VOLUMES: SpinLock<[Option<Fat32Volume>; 3]> = SpinLock::new([None, None, None]);

fn parse_bpb(partition: Fat32Partition) -> Result<Fat32Volume, &'static str> {
    let mut bpb = [0u8; 512];
    partition::read_part_sector(&partition, 0, &mut bpb)?;
    if !partition::is_fat32_boot_sector(&bpb) {
        return Err("BPB FAT32 invalido");
    }

    let bytes_per_sector = u16::from_le_bytes([bpb[11], bpb[12]]);
    let sectors_per_cluster = bpb[13];
    let reserved_sectors = u16::from_le_bytes([bpb[14], bpb[15]]);
    let num_fats = bpb[16];
    let fat_size_sectors = u32::from_le_bytes([bpb[36], bpb[37], bpb[38], bpb[39]]);
    let root_cluster = u32::from_le_bytes([bpb[44], bpb[45], bpb[46], bpb[47]]) & 0x0FFF_FFFF;
    let fsinfo_sector = u16::from_le_bytes([bpb[48], bpb[49]]);

    let fat_begin_lba = reserved_sectors as u64;
    let cluster_begin_lba =
        fat_begin_lba + (num_fats as u64) * (fat_size_sectors as u64);
    if cluster_begin_lba >= partition.total_sectors {
        return Err("Geometria FAT32 inconsistente con tamano de particion");
    }
    let data_sectors = partition.total_sectors - cluster_begin_lba;
    let total_clusters_u64 = data_sectors / (sectors_per_cluster as u64);
    if total_clusters_u64 < 1 || total_clusters_u64 > 0x0FFF_FFF5 {
        return Err("Cantidad de clusters FAT32 fuera de limites");
    }
    let min_fat_sectors = ((total_clusters_u64 + 2) * 4).div_ceil(512);
    if (fat_size_sectors as u64) < min_fat_sectors {
        return Err("Tabla FAT32 mas pequena que los clusters de datos");
    }
    let total_clusters = total_clusters_u64 as u32;
    if root_cluster < 2 || (root_cluster - 2) >= total_clusters {
        return Err("Cluster raiz FAT32 invalido");
    }

    Ok(Fat32Volume {
        partition,
        bytes_per_sector,
        sectors_per_cluster,
        reserved_sectors,
        num_fats,
        fat_size_sectors,
        root_cluster,
        fsinfo_sector,
        fat_begin_lba,
        cluster_begin_lba,
        total_clusters,
    })
}

#[inline]
fn split_mount_path(vfs_path: &str) -> Option<(usize, &str)> {
    if vfs_path == FAT32_MOUNT_POINT {
        Some((0, ""))
    } else if let Some(rel) = vfs_path.strip_prefix("/mnt/fat0/") {
        Some((0, rel))
    } else if vfs_path == NVME_MOUNT_POINT {
        Some((1, ""))
    } else if let Some(rel) = vfs_path.strip_prefix("/mnt/nvme0/") {
        Some((1, rel))
    } else if vfs_path == USB_MOUNT_POINT {
        Some((2, ""))
    } else if let Some(rel) = vfs_path.strip_prefix("/mnt/usb0/") {
        Some((2, rel))
    } else {
        None
    }
}

#[inline]
pub fn is_fat32_path(vfs_path: &str) -> bool {
    split_mount_path(vfs_path).is_some()
}

/// Returns the backing physical `BlockDeviceId` for a mounted `/mnt/fat0` or `/mnt/nvme0` path.
pub fn device_for_path(vfs_path: &str) -> Option<BlockDeviceId> {
    let (idx, _) = split_mount_path(vfs_path)?;
    volume_at(idx).map(|v| v.partition.dev)
}

#[inline]
fn volume_at(idx: usize) -> Option<Fat32Volume> {
    if idx == 2 && !ostd::storage::is_device_ready(BlockDeviceId::Usb0) {
        return None;
    }
    FAT32_VOLUMES.lock()[idx]
}

#[inline]
fn try_volume_at(idx: usize) -> Result<Fat32Volume, &'static str> {
    if idx == 2 && !ostd::storage::is_device_ready(BlockDeviceId::Usb0) {
        return Err("USB Mass Storage desconectado");
    }
    let guard = FAT32_VOLUMES.try_lock().ok_or("Volumen FAT32 ocupado")?;
    guard[idx].ok_or("Volumen FAT32 no montado")
}

/// Detecta y monta automáticamente la partición FAT32 primaria en `/mnt/fat0`.
fn mount_fat32(boot_disk: Option<BlockDeviceId>) -> Option<Fat32Volume> {
    match boot_disk {
        Some(dev) => partition::invalidate_device_sector_cache(dev),
        None => partition::invalidate_sector_cache(),
    }.ok()?;
    if !ostd::storage::is_storage_ready() {
        ostd::early_println!("[FAT32] Sin disco SATA/NVMe grabable presente, omitiendo montaje /mnt/fat0.");
        return None;
    }
    let part = match boot_disk {
        Some(dev) => partition::detect_fat32_partition_on(dev),
        None => partition::detect_fat32_partition(),
    };
    let Some(part) = part else {
        ostd::early_println!("[FAT32] Sin particion FAT32 valida en disco, omitiendo /mnt/fat0.");
        return None;
    };
    match parse_bpb(part) {
        Ok(vol) => {
            let mib = (vol.partition.total_sectors.saturating_mul(512)) / (1024 * 1024);
            let cluster_bytes = (vol.sectors_per_cluster as u32) * (vol.bytes_per_sector as u32);
            ostd::early_println!(
                "[FAT32] Particion {} #{} (LBA={}, {} MiB, cluster={} B, root_clus={}) montada en {}",
                vol.partition.scheme.as_str(),
                vol.partition.index,
                vol.partition.start_lba,
                mib,
                cluster_bytes,
                vol.root_cluster,
                FAT32_MOUNT_POINT
            );
            ostd::fb_println!(
                "[FAT32] Particion {} montada en {} ({} MiB, cluster={} B)",
                vol.partition.scheme.as_str(),
                FAT32_MOUNT_POINT,
                mib,
                cluster_bytes
            );
            FAT32_VOLUMES.lock()[0] = Some(vol);
            Some(vol)
        }
        Err(e) => {
            ostd::early_println!("[FAT32] Particion omitida: {}", e);
            None
        }
    }
}

/// Monta `/mnt/fat0` o auto-formatea LBA 2048 en discos compatibles.
pub fn mount_or_init(boot_disk: Option<BlockDeviceId>) -> Option<Fat32Volume> {
    if let Some(vol) = mount_fat32(boot_disk) {
        return Some(vol);
    }
    if boot_disk.is_some() || !ostd::storage::is_storage_ready() || crate::diskfs::is_protected_mode() {
        return None;
    }
    match format::auto_format_fat32_at_lba2048() {
        Ok(()) => mount_fat32(None),
        Err(reason) => {
            ostd::early_println!("[FAT32] Auto-inicializacion omitida: {}", reason);
            None
        }
    }
}

/// Inicializa/monta la partición GPT #1 del SSD PCIe NVMe en `/mnt/nvme0` de forma segura.
pub fn mount_or_init_nvme_gpt() -> Option<Fat32Volume> {
    if !ostd::storage::is_device_ready(BlockDeviceId::Nvme0n1) {
        return None;
    }
    let part = match ostd::storage::gpt::find_partition(BlockDeviceId::Nvme0n1, 1) {
        Some(existing) => existing,
        None => match ostd::storage::gpt::init_gpt_single_partition_if_blank(BlockDeviceId::Nvme0n1) {
            Ok(Some(created)) => created,
            Ok(None) => {
                ostd::early_println!("[FAT32] NVMe GPT omitido: disco no esta en blanco o sin particion 1");
                return None;
            }
            Err(e) => {
                ostd::early_println!("[FAT32] NVMe init GPT fallo: {}", e);
                return None;
            }
        },
    };
    if let Err(e) = format::auto_format_nvme_gpt_fat32(&part) {
        ostd::early_println!("[FAT32] NVMe GPT #{} omitido: {}", part.index, e);
        return None;
    }
    let Some(fat_part) = partition::validate_fat32_candidate(
        BlockDeviceId::Nvme0n1,
        PartitionScheme::Gpt,
        part.index,
        part.start_lba,
        part.total_sectors,
    ) else {
        ostd::early_println!("[FAT32] NVMe GPT #{}: VBR FAT32 no valido tras formateo", part.index);
        return None;
    };
    let vol = match parse_bpb(fat_part) {
        Ok(v) => v,
        Err(e) => {
            ostd::early_println!("[FAT32] NVMe GPT #{} BPB error: {}", part.index, e);
            return None;
        }
    };
    let mib = (vol.partition.total_sectors.saturating_mul(512)) / (1024 * 1024);
    ostd::early_println!(
        "[FAT32] Particion GPT NVMe #{} (LBA={}, {} MiB) montada en {}",
        part.index,
        vol.partition.start_lba,
        mib,
        NVME_MOUNT_POINT
    );
    ostd::fb_println!("[FAT32] GPT NVMe #{} montada en {} ({} MiB)", part.index, NVME_MOUNT_POINT, mib);
    FAT32_VOLUMES.lock()[1] = Some(vol);
    Some(vol)
}

pub fn is_mounted() -> bool {
    volume_at(0).is_some()
}

pub fn is_nvme_mounted() -> bool {
    volume_at(1).is_some()
}

pub fn is_usb_mounted() -> bool {
    volume_at(2).is_some()
}

pub fn unmount_device(dev: BlockDeviceId) {
    let mut vols = FAT32_VOLUMES.lock();
    for slot in vols.iter_mut() {
        if slot.as_ref().is_some_and(|v| v.partition.dev == dev) {
            *slot = None;
        }
    }
}

/// Detecta y monta automáticamente una partición FAT32 (GPT, MBR o superfloppy raw en LBA 0)
/// desde USB Mass Storage (`BlockDeviceId::Usb0`) en `/mnt/usb0`.
pub fn mount_usb_fat32() -> Option<Fat32Volume> {
    if !ostd::storage::is_device_ready(BlockDeviceId::Usb0) {
        return None;
    }
    let total_usb = ostd::storage::device_total_sectors(BlockDeviceId::Usb0);
    let mut candidates = alloc::vec::Vec::new();
    for p in ostd::storage::gpt::list_partitions() {
        if p.dev == BlockDeviceId::Usb0 && p.total_sectors >= 64 {
            candidates.push((
                if p.is_gpt { PartitionScheme::Gpt } else { PartitionScheme::Mbr },
                p.index,
                p.start_lba,
                p.total_sectors,
            ));
        }
    }
    if total_usb >= 64 {
        candidates.push((PartitionScheme::Superfloppy, 0, 0, total_usb));
    }

    for (scheme, index, start_lba, sectors) in candidates {
        let Some(fat_part) = partition::validate_fat32_candidate(
            BlockDeviceId::Usb0,
            scheme,
            index,
            start_lba,
            sectors,
        ) else {
            continue;
        };
        if let Ok(vol) = parse_bpb(fat_part) {
            let mib = (vol.partition.total_sectors.saturating_mul(512)) / (1024 * 1024);
            ostd::early_println!(
                "[FAT32] USB Mass Storage ({} #{}, LBA={}, {} MiB) montado en {}",
                vol.partition.scheme.as_str(),
                vol.partition.index,
                vol.partition.start_lba,
                mib,
                USB_MOUNT_POINT
            );
            ostd::fb_println!(
                "[FAT32] USB Mass Storage montado en {} ({} MiB)",
                USB_MOUNT_POINT,
                mib
            );
            FAT32_VOLUMES.lock()[2] = Some(vol);
            ostd::bus::usb::msc::set_mount_info(true, "fat32");
            return Some(vol);
        }
    }
    None
}

pub fn is_dir(vfs_path: &str) -> bool {
    let Some((idx, rel)) = split_mount_path(vfs_path) else {
        return false;
    };
    let Some(vol) = volume_at(idx) else {
        return false;
    };
    if rel.is_empty() {
        return true;
    }
    matches!(dir_ops::resolve_parent_and_entry(&vol, rel), Ok((_, _, Some(e))) if e.is_dir)
}

#[inline]
pub fn volume_index_for_path(vfs_path: &str) -> Option<usize> {
    split_mount_path(vfs_path).map(|(idx, _)| idx)
}

/// Deterministic unique inode number for a FAT32 entry (real cluster chain or FNV-1a for 0-byte files).
pub fn entry_ino(rel_path: &str, first_cluster: u32) -> u64 {
    if first_cluster >= 2 && first_cluster < 0x0FFF_FFF8 {
        (u64::from(first_cluster) << 16) | 1
    } else {
        let mut h = 0xCBF2_9CE4_8422_2325u64;
        for b in rel_path.bytes() {
            h ^= u64::from(b.to_ascii_uppercase());
            h = h.wrapping_mul(0x100_0000_01B3);
        }
        (h | (1u64 << 63)).max(2)
    }
}

pub fn stat_path_ino(vfs_path: &str) -> Option<(bool, usize, u64)> {
    let (idx, rel) = split_mount_path(vfs_path)?;
    let vol = volume_at(idx)?;
    if rel.is_empty() {
        return Some((true, 4096, entry_ino("", vol.root_cluster.max(2))));
    }
    match dir_ops::resolve_parent_and_entry(&vol, rel) {
        Ok((_, _, Some(e))) => Some((e.is_dir, e.size as usize, entry_ino(rel, e.first_cluster))),
        _ => None,
    }
}

pub fn stat_path(vfs_path: &str) -> Option<(bool, usize)> {
    stat_path_ino(vfs_path).map(|(is_dir, sz, _)| (is_dir, sz))
}

pub fn list_dir(vfs_path: &str) -> Vec<Fat32Entry> {
    let Some((idx, rel)) = split_mount_path(vfs_path) else {
        return Vec::new();
    };
    let Some(vol) = volume_at(idx) else {
        return Vec::new();
    };
    let target_clus = if rel.is_empty() {
        vol.root_cluster
    } else {
        match dir_ops::resolve_parent_and_entry(&vol, rel) {
            Ok((_, _, Some(e))) if e.is_dir => {
                if e.first_cluster < 2 || e.first_cluster >= 0x0FFF_FFF8 {
                    vol.root_cluster
                } else {
                    e.first_cluster
                }
            }
            _ => return Vec::new(),
        }
    };
    dir_ops::list_cluster_entries(&vol, target_clus)
        .map(|(_, entries)| entries)
        .unwrap_or_default()
}

pub(crate) use dir_ops::BOOTCFG_RESERVED;

pub fn read_file(vfs_path: &str) -> Result<Vec<u8>, &'static str> {
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = volume_at(idx).ok_or("Volumen FAT32 no montado")?;
    dir_ops::read_file_bytes(&vol, rel, false)
}

pub(crate) fn read_small_file(path: &str, dst: &mut [u8]) -> Result<usize, &'static str> {
    let (idx, rel) = split_mount_path(path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = try_volume_at(idx)?;
    dir_ops::read_small_file(&vol, rel, dst)
}

pub(crate) fn try_read_http_file(vfs_path: &str) -> Result<Vec<u8>, &'static str> {
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = try_volume_at(idx)?;
    dir_ops::read_file_bytes(&vol, rel, true)
}

static FILE_MUTATIONS: ostd::sync::IoMutex<()> = ostd::sync::IoMutex::new(());

pub(super) fn write_mapped_range(vfs_path: &str, offset: usize, data: &[u8]) -> Result<(), &'static str> {
    let _mutation = FILE_MUTATIONS.lock();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = volume_at(idx).ok_or("Volumen FAT32 no montado")?;
    let mut file = dir_ops::read_file_bytes(&vol, rel, false)?;
    let len = file.len().saturating_sub(offset).min(data.len());
    if len == 0 {
        return Ok(());
    }
    file[offset..offset + len].copy_from_slice(&data[..len]);
    dir_ops::write_file_bytes(&vol, rel, &file, false)
}

pub fn write_file(vfs_path: &str, data: &[u8]) -> Result<(), &'static str> {
    let _mutation = FILE_MUTATIONS.lock();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = volume_at(idx).ok_or("Volumen FAT32 no montado")?;
    dir_ops::write_file_bytes(&vol, rel, data, false)
}

pub fn try_write_file(vfs_path: &str, data: &[u8]) -> Result<(), &'static str> {
    let _mutation = FILE_MUTATIONS.lock();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = try_volume_at(idx)?;
    dir_ops::write_file_bytes(&vol, rel, data, false)
}

pub(crate) fn try_write_http_file(vfs_path: &str, data: &[u8]) -> Result<(), &'static str> {
    let _mutation = FILE_MUTATIONS.lock();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = try_volume_at(idx)?;
    dir_ops::write_file_bytes(&vol, rel, data, true)
}

pub fn mkdir(vfs_path: &str) -> Result<(), &'static str> {
    let _mutation = FILE_MUTATIONS.lock();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = volume_at(idx).ok_or("Volumen FAT32 no montado")?;
    dir_ops::create_directory(&vol, rel)
}

pub fn unlink(vfs_path: &str) -> Result<(), &'static str> {
    let _mutation = FILE_MUTATIONS.lock();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = volume_at(idx).ok_or("Volumen FAT32 no montado")?;
    dir_ops::remove_entry(&vol, rel, false)
}

pub fn rmdir(vfs_path: &str) -> Result<(), &'static str> {
    let _mutation = FILE_MUTATIONS.lock();
    let (idx, rel) = split_mount_path(vfs_path).ok_or("Ruta fuera de volumenes FAT32")?;
    let vol = volume_at(idx).ok_or("Volumen FAT32 no montado")?;
    dir_ops::remove_entry(&vol, rel, true)
}
