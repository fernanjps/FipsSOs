#![forbid(unsafe_code)]

//! Gestión de volúmenes FAT32 montados (`/mnt/fat0`, `/mnt/nvme0`, `/mnt/usb0`),
//! parseo de BPB y lock común de E/S (`FAT32_IO_LOCK`) compartida entre lectores y escritores.

use ostd::storage::BlockDeviceId;
use ostd::sync::{IoMutex, SpinLock, SpinLockGuard};

use super::format;
use super::partition::{self, Fat32Partition, PartitionScheme};

pub use super::paths::{FAT32_MOUNT_POINT, NVME_MOUNT_POINT, USB_MOUNT_POINT};
pub(super) use super::paths::split_mount_path;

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

/// Lock común que serializa lectores (`read_file`, `read_range`, `list_dir`, `stat_path`)
/// y escritores (`write_*`, `truncate`, `mkdir`, `unlink`, `rmdir`, `unmount`) en FAT32 (`L12-19`).
static FAT32_IO_LOCK: IoMutex<()> = IoMutex::new(());

#[inline]
pub(super) fn lock_fat32_io() -> SpinLockGuard<'static, (), false> {
    FAT32_IO_LOCK.lock()
}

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
    let cluster_begin_lba = fat_begin_lba + (num_fats as u64) * (fat_size_sectors as u64);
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
pub fn is_fat32_path(vfs_path: &str) -> bool {
    split_mount_path(vfs_path).is_some()
}

#[inline]
pub fn volume_index_for_path(vfs_path: &str) -> Option<usize> {
    split_mount_path(vfs_path).map(|(idx, _)| idx)
}

/// Comprueba montaje del volumen específico asociado a `vfs_path` (`/mnt/fat0`, `/mnt/nvme0` o `/mnt/usb0`),
/// permitiendo que NVMe y USB funcionen aunque `/mnt/fat0` no esté montado (`L12-19`).
#[inline]
pub fn is_volume_mounted_for_path(vfs_path: &str) -> bool {
    split_mount_path(vfs_path)
        .and_then(|(idx, _)| volume_at(idx))
        .is_some()
}

/// Returns the backing physical `BlockDeviceId` for a mounted FAT32 volume path.
pub fn device_for_path(vfs_path: &str) -> Option<BlockDeviceId> {
    let (idx, _) = split_mount_path(vfs_path)?;
    volume_at(idx).map(|v| v.partition.dev)
}

#[inline]
pub(super) fn volume_at(idx: usize) -> Option<Fat32Volume> {
    if idx == 2 && !ostd::storage::is_device_ready(BlockDeviceId::Usb0) {
        return None;
    }
    FAT32_VOLUMES.lock()[idx]
}

#[inline]
pub(super) fn try_volume_at(idx: usize) -> Result<Fat32Volume, &'static str> {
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
    }
    .ok()?;
    if !ostd::storage::is_storage_ready() {
        ostd::early_println!("[FAT32] Sin disco SATA/NVMe grabable presente, omitiendo montaje /mnt/fat0.");
        return None;
    }
    let part = match boot_disk {
        Some(dev) => partition::detect_fat32_partition_on(dev),
        None => partition::detect_fat32_partition_on(BlockDeviceId::Sata0),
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
    if boot_disk.is_some() || !crate::diskfs::fresh_sata() {
        return None;
    }
    match format::auto_format_fat32_at_lba2048() {
        Ok(()) => {
            let vol = mount_fat32(None)?;
            format::seed_default_files();
            Some(vol)
        }
        Err(reason) => {
            ostd::early_println!("[FAT32] Auto-inicializacion omitida: {}", reason);
            None
        }
    }
}

/// Discovery must never provision an existing disk, even with rw_internal.
pub fn mount_or_init_nvme_gpt() -> Option<Fat32Volume> {
    let part = partition::detect_fat32_partition_on(BlockDeviceId::Nvme0n1)?;
    let vol = parse_bpb(part).ok()?;
    ostd::early_println!("[FAT32] NVMe #{} (LBA={}) montada en {} ({})",
        part.index, part.start_lba, NVME_MOUNT_POINT, mount_mode());
    FAT32_VOLUMES.lock()[1] = Some(vol);
    Some(vol)
}

fn mount_mode() -> &'static str {
    if ostd::boot::internal_rw() { "rw" } else { "ro" }
}

pub fn mount_line(idx: usize) -> alloc::string::String {
    let Some(vol) = volume_at(idx) else { return alloc::string::String::new() };
    let p = vol.partition;
    let (base, sep, mode) = match p.dev {
        BlockDeviceId::Sata0 => ("/dev/sda", "", mount_mode()),
        BlockDeviceId::Nvme0n1 => ("/dev/nvme0n1", "p", mount_mode()),
        BlockDeviceId::Usb0 => ("/dev/usb0", "p", "rw"),
    };
    let suffix = if p.index == 0 { alloc::string::String::new() } else { alloc::format!("{}{}", sep, p.index) };
    alloc::format!("{}{} {} vfat {} 0 0\n", base, suffix,
        [FAT32_MOUNT_POINT, NVME_MOUNT_POINT, USB_MOUNT_POINT][idx], mode)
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
    let _io = lock_fat32_io();
    let mut vols = FAT32_VOLUMES.lock();
    for (idx, slot) in vols.iter_mut().enumerate() {
        if slot.as_ref().is_some_and(|v| v.partition.dev == dev) {
            crate::vfs::page_cache::clear_private_device(2 + idx as u32);
            super::open::unmount(idx);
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
        if p.dev == BlockDeviceId::Usb0 && p.total_sectors >= 64
            && p.type_guid == ostd::storage::gpt::GUID_MS_BASIC_DATA
        {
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
