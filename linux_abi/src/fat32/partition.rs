#![forbid(unsafe_code)]

//! Parser de Tablas de Particiones Reales (`GPT`, `MBR` y `Superfloppy FAT32`).
//!
//! Delega la cache de sectores en el subsistema unificado `ostd::storage::cache`
//! y la lectura de tablas GPT en `ostd::storage::gpt`, respetando el escudo anti-borrado.

use ostd::storage::{
    device_total_sectors, is_device_ready, read_device_sectors_cached, BlockDeviceId,
};

/// Esquema de particionado detectado en el medio físico.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartitionScheme {
    Gpt,
    Mbr,
    Superfloppy,
}

impl PartitionScheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gpt => "GPT",
            Self::Mbr => "MBR",
            Self::Superfloppy => "Superfloppy",
        }
    }
}

/// Descriptor de partición FAT32 acotada en LBAs de 512 bytes sobre un dispositivo físico.
#[derive(Debug, Clone, Copy)]
pub struct Fat32Partition {
    pub dev: BlockDeviceId,
    pub scheme: PartitionScheme,
    pub index: u8,
    pub start_lba: u64,
    pub total_sectors: u64,
}

/// Invalida las entradas cacheadas del controlador primario al montar/remontar volúmenes.
pub fn invalidate_sector_cache() -> Result<(), &'static str> {
    ostd::storage::cache::invalidate_device(BlockDeviceId::Sata0)
}

/// Invalida las entradas cacheadas de un dispositivo de bloques específico.
pub fn invalidate_device_sector_cache(dev: BlockDeviceId) -> Result<(), &'static str> {
    ostd::storage::cache::invalidate_device(dev)
}

/// Lee un sector de 512 bytes relativo al inicio de la partición FAT32 usando la caché LRU del kernel.
pub fn read_part_sector(
    part: &Fat32Partition,
    rel_lba: u64,
    dst: &mut [u8; 512],
) -> Result<(), &'static str> {
    if rel_lba >= part.total_sectors {
        return Err("Lectura FAT32 fuera de los limites de la particion");
    }
    let abs_lba = part
        .start_lba
        .checked_add(rel_lba)
        .ok_or("Desbordamiento de LBA en lectura FAT32")?;
    read_device_sectors_cached(part.dev, abs_lba, 1, dst)
}

/// Escribe un sector de 512 bytes relativo al inicio de la partición FAT32 vía caché writeback.
pub fn write_part_sector(
    part: &Fat32Partition,
    rel_lba: u64,
    src: &[u8; 512],
) -> Result<(), &'static str> {
    if rel_lba >= part.total_sectors {
        return Err("Escritura FAT32 fuera de los limites de la particion");
    }
    let abs_lba = part
        .start_lba
        .checked_add(rel_lba)
        .ok_or("Desbordamiento de LBA en escritura FAT32")?;
    ostd::storage::write_device_sectors_writeback(part.dev, abs_lba, 1, src)
}

/// Comprueba si un sector de 512 bytes corresponde a un Volume Boot Record (BPB) FAT32 válido.
pub fn is_fat32_boot_sector(sec: &[u8; 512]) -> bool {
    if sec[510] != 0x55 || sec[511] != 0xAA {
        return false;
    }
    if &sec[0x52..0x5A] != b"FAT32   " {
        return false;
    }
    let bytes_per_sec = u16::from_le_bytes([sec[11], sec[12]]);
    let sec_per_clus = sec[13];
    let reserved = u16::from_le_bytes([sec[14], sec[15]]);
    let num_fats = sec[16];
    let fat_sz32 = u32::from_le_bytes([sec[36], sec[37], sec[38], sec[39]]);

    bytes_per_sec == 512
        && sec_per_clus > 0
        && sec_per_clus.is_power_of_two()
        && reserved >= 1
        && (1..=2).contains(&num_fats)
        && fat_sz32 > 0
}

pub(crate) fn validate_fat32_candidate(
    dev: BlockDeviceId,
    scheme: PartitionScheme,
    index: u8,
    start_lba: u64,
    total_sectors: u64,
) -> Option<Fat32Partition> {
    if start_lba == 0 && scheme != PartitionScheme::Superfloppy {
        return None;
    }
    let disk_sectors = device_total_sectors(dev);
    let bounded_sectors = if disk_sectors > 0 {
        if start_lba >= disk_sectors {
            return None;
        }
        total_sectors.min(disk_sectors - start_lba)
    } else {
        total_sectors
    };
    if bounded_sectors < 64 {
        return None;
    }
    let mut vbr = [0u8; 512];
    if read_device_sectors_cached(dev, start_lba, 1, &mut vbr).is_err() {
        return None;
    }
    if !is_fat32_boot_sector(&vbr) {
        return None;
    }
    let vbr_tot32 = u32::from_le_bytes([vbr[32], vbr[33], vbr[34], vbr[35]]) as u64;
    let final_sectors = if vbr_tot32 >= 64 && vbr_tot32 < bounded_sectors {
        vbr_tot32
    } else {
        bounded_sectors
    };
    Some(Fat32Partition {
        dev,
        scheme,
        index,
        start_lba,
        total_sectors: final_sectors,
    })
}

fn probe_gpt(dev: BlockDeviceId) -> Option<Fat32Partition> {
    for p in ostd::storage::gpt::parse_gpt_partitions(dev) {
        if p.type_guid == ostd::storage::gpt::GUID_MS_BASIC_DATA
            || p.type_guid == ostd::storage::gpt::GUID_EFI_SYSTEM
        {
            if let Some(part) = validate_fat32_candidate(
                dev,
                PartitionScheme::Gpt,
                p.index,
                p.start_lba,
                p.total_sectors,
            ) {
                return Some(part);
            }
        }
    }
    None
}

fn probe_mbr(dev: BlockDeviceId, lba0: &[u8; 512]) -> Option<Fat32Partition> {
    for idx in 0..4usize {
        let off = 446 + idx * 16;
        let ptype = lba0[off + 4];
        if !matches!(ptype, 0x0B | 0x0C | 0x0E) {
            continue;
        }
        let start_lba =
            u32::from_le_bytes([lba0[off + 8], lba0[off + 9], lba0[off + 10], lba0[off + 11]]) as u64;
        let sectors =
            u32::from_le_bytes([lba0[off + 12], lba0[off + 13], lba0[off + 14], lba0[off + 15]]) as u64;
        if let Some(part) = validate_fat32_candidate(
            dev,
            PartitionScheme::Mbr,
            (idx + 1) as u8,
            start_lba,
            sectors,
        ) {
            return Some(part);
        }
    }
    None
}

/// Detecta la primera partición FAT32 válida sobre un dispositivo de bloques físico específico.
pub fn detect_fat32_partition_on(dev: BlockDeviceId) -> Option<Fat32Partition> {
    if !is_device_ready(dev) {
        return None;
    }

    let mut lba0 = [0u8; 512];
    if read_device_sectors_cached(dev, 0, 1, &mut lba0).is_err() {
        return None;
    }

    if lba0[510] == 0x55 && lba0[511] == 0xAA {
        if is_fat32_boot_sector(&lba0) {
            let tot16 = u16::from_le_bytes([lba0[19], lba0[20]]) as u64;
            let tot32 = u32::from_le_bytes([lba0[32], lba0[33], lba0[34], lba0[35]]) as u64;
            let total = if tot32 != 0 { tot32 } else { tot16 };
            if let Some(part) = validate_fat32_candidate(dev, PartitionScheme::Superfloppy, 0, 0, total) {
                return Some(part);
            }
        }
        if let Some(part) = probe_gpt(dev) {
            return Some(part);
        }
        if let Some(part) = probe_mbr(dev, &lba0) {
            return Some(part);
        }
    }

    // Híbrido FipSOs en SATA AHCI: LBA 0..2047 reservado para DiskFS y FAT32 en LBA 2048
    if dev == BlockDeviceId::Sata0 {
        let total_disk = device_total_sectors(dev);
        if total_disk > 2048 + 64 {
            let mut vbr = [0u8; 512];
            if read_device_sectors_cached(dev, 2048, 1, &mut vbr).is_ok() && is_fat32_boot_sector(&vbr) {
                let tot32 = u32::from_le_bytes([vbr[32], vbr[33], vbr[34], vbr[35]]) as u64;
                let part_len = if tot32 != 0 { tot32 } else { total_disk - 2048 };
                if let Some(part) =
                    validate_fat32_candidate(dev, PartitionScheme::Mbr, 1, 2048, part_len)
                {
                    return Some(part);
                }
            }
        }
    }

    None
}

/// Detecta la partición FAT32 primaria para `/mnt/fat0` (`Sata0` o fallback a `Nvme0n1`).
pub fn detect_fat32_partition() -> Option<Fat32Partition> {
    let primary = if is_device_ready(BlockDeviceId::Sata0) {
        BlockDeviceId::Sata0
    } else if is_device_ready(BlockDeviceId::Nvme0n1) {
        BlockDeviceId::Nvme0n1
    } else {
        return None;
    };
    detect_fat32_partition_on(primary)
}
