#![forbid(unsafe_code)]

//! Auto-inicialización segura de particiones FAT32 (`linux_abi::fat32::format`).
//! Respeta `LBA 0..2047` (DiskFS en `/dev/sda`), soporta volúmenes GPT NVMe (`/mnt/nvme0`)
//! y nunca sobrescribe datos externos no-FAT32.

use alloc::vec;
use ostd::storage::{
    device_total_sectors, flush_device_cache, is_device_ready, read_device_sectors_cached,
    write_device_sectors_writeback, BlockDeviceId, BlockPartition,
};

use super::partition::is_fat32_boot_sector;

pub const FAT32_DEFAULT_START_LBA: u64 = 2048;
const MIN_FORMAT_TOTAL_SECTORS: u64 = 16384; // >= 8 MiB
const MAX_AUTO_FAT32_SECTORS: u64 = 262_144; // 128 MiB

fn write_zero_span_on(dev: BlockDeviceId, abs_lba: u64, total_sectors: u64) -> Result<(), &'static str> {
    let zero_sec = [0u8; 512];
    for s in 0..total_sectors {
        write_device_sectors_writeback(dev, abs_lba + s, 1, &zero_sec)?;
    }
    Ok(())
}

#[inline]
fn primary_fat0_device() -> Option<BlockDeviceId> {
    if is_device_ready(BlockDeviceId::Sata0) {
        Some(BlockDeviceId::Sata0)
    } else if is_device_ready(BlockDeviceId::Nvme0n1) {
        Some(BlockDeviceId::Nvme0n1)
    } else {
        None
    }
}

/// Formats a clean FAT32 volume inside `[start_lba, start_lba + part_sectors)` on `dev`
/// via the kernel block cache and commits all dirty sectors with `flush_device_cache(dev)`.
pub fn format_fat32_on_span(
    dev: BlockDeviceId,
    start_lba: u64,
    part_sectors: u32,
    label: &[u8; 11],
) -> Result<(), &'static str> {
    if part_sectors < 1024 {
        return Err("Geometria FAT32 demasiado pequena");
    }
    let spc: u8 = 8; // 4 KiB clusters
    let reserved: u16 = 32;
    let num_fats: u8 = 2;
    let max_clus = (part_sectors - reserved as u32) / (spc as u32);
    let fat_sz32 = ((max_clus + 2) * 4).div_ceil(512).max(1);
    let fat_begin_rel = reserved as u64;
    let cluster_begin_rel = fat_begin_rel + (num_fats as u64) * (fat_sz32 as u64);
    if cluster_begin_rel + (spc as u64) >= part_sectors as u64 {
        return Err("Geometria insuficiente para raiz FAT32");
    }
    let data_clusters = ((part_sectors as u64 - cluster_begin_rel) / (spc as u64)) as u32;
    if data_clusters < 64 {
        return Err("Clusters insuficientes para volumen FAT32");
    }

    let mut vbr = [0u8; 512];
    vbr[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    vbr[3..11].copy_from_slice(b"FIPSOS69");
    vbr[11..13].copy_from_slice(&512u16.to_le_bytes());
    vbr[13] = spc;
    vbr[14..16].copy_from_slice(&reserved.to_le_bytes());
    vbr[16] = num_fats;
    vbr[21] = 0xF8;
    vbr[24..26].copy_from_slice(&63u16.to_le_bytes());
    vbr[26..28].copy_from_slice(&255u16.to_le_bytes());
    vbr[28..32].copy_from_slice(&(start_lba as u32).to_le_bytes());
    vbr[32..36].copy_from_slice(&part_sectors.to_le_bytes());
    vbr[36..40].copy_from_slice(&fat_sz32.to_le_bytes());
    vbr[44..48].copy_from_slice(&2u32.to_le_bytes());
    vbr[48..50].copy_from_slice(&1u16.to_le_bytes());
    vbr[50..52].copy_from_slice(&6u16.to_le_bytes());
    vbr[64] = 0x80;
    vbr[66] = 0x29;
    vbr[67..71].copy_from_slice(&0x2026_0609u32.to_le_bytes());
    vbr[71..82].copy_from_slice(label);
    vbr[82..90].copy_from_slice(b"FAT32   ");
    vbr[510] = 0x55;
    vbr[511] = 0xAA;

    let mut fsinfo = [0u8; 512];
    fsinfo[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
    fsinfo[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
    fsinfo[488..492].copy_from_slice(&data_clusters.saturating_sub(1).to_le_bytes());
    fsinfo[492..496].copy_from_slice(&3u32.to_le_bytes());
    fsinfo[510] = 0x55;
    fsinfo[511] = 0xAA;

    write_zero_span_on(dev, start_lba, reserved as u64)?;
    write_device_sectors_writeback(dev, start_lba, 1, &vbr)?;
    write_device_sectors_writeback(dev, start_lba + 1, 1, &fsinfo)?;
    write_device_sectors_writeback(dev, start_lba + 6, 1, &vbr)?;
    write_device_sectors_writeback(dev, start_lba + 7, 1, &fsinfo)?;

    let mut fat_sec0 = [0u8; 512];
    fat_sec0[0..4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
    fat_sec0[4..8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    fat_sec0[8..12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

    let fat1_lba = start_lba + fat_begin_rel;
    let fat2_lba = fat1_lba + fat_sz32 as u64;
    write_zero_span_on(dev, fat1_lba, fat_sz32 as u64)?;
    write_device_sectors_writeback(dev, fat1_lba, 1, &fat_sec0)?;
    write_zero_span_on(dev, fat2_lba, fat_sz32 as u64)?;
    write_device_sectors_writeback(dev, fat2_lba, 1, &fat_sec0)?;

    let root_lba = start_lba + cluster_begin_rel;
    let mut root_buf = vec![0u8; (spc as usize) * 512];
    root_buf[0..11].copy_from_slice(label);
    root_buf[11] = 0x08; // ATTR_VOLUME_ID
    write_device_sectors_writeback(dev, root_lba, spc as usize, &root_buf)?;
    let _ = flush_device_cache(dev)?;
    Ok(())
}

/// Formats a clean FAT32 volume starting at `LBA 2048` on `/dev/sda` when safe to initialize.
pub fn auto_format_fat32_at_lba2048() -> Result<(), &'static str> {
    let dev = primary_fat0_device().ok_or("Almacenamiento SATA/NVMe no listo")?;
    if crate::diskfs::is_protected_mode() {
        return Err("Modo protegido activo: disco externo no se formatea");
    }

    let mut lba0 = [0u8; 512];
    let mut lba1 = [0u8; 512];
    read_device_sectors_cached(dev, 0, 1, &mut lba0)?;
    let _ = read_device_sectors_cached(dev, 1, 1, &mut lba1);

    if crate::diskfs::is_external_gpt_or_mbr(&lba0, &lba1) {
        return Err("Tabla GPT/MBR externa detectada: formateo FAT32 omitido");
    }
    let is_diskfs = lba0.starts_with(b"FIPSOS_DISKFS_V2");
    let is_blank = lba0.iter().all(|&b| b == 0);
    if !is_diskfs && !is_blank {
        return Err("Firma desconocida en LBA 0: formateo FAT32 omitido");
    }

    let total_sectors = device_total_sectors(dev);
    if total_sectors < MIN_FORMAT_TOTAL_SECTORS || total_sectors <= FAT32_DEFAULT_START_LBA + 128 {
        return Err("Disco demasiado pequeno para particion FAT32 auto-inicializada");
    }

    let mut existing_vbr = [0u8; 512];
    if read_device_sectors_cached(dev, FAT32_DEFAULT_START_LBA, 1, &mut existing_vbr).is_ok()
        && is_fat32_boot_sector(&existing_vbr)
    {
        return Ok(());
    }

    let part_sectors = (total_sectors - FAT32_DEFAULT_START_LBA).min(MAX_AUTO_FAT32_SECTORS) as u32;
    format_fat32_on_span(dev, FAT32_DEFAULT_START_LBA, part_sectors, b"FIPSOS_FAT0")?;
    ostd::early_println!(
        "[FAT32] Auto-inicializado limpio en LBA {} ({} MiB) preservando DiskFS LBA 0..2047",
        FAT32_DEFAULT_START_LBA,
        (part_sectors as u64 * 512) / (1024 * 1024)
    );
    Ok(())
}

/// Safely initializes FAT32 inside GPT Partition 1 on `Nvme0n1` only if blank (never overwrites non-FAT32 data).
pub fn auto_format_nvme_gpt_fat32(part: &BlockPartition) -> Result<(), &'static str> {
    if part.dev != BlockDeviceId::Nvme0n1 || part.total_sectors < 4096 {
        return Err("Particion GPT NVMe invalida");
    }
    let mut existing_vbr = [0u8; 512];
    read_device_sectors_cached(BlockDeviceId::Nvme0n1, part.start_lba, 1, &mut existing_vbr)?;
    if is_fat32_boot_sector(&existing_vbr) {
        return Ok(());
    }
    if !existing_vbr.iter().all(|&b| b == 0) {
        return Err("Particion NVMe contiene datos no-FAT32: formateo omitido");
    }
    let part_sectors = part.total_sectors.min(MAX_AUTO_FAT32_SECTORS) as u32;
    format_fat32_on_span(BlockDeviceId::Nvme0n1, part.start_lba, part_sectors, b"FIPSOS_NVME")
}

/// Seeds `/mnt/fat0/{fipsos.txt, hello.lua, seq_model.fnn}` when absent (skipped on installed ESP).
pub fn seed_default_files() {
    if super::stat_path("/mnt/fat0/fipsos_installed.cfg").is_some() {
        return;
    }
    if super::stat_path("/mnt/fat0/fipsos.txt").is_none() {
        let _ = super::write_file("/mnt/fat0/fipsos.txt", b"FipSOs v7.5 FAT32 OK (LBA 2048)\n");
    }
    if super::stat_path("/mnt/fat0/hello.lua").is_none() {
        let _ = super::write_file("/mnt/fat0/hello.lua", b"print(\"FipSOs v7.5 Lua on FAT32 OK\")\n");
    }
    if super::stat_path("/mnt/fat0/seq_model.fnn").is_none() {
        let mut model = alloc::vec::Vec::with_capacity(20 + 108 * 4);
        for word in [0x324E_4E46u32, 8, 8, 4, 0] {
            model.extend_from_slice(&word.to_le_bytes());
        }
        for i in 0..108i32 {
            let w = ((i * 7 - 35) as f32) * 0.02;
            model.extend_from_slice(&w.to_le_bytes());
        }
        let _ = super::write_file("/mnt/fat0/seq_model.fnn", &model);
    }
}

/// Seeds `/mnt/nvme0/nvme_ready.txt` and flushes the NVMe cache cleanly.
pub fn seed_nvme_default_files() {
    if !super::is_nvme_mounted() {
        return;
    }
    if super::stat_path("/mnt/nvme0/nvme_ready.txt").is_none() {
        let _ = super::write_file(
            "/mnt/nvme0/nvme_ready.txt",
            b"FipSOs v7.5 NVMe GPT FAT32 Volume OK\n",
        );
    }
    let _ = flush_device_cache(BlockDeviceId::Nvme0n1);
}
