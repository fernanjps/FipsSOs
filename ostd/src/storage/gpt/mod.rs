//! UEFI GUID Partition Table (GPT) Parser, Backup GPT Fallback & IEEE CRC32 Verifier
//! (`ostd::storage::gpt`).

use alloc::vec;
use alloc::vec::Vec;

use super::block::{
    device_total_sectors, is_device_ready, read_device_sectors_cached, BlockDeviceId,
    BLOCK_SECTOR_SIZE,
};
use crate::sync::SpinLock;

pub mod format;
pub use format::{ensure_linux_fs_partition, init_gpt_single_partition_if_blank};

/// Microsoft Basic Data (`EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`) in mixed-endian GPT encoding.
pub const GUID_MS_BASIC_DATA: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

/// EFI System Partition (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`) in mixed-endian GPT encoding.
pub const GUID_EFI_SYSTEM: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Linux Filesystem Data (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`) in mixed-endian GPT encoding.
pub const GUID_LINUX_FS: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];

pub(super) const GPT_ENTRY_SIZE: usize = 128;
pub(super) const GPT_NUM_ENTRIES: usize = 128;
pub(super) const GPT_MAX_ENTRIES: usize = 1024;
pub(super) const GPT_MAX_ENTRY_SIZE: usize = 1024;

#[derive(Debug, Clone, Copy)]
pub struct BlockPartition {
    pub dev: BlockDeviceId,
    pub index: u8,
    pub start_lba: u64,
    pub total_sectors: u64,
    pub type_guid: [u8; 16],
    pub is_gpt: bool,
}

static GPT_PARTITIONS: SpinLock<Vec<BlockPartition>> = SpinLock::new(Vec::new());

/// Standard IEEE 802.3 CRC-32 (`0xEDB88320`) required by UEFI GPT headers and entry arrays.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

pub(super) fn verify_gpt_header_crc(hdr: &[u8; BLOCK_SECTOR_SIZE]) -> Option<usize> {
    if &hdr[0..8] != b"EFI PART" {
        return None;
    }
    let hdr_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if hdr_size < 92 || hdr_size > BLOCK_SECTOR_SIZE {
        return None;
    }
    let expected = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let mut copy = *hdr;
    copy[16..20].fill(0);
    if crc32_ieee(&copy[..hdr_size]) != expected {
        return None;
    }
    Some(hdr_size)
}

pub(super) struct ParsedGpt {
    pub header: [u8; BLOCK_SECTOR_SIZE],
    pub entries: Vec<u8>,
    pub parts: Vec<BlockPartition>,
}

fn read_gpt_at(dev: BlockDeviceId, hdr_lba: u64, total_sectors: u64, is_backup: bool) -> Option<ParsedGpt> {
    let mut hdr = [0u8; BLOCK_SECTOR_SIZE];
    if read_device_sectors_cached(dev, hdr_lba, 1, &mut hdr).is_err() || verify_gpt_header_crc(&hdr).is_none() {
        return None;
    }

    let my_lba = u64::from_le_bytes(hdr[24..32].try_into().ok()?);
    let alt_lba = u64::from_le_bytes(hdr[32..40].try_into().ok()?);
    let first_usable = u64::from_le_bytes(hdr[40..48].try_into().ok()?);
    let last_usable = u64::from_le_bytes(hdr[48..56].try_into().ok()?);
    let entry_lba = u64::from_le_bytes(hdr[72..80].try_into().ok()?);
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().ok()?) as usize;
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().ok()?) as usize;
    let expected_entries_crc = u32::from_le_bytes(hdr[88..92].try_into().ok()?);

    if my_lba != hdr_lba
        || (is_backup && alt_lba != 1)
        || num_entries == 0
        || num_entries > GPT_MAX_ENTRIES
        || entry_size < GPT_ENTRY_SIZE
        || entry_size > GPT_MAX_ENTRY_SIZE
        || (entry_size % 8) != 0
        || first_usable > last_usable
        || last_usable >= total_sectors
    {
        return None;
    }
    if !is_backup && (alt_lba >= total_sectors || last_usable >= alt_lba) {
        return None;
    }

    let table_bytes = num_entries.checked_mul(entry_size)?;
    let sectors_to_scan = table_bytes.div_ceil(BLOCK_SECTOR_SIZE);
    let entry_end = entry_lba.checked_add(sectors_to_scan as u64)?;
    if entry_end > total_sectors || first_usable < 2 + sectors_to_scan as u64 {
        return None;
    }
    if !is_backup {
        if entry_lba < 2 || entry_end > first_usable {
            return None;
        }
    } else if entry_lba <= last_usable || entry_end > hdr_lba {
        return None;
    }

    let mut entries_buf = vec![0u8; sectors_to_scan * BLOCK_SECTOR_SIZE];
    for (batch, slice) in entries_buf.chunks_mut(8 * BLOCK_SECTOR_SIZE).enumerate() {
        read_device_sectors_cached(
            dev,
            entry_lba + (8 * batch) as u64,
            slice.len() / BLOCK_SECTOR_SIZE,
            slice,
        )
        .ok()?;
    }
    if crc32_ieee(&entries_buf[..table_bytes]) != expected_entries_crc {
        return None;
    }

    let mut parts = Vec::new();
    for entry_idx in 0..num_entries {
        let off = entry_idx * entry_size;
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&entries_buf[off..off + 16]);
        if type_guid.iter().all(|&b| b == 0) {
            continue;
        }
        let first_lba = u64::from_le_bytes(entries_buf[off + 32..off + 40].try_into().ok()?);
        let last_lba = u64::from_le_bytes(entries_buf[off + 40..off + 48].try_into().ok()?);
        if last_lba < first_lba
            || first_lba < first_usable
            || last_lba > last_usable
            || parts
                .iter()
                .any(|p: &BlockPartition| first_lba < p.start_lba + p.total_sectors && p.start_lba <= last_lba)
        {
            return None;
        }
        parts.push(BlockPartition {
            dev,
            index: (entry_idx + 1).min(u8::MAX as usize) as u8,
            start_lba: first_lba,
            total_sectors: last_lba - first_lba + 1,
            type_guid,
            is_gpt: true,
        });
    }
    Some(ParsedGpt {
        header: hdr,
        entries: entries_buf,
        parts,
    })
}

pub(super) fn read_primary_gpt(dev: BlockDeviceId) -> Option<ParsedGpt> {
    if !is_device_ready(dev) {
        return None;
    }
    let total_sectors = device_total_sectors(dev);
    if total_sectors < 68 {
        return None;
    }
    read_gpt_at(dev, 1, total_sectors, false)
}

/// Reads the primary GPT at LBA 1, falling back automatically to the Backup GPT at `total_sectors - 1`
/// if the primary header or entry table is damaged.
pub(super) fn read_valid_gpt(dev: BlockDeviceId) -> Option<ParsedGpt> {
    if !is_device_ready(dev) {
        return None;
    }
    let total_sectors = device_total_sectors(dev);
    if total_sectors < 68 {
        return None;
    }
    if let Some(primary) = read_gpt_at(dev, 1, total_sectors, false) {
        return Some(primary);
    }
    let backup = read_gpt_at(dev, total_sectors - 1, total_sectors, true)?;
    crate::early_println!("[GPT] Fallback a Backup GPT valido en LBA {} ({} particiones)", total_sectors - 1, backup.parts.len());
    Some(backup)
}

/// Parses valid UEFI GPT partition entries from hardware block device `dev` (with Backup GPT fallback).
pub fn parse_gpt_partitions(dev: BlockDeviceId) -> Vec<BlockPartition> {
    read_valid_gpt(dev).map_or_else(Vec::new, |gpt| gpt.parts)
}

/// Parses legacy MBR primary partitions (`0x55AA`, non-GPT, non-DiskFS) from hardware block device `dev`.
pub fn parse_mbr_partitions(dev: BlockDeviceId) -> Vec<BlockPartition> {
    let mut parts = Vec::new();
    if !is_device_ready(dev) {
        return parts;
    }
    let total_sectors = device_total_sectors(dev);
    if total_sectors < 4096 {
        return parts;
    }
    let mut lba0 = [0u8; BLOCK_SECTOR_SIZE];
    if read_device_sectors_cached(dev, 0, 1, &mut lba0).is_err() {
        return parts;
    }
    if lba0[510] != 0x55 || lba0[511] != 0xAA || &lba0[0..8] == b"FIPS_DSK" {
        return parts;
    }
    for i in 0..4 {
        if lba0[446 + i * 16 + 4] == 0xEE {
            return parts;
        }
    }
    for i in 0..4 {
        let off = 446 + i * 16;
        let ptype = lba0[off + 4];
        if ptype == 0 || ptype == 0x05 || ptype == 0x0F {
            continue;
        }
        let start_lba = u32::from_le_bytes([lba0[off + 8], lba0[off + 9], lba0[off + 10], lba0[off + 11]]) as u64;
        let count = u32::from_le_bytes([lba0[off + 12], lba0[off + 13], lba0[off + 14], lba0[off + 15]]) as u64;
        if start_lba == 0 || count < 2048 || start_lba + count > total_sectors {
            continue;
        }
        if parts.iter().any(|p: &BlockPartition| {
            start_lba < p.start_lba + p.total_sectors && p.start_lba < start_lba + count
        }) {
            return Vec::new();
        }
        let type_guid = match ptype {
            0x83 => GUID_LINUX_FS,
            0x0B | 0x0C | 0x0E => GUID_MS_BASIC_DATA,
            _ => [ptype, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        parts.push(BlockPartition {
            dev,
            index: (i + 1) as u8,
            start_lba,
            total_sectors: count,
            type_guid,
            is_gpt: false,
        });
    }
    parts
}

/// Scans all ready block devices (`Sata0`, `Nvme0n1`, `Usb0`) and updates the GPT/MBR partition registry.
pub fn scan_all_partitions() {
    let mut all = Vec::new();
    for dev in [BlockDeviceId::Sata0, BlockDeviceId::Nvme0n1, BlockDeviceId::Usb0] {
        all.extend(scan_device_partitions(dev));
    }
    *GPT_PARTITIONS.lock() = all;
}

fn scan_device_partitions(dev: BlockDeviceId) -> Vec<BlockPartition> {
    let parts = parse_gpt_partitions(dev);
    if parts.is_empty() {
        parse_mbr_partitions(dev)
    } else {
        parts
    }
}

/// Replaces the partition registry for one device after a successful cache flush.
pub fn rescan_device(dev: BlockDeviceId) {
    let parts = scan_device_partitions(dev);
    let mut all = GPT_PARTITIONS.lock();
    all.retain(|part| part.dev != dev);
    all.extend(parts);
}

/// Matches a GPT disk UUID against CRC-validated primary or backup GPT headers across
/// `Sata0`, `Nvme0n1`, and `Usb0`.
pub fn find_disk_by_guid(guid: &[u8; 16]) -> Option<BlockDeviceId> {
    [BlockDeviceId::Sata0, BlockDeviceId::Nvme0n1, BlockDeviceId::Usb0]
        .into_iter()
        .find(|&dev| {
            read_valid_gpt(dev).is_some_and(|gpt| &gpt.header[56..72] == guid)
        })
}

/// Returns all currently discovered GPT partitions.
pub fn list_partitions() -> Vec<BlockPartition> {
    GPT_PARTITIONS.lock().clone()
}

/// Looks up a GPT partition by `(dev, 1-based partition index)`.
pub fn find_partition(dev: BlockDeviceId, index: u8) -> Option<BlockPartition> {
    GPT_PARTITIONS
        .lock()
        .iter()
        .copied()
        .find(|p| p.dev == dev && p.index == index)
}
