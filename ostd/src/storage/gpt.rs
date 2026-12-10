//! UEFI GUID Partition Table (GPT) Parser, IEEE CRC32 Verifier & Safe Blank Initializer (`ostd::storage::gpt`).
//!
//! Protects existing disks strictly: GPT creation only proceeds when LBA 0 and LBA 1
//! are completely zeroed, preserving SATA DiskFS and any pre-existing partition layouts.

use alloc::vec;
use alloc::vec::Vec;

use super::block::{
    device_total_sectors, is_device_ready, read_device_sectors_cached,
    write_device_sectors_writeback, BlockDeviceId, BLOCK_SECTOR_SIZE,
};
use super::cache::flush_device;
use crate::sync::SpinLock;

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

const GPT_ENTRY_SIZE: usize = 128;
const GPT_NUM_ENTRIES: usize = 128;
const GPT_ARRAY_SECTORS: usize = (GPT_NUM_ENTRIES * GPT_ENTRY_SIZE) / BLOCK_SECTOR_SIZE; // 32
const MIN_GPT_DISK_SECTORS: u64 = 16384; // >= 8 MiB
const GPT_FIRST_PART_LBA: u64 = 2048;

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

fn verify_gpt_header_crc(hdr: &[u8; BLOCK_SECTOR_SIZE]) -> Option<usize> {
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

/// Parses valid UEFI GPT partition entries from hardware block device `dev`.
pub fn parse_gpt_partitions(dev: BlockDeviceId) -> Vec<BlockPartition> {
    read_primary_gpt(dev).map_or_else(Vec::new, |gpt| gpt.parts)
}

struct PrimaryGpt {
    header: [u8; BLOCK_SECTOR_SIZE],
    entries: Vec<u8>,
    parts: Vec<BlockPartition>,
}

fn read_primary_gpt(dev: BlockDeviceId) -> Option<PrimaryGpt> {
    let mut parts = Vec::new();
    if !is_device_ready(dev) {
        return None;
    }
    let total_sectors = device_total_sectors(dev);
    if total_sectors < 68 {
        return None;
    }

    let mut hdr = [0u8; BLOCK_SECTOR_SIZE];
    if read_device_sectors_cached(dev, 1, 1, &mut hdr).is_err() || verify_gpt_header_crc(&hdr).is_none() {
        return None;
    }

    let entry_lba = u64::from_le_bytes([
        hdr[72], hdr[73], hdr[74], hdr[75], hdr[76], hdr[77], hdr[78], hdr[79],
    ]);
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().ok()?) as usize;
    let entry_size = u32::from_le_bytes([hdr[84], hdr[85], hdr[86], hdr[87]]) as usize;
    let expected_entries_crc = u32::from_le_bytes([hdr[88], hdr[89], hdr[90], hdr[91]]);
    let first_usable = u64::from_le_bytes(hdr[40..48].try_into().ok()?);
    let last_usable = u64::from_le_bytes(hdr[48..56].try_into().ok()?);
    let backup_lba = u64::from_le_bytes(hdr[32..40].try_into().ok()?);
    if entry_lba < 2
        || num_entries == 0
        || num_entries > GPT_NUM_ENTRIES
        || entry_size != GPT_ENTRY_SIZE
        || first_usable > last_usable
        || last_usable >= backup_lba
        || backup_lba >= total_sectors
    {
        return None;
    }

    let sectors_to_scan = (num_entries * GPT_ENTRY_SIZE).div_ceil(BLOCK_SECTOR_SIZE);
    if entry_lba.checked_add(sectors_to_scan as u64)? > first_usable {
        return None;
    }
    let mut entries_buf = vec![0u8; sectors_to_scan * BLOCK_SECTOR_SIZE];
    for (batch, slice) in entries_buf.chunks_mut(8 * BLOCK_SECTOR_SIZE).enumerate() {
        read_device_sectors_cached(dev, entry_lba + (8 * batch) as u64, slice.len() / BLOCK_SECTOR_SIZE, slice).ok()?;
    }
    if crc32_ieee(&entries_buf[..num_entries * GPT_ENTRY_SIZE]) != expected_entries_crc {
        return None;
    }

    for entry_idx in 0..num_entries {
        let off = entry_idx * GPT_ENTRY_SIZE;
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&entries_buf[off..off + 16]);
        if type_guid.iter().all(|&b| b == 0) {
            continue;
        }
        let first_lba = u64::from_le_bytes([
            entries_buf[off + 32], entries_buf[off + 33], entries_buf[off + 34], entries_buf[off + 35],
            entries_buf[off + 36], entries_buf[off + 37], entries_buf[off + 38], entries_buf[off + 39],
        ]);
        let last_lba = u64::from_le_bytes([
            entries_buf[off + 40], entries_buf[off + 41], entries_buf[off + 42], entries_buf[off + 43],
            entries_buf[off + 44], entries_buf[off + 45], entries_buf[off + 46], entries_buf[off + 47],
        ]);
        if last_lba < first_lba || first_lba < first_usable || last_lba > last_usable
            || parts.iter().any(|p: &BlockPartition| first_lba < p.start_lba + p.total_sectors && p.start_lba <= last_lba)
        {
            return None;
        }
        parts.push(BlockPartition {
            dev,
            index: (entry_idx + 1) as u8,
            start_lba: first_lba,
            total_sectors: last_lba - first_lba + 1,
            type_guid,
            is_gpt: true,
        });
    }
    Some(PrimaryGpt { header: hdr, entries: entries_buf, parts })
}

fn build_gpt_header(
    my_lba: u64,
    alt_lba: u64,
    first_usable: u64,
    last_usable: u64,
    disk_guid: &[u8; 16],
    entry_lba: u64,
    entries_crc32: u32,
) -> [u8; BLOCK_SECTOR_SIZE] {
    let mut hdr = [0u8; BLOCK_SECTOR_SIZE];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    hdr[24..32].copy_from_slice(&my_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&alt_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable.to_le_bytes());
    hdr[56..72].copy_from_slice(disk_guid);
    hdr[72..80].copy_from_slice(&entry_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&(GPT_NUM_ENTRIES as u32).to_le_bytes());
    hdr[84..88].copy_from_slice(&(GPT_ENTRY_SIZE as u32).to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc32.to_le_bytes());
    let hcrc = crc32_ieee(&hdr[0..92]);
    hdr[16..20].copy_from_slice(&hcrc.to_le_bytes());
    hdr
}

fn encode_utf16le_name(dst: &mut [u8], name: &str) {
    dst.fill(0);
    for (i, ch) in name.bytes().enumerate() {
        let off = i * 2;
        if off + 1 >= dst.len() {
            break;
        }
        dst[off] = ch;
    }
}

fn set_gpt_entry(
    entries: &mut [u8],
    slot: usize,
    type_guid: &[u8; 16],
    part_guid: &[u8; 16],
    first_lba: u64,
    last_lba: u64,
    name: &str,
) {
    let base = slot * GPT_ENTRY_SIZE;
    entries[base..base + GPT_ENTRY_SIZE].fill(0);
    entries[base..base + 16].copy_from_slice(type_guid);
    entries[base + 16..base + 32].copy_from_slice(part_guid);
    entries[base + 32..base + 40].copy_from_slice(&first_lba.to_le_bytes());
    entries[base + 40..base + 48].copy_from_slice(&last_lba.to_le_bytes());
    encode_utf16le_name(&mut entries[base + 56..base + 128], name);
}

fn write_gpt_tables(
    dev: BlockDeviceId,
    total_sectors: u64,
    pmbr: Option<&[u8; BLOCK_SECTOR_SIZE]>,
    entries: &[u8],
    disk_guid: &[u8; 16],
) -> Result<u32, &'static str> {
    let first_usable = 34u64;
    let last_usable = total_sectors - 34;
    let entries_crc32 = crc32_ieee(entries);
    let backup_hdr_lba = total_sectors - 1;
    let backup_entries_lba = total_sectors - 33;

    let primary_hdr = build_gpt_header(
        1,
        backup_hdr_lba,
        first_usable,
        last_usable,
        disk_guid,
        2,
        entries_crc32,
    );
    let backup_hdr = build_gpt_header(
        backup_hdr_lba,
        1,
        first_usable,
        last_usable,
        disk_guid,
        backup_entries_lba,
        entries_crc32,
    );

    if let Some(mbr) = pmbr {
        write_device_sectors_writeback(dev, 0, 1, mbr)?;
    }
    write_device_sectors_writeback(dev, 1, 1, &primary_hdr)?;
    for s in 0..GPT_ARRAY_SECTORS {
        let off = s * BLOCK_SECTOR_SIZE;
        let sec: &[u8; BLOCK_SECTOR_SIZE] = entries[off..off + BLOCK_SECTOR_SIZE]
            .try_into()
            .map_err(|_| "Longitud invalida en array de entradas GPT")?;
        write_device_sectors_writeback(dev, 2 + s as u64, 1, sec)?;
        write_device_sectors_writeback(dev, backup_entries_lba + s as u64, 1, sec)?;
    }
    write_device_sectors_writeback(dev, backup_hdr_lba, 1, &backup_hdr)?;
    flush_device(dev)?;
    scan_all_partitions();
    Ok(entries_crc32)
}

/// Safely creates a protective MBR + primary & backup UEFI GPT layout ONLY when LBA 0 and LBA 1
/// are completely blank zeros.
///
/// On disks `>= 64 MiB` (`131072` sectors), creates two GPT partitions:
/// - `p1`: Microsoft Basic Data (`FAT32`, `"FIPSOS_NVME0"`) at `2048 .. (total_sectors/2 - 1)`
/// - `p2`: Linux Filesystem Data (`ext2`, `"FIPSOS_EXT2"`) at `total_sectors/2 .. (total_sectors - 34)`
pub fn init_gpt_single_partition_if_blank(dev: BlockDeviceId) -> Result<Option<BlockPartition>, &'static str> {
    if !is_device_ready(dev) {
        return Ok(None);
    }
    let total_sectors = device_total_sectors(dev);
    if total_sectors < MIN_GPT_DISK_SECTORS || total_sectors <= GPT_FIRST_PART_LBA + 128 {
        return Err("Disco demasiado pequeno para tabla GPT");
    }

    let mut lba0 = [0u8; BLOCK_SECTOR_SIZE];
    let mut lba1 = [0u8; BLOCK_SECTOR_SIZE];
    read_device_sectors_cached(dev, 0, 1, &mut lba0)?;
    read_device_sectors_cached(dev, 1, 1, &mut lba1)?;
    if !lba0.iter().all(|&b| b == 0) || !lba1.iter().all(|&b| b == 0) {
        return Ok(None);
    }

    let mut pmbr = [0u8; BLOCK_SECTOR_SIZE];
    let pmbr_len = total_sectors.saturating_sub(1).min(0xFFFF_FFFF) as u32;
    pmbr[446 + 1..446 + 4].copy_from_slice(&[0x00, 0x02, 0x00]);
    pmbr[446 + 4] = 0xEE;
    pmbr[446 + 5..446 + 8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    pmbr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
    pmbr[446 + 12..446 + 16].copy_from_slice(&pmbr_len.to_le_bytes());
    pmbr[510] = 0x55;
    pmbr[511] = 0xAA;

    let last_usable = total_sectors - 34;
    let disk_guid: [u8; 16] = [
        0x53, 0x50, 0x49, 0x46, 0x37, 0x30, 0x44, 0x4B,
        0x80, 0x01, 0x4E, 0x56, 0x4D, 0x45, 0x30, 0x31,
    ];
    let p1_guid: [u8; 16] = [
        0x4E, 0x56, 0x4D, 0x45, 0x30, 0x50, 0x31, 0x00,
        0x80, 0x01, 0x46, 0x49, 0x50, 0x53, 0x69, 0x01,
    ];
    let p2_guid: [u8; 16] = [
        0x4E, 0x56, 0x4D, 0x45, 0x30, 0x50, 0x32, 0x00,
        0x80, 0x02, 0x46, 0x49, 0x50, 0x53, 0x70, 0x02,
    ];

    let mut entries = vec![0u8; GPT_ARRAY_SECTORS * BLOCK_SECTOR_SIZE];
    let dual = total_sectors >= 131_072;
    let p1_last = if dual { (total_sectors / 2) - 1 } else { last_usable };
    set_gpt_entry(
        &mut entries,
        0,
        &GUID_MS_BASIC_DATA,
        &p1_guid,
        GPT_FIRST_PART_LBA,
        p1_last,
        "FIPSOS_NVME0",
    );
    if dual {
        let p2_first = total_sectors / 2;
        set_gpt_entry(
            &mut entries,
            1,
            &GUID_LINUX_FS,
            &p2_guid,
            p2_first,
            last_usable,
            "FIPSOS_EXT2",
        );
    }

    let entries_crc32 = write_gpt_tables(dev, total_sectors, Some(&pmbr), &entries, &disk_guid)?;
    let dev_name = match dev {
        BlockDeviceId::Sata0 => "sda",
        BlockDeviceId::Nvme0n1 => "nvme0n1",
        BlockDeviceId::Usb0 => "usb0",
    };
    crate::early_println!(
        "[GPT] Tabla UEFI GPT en {} (p1={}..{}, p2={}..{}, CRC32={:#x})",
        dev_name,
        GPT_FIRST_PART_LBA,
        p1_last,
        if dual { total_sectors / 2 } else { 0 },
        if dual { last_usable } else { 0 },
        entries_crc32
    );
    Ok(find_partition(dev, 1))
}

/// Ensures a `GUID_LINUX_FS` partition exists on `dev` when the existing GPT leaves >= 16 MiB unallocated.
pub fn ensure_linux_fs_partition(dev: BlockDeviceId) -> Result<Option<BlockPartition>, &'static str> {
    if !is_device_ready(dev) {
        return Ok(None);
    }
    let Some(PrimaryGpt { header: hdr, mut entries, parts: existing }) = read_primary_gpt(dev) else {
        return Ok(None);
    };
    if let Some(p) = existing.iter().copied().find(|p| p.type_guid == GUID_LINUX_FS) {
        return Ok(Some(p));
    }

    let total_sectors = device_total_sectors(dev);
    if total_sectors < MIN_GPT_DISK_SECTORS {
        return Ok(None);
    }

    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&hdr[56..72]);
    let entry_lba = u64::from_le_bytes([
        hdr[72], hdr[73], hdr[74], hdr[75], hdr[76], hdr[77], hdr[78], hdr[79],
    ]);
    let num_entries = u32::from_le_bytes([hdr[80], hdr[81], hdr[82], hdr[83]]) as usize;
    let entry_size = u32::from_le_bytes([hdr[84], hdr[85], hdr[86], hdr[87]]) as usize;
    let last_usable = total_sectors - 34;
    if entry_lba != 2
        || entry_size != GPT_ENTRY_SIZE
        || num_entries != GPT_NUM_ENTRIES
        || hdr[32..40] != (total_sectors - 1).to_le_bytes()
        || hdr[40..48] != 34u64.to_le_bytes()
        || hdr[48..56] != last_usable.to_le_bytes()
    {
        return Ok(None);
    }

    let max_end = existing
        .iter()
        .map(|p| p.start_lba.saturating_add(p.total_sectors))
        .max()
        .unwrap_or(GPT_FIRST_PART_LBA);
    let next_start = max_end.div_ceil(2048).saturating_mul(2048);
    if next_start.saturating_add(32768) > last_usable {
        return Ok(None);
    }

    let free_slot = (0..GPT_NUM_ENTRIES)
        .find(|&idx| entries[idx * GPT_ENTRY_SIZE..idx * GPT_ENTRY_SIZE + 16].iter().all(|&b| b == 0))
        .ok_or("Sin ranuras libres en tabla GPT")?;
    let p2_guid: [u8; 16] = [
        0x4E, 0x56, 0x4D, 0x45, 0x30, 0x50, 0x32, 0x00,
        0x80, 0x02, 0x46, 0x49, 0x50, 0x53, 0x70, (free_slot + 1) as u8,
    ];
    set_gpt_entry(
        &mut entries,
        free_slot,
        &GUID_LINUX_FS,
        &p2_guid,
        next_start,
        last_usable,
        "FIPSOS_EXT2",
    );

    let crc = write_gpt_tables(dev, total_sectors, None, &entries, &disk_guid)?;
    crate::early_println!(
        "[GPT] Particion Linux p{} agregada ({}..{}, CRC32={:#x})",
        free_slot + 1,
        next_start,
        last_usable,
        crc
    );
    Ok(find_partition(dev, (free_slot + 1) as u8))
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
    // Skip protective MBR (type 0xEE belongs to UEFI GPT).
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
        if parts.iter().any(|p: &BlockPartition| start_lba < p.start_lba + p.total_sectors
            && p.start_lba < start_lba + count)
        {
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

/// Matches a GPT disk UUID against the CRC-validated primary headers.
pub fn find_disk_by_guid(guid: &[u8; 16]) -> Option<BlockDeviceId> {
    [BlockDeviceId::Sata0, BlockDeviceId::Nvme0n1].into_iter().find(|&dev| {
        let mut header = [0; BLOCK_SECTOR_SIZE];
        is_device_ready(dev)
            && read_device_sectors_cached(dev, 1, 1, &mut header).is_ok()
            && verify_gpt_header_crc(&header).is_some()
            && &header[56..72] == guid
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
