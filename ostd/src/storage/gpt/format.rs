//! UEFI GPT Safe Blank Initializer & Partition Table Writer (`ostd::storage::gpt::format`).
//!
//! Protects existing disks strictly: GPT creation only proceeds when LBA 0 and LBA 1
//! are completely zeroed, preserving SATA DiskFS and any pre-existing partition layouts.

use alloc::vec;

use super::super::block::{
    device_total_sectors, is_device_ready, read_device_sectors_cached,
    write_device_sectors_writeback, BlockDeviceId, BLOCK_SECTOR_SIZE,
};
use super::super::cache::flush_device;
use super::{
    crc32_ieee, find_partition, read_primary_gpt, scan_all_partitions, BlockPartition, ParsedGpt,
    GPT_ENTRY_SIZE, GPT_NUM_ENTRIES, GUID_LINUX_FS, GUID_MS_BASIC_DATA,
};

const GPT_ARRAY_SECTORS: usize = (GPT_NUM_ENTRIES * GPT_ENTRY_SIZE) / BLOCK_SECTOR_SIZE; // 32
const MIN_GPT_DISK_SECTORS: u64 = 16384; // >= 8 MiB
const GPT_FIRST_PART_LBA: u64 = 2048;

fn generate_unique_guid(dev: BlockDeviceId, total_sectors: u64, salt: u64) -> [u8; 16] {
    let dev_tag: u64 = match dev {
        BlockDeviceId::Sata0 => 0x5341_5441_0000_0001,
        BlockDeviceId::Nvme0n1 => 0x4E56_4D45_0000_0002,
        BlockDeviceId::Usb0 => 0x5553_4230_0000_0003,
    };
    let tsc = crate::time::read_tsc();
    let mut a = tsc ^ total_sectors.rotate_left(13) ^ dev_tag ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    a = a.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    a ^= a >> 31;
    let mut b = (tsc.wrapping_add(salt)) ^ (total_sectors.wrapping_mul(0x94D0_49BB_1331_11EB)) ^ dev_tag.rotate_right(7);
    b = b.wrapping_mul(0x94D0_49BB_1331_11EB);
    b ^= b >> 29;
    let mut guid = [0u8; 16];
    guid[0..8].copy_from_slice(&a.to_le_bytes());
    guid[8..16].copy_from_slice(&b.to_le_bytes());
    // Stamp RFC 4122 version 4 & variant bits
    guid[7] = (guid[7] & 0x0F) | 0x40;
    guid[8] = (guid[8] & 0x3F) | 0x80;
    guid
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
    write_device_sectors_writeback(dev, 2, GPT_ARRAY_SECTORS, entries)?;
    write_device_sectors_writeback(dev, backup_entries_lba, GPT_ARRAY_SECTORS, entries)?;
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

    // A missing primary is not evidence that the disk is blank.
    let mut last = [0u8; BLOCK_SECTOR_SIZE];
    read_device_sectors_cached(dev, total_sectors - 1, 1, &mut last)?;
    if last.iter().any(|&b| b != 0) { return Ok(None); }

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
    let disk_guid = generate_unique_guid(dev, total_sectors, 1);
    let p1_guid = generate_unique_guid(dev, total_sectors, 2);
    let p2_guid = generate_unique_guid(dev, total_sectors, 3);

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
    let Some(ParsedGpt { header: hdr, mut entries, parts: existing }) = read_primary_gpt(dev) else {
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
    let p2_guid = generate_unique_guid(dev, total_sectors, (free_slot as u64) + 10);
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
