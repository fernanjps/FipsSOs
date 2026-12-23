/// Logical identifier for an independent physical block device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockDeviceId {
    Sata0,
    Nvme0n1,
    Usb0,
}

/// Mount policy is fixed before PCI discovery and the first write-back.
pub fn allow_internal(cmdline: &str) -> bool {
    cmdline.split_ascii_whitespace().any(|t| t == "fipsos.rw_internal=1")
}

pub fn check_write(dev: BlockDeviceId, internal_rw: bool) -> Result<(), i64> {
    if dev == BlockDeviceId::Usb0 || internal_rw { Ok(()) } else { Err(-30) }
}

/// Final dispatch shared by direct writes, cache eviction and writeback.
/// The device operation must remain lazy so rejection cannot submit a command.
pub fn submit_write(dev: BlockDeviceId, internal_rw: bool,
                    issue: impl FnOnce() -> Result<(), &'static str>) -> Result<(), &'static str> {
    check_write(dev, internal_rw).map_err(|_| "EROFS")?;
    issue()
}

pub const LIVE_ORDER: [BlockDeviceId; 3] = [
    BlockDeviceId::Usb0, BlockDeviceId::Nvme0n1, BlockDeviceId::Sata0,
];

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

#[derive(Debug, Clone, Copy)]
pub struct BlockPartition {
    pub dev: BlockDeviceId,
    pub index: u8,
    pub start_lba: u64,
    pub total_sectors: u64,
    pub type_guid: [u8; 16],
    pub is_gpt: bool,
}

/// Only inspect Linux partitions, and only on the installed disk when specified.
/// The callback validates the superblock and metadata without provisioning space.
pub fn find_linux_fs<T>(
    parts: &[BlockPartition], boot: Option<BlockDeviceId>,
    mut probe: impl FnMut(&BlockPartition) -> Option<T>,
) -> Option<T> {
    LIVE_ORDER.into_iter().filter(|dev| boot.is_none_or(|disk| disk == *dev))
        .find_map(|dev| parts.iter()
            .filter(|p| p.dev == dev && p.type_guid == GUID_LINUX_FS)
            .find_map(&mut probe))
}
