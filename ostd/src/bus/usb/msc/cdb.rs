/// Encodes a SCSI `READ(10)`/`WRITE(10)` or `READ(16)`/`WRITE(16)` CDB depending on LBA/block width.
pub(crate) fn encode_scsi_rw_cdb(is_write: bool, lba: u64, blocks: u32, force_16: bool) -> ([u8; 16], usize) {
    let mut cdb = [0u8; 16];
    let needs_16 = force_16
        || lba > u64::from(u32::MAX)
        || blocks > u32::from(u16::MAX)
        || lba.saturating_add(u64::from(blocks.saturating_sub(1))) > u64::from(u32::MAX);
    if needs_16 {
        cdb[0] = if is_write { 0x8A } else { 0x88 }; // WRITE(16) / READ(16)
        cdb[2..10].copy_from_slice(&lba.to_be_bytes());
        cdb[10..14].copy_from_slice(&blocks.to_be_bytes());
        (cdb, 16)
    } else {
        cdb[0] = if is_write { 0x2A } else { 0x28 }; // WRITE(10) / READ(10)
        cdb[2..6].copy_from_slice(&(lba as u32).to_be_bytes());
        cdb[7..9].copy_from_slice(&(blocks as u16).to_be_bytes());
        (cdb, 10)
    }
}
