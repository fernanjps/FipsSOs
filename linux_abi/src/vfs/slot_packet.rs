#![forbid(unsafe_code)]

/// Preserve the two legacy low bytes and publish full little-endian IDs in ABI padding.
pub(super) fn write_cpu_slots(packet: &mut [u8; 192], slots: [u64; 2]) {
    for (cpu, slot) in slots.into_iter().enumerate() {
        let [lo, hi, ..] = slot.to_le_bytes();
        packet[174 + cpu] = lo;
        packet[176 + cpu * 2..178 + cpu * 2].copy_from_slice(&[lo, hi]);
    }
}
