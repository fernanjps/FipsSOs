//! MADT processors and physical destinations. APIC IDs are not CPU indices.

/// Called for one bounded MADT record. Disabled hotplug slots are not online.
pub fn add_processor(record: &[u8], ids: &mut [u32], count: &mut u8, x2: &mut bool) {
    let (id, flags) = match record {
        [0, 8, _, id, a, b, c, d] => (u32::from(*id), u32::from_le_bytes([*a, *b, *c, *d])),
        [9, 16, _, _, a, b, c, d, e, f, g, h, _, _, _, _] => {
            (u32::from_le_bytes([*a, *b, *c, *d]), u32::from_le_bytes([*e, *f, *g, *h]))
        }
        _ => return,
    };
    if flags & 1 == 0 || id == u32::MAX || (record[0] == 0 && id == 255) { return; }
    *x2 |= record[0] == 9;
    let n = usize::from(*count);
    if n < ids.len() && n < 255 && !ids[..n].contains(&id) {
        ids[n] = id;
        *count += 1;
    }
}

/// Return ICR high and low as one value. Reject broadcast IDs for unicast.
pub fn icr(id: u32, command: u32, x2: bool) -> Option<u64> {
    if id == u32::MAX || (!x2 && id >= 255) { return None; }
    Some((u64::from(id) << if x2 { 32 } else { 56 }) | u64::from(command))
}

/// Reject the entire table before publishing routing data if any record
/// runs past the checksum-validated SDT or cannot advance the cursor.
pub fn madt_records(bytes: &[u8]) -> Option<impl Iterator<Item = &[u8]>> {
    let mut rest = bytes;
    while !rest.is_empty() {
        let len = usize::from(*rest.get(1)?);
        // A short but self-consistent record is still truncated for its type.
        // Unknown records are skippable if the common two-byte header is valid.
        let min = match rest[0] {
            0 => 8, 1 | 5 => 12, 2 => 10, 9 => 16, _ => 2,
        };
        if len < min || len > rest.len() { return None; }
        rest = &rest[len..];
    }
    let mut rest = bytes;
    Some(core::iter::from_fn(move || {
        let len = usize::from(*rest.get(1)?);
        let (record, tail) = rest.split_at(len);
        rest = tail;
        Some(record)
    }))
}

pub fn wait_idle(mut read: impl FnMut() -> u32, mut expired: impl FnMut() -> bool) -> bool {
    for _ in 0..100_000 {
        if read() & (1 << 12) == 0 { return true; }
        if expired() { break; }
        core::hint::spin_loop();
    }
    false
}

pub fn send_mask(mut mask: u64, mut send: impl FnMut(usize) -> bool) -> bool {
    while mask != 0 {
        let cpu = mask.trailing_zeros() as usize;
        if !send(cpu) { return false; }
        mask &= mask - 1;
    }
    true
}
