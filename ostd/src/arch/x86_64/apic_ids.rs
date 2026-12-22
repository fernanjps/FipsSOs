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
