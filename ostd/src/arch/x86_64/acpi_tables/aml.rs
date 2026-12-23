/// Validate the exact mapped range, including a second check of the header.
pub(super) fn valid_sdt(bytes: &[u8], signature: &[u8; 4]) -> bool {
    bytes.len() >= 36 && bytes.starts_with(signature)
        && bytes[4..8] == (bytes.len() as u32).to_le_bytes()
        && bytes.iter().copied().fold(0u8, u8::wrapping_add) == 0
}

fn extended(fadt: &[u8], offset: usize, size: usize) -> Option<&[u8]> {
    if *fadt.get(8)? < 2 { return None; }
    fadt.get(offset..offset.checked_add(size)?)
}

pub(super) fn dsdt_addresses(fadt: &[u8]) -> [u64; 2] {
    let x = extended(fadt, 140, 8).and_then(|v| v.try_into().ok()).map(u64::from_le_bytes);
    let legacy = fadt.get(40..44).and_then(|v| v.try_into().ok()).map(u32::from_le_bytes);
    [x.unwrap_or(0), u64::from(legacy.unwrap_or(0))]
}

pub(super) fn pm1_port(fadt: &[u8], second: bool) -> u32 {
    // X_PM1a/b_CNT_BLK follow the two X_PM1_EVT blocks. The next GAS
    // entries (196 and 208) describe PM2_CNT and PM_TMR, never SLP_EN.
    let (ext, legacy) = if second { (184, 68) } else { (172, 64) };
    if let Some(gas) = extended(fadt, ext, 12) {
        let address = u64::from_le_bytes(gas[4..].try_into().unwrap_or_default());
        if gas[0] == 1 && gas[1] == 16 && gas[2] == 0 && matches!(gas[3], 0 | 2)
            && (1..u16::MAX as u64).contains(&address) {
            return address as u32;
        }
    }
    fadt.get(legacy..legacy + 4).and_then(|v| v.try_into().ok()).map(u32::from_le_bytes)
        .filter(|&addr| addr < u32::from(u16::MAX)).unwrap_or(0)
}

/// Only byte I/O and MMIO are supported. PCI Config must use the fallback.
pub(super) fn reset_register(fadt: &[u8]) -> Option<(u8, u64, u8)> {
    let flags = u32::from_le_bytes(fadt.get(112..116)?.try_into().ok()?);
    let gas = extended(fadt, 116, 12)?;
    if flags & (1 << 10) == 0 || gas[1] != 8 || gas[2] != 0 || gas[3] > 1 { return None; }
    let addr = u64::from_le_bytes(gas[4..].try_into().ok()?);
    match gas[0] {
        1 if (1..=0xffff).contains(&addr) => (),
        0 if (4096..(1 << 52)).contains(&addr) => (),
        _ => return None,
    }
    Some((gas[0], addr, *fadt.get(128)?))
}

fn integer(aml: &[u8]) -> Option<(u64, &[u8])> {
    let (&op, tail) = aml.split_first()?;
    let len = match op {
        0x00 | 0x01 => return Some((u64::from(op), tail)),
        0x0a => 1, 0x0b => 2, 0x0c => 4, 0x0e => 8,
        _ => return None,
    };
    let mut bytes = [0; 8];
    bytes[..len].copy_from_slice(tail.get(..len)?);
    Some((u64::from_le_bytes(bytes), &tail[len..]))
}

/// PkgLength includes its own encoding and is measured from the lead byte.
fn package_payload(aml: &[u8]) -> Option<&[u8]> {
    let lead = *aml.first()?;
    let trailing = usize::from(lead >> 6);
    let width = 1 + trailing;
    let len = if trailing == 0 {
        usize::from(lead & 0x3f)
    } else {
        if lead & 0x30 != 0 {
            return None;
        }
        aml.get(1..width)?.iter().enumerate().fold(usize::from(lead & 0x0f),
            |length, (index, byte)| length | (usize::from(*byte) << (4 + index * 8)))
    };
    aml.get(width..len)
}

pub(super) fn parse_s5(aml: &[u8]) -> Option<(u8, u8)> {
    // Recognize a static Name(_S5, Package(...)), optionally with the AML root prefix.
    for (index, _) in aml.iter().enumerate().filter(|(_, byte)| **byte == 0x08) {
        let name = &aml[index + 1..];
        let name = name.strip_prefix(&[0x5c]).unwrap_or(name);
        let Some(package) = name.strip_prefix(b"_S5_\x12").and_then(package_payload) else {
            continue;
        };
        let Some((&count, elements)) = package.split_first() else { continue; };
        if count < 2 {
            continue;
        }
        let Some((a, tail)) = integer(elements) else { continue; };
        let Some((b, mut rest)) = integer(tail) else { continue; };
        if a > 7 || b > 7 { continue; }
        // Validate the declared trailing elements as well, including reserved fields.
        if (2..count).all(|_| {
            let Some((_, tail)) = integer(rest) else { return false; };
            rest = tail;
            true
        }) && rest.is_empty() {
            return Some((a as u8, b as u8));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::parse_s5;

    #[test]
    fn decodes_all_package_lengths_and_required_integer_opcodes() {
        assert_eq!(parse_s5(b"\x08_S5_\x12\x04\x02\x00\x01"), Some((0, 1)));
        assert_eq!(parse_s5(b"\x08\\_S5_\x12\x48\x00\x02\x0a\x05\x0b\x06\x00"), Some((5, 6)));
        assert_eq!(parse_s5(b"\x08_S5_\x12\x86\x00\x00\x02\x01\x00"), Some((1, 0)));
        assert_eq!(parse_s5(b"\x08_S5_\x12\xc7\x00\x00\x00\x02\x01\x01"), Some((1, 1)));
        let mut long = [0; 28];
        long[..11].copy_from_slice(b"\x08_S5_\x12\x46\x01\x13\x00\x01");
        assert_eq!(parse_s5(&long), Some((0, 1)));
        long[6] = 0x56; // Reserved lead-byte bit in a multi-byte encoding.
        assert_eq!(parse_s5(&long), None);
    }

    #[test]
    fn rejects_truncated_packages_and_invalid_sleep_types() {
        for bad in [
            &b"_S5_\x12\x04\x02\x00\x01"[..], // Missing NameOp
            b"\x08_S5_\x12\x05\x02\x00\x01", // Package extends beyond DSDT
            b"\x08_S5_\x12\x03\x02\x00\x01", // Second value outside the package
            b"\x08_S5_\x12\x04\x01\x00\x01", // Only one declared element
            b"\x08_S5_\x12\x05\x02\x01\x0b\x06", // Word lacks its high byte
            b"\x08_S5_\x12\x06\x02\x01\x0b\x06\x01", // Word value exceeds 7
            b"\x08_S5_\x12\xc7\x00\x00",      // Truncated PkgLength
        ] {
            assert_eq!(parse_s5(bad), None);
        }
    }
}

