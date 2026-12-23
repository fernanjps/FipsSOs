/// FADT revision-independent byte accesses, after SDT length/checksum validation.
pub(super) fn reset_register(fadt: &[u8]) -> Option<(u8, u64, u8)> {
    let flags = u32::from_le_bytes(fadt.get(112..116)?.try_into().ok()?);
    let gas = fadt.get(116..128)?;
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

