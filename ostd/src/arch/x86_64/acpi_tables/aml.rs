fn decode_sleep_type(aml: &[u8]) -> Option<(u8, &[u8])> {
    let (&op, tail) = aml.split_first()?;
    let (value, rest) = match op {
        0x00 => (0, tail),
        0x01 => (1, tail),
        0x0a => (u16::from(*tail.first()?), tail.get(1..)?),
        0x0b => (u16::from_le_bytes(tail.get(..2)?.try_into().ok()?), tail.get(2..)?),
        _ => return None,
    };
    (value <= 7).then_some((value as u8, rest))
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
        let Some((a, tail)) = decode_sleep_type(elements) else { continue; };
        if let Some((b, rest)) = decode_sleep_type(tail) {
            if count > 2 || rest.is_empty() {
                return Some((a, b));
            }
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

