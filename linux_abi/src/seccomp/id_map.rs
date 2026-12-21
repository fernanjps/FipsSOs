#![forbid(unsafe_code)]

//! Pure user namespace validation shared with the host tests.
use alloc::{format, string::String};

const MAX_ID_EXTENTS: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdExtent {
    pub inside: u32,
    pub outside: u32,
    pub count: u32,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct IdMap {
    pub(super) written: bool,
    len: usize,
    extents: [IdExtent; MAX_ID_EXTENTS],
}

impl IdMap {
    pub(super) const fn empty() -> Self {
        Self {
            written: false,
            len: 0,
            extents: [IdExtent { inside: 0, outside: 0, count: 0 }; MAX_ID_EXTENTS],
        }
    }

    pub(super) fn format(&self, is_initial_ns: bool) -> String {
        if !self.written {
            if is_initial_ns {
                return String::from("         0          0 4294967295\n");
            }
            return String::new();
        }
        let mut out = String::new();
        for e in &self.extents[..self.len] {
            out.push_str(&format!("{:10} {:10} {:10}\n", e.inside, e.outside, e.count));
        }
        out
    }

    pub(super) fn map_outside_to_inside(&self, outside: u32) -> Option<u32> {
        if !self.written {
            return None;
        }
        for e in &self.extents[..self.len] {
            if outside >= e.outside && (outside - e.outside) < e.count {
                return Some(e.inside + (outside - e.outside));
            }
        }
        None
    }
}

pub(super) fn parse_id_map_text(text: &str) -> Result<IdMap, i64> {
    let mut map = IdMap::empty();
    if text.len() >= 4096 || !text.bytes().all(|b| b.is_ascii_digit() || matches!(b, b' ' | b'\t' | b'\n')) {
        return Err(-22);
    }
    for line in text.split_terminator('\n') {
        if map.len >= MAX_ID_EXTENTS {
            return Err(-22); // -EINVAL
        }
        let mut parts = line.split_ascii_whitespace();
        let (Some(a), Some(b), Some(c), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(-22);
        };
        let inside = a.parse::<u32>().map_err(|_| -22i64)?;
        let outside = b.parse::<u32>().map_err(|_| -22i64)?;
        let count = c.parse::<u32>().map_err(|_| -22i64)?;
        if count == 0 || inside.checked_add(count).is_none() || outside.checked_add(count).is_none()
        {
            return Err(-22);
        }
        // Both translations must be unambiguous. Endpoints are checked above.
        if map.extents[..map.len].iter().any(|e| {
            (inside < e.inside + e.count && e.inside < inside + count)
                || (outside < e.outside + e.count && e.outside < outside + count)
        }) {
            return Err(-22);
        }
        map.extents[map.len] = IdExtent { inside, outside, count };
        map.len += 1;
    }
    if map.len == 0 {
        return Err(-22);
    }
    map.written = true;
    Ok(map)
}

pub(super) fn valid_capset(old_permitted: u64, bounding: u64, eff: u64, prm: u64, inh: u64) -> bool {
    (eff | inh) & !prm == 0 && prm & !(old_permitted & bounding) == 0
}
