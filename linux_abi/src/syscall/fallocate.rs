#![forbid(unsafe_code)]

pub(super) fn end(mode: u64, offset: i64, len: i64) -> Result<usize, i64> {
    if offset < 0 || len <= 0 { return Err(-22); }
    if mode != 0 { return Err(-95); }
    offset.checked_add(len).and_then(|n| usize::try_from(n).ok()).ok_or(-27)
}

pub(super) fn writable(flags: u64) -> Result<(), i64> {
    if matches!(flags & 3, 1 | 2) { Ok(()) } else { Err(-9) }
}
