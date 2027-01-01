#![forbid(unsafe_code)]

//! Checked file offsets shared by the VFS and Linux syscall paths.

pub(crate) fn seek(current: usize, size: usize, offset: i64, whence: u64) -> Result<usize, i64> {
    let base = match whence {
        0 => 0,
        1 => current,
        2 => size,
        _ => return Err(-22),
    };
    let next = i64::try_from(base).ok().and_then(|n| n.checked_add(offset)).ok_or(-75i64)?;
    usize::try_from(next).map_err(|_| -22)
}

pub(crate) fn read_len(size: usize, offset: usize, count: usize) -> usize {
    size.saturating_sub(offset).min(count)
}
