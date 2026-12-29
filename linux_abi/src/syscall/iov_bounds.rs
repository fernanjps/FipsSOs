#![forbid(unsafe_code)]

/// Validate a single immutable snapshot before any descriptor or cursor side effect.
pub(super) fn validate(
    entries: &[(u64, usize)],
    bounds: impl Fn(u64, usize) -> Result<(), &'static str>,
) -> Result<usize, i64> {
    let mut total = 0usize;
    for &(base, len) in entries {
        bounds(base, len).map_err(|_| -14i64)?;
        total = total.checked_add(len).filter(|&n| n <= isize::MAX as usize).ok_or(-22i64)?;
    }
    Ok(total)
}
