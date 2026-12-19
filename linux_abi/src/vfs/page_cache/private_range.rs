#![forbid(unsafe_code)]

/// File data visible in this mapping, independent of the rounded PTE span.
/// A short view ending before EOF cannot populate a whole cache page.
pub fn visible(size: usize, offset: usize, len: usize) -> (usize, usize) {
    let available = size.saturating_sub(offset);
    let bytes = available.min(len);
    let cacheable = if bytes == available {
        bytes.div_ceil(4096)
    } else {
        bytes / 4096
    };
    (bytes, cacheable)
}

/// Stop a sequential disk read before the next resident page.
pub fn missing_run(first: usize, end: usize, max: usize, hit: impl Fn(usize) -> bool) -> usize {
    (first..end).take(max).take_while(|&i| !hit(i)).count()
}
