#![forbid(unsafe_code)]

pub(crate) const MAX_LOG_BYTES: usize = 64 * 1024;

fn log_id(path: &str) -> Option<&str> {
    let id = path.strip_prefix("/mnt/ext2/containers/")
        .and_then(|p| p.strip_suffix("/stdout.log"))
        .or_else(|| path.strip_prefix("/tmp/ctr_").and_then(|p| p.strip_suffix(".log")))?;
    (id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

pub(crate) fn matches_id(path: &str, id: &str) -> bool {
    log_id(path) == Some(id)
}

pub(crate) fn bounded_write(path: &str, offset: usize, size: usize) -> Result<usize, i64> {
    if size != 0 && log_id(path).is_some() {
        let remaining = MAX_LOG_BYTES.saturating_sub(offset);
        if remaining == 0 {
            return Err(-27);
        }
        return Ok(size.min(remaining));
    }
    Ok(size)
}

pub(crate) fn check_size(path: &str, size: usize) -> Result<(), i64> {
    if size > MAX_LOG_BYTES && log_id(path).is_some() {
        return Err(-27);
    }
    Ok(())
}
