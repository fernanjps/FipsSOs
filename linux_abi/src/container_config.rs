#![forbid(unsafe_code)]

use alloc::string::String;

pub(crate) fn read_fixed(buf: &[u8]) -> Result<&str, i64> {
    let end = buf.iter().position(|&b| b == 0).ok_or(-22i64)?;
    core::str::from_utf8(&buf[..end]).map_err(|_| -22)
}

pub(crate) fn valid_name(name: &str) -> bool {
    name.len() < 32
        && name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub(crate) fn valid_image_tag(value: &str) -> bool {
    if value.len() >= 32 {
        return false;
    }
    let (repository, tag) = value.split_once(':').unwrap_or((value, "latest"));
    valid_name(tag) && repository.split('/').all(valid_name)
}

pub(crate) fn valid_env_blob(blob: &str) -> bool {
    if blob.is_empty() {
        return true;
    }
    blob.len() < 256
        && blob.split(';').enumerate().all(|(idx, entry)| {
            idx < 20 && entry.split_once('=').is_some_and(|(key, value)| {
                !key.is_empty()
                    && !key.as_bytes()[0].is_ascii_digit()
                    && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && !value.chars().any(char::is_control)
            })
        })
}

pub(crate) fn checked_absolute_path(raw: &str) -> Result<String, i64> {
    if raw.len() >= 64 || !raw.starts_with('/') || raw.trim() != raw
        || raw.chars().any(|c| c.is_control() || matches!(c, ':' | '\\'))
    {
        return Err(-22);
    }
    if raw.split('/').any(|component| component == "..") {
        return Err(-13);
    }
    let path = crate::vfs::normalize_path(raw);
    if path == "/" {
        return Err(-22);
    }
    Ok(path)
}
