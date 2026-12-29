#![forbid(unsafe_code)]

use alloc::string::String;

/// Normalizes an absolute path string resolving `.` and `..` segments.
pub fn normalize_path(path: &str) -> String {
    let p = path; // Whitespace is part of a POSIX filename.
    if p.is_empty() || p == "/" {
        return String::from("/");
    }
    let mut parts: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => {
                parts.push(other);
            }
        }
    }
    if parts.is_empty() {
        return String::from("/");
    }
    let mut out = String::new();
    for seg in parts {
        out.push('/');
        out.push_str(seg);
    }
    out
}

/// Input is the physical path after symlink and bind resolution. Only a complete
/// root component can introduce a virtual device or procfs mount.
pub(super) fn guest_path<'a>(path: &'a str, root: &str) -> &'a str {
    if path.starts_with("/dev/") || path == "/proc" || path.starts_with("/proc/") {
        return path;
    }
    if !root.is_empty() && root != "/" {
        if let Some(rel) = path.strip_prefix(root) {
            if rel.is_empty() { return "/"; }
            if rel.starts_with('/') { return rel; }
        }
    }
    if let Some(child) = path.strip_prefix("/mnt/ext2/containers/")
        .or_else(|| path.strip_prefix("/containers/"))
    {
        if let Some(index) = child.find('/') {
            if index > 0 { return &child[index..]; }
        }
    }
    path
}

/// Gecko can chroot into a procfs directory (e.g. /proc/self/fdinfo).
/// Its backing mount remains procfs even when the process-relative name becomes "/".
pub(super) fn proc_path<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    [guest_path(path, root), guest_path(path, "/")].into_iter()
        .find(|&p| p == "/proc" || p.starts_with("/proc/"))
}

/// Only the resolver can walk parents (including symlinks). Never promote a
/// relative path or an unresolved parent to a device by lexical cancellation.
pub fn is_virtual_audio_path(raw_path: &str, root: &str) -> bool {
    if !raw_path.starts_with('/') || !raw_path.ends_with("/audio")
        || !root.starts_with('/') || [raw_path, root].iter().any(|s|
            s.as_bytes().contains(&0) || s.split('/').any(|p| p == ".."))
    {
        return false;
    }
    let path = normalize_path(raw_path);
    if path == "/dev/audio" { return true; } // explicit Wayland bridge
    let root = normalize_path(root);
    if root != "/" {
        return path.strip_prefix(root.as_str()) == Some("/dev/audio");
    }
    let Some(dir) = path.strip_suffix("/dev/audio") else { return false };
    let Some(name) = dir.strip_prefix("/mnt/ext2/containers/")
        .or_else(|| dir.strip_prefix("/containers/")) else { return false };
    // One valid container component. Empty, nested and hidden names cannot
    // create a device overlay by matching a suffix of an ordinary disk file.
    name.len() < 32 && name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub(crate) fn internal_fat(path: &str) -> bool {
    if !path.starts_with('/') { return false; }
    let mut parts = path.split('/').filter(|p| !p.is_empty() && *p != ".");
    parts.next() == Some("mnt") && matches!(parts.next(), Some("fat0" | "nvme0"))
}

pub(super) fn mutating_open(flags: u64) -> bool {
    // O_ACCMODE, O_CREAT and O_TRUNC, including truncation with O_RDONLY.
    flags & (3 | 0x40 | 0x200) != 0
}
