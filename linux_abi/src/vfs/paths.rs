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

/// Matches `/dev/audio` and confined container overlays (`/mnt/ext2/containers/<name>/dev/audio`
/// or `<root>/dev/audio`) strictly after `.`/`..` normalization so traversal into `ext2` is never exempted.
pub fn is_virtual_audio_path(raw_path: &str, root: &str) -> bool {
    let norm = normalize_path(raw_path);
    norm == "/dev/audio" || guest_path(&norm, root) == "/dev/audio"
}

pub(super) fn internal_fat(path: &str) -> bool {
    matches!(path, "/mnt/fat0" | "/mnt/nvme0")
        || path.starts_with("/mnt/fat0/") || path.starts_with("/mnt/nvme0/")
}

pub(super) fn mutating_open(flags: u64) -> bool {
    // O_ACCMODE, O_CREAT and O_TRUNC, including truncation with O_RDONLY.
    flags & (3 | 0x40 | 0x200) != 0
}
