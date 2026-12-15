#![forbid(unsafe_code)]

//! Container Bind Mounts & Confined Relative Symlink Resolution (`L12-30`).
//!
//! Allows legitimate relative symlinks inside `-v host:guest` volumes while mathematically
//! guaranteeing the resolved physical target never escapes `host_path`.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::container::{BindMount, CONTAINERS};
use crate::container_config::checked_absolute_path;
use crate::syscall::GLOBAL_VFS;
use crate::vfs::links::MAX_SYMLINK_DEPTH;

pub const PATH_WAYLAND_SOCK: &str = "/run/user/0/wayland-0";

pub(crate) fn path_suffix<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    path.strip_prefix(prefix)
        .filter(|suffix| suffix.is_empty() || suffix.starts_with('/'))
}

pub(crate) fn is_fb_device_path(path: &str) -> bool {
    path == crate::vfs::fb_dev::PATH_FB0 || path == "/dev/input" || path.starts_with("/dev/input/")
}

/// Validates both bind endpoints and rejects symlinked host ancestors.
pub fn validate_bind_pair(host_raw: &str, ctr_raw: &str) -> Result<(String, String), i64> {
    let host = checked_absolute_path(host_raw)?;
    let guest = checked_absolute_path(ctr_raw)?;
    if host == "/dev" || is_fb_device_path(&host) {
        return Err(-13);
    }
    crate::vfs::links::reject_symlink_ancestors(&host)?;
    if !GLOBAL_VFS.lock().is_directory(&host) {
        return Err(-2);
    }
    Ok((host, guest))
}

/// Returns the bind namespace for the current container root.
pub(crate) fn container_binds(cid: u32, root: &str) -> Vec<BindMount> {
    if cid == 0 {
        return Vec::new();
    }
    CONTAINERS
        .lock()
        .slots
        .iter()
        .find(|c| c.active && !c.pending_remove && c.id == cid && c.root_path == root)
        .map_or_else(Vec::new, |c| c.binds.clone())
}

/// Returns `(matching_bind, relative_tail)` for the deepest matching bind mount of `virt`.
pub(crate) fn match_container_bind<'a>(
    binds: &'a [BindMount],
    virt: &'a str,
) -> Option<(&'a BindMount, &'a str)> {
    binds
        .iter()
        .filter_map(|b| path_suffix(virt, &b.container_path).map(|tail| (b, tail)))
        .max_by_key(|(b, _)| b.container_path.len())
}

pub(crate) fn remap_container_bind(binds: &[BindMount], virt: &str) -> Option<String> {
    let (mount, tail) = match_container_bind(binds, virt)?;
    Some(format!("{}{}", mount.host_path, tail))
}

pub(crate) fn reverse_map_container_bind(binds: &[BindMount], physical: &str) -> Option<String> {
    let mount = binds
        .iter()
        .filter_map(|b| path_suffix(physical, &b.host_path).map(|tail| (b, tail)))
        .filter(|(b, tail)| {
            let virtual_path = format!("{}{}", b.container_path, tail);
            remap_container_bind(binds, &virtual_path).as_deref() == Some(physical)
        })
        .max_by_key(|(b, _)| b.host_path.len())?;
    Some(format!("{}{}", mount.0.container_path, mount.1))
}

/// Returns `true` when the active container `cid` opted into `/dev/fb0` and `/dev/input/*` (`--fb`).
pub(crate) fn container_allows_fb(cid: u32, root: &str) -> bool {
    if cid == 0 {
        return false;
    }
    CONTAINERS.lock().slots.iter().any(|c| {
        c.active && !c.pending_remove && c.id == cid && c.allow_fb_devices && c.root_path == root
    })
}

/// Returns `true` when container `cid` opted into host Wayland socket bridging (`--wayland`).
pub(crate) fn container_allows_wayland(cid: u32, root: &str) -> bool {
    if cid == 0 {
        return false;
    }
    CONTAINERS.lock().slots.iter().any(|c| {
        c.active && !c.pending_remove && c.id == cid && c.allow_wayland && c.root_path == root
    })
}

/// Returns `true` when container `cid` (regardless of caller root lookup) has `--wayland` enabled.
pub(crate) fn container_id_allows_wayland(cid: u32) -> bool {
    if cid == 0 {
        return false;
    }
    CONTAINERS
        .lock()
        .slots
        .iter()
        .any(|c| c.active && !c.pending_remove && c.id == cid && c.allow_wayland)
}

/// Resolves `rel_tail` inside `host_root` allowing relative symlinks whose targets stay strictly
/// confined within `host_root`. Rejects absolute symlink targets and `..` escapes with `-EACCES (-13)`,
/// and symlink loops with `-ELOOP (-40)`.
pub fn resolve_bind_symlink_confined<F>(
    host_root: &str,
    rel_tail: &str,
    follow_final: bool,
    mut readlink_fn: F,
) -> Result<String, i64>
where
    F: FnMut(&str) -> Option<String>,
{
    let host_root = host_root.trim_end_matches('/');
    let mut parts: Vec<String> = Vec::new();
    let mut queue: VecDeque<String> = rel_tail
        .split('/')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let mut depth = 0usize;

    while let Some(seg) = queue.pop_front() {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.pop().is_none() {
                return Err(-13); // -EACCES: cannot escape bind mount host_root
            }
            continue;
        }
        if seg.len() > 255 {
            return Err(-36); // -ENAMETOOLONG
        }
        let is_last = queue.is_empty();
        parts.push(seg);
        let phys = join_host_parts(host_root, &parts);
        if !is_last || follow_final {
            if let Some(target) = readlink_fn(&phys) {
                if target.starts_with('/') {
                    return Err(-13); // -EACCES: absolute symlink inside bind mount denied
                }
                depth += 1;
                if depth > MAX_SYMLINK_DEPTH {
                    return Err(-40); // -ELOOP
                }
                parts.pop();
                for item in target.rsplit('/').filter(|s| !s.is_empty()) {
                    queue.push_front(String::from(item));
                }
            }
        }
    }

    Ok(join_host_parts(host_root, &parts))
}

fn join_host_parts(host_root: &str, parts: &[String]) -> String {
    if parts.is_empty() {
        return if host_root.is_empty() {
            String::from("/")
        } else {
            String::from(host_root)
        };
    }
    let mut out = String::from(host_root);
    for p in parts {
        out.push('/');
        out.push_str(p);
    }
    out
}
