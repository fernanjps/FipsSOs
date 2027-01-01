#![forbid(unsafe_code)]

//! Pure policy and RAM text synthesis for Live RO `ext2` container `/etc/resolv.conf`
//! and `/etc/hosts` overlays (`#![forbid(unsafe_code)]`, zero `ostd`/disk dependencies).

use core::fmt::{self, Write};
use core::net::Ipv4Addr;

/// Container network file overlaid dynamically in RAM when `/mnt/ext2` is mounted Live RO.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainerNetOverlay {
    ResolvConf,
    Hosts,
}

/// Fixed-capacity buffer holding `/etc/resolv.conf` (up to 2 nameservers) or `/etc/hosts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetFileText {
    pub bytes: [u8; 96],
    pub len: usize,
}

impl NetFileText {
    pub const fn new() -> Self {
        Self {
            bytes: [0; 96],
            len: 0,
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Write for NetFileText {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.len + text.len();
        let target = self.bytes.get_mut(self.len..end).ok_or(fmt::Error)?;
        target.copy_from_slice(text.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Formats live `/etc/resolv.conf` and `/etc/hosts` payloads from active IPv4 parameters.
pub fn format_net_files(
    dns: [u8; 4],
    dns2: [u8; 4],
    gateway: [u8; 4],
) -> (NetFileText, NetFileText) {
    let mut resolv = NetFileText::new();
    let mut hosts = NetFileText::new();
    if dns != [0; 4] {
        writeln!(resolv, "nameserver {}", Ipv4Addr::from(dns))
            .expect("resolv.conf excede buffer");
    }
    if dns2 != [0; 4] && dns2 != dns {
        writeln!(resolv, "nameserver {}", Ipv4Addr::from(dns2))
            .expect("resolv.conf excede buffer");
    }
    writeln!(hosts, "127.0.0.1 localhost").expect("hosts excede buffer");
    if gateway != [0; 4] {
        writeln!(hosts, "{} host", Ipv4Addr::from(gateway)).expect("hosts excede buffer");
    }
    (resolv, hosts)
}

#[inline]
fn has_bad_path_input(s: &str) -> bool {
    !s.starts_with('/') || s.as_bytes().contains(&0) || s.split('/').any(|seg| seg == "..")
}

#[inline]
fn valid_container_dir_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

#[inline]
fn match_etc_leaf(first: Option<&str>, second: Option<&str>, third: Option<&str>) -> Option<ContainerNetOverlay> {
    match (first, second, third) {
        (Some("etc"), Some("resolv.conf"), None) => Some(ContainerNetOverlay::ResolvConf),
        (Some("etc"), Some("hosts"), None) => Some(ContainerNetOverlay::Hosts),
        _ => None,
    }
}

/// Identifies whether `path` (resolved physical path) targets `/etc/resolv.conf` or `/etc/hosts`
/// inside an `ext2`-backed container while `/mnt/ext2` is mounted Live RO.
///
/// Matches both:
/// - Active container chroot (`root` strictly under `/mnt/ext2/...`) accessing `<root>/etc/{resolv.conf,hosts}`
/// - Host or external access to `/mnt/ext2/containers/<name>/etc/{resolv.conf,hosts}`
pub fn match_container_net_overlay_path(
    path: &str,
    root: &str,
    ext2_ro: bool,
) -> Option<ContainerNetOverlay> {
    if !ext2_ro || has_bad_path_input(path) || has_bad_path_input(root) {
        return None;
    }

    let mut path_segs = path.split('/').filter(|s| !s.is_empty() && *s != ".");
    if path_segs.next() != Some("mnt") || path_segs.next() != Some("ext2") {
        return None;
    }

    // Case A: Process has an active chroot / root_path strictly inside `/mnt/ext2/...`.
    let mut root_segs = root.split('/').filter(|s| !s.is_empty() && *s != ".");
    if root_segs.next() == Some("mnt") && root_segs.next() == Some("ext2") {
        let mut p_iter = path_segs.clone();
        let mut matched_any = false;
        let mut prefix_ok = true;
        for rseg in root_segs {
            matched_any = true;
            if p_iter.next() != Some(rseg) {
                prefix_ok = false;
                break;
            }
        }
        if matched_any && prefix_ok {
            if let Some(kind) = match_etc_leaf(p_iter.next(), p_iter.next(), p_iter.next()) {
                return Some(kind);
            }
        }
    }

    // Case B: External/host view `/mnt/ext2/containers/<name>/etc/{resolv.conf,hosts}`.
    if path_segs.next() == Some("containers") {
        let cname = path_segs.next()?;
        if valid_container_dir_name(cname) {
            return match_etc_leaf(path_segs.next(), path_segs.next(), path_segs.next());
        }
    }
    None
}

/// Validates POSIX `open`/`openat` flags against a Live RO container network overlay.
/// Any write/create/truncate request is strictly rejected with `-EROFS (-30)`.
pub fn validate_overlay_open(flags: u64, ext2_ro: bool) -> Result<(), i64> {
    const O_ACCMODE: u64 = 3;
    const O_CREAT: u64 = 0x40;
    const O_TRUNC: u64 = 0x200;
    const O_DIRECTORY: u64 = 0x10000;

    if ext2_ro && (flags & (O_ACCMODE | O_CREAT | O_TRUNC)) != 0 {
        return Err(-30); // -EROFS
    }
    if (flags & O_DIRECTORY) != 0 {
        return Err(-20); // -ENOTDIR
    }
    Ok(())
}
