#![forbid(unsafe_code)]

use core::fmt::{self, Write};
use core::net::Ipv4Addr;
use kernel_objects::Rights;

use super::{CapabilityVfs, VfsDeviceNode};

// Holds /etc/resolv.conf (up to 2 nameservers) or /etc/hosts.
pub(super) struct NetFileText {
    pub(super) bytes: [u8; 96],
    pub(super) len: usize,
}

impl NetFileText {
    const fn new() -> Self {
        Self {
            bytes: [0; 96],
            len: 0,
        }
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

pub(super) fn network_file_text(cfg: ostd::net::NetConfig) -> (NetFileText, NetFileText) {
    let mut resolv = NetFileText::new();
    let mut hosts = NetFileText::new();
    if cfg.dns != [0; 4] {
        writeln!(resolv, "nameserver {}", Ipv4Addr::from(cfg.dns))
            .expect("resolv.conf excede buffer");
    }
    if cfg.dns2 != [0; 4] && cfg.dns2 != cfg.dns {
        writeln!(resolv, "nameserver {}", Ipv4Addr::from(cfg.dns2))
            .expect("resolv.conf excede buffer");
    }
    writeln!(hosts, "127.0.0.1 localhost").expect("hosts excede buffer");
    if cfg.gateway != [0; 4] {
        writeln!(hosts, "{} host", Ipv4Addr::from(cfg.gateway)).expect("hosts excede buffer");
    }
    (resolv, hosts)
}

impl CapabilityVfs {
    /// Existing open descriptors use the current size of the network-managed VMO.
    pub(crate) fn network_file_size(&self, node: &VfsDeviceNode) -> Option<usize> {
        if node.path == "/etc/hosts" || node.path.ends_with("/etc/resolv.conf") {
            return self
                .registered_files
                .get(&node.path)
                .filter(|meta| meta.handle == node.handle)
                .map(|meta| meta.file_size);
        }
        None
    }

    /// Updates the contents and sizes of the existing resolver and hosts VMOs.
    pub fn sync_resolv_conf(&mut self) {
        let (resolv, hosts) = network_file_text(ostd::net::current_config());
        for (path, meta) in &mut self.registered_files {
            let text = if path.ends_with("/etc/resolv.conf") {
                &resolv
            } else if path == "/etc/hosts" {
                &hosts
            } else {
                continue;
            };
            let Ok(entry) = self.handle_table.get(meta.handle, Rights::WRITE) else {
                continue;
            };
            let Ok(vmo) = entry.as_vmo() else {
                continue;
            };
            if vmo.write(0, &text.bytes).is_err() {
                continue;
            }
            meta.file_size = text.len;
            if let Some((size, _)) = self.shared_vmo_state.get_mut(&meta.handle.raw()) {
                *size = text.len;
            }
            for node in self
                .devices
                .values_mut()
                .filter(|node| node.handle == meta.handle)
            {
                node.file_size = text.len;
            }
        }
        super::devfs_sysfs::invalidate_hwmon_cache();
    }
}

/// Propagates current DNS `/etc/resolv.conf` into one `ext2`-backed container root (`L12-30`).
/// Must be called outside `GLOBAL_VFS.lock()`.
pub fn sync_single_ext2_container_resolv(root_path: &str) {
    if !crate::ext2::is_mounted() || crate::ext2::is_read_only() {
        return;
    }
    if crate::ext2::split_ext2_path(root_path).is_none() {
        return;
    }
    let (resolv, _) = network_file_text(ostd::net::current_config());
    if resolv.len == 0 {
        return;
    }
    let etc_dir = alloc::format!("{}/etc", root_path.trim_end_matches('/'));
    if !crate::ext2::is_dir(&etc_dir) {
        let _ = crate::ext2::mkdir(&etc_dir, 0o755);
    }
    let target = alloc::format!("{}/resolv.conf", etc_dir);
    let _ = crate::ext2::write_file_with_mode(
        &target,
        0,
        &resolv.bytes[..resolv.len],
        true,
        true,
        0o644,
    );
}

/// Propagates `/etc/resolv.conf` into all `ext2` containers under `/mnt/ext2/containers/*`
/// and active container roots (`L12-30`). Must be called outside `GLOBAL_VFS.lock()`.
pub fn sync_ext2_container_resolv_conf() {
    if !crate::ext2::is_mounted() || crate::ext2::is_read_only() {
        return;
    }
    let mut roots: alloc::vec::Vec<alloc::string::String> = {
        let reg = crate::container::CONTAINERS.lock();
        reg.slots
            .iter()
            .filter(|c| c.active && !c.pending_remove && crate::ext2::split_ext2_path(&c.root_path).is_some())
            .map(|c| c.root_path.clone())
            .collect()
    };
    if let Ok(entries) = crate::ext2::list_dir("/mnt/ext2/containers") {
        for e in entries {
            if e.name != "." && e.name != ".." && e.is_dir {
                let p = alloc::format!("/mnt/ext2/containers/{}", e.name);
                if !roots.contains(&p) {
                    roots.push(p);
                }
            }
        }
    }
    for root in roots {
        sync_single_ext2_container_resolv(&root);
    }
}
