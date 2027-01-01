#![forbid(unsafe_code)]

use kernel_objects::Rights;

pub use super::network_overlay::{
    format_net_files, match_container_net_overlay_path, validate_overlay_open, ContainerNetOverlay,
    NetFileText,
};
use super::{CapabilityVfs, VfsDeviceNode};

/// Pin the immutable open-time image through in-flight reads, even if another
/// CPU concurrently closes or replaces the last descriptor in the handle table.
pub(crate) struct NetSnapshot {
    pub vmo: alloc::sync::Arc<kernel_objects::Vmo>,
    pub stat: Option<crate::ext2::Ext2Stat>,
}

impl NetSnapshot {
    pub(super) fn read(&self, node: &VfsDeviceNode, dst: &mut [u8]) -> Result<usize, i64> {
        let start = node.position();
        let n = super::file_offsets::read_len(node.file_size, start, dst.len());
        if n != 0 {
            self.vmo.read(start, &mut dst[..n]).map_err(|_| -22i64)?;
            node.advance(n);
        }
        Ok(n)
    }
}

pub(super) fn network_file_text(cfg: ostd::net::NetConfig) -> (NetFileText, NetFileText) {
    format_net_files(cfg.dns, cfg.dns2, cfg.gateway)
}

/// Resolves live RAM content for `/etc/resolv.conf` or `/etc/hosts` inside a Live RO `ext2`
/// container without writing a single byte to disk.
pub fn live_ro_container_net_file(path: &str) -> Option<(ContainerNetOverlay, NetFileText)> {
    if !crate::ext2::is_mounted() || !crate::ext2::is_read_only() {
        return None;
    }
    let norm = super::dir::normalize_path(path);
    let root = super::get_process_root(ostd::scheduler::active_slot());
    let kind = match_container_net_overlay_path(&norm, &root, true)?;
    let parent = super::dir::path_parent(&norm);
    if !crate::ext2::is_dir(parent) {
        return None;
    }
    if crate::ext2::stat_path(&norm).is_ok_and(|st| (st.mode & 0xF000) == 0x4000) {
        return None;
    }
    let (resolv, hosts) = network_file_text(ostd::net::current_config());
    let text = match kind {
        ContainerNetOverlay::ResolvConf => resolv,
        ContainerNetOverlay::Hosts => hosts,
    };
    Some((kind, text))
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
