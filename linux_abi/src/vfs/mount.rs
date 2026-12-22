#![forbid(unsafe_code)]

//! Orquestación de montaje inicial del VFS (`mount_pseudo` + `mount_storage`).

use alloc::string::String;

use super::devfs_sysfs::{FD_STDERR, FD_STDIN, FD_STDOUT};
use super::fd_table::*;
use super::CapabilityVfs;

impl CapabilityVfs {
    pub fn mount_default_nodes(&mut self) {
        if !self.devices.is_empty() {
            return;
        }

        for d in [
            "/",
            "/bin",
            "/dev",
            "/dev/dri",
            "/dev/accel",
            "/dev/input",
            "/dev/net",
            "/dev/snd",
            "/dev/shm",
            "/dev/ipc",
            "/dev/pts",
            "/disk",
            "/disk/bin",
            "/downloads",
            "/etc",
            "/models",
            "/proc",
            "/proc/fipsos",
            "/proc/self",
            "/run",
            "/run/user",
            "/run/user/0",
            "/sys",
            "/sys/fipsos",
            "/sys/devices",
            "/sys/devices/system",
            "/sys/devices/system/cpu",
            "/tmp",
        ] {
            self.directories.insert(String::from(d));
            super::links::ensure_path_inode(d);
        }

        // Standard streams /dev/stdin (0), /dev/stdout (1), /dev/stderr (2)
        self.devices.insert(FD_STDIN, VfsDeviceNode::new_console(FD_STDIN, "/dev/stdin"));
        self.devices.insert(FD_STDOUT, VfsDeviceNode::new_console(FD_STDOUT, "/dev/stdout"));
        self.devices.insert(FD_STDERR, VfsDeviceNode::new_console(FD_STDERR, "/dev/stderr"));

        self.mount_hardware_dev_nodes();
        let (mounted_files, source_tag) = self.mount_initramfs_nodes();
        let mounted_disk = self.mount_storage_backends();
        self.mount_pseudo_and_sys_nodes();

        // Seed zero-copy container base images (/containers/base-rootfs & ai-rootfs)
        crate::container::seed_container_images(self);

        ostd::early_println!(
            "[linux_abi::vfs] VFS montado: 6 dispositivos (/dev/*: drm, accel, fb0, mouse0, eth0, audio) + {} archivos TarFs ({}) + {} archivos DiskFS (SATA AHCI) + /sys/fipsos/hwmon",
            mounted_files,
            source_tag,
            mounted_disk
        );
        ostd::fb_println!(
            "[linux_abi::vfs] VFS montado: 6 nodos /dev/* + {} TarFs + {} DiskFS + /sys/fipsos/hwmon",
            mounted_files,
            mounted_disk
        );
    }
}
