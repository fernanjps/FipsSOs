#![forbid(unsafe_code)]

//! Montaje de almacenamiento en VFS: Initramfs (`TarFs`), `DiskFS`, `FAT32`, `ext2`, USB
//! y dispositivos de bloque `/dev/sda*`, `/dev/nvme0n1*`, `/dev/usb0p*`.

use alloc::string::String;
use alloc::sync::Arc;
use kernel_objects::{KernelObject, Rights, Vmo, VmoUsage};

use crate::tarfs::TarFs;
use super::devfs_sysfs::{PATH_DEV_NVME0N1, PATH_DEV_SATA0, PATH_DEV_SDA, PATH_DEV_USB0};
use super::fd_table::VfsDeviceNode;
use super::CapabilityVfs;

impl CapabilityVfs {
    pub(super) fn mount_initramfs_nodes(&mut self) -> (usize, &'static str) {
        ostd::early_println!("[VFS] Montando Initramfs...");
        ostd::fb_println!("[VFS] Montando Initramfs...");
        ostd::fb_console::flush_console();

        let mut mounted_files = 0usize;
        if let Some(module_slice) = ostd::boot::initramfs_slice() {
            let tar_entries = TarFs::parse(module_slice);
            for entry in tar_entries {
                let file_vmo = Vmo::from_static_slice(entry.data, VmoUsage::InitramfsFile);
                let Ok(file_handle) = self.handle_table.try_insert(
                    Arc::clone(&file_vmo) as Arc<dyn KernelObject>,
                    Rights::READ | Rights::MAP | Rights::TRANSFER,
                ) else {
                    break;
                };
                let fd = self.next_fd;
                self.next_fd += 1;

                self.record_parent_dirs(&entry.path);
                self.register_file(entry.path.clone(), file_handle, entry.data.len(), false);
                self.devices.insert(
                    fd,
                    VfsDeviceNode::new_vmo(fd, entry.path.clone(), file_handle, entry.data.len(), false),
                );
                let aliases: &[&str] = match entry.path.as_str() {
                    "/bin/desktop_ui.elf" => &["/bin/gui", "/bin/desktop"],
                    "/bin/fipsos_sh.elf" => &["/bin/sh"],
                    "/bin/pkg.elf" => &["/bin/pkg"],
                    "/bin/kilo.elf" => &["/bin/edit"],
                    "/bin/fipsos_httpd.elf" => &["/bin/httpd"],
                    "/bin/fips_install.elf" => &["/bin/fips_install"],
                    _ => &[],
                };
                for &alias in aliases {
                    self.register_file(String::from(alias), file_handle, entry.data.len(), false);
                }
                mounted_files += 1;
            }
            (mounted_files, "Limine Module initramfs.tar (Zero-Copy)")
        } else {
            let fallback_tar = TarFs::build_fallback_tar();
            let tar_entries = TarFs::parse(fallback_tar.as_slice());
            for entry in tar_entries {
                let alloc_len = entry.data.len().max(1);
                let file_vmo = Vmo::new(alloc_len, VmoUsage::InitramfsFile)
                    .expect("Fallo al reservar VMO para archivo de Initramfs");
                if !entry.data.is_empty() {
                    let _ = file_vmo.write(0, entry.data);
                }
                let Ok(file_handle) = self.handle_table.try_insert(
                    Arc::clone(&file_vmo) as Arc<dyn KernelObject>,
                    Rights::READ | Rights::MAP | Rights::TRANSFER,
                ) else {
                    break;
                };
                let fd = self.next_fd;
                self.next_fd += 1;
                self.record_parent_dirs(&entry.path);
                self.register_file(entry.path.clone(), file_handle, entry.data.len(), false);
                self.devices.insert(
                    fd,
                    VfsDeviceNode::new_vmo(fd, entry.path, file_handle, entry.data.len(), false),
                );
                mounted_files += 1;
            }
            (mounted_files, "TarFs In-Memory Fallback")
        }
    }

    pub(super) fn mount_storage_backends(&mut self) -> usize {
        ostd::early_println!("[VFS] Montando DiskFS...");
        ostd::fb_println!("[VFS] Montando DiskFS...");
        ostd::fb_console::flush_console();

        let disk_files = crate::diskfs::init_or_mount();
        let mut mounted_disk = 0usize;
        for dfile in disk_files {
            if dfile.is_dir {
                self.record_parent_dirs(&dfile.path);
                self.directories.insert(dfile.path.clone());
                super::links::ensure_path_inode(&dfile.path);
                mounted_disk += 1;
                continue;
            }
            let alloc_len = dfile.data.len().max(4096);
            if let Ok(file_vmo) = Vmo::new(alloc_len, VmoUsage::InitramfsFile) {
                if !dfile.data.is_empty() {
                    let _ = file_vmo.write(0, &dfile.data);
                }
                let Ok(file_handle) = self.handle_table.try_insert(
                    Arc::clone(&file_vmo) as Arc<dyn KernelObject>,
                    Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
                ) else {
                    break;
                };
                let fd = self.next_fd;
                self.next_fd += 1;
                self.record_parent_dirs(&dfile.path);
                self.register_file(dfile.path.clone(), file_handle, dfile.data.len(), false);
                self.devices.insert(
                    fd,
                    VfsDeviceNode::new_vmo(fd, dfile.path, file_handle, dfile.data.len(), false),
                );
                mounted_disk += 1;
            }
        }

        ostd::early_println!("[VFS] Montando FAT32...");
        ostd::fb_println!("[VFS] Montando FAT32...");
        ostd::fb_console::flush_console();
        let boot_disk = ostd::boot::installed_disk();
        if crate::fat32::mount_or_init(boot_disk).is_some() {
            self.add_directory("/mnt");
            self.add_directory("/mnt/fat0");
        }
        if boot_disk != Some(ostd::storage::BlockDeviceId::Nvme0n1)
            && crate::fat32::mount_or_init_nvme_gpt().is_some()
        {
            self.add_directory("/mnt");
            self.add_directory("/mnt/nvme0");
        }
        if crate::ext2::init_ext2_mount(boot_disk) {
            self.add_directory("/mnt");
            self.add_directory("/mnt/ext2");
        }
        if crate::fat32::mount_usb_fat32().is_some() {
            self.add_directory("/mnt");
            self.add_directory("/mnt/usb0");
        }
        super::boot_media::link_persistent_home(self);

        for &(bdev, bpath) in &[
            (ostd::storage::BlockDeviceId::Sata0, PATH_DEV_SDA),
            (ostd::storage::BlockDeviceId::Sata0, PATH_DEV_SATA0),
            (ostd::storage::BlockDeviceId::Nvme0n1, PATH_DEV_NVME0N1),
            (ostd::storage::BlockDeviceId::Usb0, PATH_DEV_USB0),
        ] {
            if ostd::storage::is_device_ready(bdev) {
                let bsz = ostd::storage::device_size_bytes(bdev) as usize;
                self.record_parent_dirs(bpath);
                self.register_file(String::from(bpath), kernel_objects::HandleId::null(), bsz, true);
            }
        }
        for part in ostd::storage::gpt::list_partitions() {
            let ppath = match part.dev {
                ostd::storage::BlockDeviceId::Nvme0n1 => alloc::format!("/dev/nvme0n1p{}", part.index),
                ostd::storage::BlockDeviceId::Sata0 => alloc::format!("/dev/sda{}", part.index),
                ostd::storage::BlockDeviceId::Usb0 => alloc::format!("/dev/usb0p{}", part.index),
            };
            let psz = part.total_sectors.saturating_mul(512) as usize;
            self.record_parent_dirs(&ppath);
            self.register_file(ppath, kernel_objects::HandleId::null(), psz, true);
        }

        mounted_disk
    }

    /// Refreshes VFS `/dev/<disk>*` partition device nodes after `BLKRRPART` (`L12-22`).
    pub fn refresh_partition_nodes(&mut self, dev: ostd::storage::BlockDeviceId) {
        let prefix = match dev {
            ostd::storage::BlockDeviceId::Nvme0n1 => "/dev/nvme0n1p",
            ostd::storage::BlockDeviceId::Sata0 => "/dev/sda",
            ostd::storage::BlockDeviceId::Usb0 => "/dev/usb0p",
        };
        let is_part_path = |p: &str| -> bool {
            p.strip_prefix(prefix)
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        };
        self.registered_files.retain(|p, _| !is_part_path(p));
        self.devices.retain(|_, n| !is_part_path(&n.path));

        for part in ostd::storage::gpt::list_partitions() {
            if part.dev != dev {
                continue;
            }
            let ppath = alloc::format!("{}{}", prefix, part.index);
            let psz = part.total_sectors.saturating_mul(512) as usize;
            self.record_parent_dirs(&ppath);
            self.register_file(ppath, kernel_objects::HandleId::null(), psz, true);
        }
    }
}
