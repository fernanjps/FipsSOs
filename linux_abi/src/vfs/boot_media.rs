#![forbid(unsafe_code)]

//! Exportación Read-Only de Artefactos de Arranque (`/sys/fipsos/boot/*`),
//! Enumeración de Discos (`/sys/fipsos/disks`) y Detección de Modo Instalado.

use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write as _;
use kernel_objects::{KernelObject, Rights, Vmo, VmoUsage};
use ostd::storage::BlockDeviceId;

use super::fd_table::VfsDeviceNode;
use super::CapabilityVfs;

pub const PATH_SYS_BOOT_DIR: &str = "/sys/fipsos/boot";
pub const PATH_SYS_BOOT_KERNEL: &str = "/sys/fipsos/boot/kernel.elf";
pub const PATH_SYS_BOOT_INITRAMFS: &str = "/sys/fipsos/boot/initramfs.tar";
pub const PATH_SYS_DISKS: &str = "/sys/fipsos/disks";

#[inline]
pub fn is_boot_media_path(path: &str) -> bool {
    matches!(
        path,
        PATH_SYS_BOOT_KERNEL | PATH_SYS_BOOT_INITRAMFS | PATH_SYS_DISKS
    )
}

#[inline]
pub fn is_boot_artifact_path(path: &str) -> bool {
    matches!(path, PATH_SYS_BOOT_KERNEL | PATH_SYS_BOOT_INITRAMFS)
}

/// Formats `/sys/fipsos/disks` listing ready block devices with bus, model, sectors, and size in MiB.
pub fn build_disks_sysfs_text() -> String {
    let mut out = String::new();
    for dev in ostd::storage::list_block_devices() {
        if !dev.ready {
            continue;
        }
        let (bus, model) = match dev.id {
            BlockDeviceId::Sata0 => ("SATA", "SATA_AHCI_DISK"),
            BlockDeviceId::Nvme0n1 => ("NVME", "PCIE_NVME_SSD"),
            BlockDeviceId::Usb0 => ("USB", "USB_XHCI_MSC"),
        };
        let size_mib = dev.total_sectors / 2048;
        let _ = writeln!(
            out,
            "DEV={} BUS={} MODEL={} SECTORS={} SIZE_MIB={} READY=1",
            dev.dev_path, bus, model, dev.total_sectors, size_mib
        );
    }
    out
}

/// Registers Zero-Copy read-only VMO nodes for `/sys/fipsos/boot/{kernel.elf,initramfs.tar}`
/// and `/sys/fipsos/disks` without duplicating kernel or initramfs payloads onto the heap.
pub fn mount_boot_media_nodes(vfs: &mut CapabilityVfs) {
    vfs.add_directory(PATH_SYS_BOOT_DIR);

    if let Some(kernel_bytes) = ostd::boot::kernel_elf_slice() {
        let vmo = Vmo::from_static_slice(kernel_bytes, VmoUsage::InitramfsFile);
        let handle = vfs.register_raw_vmo_handle(
            vmo as Arc<dyn KernelObject>,
            Rights::READ | Rights::MAP | Rights::TRANSFER,
        );
        vfs.register_file(
            String::from(PATH_SYS_BOOT_KERNEL),
            handle,
            kernel_bytes.len(),
            false,
        );
    }

    if let Some(initramfs_bytes) = ostd::boot::initramfs_slice() {
        let vmo = Vmo::from_static_slice(initramfs_bytes, VmoUsage::InitramfsFile);
        let handle = vfs.register_raw_vmo_handle(
            vmo as Arc<dyn KernelObject>,
            Rights::READ | Rights::MAP | Rights::TRANSFER,
        );
        vfs.register_file(
            String::from(PATH_SYS_BOOT_INITRAMFS),
            handle,
            initramfs_bytes.len(),
            false,
        );
    }

    vfs.record_parent_dirs(PATH_SYS_DISKS);
    vfs.register_file(
        String::from(PATH_SYS_DISKS),
        kernel_objects::HandleId::null(),
        0,
        false,
    );
}

/// Opens `/sys/fipsos/boot/{kernel.elf,initramfs.tar}` strictly read-only (`-EROFS` on write/create/trunc).
pub fn open_boot_media(vfs: &mut CapabilityVfs, path: &str, flags: u64) -> Result<u64, i64> {
    if (flags & (3 | 0x40 | 0x200)) != 0 {
        return Err(-30); // -EROFS
    }
    let meta = vfs.registered_files.get(path).cloned().ok_or(-2i64)?;
    let fd = vfs.alloc_fd();
    let mut node = VfsDeviceNode::new_vmo(fd, String::from(path), meta.handle, meta.file_size, false);
    node.flags = flags;
    vfs.devices_insert(fd, node);
    Ok(fd)
}

/// Detects whether FipSOs booted in installed-disk mode (`fipsos.root=installed` or disk markers)
/// and links `/home` -> `/mnt/ext2/home` when persistent ext2 `/home` exists.
pub fn detect_and_apply_installed_mode(vfs: &mut CapabilityVfs) {
    let by_cmdline = ostd::boot::is_installed_cmdline();
    let by_markers = crate::ext2::stat_path("/mnt/ext2/etc/fipsos-release").is_ok()
        && crate::fat32::stat_path("/mnt/fat0/fipsos_installed.cfg").is_some();

    if by_cmdline || by_markers {
        ostd::boot::set_installed_mode(true);
        ostd::early_println!(
            "[FipSOs::boot] BOOT_MODE=INSTALLED detectado (cmdline={}, markers={})",
            by_cmdline,
            by_markers
        );
    }

    if crate::ext2::is_mounted() && crate::ext2::is_dir("/mnt/ext2/home") {
        let _ = super::links::vfs_symlink(vfs, "/mnt/ext2/home", "/home");
    }
}
