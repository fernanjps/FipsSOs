#![forbid(unsafe_code)]

pub const FAT32_MOUNT_POINT: &str = "/mnt/fat0";
pub const NVME_MOUNT_POINT: &str = "/mnt/nvme0";
pub const USB_MOUNT_POINT: &str = "/mnt/usb0";

#[inline]
pub(super) fn split_mount_path(vfs_path: &str) -> Option<(usize, &str)> {
    if vfs_path == FAT32_MOUNT_POINT {
        Some((0, ""))
    } else if let Some(rel) = vfs_path.strip_prefix("/mnt/fat0/") {
        Some((0, rel))
    } else if vfs_path == NVME_MOUNT_POINT {
        Some((1, ""))
    } else if let Some(rel) = vfs_path.strip_prefix("/mnt/nvme0/") {
        Some((1, rel))
    } else if vfs_path == USB_MOUNT_POINT {
        Some((2, ""))
    } else if let Some(rel) = vfs_path.strip_prefix("/mnt/usb0/") {
        Some((2, rel))
    } else {
        None
    }
}
