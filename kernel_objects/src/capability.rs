#![forbid(unsafe_code)]

//! Per-process Ring-3 Capability Sandbox flags (Fuchsia / OpenBSD pledge style).

/// Permission to open and read regular files.
pub const CAP_FS_READ: u64 = 1 << 0;
/// Alias for `CAP_FS_READ` (`apps.conf` profile naming).
pub const CAP_FS_RO: u64 = CAP_FS_READ;
/// Permission to create, write, truncate, or unlink files.
pub const CAP_FS_WRITE: u64 = 1 << 1;
/// Alias for `CAP_FS_WRITE` (`apps.conf` profile naming).
pub const CAP_FS_RW: u64 = CAP_FS_WRITE;
/// Permission to open network sockets, bind, listen, or connect.
pub const CAP_NET: u64 = 1 << 2;
/// Permission to spawn/fork/execve child processes.
pub const CAP_SPAWN: u64 = 1 << 3;
/// Permission to access raw `/dev/fb0` framebuffer device or ioctls.
pub const CAP_RAW_FB: u64 = 1 << 4;
/// Permission to connect to the graphical compositor IPC service (`fipsos.wm.v1`).
pub const CAP_GUI: u64 = 1 << 5;
/// Permission to perform host power/reboot management (shared single definition with `ostd`).
pub const CAP_SYS_BOOT: u64 = ostd::scheduler::CAP_SYS_BOOT;
/// Full app capability mask granted to unsandboxed Ring-3 application spawns (`0x3F`).
pub const CAP_ALL: u64 =
    CAP_FS_READ | CAP_FS_WRITE | CAP_NET | CAP_SPAWN | CAP_RAW_FB | CAP_GUI;
/// Complete valid capability bitmask including `CAP_SYS_BOOT` (`0x7F`).
pub const CAP_VALID_MASK: u64 = CAP_ALL | CAP_SYS_BOOT;

/// Restricts filesystem writes exclusively to `/mnt/fat0/sandbox/`.
pub const SANDBOX_RESTRICT_FAT0: u64 = 1 << 0;
/// Marks the calling slot for automatic kernel reaping upon exit (background `&`).
pub const SANDBOX_AUTO_REAP: u64 = 1 << 1;

/// Irreversibly narrowable per-process capability bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityFlags(pub u64);

impl CapabilityFlags {
    /// Returns full application capabilities (`CAP_ALL`).
    #[inline]
    pub const fn all() -> Self {
        Self(CAP_ALL)
    }

    /// Returns full host capabilities including `CAP_SYS_BOOT` (`CAP_VALID_MASK`).
    #[inline]
    pub const fn full_host() -> Self {
        Self(CAP_VALID_MASK)
    }

    /// Wraps a raw capability mask, preserving `CAP_SYS_BOOT` (`1 << 6`) and masking unknown bits.
    #[inline]
    pub const fn from_raw(mask: u64) -> Self {
        Self(mask & CAP_VALID_MASK)
    }

    /// Returns the raw capability bitmask.
    #[inline]
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Checks whether all bits in `required` are present.
    #[inline]
    pub const fn has(self, required: u64) -> bool {
        (self.0 & required) == required
    }

    /// Irreversibly narrows this mask by intersecting with `new_mask`.
    #[inline]
    pub const fn narrow(self, new_mask: u64) -> Self {
        Self(self.0 & (new_mask & CAP_VALID_MASK))
    }
}
