#![forbid(unsafe_code)]

//! Ring-3 Per-Process Capability Sandbox (`SYS_FIPS_SANDBOX = 450`).

use alloc::string::String;
use core::fmt::Write;
use kernel_objects::{
    CAP_ALL, CAP_FS_READ, CAP_FS_WRITE, CAP_GUI, CAP_NET, CAP_RAW_FB, CAP_SPAWN, SANDBOX_AUTO_REAP,
    SANDBOX_RESTRICT_FAT0,
};

/// Dedicated FipSOs syscall number for irreversible capability narrowing.
pub const SYS_FIPS_SANDBOX: u64 = 450;

/// Linux `sys_fips_sandbox(mask, flags)` (syscall 450):
/// Irreversibly narrows the active process slot's capability mask and optional
/// write-path restriction (`SANDBOX_RESTRICT_FAT0`) or background `SANDBOX_AUTO_REAP`.
pub fn sys_fips_sandbox(mask: u64, flags: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    let pid = ostd::scheduler::active_pid();
    if (flags & SANDBOX_AUTO_REAP) != 0 {
        ostd::scheduler::set_slot_auto_reap(slot, true);
    }
    let (new_mask, new_flags) =
        ostd::scheduler::narrow_slot_capabilities(slot, mask, flags & SANDBOX_RESTRICT_FAT0);
    if new_mask & CAP_ALL != CAP_ALL || (new_flags & SANDBOX_RESTRICT_FAT0) != 0 {
        ostd::early_println!(
            "[sandbox] PID={} (slot={}) caps={:#x} flags={:#x}",
            pid,
            slot,
            new_mask,
            new_flags
        );
    }
    new_mask as i64
}

/// Verifies that the active slot holds all capability bits in `required`, else `-EACCES (-13)`.
#[inline]
pub fn check_cap(required: u64) -> Result<(), i64> {
    let (cap_mask, _) = ostd::scheduler::slot_capabilities(ostd::scheduler::active_slot());
    if (cap_mask & required) == required {
        Ok(())
    } else {
        Err(-13) // -EACCES
    }
}

/// Verifies network capability (`CAP_NET`) before socket/connect/bind operations.
#[inline]
pub fn check_net_sandbox() -> Result<(), i64> {
    check_cap(CAP_NET)
}

/// Verifies process creation/execution capability (`CAP_SPAWN`).
#[inline]
pub fn check_spawn_sandbox() -> Result<(), i64> {
    check_cap(CAP_SPAWN)
}

/// Verifies raw framebuffer access capability (`CAP_RAW_FB`).
#[inline]
pub fn check_raw_fb_sandbox() -> Result<(), i64> {
    check_cap(CAP_RAW_FB)
}

/// Verifies graphical compositor IPC capability (`CAP_GUI`) for `fipsos.wm.v1`.
#[inline]
pub fn check_gui_sandbox() -> Result<(), i64> {
    check_cap(CAP_GUI)
}

/// Enforces `CAP_FS_READ`, `CAP_FS_WRITE`, `CAP_RAW_FB`, and `SANDBOX_RESTRICT_FAT0` on `open`/`openat`.
pub fn check_open_sandbox(resolved: &str, flags: u64) -> Result<(), i64> {
    if resolved == "/dev/fb0" {
        check_raw_fb_sandbox()?;
    }
    let acc = flags & 3;
    let creates_or_truncates = flags & (0x40 | 0x200) != 0;
    if creates_or_truncates || (matches!(acc, 1 | 2)
        && !matches!(resolved, "/dev/null" | "/dev/tty" | "/dev/console"))
    {
        check_write_path_sandbox(resolved)?;
    }
    if acc != 1 {
        check_read_path_sandbox(resolved)?;
    }
    Ok(())
}

pub fn check_read_path_sandbox(path: &str) -> Result<(), i64> {
    if path == "/dev/fb0" {
        return check_raw_fb_sandbox();
    }
    if crate::vfs::ext2_io::is_any_virtual_char_dev(path) {
        return Ok(());
    }
    check_cap(CAP_FS_READ)
}

pub fn check_read_fd_sandbox(node: &crate::vfs::VfsDeviceNode) -> Result<(), i64> {
    if node.socket_id.is_some() || node.unix_sock_id.is_some() {
        return check_net_sandbox();
    }
    if node.pipe.is_some() || is_console_fd(node) {
        return Ok(());
    }
    check_read_path_sandbox(&node.path)
}

pub fn check_write_fd_sandbox(node: &crate::vfs::VfsDeviceNode) -> Result<(), i64> {
    if node.socket_id.is_some() || node.unix_sock_id.is_some() {
        return check_net_sandbox();
    }
    if node.pipe.is_some() || is_console_fd(node)
        || crate::vfs::ext2_io::is_any_virtual_char_dev(&node.path)
    {
        return Ok(());
    }
    if node.path == "/dev/fb0" {
        check_raw_fb_sandbox()?;
    }
    check_write_path_sandbox(&node.path)
}

fn is_console_fd(node: &crate::vfs::VfsDeviceNode) -> bool {
    node.is_device && matches!(
        node.path.as_str(), "stdin" | "stdout" | "stderr" | "/dev/stdin" | "/dev/stdout" | "/dev/stderr"
    )
}

/// Enforces write capability and the sandbox path restriction on a filesystem mutation.
pub fn check_write_path_sandbox(path: &str) -> Result<(), i64> {
    let (caps, restrictions) = ostd::scheduler::slot_capabilities(ostd::scheduler::active_slot());
    if caps & CAP_FS_WRITE == 0 || (restrictions & SANDBOX_RESTRICT_FAT0 != 0
        && path != "/mnt/fat0/sandbox" && !path.starts_with("/mnt/fat0/sandbox/"))
    {
        return Err(-13); // -EACCES
    }
    if path == crate::vfs::devfs_sysfs::PATH_SYS_CAPS
        || crate::vfs::boot_media::is_boot_media_path(path)
    {
        return Err(-30); // -EROFS
    }
    Ok(())
}

/// Formats a capability bitmask into a compact comma-separated label list.
pub fn format_cap_mask(mask: u64) -> String {
    let mut out = String::new();
    let pairs = [
        (CAP_GUI, "gui"),
        (CAP_FS_READ, "fs_ro"),
        (CAP_FS_WRITE, "fs_rw"),
        (CAP_NET, "net"),
        (CAP_SPAWN, "spawn"),
        (CAP_RAW_FB, "fb"),
        (ostd::scheduler::CAP_SYS_BOOT, "sys_boot"),
    ];
    for (bit, label) in pairs {
        if (mask & bit) != 0 {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(label);
        }
    }
    if out.is_empty() {
        out.push_str("none");
    }
    out
}

/// Builds `/sys/fipsos/caps` (`PID | NAME | CAPS`) from live scheduler slots.
pub fn build_sys_caps_text() -> String {
    let slots = ostd::scheduler::occupied_slots_snapshot();
    let mut out = String::from("PID | NAME | CAPS\n");
    for s in slots {
        let name = s.name_str();
        let display_name = if name.is_empty() { "?" } else { name };
        let _ = write!(out, "{} | ", s.pid);
        for ch in display_name.chars() {
            out.push(if ch.is_ascii_graphic() && ch != '|' { ch } else { '.' });
        }
        let _ = writeln!(out, " | {}", format_cap_mask(s.cap_mask));
    }
    out
}
