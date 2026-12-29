#![forbid(unsafe_code)]

//! Linux `memfd_create(2)`, `eventfd(2)`/`eventfd2(2)`, `timerfd_create(2)`/`timerfd_settime(2)`/
//! `timerfd_gettime(2)`, and `signalfd(2)`/`signalfd4(2)` syscalls.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use ostd::arch::syscall::{read_user_bytes, write_user_bytes};

use crate::vfs::eventfd::{EventFd, EFD_CLOEXEC, EFD_NONBLOCK, EFD_SEMAPHORE};
use crate::vfs::fd_table::{get_process_node, install_lowest_process_fd};
use crate::vfs::memfd::{MemFd, MFD_ALLOW_SEALING, MFD_CLOEXEC, MFD_NAME_MAX_LEN};
use crate::vfs::signalfd::{SignalFd, SFD_CLOEXEC, SFD_NONBLOCK};
use crate::vfs::timerfd::{
    ItimerSpecNs, TimerFd, CLOCK_MONOTONIC, CLOCK_REALTIME, TFD_CLOEXEC, TFD_NONBLOCK,
};
use crate::vfs::VfsDeviceNode;

pub const SYS_SIGNALFD: u64 = 282;
pub const SYS_TIMERFD_CREATE: u64 = 283;
pub const SYS_EVENTFD: u64 = 284;
pub const SYS_FALLOCATE: u64 = 285;
pub const SYS_TIMERFD_SETTIME: u64 = 286;
pub const SYS_TIMERFD_GETTIME: u64 = 287;
pub const SYS_SIGNALFD4: u64 = 289;
pub const SYS_MEMFD_CREATE: u64 = 319;

fn read_memfd_name(name_ptr: u64) -> Result<String, i64> {
    if name_ptr == 0 {
        return Err(-14); // -EFAULT
    }
    let mut buf = [0u8; MFD_NAME_MAX_LEN + 2];
    let mut len = 0usize;
    while len < buf.len() {
        let mut b = [0u8; 1];
        read_user_bytes(name_ptr.checked_add(len as u64).ok_or(-14i64)?, &mut b)
            .map_err(|_| -14i64)?;
        if b[0] == 0 {
            break;
        }
        if len >= MFD_NAME_MAX_LEN {
            return Err(-22); // -EINVAL: name > 249 bytes
        }
        buf[len] = b[0];
        len += 1;
    }
    let s = core::str::from_utf8(&buf[..len]).map_err(|_| -22i64)?;
    Ok(String::from(s))
}

/// Linux `sys_memfd_create` (syscall 319): creates an anonymous sealable memory file backed by a dynamic VMO.
pub fn sys_memfd_create(name_ptr: u64, flags: u64) -> i64 {
    if (flags & !(MFD_CLOEXEC | MFD_ALLOW_SEALING)) != 0 {
        return -22; // -EINVAL
    }
    let name = match read_memfd_name(name_ptr) {
        Ok(n) => n,
        Err(e) => return e,
    };
    let mfd = MemFd::new(name.clone(), (flags & MFD_ALLOW_SEALING) != 0);
    let mut node = VfsDeviceNode::new_vmo(
        0,
        format!("/memfd:{}", name),
        kernel_objects::HandleId::null(),
        0,
        false,
    );
    node.flags = 2 | if (flags & MFD_CLOEXEC) != 0 { 0x80000 } else { 0 };
    node.memfd = Some(mfd);
    match install_lowest_process_fd(ostd::scheduler::active_slot(), node) {
        Ok(fd) => fd as i64,
        Err(e) => {
            if e == -24 {
                crate::alloc_telemetry::record_alloc_failure(
                    "memfd_create",
                    crate::alloc_telemetry::AllocFailCause::NofileLimit,
                    e,
                    0,
                );
            } else if e == -12 {
                crate::alloc_telemetry::record_alloc_failure(
                    "memfd_create",
                    crate::alloc_telemetry::AllocFailCause::OomReserve,
                    e,
                    0,
                );
            }
            e
        }
    }
}

/// Linux `sys_eventfd` (syscall 284): legacy wrapper with `flags = 0`.
pub fn sys_eventfd(initval: u32) -> i64 {
    sys_eventfd2(initval, 0)
}

/// Linux `sys_eventfd2` (syscall 290): creates a shared event counter/semaphore descriptor.
pub fn sys_eventfd2(initval: u32, flags: u64) -> i64 {
    if (flags & !(EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE)) != 0 {
        return -22; // -EINVAL
    }
    let mut node = VfsDeviceNode::new_vmo(
        0,
        String::from("anon_inode:[eventfd]"),
        kernel_objects::HandleId::null(),
        0,
        false,
    );
    node.flags = (flags & (EFD_CLOEXEC | EFD_NONBLOCK)) | 2;
    node.eventfd = Some(Arc::new(EventFd::new(initval, (flags & EFD_SEMAPHORE) != 0)));
    match install_lowest_process_fd(ostd::scheduler::active_slot(), node) {
        Ok(fd) => fd as i64,
        Err(e) => e,
    }
}

/// Linux `sys_timerfd_create` (syscall 283): creates a `CLOCK_REALTIME` or `CLOCK_MONOTONIC` timer descriptor.
pub fn sys_timerfd_create(clockid: u64, flags: u64) -> i64 {
    if clockid != u64::from(CLOCK_REALTIME) && clockid != u64::from(CLOCK_MONOTONIC) {
        return -22; // -EINVAL
    }
    if (flags & !(TFD_CLOEXEC | TFD_NONBLOCK)) != 0 {
        return -22; // -EINVAL
    }
    let mut node = VfsDeviceNode::new_vmo(
        0,
        String::from("anon_inode:[timerfd]"),
        kernel_objects::HandleId::null(),
        0,
        false,
    );
    node.flags = (flags & (TFD_CLOEXEC | TFD_NONBLOCK)) | 2;
    node.timerfd = Some(Arc::new(TimerFd::new(clockid as u32)));
    match install_lowest_process_fd(ostd::scheduler::active_slot(), node) {
        Ok(fd) => fd as i64,
        Err(e) => e,
    }
}

/// Linux `sys_timerfd_settime` (syscall 286): arms or disarms a `timerfd` and optionally returns old state.
pub fn sys_timerfd_settime(fd: u64, flags: u64, new_value_ptr: u64, old_value_ptr: u64) -> i64 {
    if new_value_ptr == 0 {
        return -14; // -EFAULT
    }
    let mut raw_new = [0u8; 32];
    if read_user_bytes(new_value_ptr, &mut raw_new).is_err() {
        return -14; // -EFAULT
    }
    let new_spec = match ItimerSpecNs::from_linux_bytes(&raw_new) {
        Ok(s) => s,
        Err(e) => return e,
    };
    if old_value_ptr != 0
        && ostd::mm::validate_user_buffer(old_value_ptr, 32, true).is_err()
    {
        return -14; // -EFAULT
    }
    let slot = ostd::scheduler::active_slot();
    let Some(node) = get_process_node(slot, fd) else {
        return -9; // -EBADF
    };
    let Some(tfd) = node.timerfd.as_ref() else {
        return -22; // -EINVAL
    };
    let old_spec = match tfd.settime(flags, new_spec) {
        Ok(o) => o,
        Err(e) => return e,
    };
    if old_value_ptr != 0 {
        let raw_old = old_spec.to_linux_bytes();
        if write_user_bytes(old_value_ptr, &raw_old).is_err() {
            return -14;
        }
    }
    0
}

/// Linux `sys_timerfd_gettime` (syscall 287): returns the remaining expiration and interval of a `timerfd`.
pub fn sys_timerfd_gettime(fd: u64, curr_value_ptr: u64) -> i64 {
    if curr_value_ptr == 0 {
        return -14; // -EFAULT
    }
    let slot = ostd::scheduler::active_slot();
    let Some(node) = get_process_node(slot, fd) else {
        return -9; // -EBADF
    };
    let Some(tfd) = node.timerfd.as_ref() else {
        return -22; // -EINVAL
    };
    let curr = tfd.gettime().to_linux_bytes();
    if write_user_bytes(curr_value_ptr, &curr).is_err() {
        return -14;
    }
    0
}

/// Linux `sys_signalfd` (syscall 282): legacy wrapper with `flags = 0`.
pub fn sys_signalfd(fd: i32, mask_ptr: u64, sizemask: u64) -> i64 {
    sys_signalfd4(fd, mask_ptr, sizemask, 0)
}

/// Linux `sys_signalfd4` (syscall 289): creates (`fd == -1`) or updates (`fd >= 0`) a signal descriptor.
pub fn sys_signalfd4(fd: i32, mask_ptr: u64, sizemask: u64, flags: u64) -> i64 {
    if sizemask != 8 || (flags & !(SFD_CLOEXEC | SFD_NONBLOCK)) != 0 {
        return -22; // -EINVAL
    }
    if mask_ptr == 0 {
        return -14; // -EFAULT
    }
    let mut raw = [0u8; 8];
    if read_user_bytes(mask_ptr, &mut raw).is_err() {
        return -14; // -EFAULT
    }
    let mask = u64::from_le_bytes(raw);
    let slot = ostd::scheduler::active_slot();

    if fd == -1 {
        let mut node = VfsDeviceNode::new_vmo(
            0,
            String::from("anon_inode:[signalfd]"),
            kernel_objects::HandleId::null(),
            0,
            false,
        );
        node.flags = (flags & (SFD_CLOEXEC | SFD_NONBLOCK)) | 2;
        node.signalfd = Some(Arc::new(SignalFd::new(mask)));
        return match install_lowest_process_fd(slot, node) {
            Ok(new_fd) => new_fd as i64,
            Err(e) => e,
        };
    }
    if fd < 0 {
        return -9; // -EBADF
    }
    let Some(node) = get_process_node(slot, fd as u64) else {
        return -9; // -EBADF
    };
    let Some(sfd) = node.signalfd.as_ref() else {
        return -22; // -EINVAL
    };
    sfd.set_mask(mask);
    fd as i64
}
