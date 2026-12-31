#![forbid(unsafe_code)]

use super::{fs::reclaim_dead_process_fds, GLOBAL_VFS};
use crate::vfs::{get_process_node, PATH_MOUSE0};
use crate::vfs::devfs_sysfs::{
    FB_IOCTL_FLIP_BUFFER, FB_IOCTL_GET_VSCREENINFO, FB_IOCTL_POLL_KEY, FB_IOCTL_PRESENT_RECT,
    FB_IOCTL_SET_DESKTOP_MODE, MOUSE_IOCTL_DESKTOP, MOUSE_IOCTL_POLL_STATE, MOUSE_IOCTL_POLL_WHEEL,
    MOUSE_IOCTL_STEP_SYNTHETIC, PATH_FIPSOS_CTL,
};

/// Dispatches `ioctl` strictly against descriptors owned by the active process.
pub fn sys_ioctl(fd: u64, request: u64, arg: u64) -> i64 {
    if let Some(rc) = super::tty_sys::try_tty_ioctl(fd, request, arg) {
        return rc;
    }
    let slot = ostd::scheduler::active_slot();
    if (request & 0xFFFF_FFFF) == 0x5421 {
        // FIONBIO updates the shared open file description, including dup/fork aliases.
        let Some(node) = get_process_node(slot, fd) else { return -9; };
        if node.path == PATH_FIPSOS_CTL {
            return -25;
        }
        if let Err(e) = super::sandbox::check_fb_device_path_sandbox(&node.path) {
            return e;
        }
        let mut raw = [0u8; 4];
        if ostd::arch::syscall::read_user_bytes(arg, &mut raw).is_err() {
            return -14;
        }
        node.set_nonblocking(i32::from_le_bytes(raw) != 0);
        return 0;
    }
    if crate::vfs::fb_dev::is_standard_fb_ioctl(request) {
        let Some(node) = get_process_node(slot, fd) else { return -9; };
        if node.path != crate::vfs::fb_dev::PATH_FB0 {
            return -25;
        }
        if let Err(e) = super::sandbox::check_raw_fb_sandbox() {
            return e;
        }
        let req = request & 0xFFFF_FFFF;
        if matches!(req, crate::vfs::fb_dev::FBIOPUT_VSCREENINFO | crate::vfs::fb_dev::FBIOPAN_DISPLAY)
            && node.status_flags() & 3 == 0
        {
            return -9;
        }
        return crate::vfs::fb_dev::ioctl_fb0(request, arg).map_or_else(|e| e, |v| v as i64);
    }
    if matches!(request, FB_IOCTL_GET_VSCREENINFO | FB_IOCTL_PRESENT_RECT | FB_IOCTL_POLL_KEY
        | FB_IOCTL_SET_DESKTOP_MODE | FB_IOCTL_FLIP_BUFFER)
    {
        let Some(node) = get_process_node(slot, fd) else { return -9; };
        if node.path != crate::vfs::fb_dev::PATH_FB0 {
            return -25;
        }
        if let Err(e) = super::sandbox::check_raw_fb_sandbox() {
            return e;
        }
        return GLOBAL_VFS.lock().ioctl(fd, request, arg).map_or_else(|e| e, |v| v as i64);
    }
    if request == crate::vfs::FB_IOCTL_MAP_BACKBUF {
        let Some(node) = get_process_node(slot, fd) else { return -9; };
        if node.path != crate::vfs::fb_dev::PATH_FB0 {
            return -25;
        }
        if let Err(e) = super::sandbox::check_raw_fb_sandbox() {
            return e;
        }
        let (fb_w, fb_h, fb_pitch, _) = ostd::fb_console::framebuffer_info();
        let full = fb_h.saturating_mul(fb_pitch).max(fb_w.saturating_mul(fb_h).saturating_mul(4));
        let req_bytes = if arg > 0 && (arg as usize) <= full { arg as usize } else { full };
        let aligned = req_bytes.div_ceil(4096) * 4096;
        return crate::vfs::CapabilityVfs::mmap(0, aligned, 0x3, crate::vfs::MAP_SHARED, fd, 0)
            .map_or_else(|e| e, |v| v as i64);
    }
    if matches!(request, MOUSE_IOCTL_DESKTOP | MOUSE_IOCTL_POLL_STATE | MOUSE_IOCTL_STEP_SYNTHETIC | MOUSE_IOCTL_POLL_WHEEL) {
        let Some(node) = get_process_node(slot, fd) else { return -9; };
        if node.path != PATH_MOUSE0 {
            return -25;
        }
        if let Err(e) = super::sandbox::check_fb_device_path_sandbox(&node.path) {
            return e;
        }
        return GLOBAL_VFS.lock().ioctl(fd, request, arg).map_or_else(|e| e, |v| v as i64);
    }
    if crate::vfs::input_dev::is_evdev_ioctl(request) {
        let Some(node) = get_process_node(slot, fd) else { return -9; };
        let Some(input) = &node.input_file else { return -25; };
        if let Err(e) = super::sandbox::check_read_fd_sandbox(&node) {
            return e;
        }
        return input.ioctl(request, arg).map_or_else(|e| e, |v| v as i64);
    }

    if request == crate::vfs::FIPSOS_IOCTL_LIVE_KERNEL_TELEMETRY {
        let Some(node) = get_process_node(slot, fd) else { return -9; };
        if node.path != PATH_FIPSOS_CTL {
            return -25;
        }
        if let Err(e) = super::sandbox::check_host_admin(kernel_objects::CAP_FS_READ) {
            return e;
        }
        reclaim_dead_process_fds();
    }
    if matches!(
        request,
        crate::vfs::FIPSOS_IOCTL_CONTAINER_CTL
            | crate::vfs::FIPSOS_IOCTL_WEBPANEL_CTL
            | crate::vfs::FIPSOS_IOCTL_NETCFG_CTL
            | crate::vfs::FIPSOS_IOCTL_BOOTCFG_CTL
            | crate::vfs::FIPSOS_IOCTL_NET_PING
            | crate::vfs::FIPSOS_IOCTL_FIREWALL_CTL
    ) {
        let Some(node) = get_process_node(slot, fd) else { return -9; };
        if node.path != PATH_FIPSOS_CTL {
            return -25; // -ENOTTY
        }
        return dispatch_fipsos_ctl_ioctl(request, arg);
    }
    if request == crate::vfs::NET_IOCTL_PING_GATEWAY {
        if let Err(e) = super::sandbox::check_cap(kernel_objects::CAP_NET) {
            return e;
        }
    }
    use crate::vfs::gamepad_dev::{self, FIPSOS_IOCTL_JS_GET_CAPS};
    if gamepad_dev::is_js_ioctl(request) {
        let Some(node) = get_process_node(ostd::scheduler::active_slot(), fd) else { return -9; };
        if node.path != gamepad_dev::PATH_JS0 { return -25; }
        let auth = if request == FIPSOS_IOCTL_JS_GET_CAPS {
            if node.flags & 3 == 1 { return -9; }
            super::sandbox::check_read_fd_sandbox(&node)
        } else {
            if node.flags & 3 == 0 { return -9; }
            if let Err(e) = super::sandbox::check_cap(ostd::scheduler::CAP_SYS_BOOT) { return e; }
            super::sandbox::check_write_fd_sandbox(&node)
        };
        return auth.and_then(|_| gamepad_dev::ioctl_js0(request, arg)).map_or_else(|e| e, |v| v as i64);
    }
    use crate::vfs::audio_dev::{
        self, DSP_IOCTL_GET_STATUS, FIPSOS_IOCTL_AUDIO_GET_VOL, FIPSOS_IOCTL_AUDIO_SET_MUTE,
        FIPSOS_IOCTL_AUDIO_SET_VOL,
    };
    // musl sign-extends ioctl(int request), including DSP_IOCTL_SET_RATE.
    if audio_dev::is_dsp_ioctl(request & 0xffff_ffff) {
        let request = request & 0xffff_ffff;
        let Some(node) = get_process_node(ostd::scheduler::active_slot(), fd) else { return -9; };
        // /dev/audio exposes PCM playback, per-session queries, and host master volume/mute
        // controls without exposing the capture stream or raw tone generator.
        if node.path != audio_dev::PATH_DSP
            && !(node.path == crate::vfs::devfs_sysfs::PATH_AUDIO
                && matches!(
                    request,
                    DSP_IOCTL_GET_STATUS
                        | audio_dev::DSP_IOCTL_SET_RATE
                        | audio_dev::DSP_IOCTL_OUTPUT_DELAY
                        | audio_dev::DSP_IOCTL_OUTPUT_ACTIVE
                        | FIPSOS_IOCTL_AUDIO_GET_VOL
                        | FIPSOS_IOCTL_AUDIO_SET_VOL
                        | FIPSOS_IOCTL_AUDIO_SET_MUTE
                ))
        {
            return -25;
        }
        // A playback-only container descriptor must get EACCES even for GET.
        if audio_dev::master_request(request) {
            if let Err(e) = audio_dev::check_master_access() { return e; }
        }
        let auth = if matches!(request, DSP_IOCTL_GET_STATUS | FIPSOS_IOCTL_AUDIO_GET_VOL) {
            if node.flags & 3 == 1 { return -9; }
            super::sandbox::check_read_fd_sandbox(&node)
        } else {
            if node.flags & 3 == 0 { return -9; }
            super::sandbox::check_write_fd_sandbox(&node)
        };
        return auth.and_then(|_| audio_dev::ioctl_dsp(request, arg, node.dsp_session.as_deref()))
            .map_or_else(|e| e, |v| v as i64);
    }
    if request == crate::vfs::BLKRRPART {
        let Some(node) = get_process_node(ostd::scheduler::active_slot(), fd) else { return -9; };
        if node.flags & 3 == 0 { return -9; }
        if let Err(e) = super::sandbox::check_write_fd_sandbox(&node) { return e; }
        return crate::vfs::try_block_ioctl(&node.path, request, arg)
            .unwrap_or(Err(-25))
            .map_or_else(|e| e, |v| v as i64);
    }
    if request == crate::vfs::BLKGETSIZE64
        || request == crate::vfs::BLKSSZGET
        || request == crate::vfs::BLKFLSBUF
    {
        let slot = ostd::scheduler::active_slot();
        if let Some(pnode) = get_process_node(slot, fd) {
            let write = request == crate::vfs::BLKFLSBUF;
            let acc = pnode.flags & 3;
            if acc == 3 || (write && acc == 0) || (!write && acc == 1) { return -9; }
            let cap = if write { kernel_objects::CAP_FS_WRITE } else { kernel_objects::CAP_FS_READ };
            if let Err(e) = super::sandbox::check_host_admin(cap) { return e; }
            if let Some(res) = crate::vfs::try_block_ioctl(&pnode.path, request, arg) {
                return res.map_or_else(|e| e, |v| v as i64);
            }
        }
    }

    match GLOBAL_VFS.lock().ioctl(fd, request, arg) {
        Ok(val) => val as i64,
        Err(errno) => errno,
    }
}

fn dispatch_fipsos_ctl_ioctl(request: u64, arg: u64) -> i64 {
    match request {
        crate::vfs::FIPSOS_IOCTL_CONTAINER_CTL => {
            if let Err(e) = super::sandbox::check_host_admin(
                kernel_objects::CAP_FS_READ | kernel_objects::CAP_SPAWN,
            ) {
                return e;
            }
            crate::container::dispatch_container_ioctl(arg)
        }
        crate::vfs::FIPSOS_IOCTL_WEBPANEL_CTL => {
            if arg == 0 {
                return -14;
            }
            let mut op_bytes = [0u8; 4];
            if ostd::arch::syscall::read_user_bytes(arg, &mut op_bytes).is_err() {
                return -14;
            }
            if u32::from_le_bytes(op_bytes) == 0 {
                if let Err(e) = super::sandbox::check_host_admin(kernel_objects::CAP_FS_READ) {
                    return e;
                }
                return super::perf_sys::handle_perf_ioctl(arg).map_or_else(|e| e, |v| v as i64);
            }
            if let Err(e) = super::sandbox::check_host_admin(
                kernel_objects::CAP_NET | kernel_objects::CAP_FS_READ,
            ) {
                return e;
            }
            super::httpd_bg::handle_webpanel_ioctl(arg).map_or_else(|e| e, |v| v as i64)
        }
        crate::vfs::FIPSOS_IOCTL_NETCFG_CTL => {
            if let Err(e) = super::sandbox::check_host_admin(kernel_objects::CAP_NET) {
                return e;
            }
            super::netcfg_ctl::handle_netcfg_ioctl(arg).map_or_else(|e| e, |v| v as i64)
        }
        crate::vfs::FIPSOS_IOCTL_BOOTCFG_CTL => {
            if let Err(e) = super::sandbox::check_host_admin(kernel_objects::CAP_FS_READ) {
                return e;
            }
            super::bootcfg_ctl::handle_bootcfg_ioctl(arg).map_or_else(|e| e, |v| v as i64)
        }
        crate::vfs::FIPSOS_IOCTL_NET_PING => {
            if let Err(e) = super::sandbox::check_host_admin(kernel_objects::CAP_NET) {
                return e;
            }
            super::netcfg_ctl::handle_net_ping_ioctl(arg).map_or_else(|e| e, |v| v as i64)
        }
        crate::vfs::FIPSOS_IOCTL_FIREWALL_CTL => {
            if let Err(e) = super::sandbox::check_host_admin(kernel_objects::CAP_NET) {
                return e;
            }
            super::firewall_ctl::handle_firewall_ioctl(arg).map_or_else(|e| e, |v| v as i64)
        }
        _ => -25,
    }
}
