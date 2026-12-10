#![forbid(unsafe_code)]

use super::{fs::reclaim_dead_process_fds, GLOBAL_VFS};
use crate::vfs::{get_process_node, FD_FB0};

/// inquiries (`TCGETS` 0x5401 and `TIOCGWINSZ` 0x5413) and capability devices.
pub fn sys_ioctl(fd: u64, request: u64, arg: u64) -> i64 {
    if let Some(rc) = super::tty_sys::try_tty_ioctl(fd, request, arg) {
        return rc;
    }
    if fd == FD_FB0 {
        if let Err(e) = super::sandbox::check_raw_fb_sandbox() {
            return e;
        }
    }

    if request == crate::vfs::FIPSOS_IOCTL_LIVE_KERNEL_TELEMETRY {
        reclaim_dead_process_fds();
    }
    if request == crate::vfs::FIPSOS_IOCTL_CONTAINER_CTL {
        if let Err(e) = super::sandbox::check_cap(kernel_objects::CAP_FS_READ | kernel_objects::CAP_SPAWN) {
            return e;
        }
        return crate::container::dispatch_container_ioctl(arg);
    }
    if request == crate::vfs::FIPSOS_IOCTL_WEBPANEL_CTL {
        if let Err(e) = super::sandbox::check_cap(kernel_objects::CAP_NET | kernel_objects::CAP_FS_READ) {
            return e;
        }
        return match super::httpd_bg::handle_webpanel_ioctl(arg) {
            Ok(v) => v as i64,
            Err(e) => e,
        };
    }
    if request == crate::vfs::FIPSOS_IOCTL_NETCFG_CTL {
        if let Err(e) = super::sandbox::check_cap(kernel_objects::CAP_NET) {
            return e;
        }
        return match super::netcfg_ctl::handle_netcfg_ioctl(arg) {
            Ok(v) => v as i64,
            Err(e) => e,
        };
    }
    if request == crate::vfs::FIPSOS_IOCTL_BOOTCFG_CTL {
        return match super::bootcfg_ctl::handle_bootcfg_ioctl(arg) {
            Ok(v) => v as i64,
            Err(e) => e,
        };
    }
    if matches!(request, crate::vfs::FIPSOS_IOCTL_NET_PING | crate::vfs::NET_IOCTL_PING_GATEWAY) {
        if let Err(e) = super::sandbox::check_cap(kernel_objects::CAP_NET) {
            return e;
        }
    }
    if request == crate::vfs::FIPSOS_IOCTL_NET_PING {
        return match super::netcfg_ctl::handle_net_ping_ioctl(arg) {
            Ok(v) => v as i64,
            Err(e) => e,
        };
    }
    if request == crate::vfs::FIPSOS_IOCTL_FIREWALL_CTL {
        return match super::firewall_ctl::handle_firewall_ioctl(arg) {
            Ok(v) => v as i64,
            Err(e) => e,
        };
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
    use crate::vfs::audio_dev::{self, DSP_IOCTL_GET_STATUS, FIPSOS_IOCTL_AUDIO_GET_VOL};
    if audio_dev::is_dsp_ioctl(request) {
        let Some(node) = get_process_node(ostd::scheduler::active_slot(), fd) else { return -9; };
        if node.path != audio_dev::PATH_DSP { return -25; }
        let auth = if matches!(request, DSP_IOCTL_GET_STATUS | FIPSOS_IOCTL_AUDIO_GET_VOL) {
            if node.flags & 3 == 1 { return -9; }
            super::sandbox::check_read_fd_sandbox(&node)
        } else {
            if node.flags & 3 == 0 { return -9; }
            super::sandbox::check_write_fd_sandbox(&node)
        };
        return auth.and_then(|_| audio_dev::ioctl_dsp(request, arg)).map_or_else(|e| e, |v| v as i64);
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
        let path_opt = get_process_node(slot, fd)
            .map(|n| n.path)
            .or_else(|| GLOBAL_VFS.lock().get_node(fd).map(|n| n.path.clone()));
        if let Some(p) = path_opt {
            if let Some(res) = crate::vfs::try_block_ioctl(&p, request, arg) {
                return res.map_or_else(|e| e, |v| v as i64);
            }
        }
    }

    match GLOBAL_VFS.lock().ioctl(fd, request, arg) {
        Ok(val) => val as i64,
        Err(errno) => errno,
    }
}
