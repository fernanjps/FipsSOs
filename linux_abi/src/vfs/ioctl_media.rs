#![forbid(unsafe_code)]

use kernel_objects::{KernelObject, Rights};
use ostd::ffi_jail::{FfiJail, TensorMacBuffer};

use super::devfs_sysfs::*;
use super::{CapabilityVfs, VfsDeviceNode};
use crate::syscall::sandbox::{
    check_fb_device_path_sandbox, check_net_sandbox, check_raw_fb_sandbox, check_read_fd_sandbox,
};

impl CapabilityVfs {
    fn open_device_obj(
        &self,
        node: &VfsDeviceNode,
        fallback_path: Option<&str>,
    ) -> Result<alloc::sync::Arc<dyn KernelObject>, i64> {
        let handle = if node.handle != kernel_objects::HandleId::null() {
            node.handle
        } else if let Some(path) = fallback_path {
            self.registered_files
                .get(path)
                .map_or(kernel_objects::HandleId::null(), |m| m.handle)
        } else {
            return Err(-9);
        };
        let entry = self
            .handle_table
            .get(handle, Rights::READ | Rights::WRITE)
            .map_err(|_| -13i64)?;
        if entry.as_vmo().is_err() {
            return Err(-19);
        }
        Ok(alloc::sync::Arc::clone(entry.object()))
    }

    pub(super) fn dispatch_media_ioctl(
        &mut self,
        node: &VfsDeviceNode,
        fd: u64,
        request: u64,
        arg: u64,
    ) -> Result<u64, i64> {
        if matches!(
            request,
            FB_IOCTL_GET_VSCREENINFO
                | FB_IOCTL_POLL_KEY
                | FB_IOCTL_SET_DESKTOP_MODE
                | FB_IOCTL_FLIP_BUFFER
                | FB_IOCTL_PRESENT_RECT
        ) {
            if node.path != PATH_FB0 {
                return Err(-25); // -ENOTTY
            }
            check_raw_fb_sandbox()?;
            return match request {
                FB_IOCTL_GET_VSCREENINFO => Self::fb_get_vscreeninfo(arg),
                FB_IOCTL_POLL_KEY => Ok(ostd::arch::keyboard::try_pop_gui_key_event().unwrap_or(0) as u64),
                FB_IOCTL_SET_DESKTOP_MODE => Self::fb_set_desktop_mode(arg),
                FB_IOCTL_FLIP_BUFFER => {
                    let obj = self.open_device_obj(node, None)?;
                    let vmo = obj.as_vmo().ok_or(-19i64)?;
                    Self::fb_flip_buffer(vmo, arg)
                }
                FB_IOCTL_PRESENT_RECT => {
                    let obj = self.open_device_obj(node, None)?;
                    let vmo = obj.as_vmo().ok_or(-19i64)?;
                    Self::fb_present_rect(fd, node, vmo, arg)
                }
                _ => Err(-25),
            };
        }

        if matches!(request, MOUSE_IOCTL_DESKTOP | MOUSE_IOCTL_POLL_STATE | MOUSE_IOCTL_STEP_SYNTHETIC | MOUSE_IOCTL_POLL_WHEEL) {
            if node.path != PATH_MOUSE0 {
                return Err(-25);
            }
            check_fb_device_path_sandbox(&node.path)?;
            if request == MOUSE_IOCTL_DESKTOP {
                if arg > 1 { return Err(-22); }
                return Ok(ostd::arch::mouse::poll_desktop(arg == 1));
            }
            if request == MOUSE_IOCTL_POLL_WHEEL {
                let delta = ostd::arch::mouse::take_wheel_delta().clamp(-128, 127);
                return Ok((delta + 128) as u64);
            }
            let obj = self.open_device_obj(node, None)?;
            let vmo = obj.as_vmo().ok_or(-19i64)?;
            return if request == MOUSE_IOCTL_POLL_STATE {
                Self::mouse_poll_state(vmo, arg)
            } else {
                Self::mouse_step_synthetic(vmo, arg)
            };
        }

        if matches!(request, NET_IOCTL_PING_GATEWAY | NET_IOCTL_HTTP_FETCH) {
            if node.path != PATH_NET0 && node.path != PATH_FIPSOS_CTL {
                return Err(-25);
            }
            if node.path == PATH_FIPSOS_CTL {
                crate::syscall::sandbox::check_host_admin(kernel_objects::CAP_FS_READ)?;
            }
            check_net_sandbox()?;
            let obj = self.open_device_obj(node, Some(PATH_NET0))?;
            let vmo = obj.as_vmo().ok_or(-19i64)?;
            return if request == NET_IOCTL_PING_GATEWAY {
                Self::net_ping_gateway(vmo, arg)
            } else {
                self.net_http_fetch(vmo)
            };
        }

        if request == ACCEL_IOCTL_RUN_INFERENCE {
            if node.path != PATH_ACCEL_NPU0 {
                return Err(-25);
            }
            let obj = self.open_device_obj(node, None)?;
            let vmo = obj.as_vmo().ok_or(-19i64)?;
            return self.accel_run_inference(node, vmo, arg);
        }

        Err(-25) // -ENOTTY
    }

    fn fb_get_vscreeninfo(arg: u64) -> Result<u64, i64> {
        let (fb_w, fb_h, fb_pitch, fb_bpp) = ostd::fb_console::framebuffer_info();
        if arg != 0 {
            let mut buf = [0u8; 64];
            buf[0..4].copy_from_slice(&(fb_w as u32).to_le_bytes());
            buf[4..8].copy_from_slice(&(fb_h as u32).to_le_bytes());
            buf[8..12].copy_from_slice(&(fb_pitch as u32).to_le_bytes());
            buf[12..16].copy_from_slice(&(fb_bpp as u32).to_le_bytes());
            buf[16..20].copy_from_slice(&0u32.to_le_bytes());
            buf[20..24].copy_from_slice(&0u32.to_le_bytes());
            buf[24..28].copy_from_slice(&(fb_bpp as u32).to_le_bytes());
            buf[28..32].copy_from_slice(&(fb_pitch as u32).to_le_bytes());
            ostd::mm::write_user_bytes(arg, &buf).map_err(|_| -14i64)?;
        }
        Ok(0)
    }

    fn fb_set_desktop_mode(arg: u64) -> Result<u64, i64> {
        let enabled = arg != 0;
        ostd::fb_console::set_desktop_mode(enabled);
        ostd::early_println!(
            "[linux_abi::fb0] FB_IOCTL_SET_DESKTOP_MODE(enabled={}) -> Compositor 1280x800 {}",
            enabled,
            if enabled {
                "ACTIVO (Zero-Copy Double Buffer)"
            } else {
                "DESACTIVADO (Consola TTY restaurada)"
            }
        );
        Ok(u64::from(enabled))
    }

    fn fb_flip_buffer(vmo: &kernel_objects::Vmo, arg: u64) -> Result<u64, i64> {
        let (fb_w, fb_h, _, _) = ostd::fb_console::framebuffer_info();
        let (x, y, width, height) = if arg == 0 {
            (0usize, 0usize, fb_w, fb_h)
        } else {
            let rx = (arg & 0xFFFF) as usize;
            let ry = ((arg >> 16) & 0xFFFF) as usize;
            let rw = ((arg >> 32) & 0xFFFF) as usize;
            let rh = ((arg >> 48) & 0xFFFF) as usize;
            (rx, ry, rw, rh)
        };
        let copied = ostd::fb_console::flip_dma_double_buffer(vmo.dma_buffer(), x, y, width, height);
        Ok(copied as u64)
    }

    fn fb_present_rect(
        fd: u64,
        node: &VfsDeviceNode,
        vmo: &kernel_objects::Vmo,
        arg: u64,
    ) -> Result<u64, i64> {
        let (width, height) = if arg != 0 {
            let w = ((arg >> 16) & 0xFFFF) as usize;
            let h = (arg & 0xFFFF) as usize;
            (w.clamp(16, 256), h.clamp(16, 256))
        } else {
            (FB_WIDGET_DEFAULT_W, FB_WIDGET_DEFAULT_H)
        };
        ostd::fb_console::present_dma_widget_rect(
            vmo.dma_buffer(),
            FB_WIDGET_DEFAULT_X,
            FB_WIDGET_DEFAULT_Y,
            width,
            height,
        );
        ostd::early_println!(
            "[linux_abi::vfs] sys_ioctl(fd={} \"{}\", FB_IOCTL_PRESENT_RECT {}x{}) -> Blit Zero-Copy desde VMO {} (Phys={:#x})",
            fd, node.path, width, height, vmo.koid(), vmo.phys_addr().unwrap_or(0)
        );
        Ok((width * height) as u64)
    }

    fn mouse_poll_state(vmo: &kernel_objects::Vmo, arg: u64) -> Result<u64, i64> {
        let snap = ostd::arch::mouse::poll_state();
        let packed = sync_mouse_vmo(vmo, &snap);
        if arg == 1 {
            ostd::early_println!(
                "[Mouse::/dev/input/mouse0] Pos=({}, {}) | Botones=[L:{} R:{} M:{}] ({:#04x}) | Paquetes={} | Clics={} | Packed={:#018x}",
                snap.x, snap.y, snap.left as u8, snap.right as u8, snap.middle as u8,
                snap.buttons, snap.event_seq, snap.click_count, packed
            );
            ostd::fb_println!(
                "[Mouse::/dev/input/mouse0] Pos=({}, {}) | Btn=[L:{} R:{} M:{}] | Pkts={} | Clics={}",
                snap.x, snap.y, snap.left as u8, snap.right as u8, snap.middle as u8,
                snap.event_seq, snap.click_count
            );
        }
        Ok(packed)
    }

    fn mouse_step_synthetic(vmo: &kernel_objects::Vmo, arg: u64) -> Result<u64, i64> {
        let dx = (arg & 0xFFFF) as u16 as i16;
        let dy = ((arg >> 16) & 0xFFFF) as u16 as i16;
        let buttons = ((arg >> 32) & 0xFF) as u8;
        let snap = ostd::arch::mouse::inject_synthetic_mouse_step(dx, dy, buttons);
        let packed = sync_mouse_vmo(vmo, &snap);
        ostd::early_println!(
            "[Mouse::synthetic] Step(dx={}, dy={}, btn={:#x}) -> Pos=({}, {}) | Paquetes={} | Clics={}",
            dx, dy, buttons, snap.x, snap.y, snap.event_seq, snap.click_count
        );
        ostd::fb_println!(
            "[Mouse::synthetic] Step(dx={}, dy={}, btn={:#x}) -> Pos=({}, {}) | Pkts={}",
            dx, dy, buttons, snap.x, snap.y, snap.event_seq
        );
        Ok(packed)
    }

    fn net_ping_gateway(vmo: &kernel_objects::Vmo, arg: u64) -> Result<u64, i64> {
        let res = ostd::net::ping_gateway();
        let packed = sync_net_vmo(vmo, &res, None);
        if arg != 0 {
            ostd::early_println!(
                "[Net::/dev/net/eth0] ARP+ICMP {}.{}.{}.{} -> {}.{}.{}.{} (GW {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}) | MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} | Link={} | DMA RX={:#x} TX={:#x} | TX={} pkts ({} B) RX={} pkts ({} B) | RTT={}.{:02} ms",
                res.local_ip[0], res.local_ip[1], res.local_ip[2], res.local_ip[3],
                res.gateway_ip[0], res.gateway_ip[1], res.gateway_ip[2], res.gateway_ip[3],
                res.gateway_mac[0], res.gateway_mac[1], res.gateway_mac[2],
                res.gateway_mac[3], res.gateway_mac[4], res.gateway_mac[5],
                res.hw.mac[0], res.hw.mac[1], res.hw.mac[2],
                res.hw.mac[3], res.hw.mac[4], res.hw.mac[5],
                if res.hw.link_up { "UP" } else { "DOWN" },
                res.hw.rx_ring_phys, res.hw.tx_ring_phys,
                res.hw.tx_packets, res.hw.tx_bytes, res.hw.rx_packets, res.hw.rx_bytes,
                res.rtt_us / 1000, (res.rtt_us % 1000) / 10
            );
            ostd::fb_println!(
                "[Net::eth0] Ping {}.{}.{}.{}->{}.{}.{}.{} MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} Link={} TX={} RX={} RTT={}us",
                res.local_ip[0], res.local_ip[1], res.local_ip[2], res.local_ip[3],
                res.gateway_ip[0], res.gateway_ip[1], res.gateway_ip[2], res.gateway_ip[3],
                res.hw.mac[0], res.hw.mac[1], res.hw.mac[2],
                res.hw.mac[3], res.hw.mac[4], res.hw.mac[5],
                if res.hw.link_up { "UP" } else { "DOWN" },
                res.hw.tx_packets, res.hw.rx_packets, res.rtt_us
            );
        }
        Ok(packed)
    }

    fn net_http_fetch(&mut self, vmo: &kernel_objects::Vmo) -> Result<u64, i64> {
        let (res, payload) = ostd::net::http_fetch_package(PATH_DOWNLOAD_PKG);
        let _ = sync_net_vmo(vmo, &res, Some(&payload));
        let net_vmo_koid = vmo.koid();
        let (dl_fd, dl_koid) = self.create_or_update_downloaded_file(PATH_DOWNLOAD_PKG, &payload)?;
        let _ = crate::diskfs::save_file(PATH_DOWNLOAD_PKG, &payload);
        ostd::early_println!(
            "[Net::wget] HTTP-Fetch eth0 ({}.{}.{}.{} -> {}.{}.{}.{}) -> VMO {} (64 KiB) -> Guardado en VFS \"{}\" (fd={}, {}, {} B | TX={} RX={})",
            res.local_ip[0], res.local_ip[1], res.local_ip[2], res.local_ip[3],
            res.gateway_ip[0], res.gateway_ip[1], res.gateway_ip[2], res.gateway_ip[3],
            net_vmo_koid, PATH_DOWNLOAD_PKG, dl_fd, dl_koid, payload.len(),
            res.hw.tx_packets, res.hw.rx_packets
        );
        ostd::fb_println!(
            "[Net::wget] HTTP-Fetch eth0 -> \"{}\" (fd={}, {}, {} B | TX={} RX={})",
            PATH_DOWNLOAD_PKG, dl_fd, dl_koid, payload.len(), res.hw.tx_packets, res.hw.rx_packets
        );
        Ok(payload.len() as u64)
    }

    fn accel_run_inference(
        &self,
        node: &VfsDeviceNode,
        vmo: &kernel_objects::Vmo,
        model_fd: u64,
    ) -> Result<u64, i64> {
        let model_node = super::get_process_node(ostd::scheduler::active_slot(), model_fd)
            .ok_or(-9i64)?;
        check_read_fd_sandbox(&model_node)?;
        let model_entry = self
            .handle_table
            .get(model_node.handle, Rights::READ)
            .map_err(|_| -13i64)?;
        let model_vmo = model_entry.as_vmo().map_err(|_| -19i64)?;

        let sample_len = model_node.file_size.min(64);
        let mut tensor = TensorMacBuffer([0; 256]);
        vmo.read(0, &mut tensor.0).map_err(|_| -5i64)?;
        model_vmo.read(0, &mut tensor.0[64..64 + sample_len]).map_err(|_| -22i64)?;
        let ticks = ostd::arch::idt::timer_ticks();
        let mac_score = FfiJail::run_tensor_mac(&mut tensor, 0x2026_F195u64 ^ ticks)
            .map_err(|_| -5i64)?;
        vmo.write(64, &tensor.0[64..220]).map_err(|_| -5i64)?;

        let mut fp32_bits_buf = [0u8; 4];
        let _ = vmo.read(128, &mut fp32_bits_buf);
        let fp32_t0_bits = u32::from_le_bytes(fp32_bits_buf);
        let mut milli_buf = [0u8; 4];
        let _ = vmo.read(216, &mut milli_buf);
        let milli_t0 = i32::from_le_bytes(milli_buf).max(0) as u32;
        let mut sig_bytes = [0u8; 20];
        let _ = vmo.read(192, &mut sig_bytes);
        let c_sig = core::str::from_utf8(&sig_bytes).unwrap_or("C11_NPU_FP32_SSE2_OK");

        ostd::early_println!(
            "[linux_abi::npu] Driver C11 ({}, {} B) en {}: \"{}\" -> \"{}\" | Sig=\"{}\" | FP32[0]={}.{:03} ({:#010x}) | Energy={}.{:03}",
            "NPU_C11_MAC_SCOPED", tensor.0.len(), vmo.koid(), model_node.path, node.path,
            c_sig, milli_t0 / 1000, milli_t0 % 1000, fp32_t0_bits, mac_score / 1000, mac_score % 1000
        );
        ostd::fb_println!(
            "[linux_abi::npu] Driver C11 (ffi_scoped) Sig=\"{}\" | FP32[0]={}.{:03} ({:#010x}) | Energy={}.{:03}",
            c_sig, milli_t0 / 1000, milli_t0 % 1000, fp32_t0_bits, mac_score / 1000, mac_score % 1000
        );
        Ok(mac_score as u64)
    }
}
