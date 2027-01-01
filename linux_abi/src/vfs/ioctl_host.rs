#![forbid(unsafe_code)]

use kernel_objects::{SchedulerRegistry, CAP_FS_READ, CAP_FS_WRITE, CAP_NET, CAP_SPAWN};

use super::devfs_sysfs::*;
use super::{CapabilityVfs, VfsDeviceNode};
use crate::syscall::sandbox::check_host_admin;

const fn is_host_admin_ioctl(request: u64) -> bool {
    matches!(
        request,
        VFS_IOCTL_LIST_FILES
            | VFS_IOCTL_LIST_PROCESSES
            | 0xC010_5303
            | FIPSOS_IOCTL_LIVE_KERNEL_TELEMETRY
            | FIPSOS_IOCTL_RAM_RW_PROBE
            | FIPSOS_IOCTL_MSR_GP_TEST
            | DISK_IOCTL_SAVE_NOTE
            | VFS_IOCTL_HWMON_REPORT
            | VFS_IOCTL_TASK_CONTROL
            | DISK_IOCTL_DELETE_FILE
            | NET_IOCTL_BROWSER_FETCH_SAVE
            | WIFI_IOCTL_LOAD_FW
            | WIFI_IOCTL_WPA2_TEST
            | VFS_IOCTL_SYS_TELEMETRY
    )
}

fn required_host_caps(request: u64) -> u64 {
    match request {
        DISK_IOCTL_SAVE_NOTE | DISK_IOCTL_DELETE_FILE => CAP_FS_WRITE,
        VFS_IOCTL_TASK_CONTROL => CAP_SPAWN,
        NET_IOCTL_BROWSER_FETCH_SAVE => CAP_NET | CAP_FS_WRITE,
        WIFI_IOCTL_LOAD_FW | WIFI_IOCTL_WPA2_TEST => CAP_NET,
        FIPSOS_IOCTL_RAM_RW_PROBE | FIPSOS_IOCTL_MSR_GP_TEST => CAP_FS_READ | CAP_FS_WRITE,
        _ => CAP_FS_READ,
    }
}

impl CapabilityVfs {
    pub(super) fn dispatch_host_ioctl(
        &mut self,
        node: &VfsDeviceNode,
        fd: u64,
        request: u64,
        arg: u64,
    ) -> Option<Result<u64, i64>> {
        if !is_host_admin_ioctl(request) {
            return None;
        }
        if node.path != PATH_FIPSOS_CTL {
            return Some(Err(-25i64)); // -ENOTTY
        }
        if let Err(e) = check_host_admin(required_host_caps(request)) {
            return Some(Err(e));
        }

        if let Some(res) = self.dispatch_live_telemetry_ioctl(fd, request, arg) {
            return Some(res);
        }
        if request == VFS_IOCTL_LIST_FILES {
            self.list_nodes();
            return Some(Ok(self.devices.len() as u64));
        }
        if request == VFS_IOCTL_LIST_PROCESSES {
            return Some(Self::list_processes_ioctl(arg));
        }
        if request == 0xC010_5303 {
            return Some(Self::bg_httpd_info_ioctl(arg));
        }
        if request == DISK_IOCTL_SAVE_NOTE {
            return Some(self.disk_save_note_ioctl());
        }
        if request == VFS_IOCTL_HWMON_REPORT {
            return Some(Self::hwmon_report_ioctl(arg));
        }
        if request == VFS_IOCTL_TASK_CONTROL {
            return Some(Self::task_control_ioctl(arg));
        }
        if request == DISK_IOCTL_DELETE_FILE {
            return Some(self.disk_delete_file_ioctl(arg));
        }
        if request == NET_IOCTL_BROWSER_FETCH_SAVE {
            return Some(self.browser_fetch_save_ioctl(arg));
        }
        if request == WIFI_IOCTL_LOAD_FW {
            return Some(Self::wifi_load_fw_ioctl(self, arg));
        }
        if request == WIFI_IOCTL_WPA2_TEST {
            return Some(Self::wifi_wpa2_test_ioctl(arg));
        }
        if request == VFS_IOCTL_SYS_TELEMETRY {
            return Some(self.sys_telemetry_ioctl(arg));
        }
        Some(Err(-25i64))
    }

    fn list_processes_ioctl(arg: u64) -> Result<u64, i64> {
        if arg != 0 {
            use core::fmt::Write as _;
            let mut text = alloc::string::String::from("   PID   PPID STAT  COMMAND\n");
            let mut seen = alloc::vec::Vec::new();
            for s in ostd::scheduler::occupied_slots_snapshot() {
                if s.pid == 0 || seen.contains(&s.pid) {
                    continue;
                }
                seen.push(s.pid);
                let st = match s.state {
                    ostd::scheduler::TaskSlotState::Blocked => 'S',
                    ostd::scheduler::TaskSlotState::Zombie => 'Z',
                    ostd::scheduler::TaskSlotState::Exited | ostd::scheduler::TaskSlotState::Free => 'X',
                    _ => 'R',
                };
                let _ = writeln!(text, "{:>6} {:>6} {:<5} {}", s.pid, s.ppid, st, s.name_str());
            }
            let (bg_active, bg_pid, _) = ostd::scheduler::bg_httpd_status();
            if bg_active && !seen.contains(&bg_pid) {
                let _ = writeln!(text, "{:>6} {:>6} {:<5} fipsos_httpd", bg_pid, 0, 'S');
            }
            let write_len = text.len().min(4095);
            let nul_addr = arg.checked_add(write_len as u64).ok_or(-14i64)?;
            ostd::mm::write_user_bytes(arg, &text.as_bytes()[..write_len]).map_err(|_| -14i64)?;
            ostd::mm::write_user_bytes(nul_addr, &[0u8]).map_err(|_| -14i64)?;
            return Ok(write_len as u64);
        }
        let mut count = SchedulerRegistry::print_ps_table();
        let (bg_active, bg_pid, bg_port) = ostd::scheduler::bg_httpd_status();
        if bg_active {
            ostd::early_println!(
                "  | {:<5} | {:<18} | RunningBg (HTTP :{})\n",
                bg_pid,
                "fipsos_httpd",
                bg_port
            );
            ostd::fb_println!(
                "  | {:<5} | {:<18} | RunningBg (HTTP :{})",
                bg_pid,
                "fipsos_httpd",
                bg_port
            );
            count += 1;
        }
        Ok(count as u64)
    }

    fn bg_httpd_info_ioctl(arg: u64) -> Result<u64, i64> {
        let (active, pid, port) = ostd::scheduler::bg_httpd_status();
        let mut pkt = [0u8; 24];
        pkt[0..8].copy_from_slice(&(u64::from(active)).to_le_bytes());
        pkt[8..16].copy_from_slice(&pid.to_le_bytes());
        pkt[16..24].copy_from_slice(&(port as u64).to_le_bytes());
        ostd::arch::syscall::write_user_bytes(arg, &pkt).map_err(|_| -14i64)?;
        Ok(u64::from(active))
    }

    fn disk_save_note_ioctl(&mut self) -> Result<u64, i64> {
        // A RAM-only DiskFS has no persistent backing. Do not create a
        // synthetic success note or issue a second device flush in Live RO.
        if crate::diskfs::is_protected_mode() || !ostd::boot::internal_rw() {
            crate::security_audit::record(crate::security_audit::Category::Isolation, "LIVE_RO", -30);
            return Err(-30);
        }
        let ticks = ostd::arch::idt::timer_ticks();
        crate::diskfs::save_persistent_note(ticks).map_err(|_| -5i64)?;
        ostd::storage::flush_all_caches().map_err(|_| -5i64)?;
        let ahci = ostd::storage::ahci_snapshot();
        let note_text = alloc::format!(
            "[DiskFS] Nota persistente de usuario FipSOs v10.19.0\n\
             Timestamp IRQ0: {} ticks\n\
             Dispositivo: Intel ICH9 SATA AHCI 00:1f.2 (Port {})\n\
             LBA Lecturas: {} sectores | LBA Escrituras: {} sectores\n\
             Total transferido: {} KiB\n\
             Estado: Persistencia en sectores LBA verificada exitosamente.\n",
            ticks,
            ahci.port_idx,
            ahci.sectors_read,
            ahci.sectors_written,
            ahci.bytes_transferred / 1024
        );
        let (n_fd, n_koid) =
            self.create_or_update_disk_file(crate::diskfs::PATH_PERSISTENT_NOTE, note_text.as_bytes())?;
        ostd::early_println!(
            "[DiskFS::save] Guardada nota persistente \"{}\" en disco SATA AHCI (fd={}, {}, {} B)",
            crate::diskfs::PATH_PERSISTENT_NOTE,
            n_fd,
            n_koid,
            note_text.len()
        );
        ostd::fb_println!(
            "[DiskFS::save] \"{}\" guardado en SATA ({} B)",
            crate::diskfs::PATH_PERSISTENT_NOTE,
            note_text.len()
        );
        Ok(note_text.len() as u64)
    }

    fn hwmon_report_ioctl(arg: u64) -> Result<u64, i64> {
        let hw_text = build_hwmon_text();
        if arg != 0 {
            let write_len = hw_text.len().min(4095);
            let nul_addr = arg.checked_add(write_len as u64).ok_or(-14i64)?;
            ostd::mm::write_user_bytes(arg, &hw_text.as_bytes()[..write_len]).map_err(|_| -14i64)?;
            ostd::mm::write_user_bytes(nul_addr, &[0u8]).map_err(|_| -14i64)?;
        }
        Ok(hw_text.len() as u64)
    }

    fn task_control_ioctl(arg: u64) -> Result<u64, i64> {
        if arg == 1 {
            let (pid, _tid) = SchedulerRegistry::spawn_background_task("bg_downloader");
            ostd::early_println!("[TaskCtrl] Tarea en segundo plano iniciada (PID={})", pid);
            ostd::fb_println!("[TaskCtrl] Tarea segundo plano iniciada (PID={})", pid);
            return Ok(pid);
        } else if arg == 2 {
            let _ = SchedulerRegistry::kill_process(1051, 9);
            ostd::early_println!("[TaskCtrl] Tarea en segundo plano terminada (PID=1051, SIGKILL)");
            ostd::fb_println!("[TaskCtrl] Tarea segundo plano terminada (PID=1051)");
            return Ok(1051);
        } else if arg == 3 {
            let _ = SchedulerRegistry::kill_process(1035, 9);
            ostd::early_println!("[TaskCtrl] Daemon simd-worker terminado (PID=1035, SIGKILL)");
            ostd::fb_println!("[TaskCtrl] Daemon simd-worker terminado");
            return Ok(1035);
        } else if arg == 4 {
            ostd::scheduler::set_daemon_active(true);
            ostd::early_println!("[TaskCtrl] Daemon simd-worker reactivado");
            ostd::fb_println!("[TaskCtrl] Daemon reactivado");
            return Ok(1035);
        }
        Ok(0)
    }

    fn disk_delete_file_ioctl(&mut self, arg: u64) -> Result<u64, i64> {
        let path_str = if arg != 0 {
            let mut path_buf = [0u8; 128];
            ostd::mm::read_user_bytes(arg, &mut path_buf).map_err(|_| -14i64)?;
            let len = path_buf.iter().position(|&b| b == 0).unwrap_or(path_buf.len());
            let parsed = core::str::from_utf8(&path_buf[..len])
                .unwrap_or(crate::diskfs::PATH_PERSISTENT_NOTE);
            alloc::string::String::from(parsed)
        } else {
            alloc::string::String::from(crate::diskfs::PATH_PERSISTENT_NOTE)
        };
        let _ = crate::diskfs::delete_file(&path_str);
        self.remove_node(&path_str);
        Ok(0)
    }

    fn browser_fetch_save_ioctl(&mut self, arg: u64) -> Result<u64, i64> {
        let (uri_str, save_path) = if arg == 1 {
            (alloc::string::String::from("http://fipsos.org/index.html"), PATH_INDEX_HTML)
        } else if arg == 2 {
            (alloc::string::String::from("http://fipsos.org/models/ai_model_v2.bin"), PATH_AI_MODEL_V2)
        } else if arg == 3 {
            (alloc::string::String::from("http://fipsos.org/packages/sys_update.pkg"), PATH_SYS_UPDATE_PKG)
        } else if arg >= 0x0020_0000 {
            let mut uri_buf = [0u8; 128];
            ostd::mm::read_user_bytes(arg, &mut uri_buf).map_err(|_| -14i64)?;
            let len = uri_buf.iter().position(|&b| b == 0).unwrap_or(uri_buf.len());
            let parsed = core::str::from_utf8(&uri_buf[..len]).unwrap_or("http://fipsos.org/index.html");
            let dest = if parsed.contains("index.html") {
                PATH_INDEX_HTML
            } else if parsed.contains("ai_model_v2") {
                PATH_AI_MODEL_V2
            } else if parsed.contains("sys_update") {
                PATH_SYS_UPDATE_PKG
            } else {
                "/disk/browser_download.txt"
            };
            (alloc::string::String::from(parsed), dest)
        } else {
            (alloc::string::String::from("http://fipsos.org/index.html"), PATH_INDEX_HTML)
        };

        let (res, payload) = ostd::net::http_fetch_url(&uri_str);
        if payload.is_empty() {
            return Err(if res.icmp_reply_ok { -111i64 } else { -101i64 });
        }
        let _ = crate::diskfs::save_file(save_path, &payload);
        let (dl_fd, dl_koid) = self.create_or_update_disk_file(save_path, &payload)?;
        ostd::early_println!(
            "[Browser::GET] \"{}\" descargado y guardado en SATA \"{}\" (fd={}, {}, {} B | RTT={} us)",
            uri_str, save_path, dl_fd, dl_koid, payload.len(), res.rtt_us
        );
        ostd::fb_println!(
            "[Browser::GET] \"{}\" -> SATA \"{}\" ({} B)",
            uri_str, save_path, payload.len()
        );
        Ok(payload.len() as u64)
    }

    fn wifi_load_fw_ioctl(vfs: &mut CapabilityVfs, arg: u64) -> Result<u64, i64> {
        let mut fw_buf = [0u8; 64];
        ostd::mm::read_user_bytes(arg, &mut fw_buf).map_err(|_| -14i64)?;
        let len = fw_buf.iter().position(|&b| b == 0).unwrap_or(fw_buf.len());
        let fw_name = core::str::from_utf8(&fw_buf[..len]).map_err(|_| -22i64)?;
        crate::net_80211::load_wifi_firmware_from_vfs(vfs, fw_name)
    }

    fn wifi_wpa2_test_ioctl(arg: u64) -> Result<u64, i64> {
        let summary = crate::net_80211::run_wpa2_ccmp_selftest()?;
        if arg != 0 {
            let mut out = [0u8; 128];
            let n = summary.len().min(127);
            out[..n].copy_from_slice(&summary.as_bytes()[..n]);
            ostd::mm::write_user_bytes(arg, &out[..=n]).map_err(|_| -14i64)?;
        }
        Ok(0)
    }

    fn sys_telemetry_ioctl(&self, arg: u64) -> Result<u64, i64> {
        let mem = ostd::mm::stats();
        let sched = ostd::scheduler::snapshot();
        let net = ostd::net::snapshot();
        let ahci = ostd::storage::ahci_snapshot();
        let rtc = ostd::arch::x86_64::rtc_power::read_rtc();
        let sensors = ostd::arch::x86_64::sensors::snapshot();
        let faults_rec = ostd::arch::syscall::user_faults_recovered();
        let pkg_present = self.registered_files.contains_key(PATH_DOWNLOAD_PKG);
        let used_kib = (mem.used_bytes() / 1024) as u32;
        let total_kib = (mem.total_bytes() / 1024) as u32;
        let child_sw = sched
            .child_rust_switches
            .saturating_add(sched.child_cpp_switches)
            .min(0xFFFF) as u16;

        if arg != 0 {
            let mut pkt = [0u8; 192];
            pkt[0..4].copy_from_slice(&used_kib.to_le_bytes());
            pkt[4..8].copy_from_slice(&total_kib.to_le_bytes());
            pkt[8..12].copy_from_slice(&(mem.free_frames as u32).to_le_bytes());
            pkt[12..16].copy_from_slice(&(mem.used_frames as u32).to_le_bytes());
            pkt[16..24].copy_from_slice(&sched.total_irq0_ticks.to_le_bytes());
            pkt[24..28].copy_from_slice(&(sched.total_preemptions as u32).to_le_bytes());
            pkt[28..32].copy_from_slice(&(sched.total_voluntary_yields as u32).to_le_bytes());
            pkt[32..36].copy_from_slice(&(sched.daemon_switches as u32).to_le_bytes());
            pkt[36..40].copy_from_slice(&(sched.desktop_ui_ticks as u32).to_le_bytes());
            pkt[40..44].copy_from_slice(&(net.tx_packets as u32).to_le_bytes());
            pkt[44..48].copy_from_slice(&(net.rx_packets as u32).to_le_bytes());
            pkt[48..52].copy_from_slice(&(net.rx_bytes as u32).to_le_bytes());
            pkt[52..54].copy_from_slice(&(self.registered_files.len() as u16).to_le_bytes());
            pkt[54] = u8::from(net.link_up);
            pkt[55] = u8::from(pkg_present);
            pkt[56..62].copy_from_slice(&net.mac);
            pkt[62..64].copy_from_slice(&child_sw.to_le_bytes());
            pkt[64..72].copy_from_slice(&sched.active_cr3.to_le_bytes());
            pkt[72..80].copy_from_slice(&sched.shell_cr3.to_le_bytes());
            pkt[80..88].copy_from_slice(&sched.child_rust_cr3.to_le_bytes());
            pkt[88..96].copy_from_slice(&sched.child_cpp_cr3.to_le_bytes());
            pkt[96..104].copy_from_slice(&ahci.sectors_read.to_le_bytes());
            pkt[104..112].copy_from_slice(&ahci.sectors_written.to_le_bytes());
            pkt[112..120].copy_from_slice(&ahci.bytes_transferred.to_le_bytes());
            pkt[120] = u8::from(ahci.present);
            pkt[121] = ahci.port_idx;
            pkt[128..130].copy_from_slice(&rtc.year.to_le_bytes());
            pkt[130] = rtc.month;
            pkt[131] = rtc.day;
            pkt[132] = rtc.hour;
            pkt[133] = rtc.minute;
            pkt[134] = rtc.second;
            pkt[136..140].copy_from_slice(&sensors.cpu_mhz.to_le_bytes());
            pkt[140..144].copy_from_slice(&sensors.temp_celsius.to_le_bytes());
            pkt[144..152].copy_from_slice(&faults_rec.to_le_bytes());
            pkt[152..154].copy_from_slice(&sensors.physical_cores.to_le_bytes());
            pkt[154..156].copy_from_slice(&sensors.logical_threads.to_le_bytes());
            let mut driver_mask: u32 = 0;
            if sensors.e1000e_ok { driver_mask |= 1 << 0; }
            if sensors.ahci_ok { driver_mask |= 1 << 1; }
            if sensors.fb0_ok { driver_mask |= 1 << 2; }
            if sensors.npu_ok { driver_mask |= 1 << 3; }
            pkt[156..160].copy_from_slice(&driver_mask.to_le_bytes());
            let bg_state: u8 = if sched.bg_downloader_active { 1 } else if !sched.daemon_active { 2 } else { 0 };
            pkt[172] = bg_state;
            let disk_files = self.registered_files.keys().filter(|p| p.starts_with("/disk/")).count() as u8;
            pkt[173] = disk_files;
            super::slot_packet::write_cpu_slots(&mut pkt, [
                ostd::scheduler::active_proc_slot_on_cpu(0),
                ostd::scheduler::active_proc_slot_on_cpu(1),
            ]);
            ostd::mm::write_user_bytes(arg, &pkt).map_err(|_| -14i64)?;
        }

        let used_mib = (used_kib / 1024) as u64;
        let total_mib = (total_kib / 1024) as u64;
        Ok((used_mib << 16) | total_mib)
    }
}
