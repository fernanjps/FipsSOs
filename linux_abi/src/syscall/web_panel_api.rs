#![forbid(unsafe_code)]

//! Authenticated REST API for the FipSOs v8.1 Hybrid Node Web Panel.
//! Endpoints: `/api/status`, `/api/caps`, `/api/apps`, `/api/exec`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use crate::vfs::devfs_sysfs;
use super::GLOBAL_VFS;

mod auth;
mod exec;

pub(super) use auth::{copy_token, prepare_token, set_runtime_token};
use exec::{extract_exec_cmd, run_diagnostic_command};

const MAX_EXEC_OUT_LEN: usize = 4096;
const MAX_PANEL_FILE_BYTES: usize = 16 * 1024;

// Deferred power action triggered by authenticated `POST /api/power` (`1=poweroff`, `2=reboot`).
static PENDING_POWER_ACTION: AtomicU8 = AtomicU8::new(0);
static PENDING_POWER_DEADLINE: AtomicU64 = AtomicU64::new(0);

/// Executes a pending `POST /api/power` action after the HTTP `200 OK` response has flushed.
pub(super) fn poll_pending_power_action() {
    let act = PENDING_POWER_ACTION.load(Ordering::Acquire);
    if act == 0 {
        return;
    }
    let dl = PENDING_POWER_DEADLINE.load(Ordering::Acquire);
    if !ostd::time::tsc_expired(dl) {
        return;
    }
    if PENDING_POWER_ACTION.swap(0, Ordering::AcqRel) == 0 {
        return;
    }
    super::process::sync_all_filesystems();
    if act == 2 {
        ostd::arch::x86_64::rtc_power::system_reboot();
    } else {
        ostd::arch::x86_64::rtc_power::system_shutdown();
    }
}

fn extract_power_action(body: &[u8]) -> Option<&'static str> {
    let text = core::str::from_utf8(body).ok()?;
    if text.len() > 256 {
        return None;
    }
    let key_pos = text.find("\"action\"")?;
    let after_key = &text[key_pos + 8..];
    let colon = after_key.find(':')?;
    let val = after_key[colon + 1..].trim_start();
    if val.starts_with("\"poweroff\"") {
        Some("poweroff")
    } else if val.starts_with("\"reboot\"") {
        Some("reboot")
    } else {
        None
    }
}

fn read_vfs_file_nonblocking(path: &str) -> Option<Vec<u8>> {
    let vfs = GLOBAL_VFS.try_lock()?;
    if vfs.get_file_size_by_path(path)? > MAX_PANEL_FILE_BYTES {
        return None;
    }
    vfs.read_all_by_path(path).ok()
}

pub(super) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn build_status_json(port: u16, active_conns: usize, total_reqs: u64) -> String {
    let mem = ostd::mm::memory_stats();
    let ticks = ostd::arch::x86_64::idt::timer_ticks();
    let uptime_sec = ticks / 100;
    let sensors = ostd::arch::x86_64::sensors::snapshot();
    let nvme_ok = ostd::storage::nvme::summary_text().contains("LINK UP")
        || ostd::storage::nvme::summary_text().contains("NVMe");
    use ostd::bus::usb::UsbControllerKind;
    let usb = ostd::bus::usb::snapshot_all();
    let usb_present = |kind| usb.iter().any(|controller| controller.kind == kind);
    let xhci_tel = ostd::bus::usb::xhci::snapshot();
    let msc = ostd::bus::usb::msc::snapshot();
    let bot_st = ostd::bus::usb::msc::bot_self_test();
    let r8169_st = ostd::net::r8169_self_test();
    let thermal = ostd::arch::x86_64::sensors::cpu_thermal_status();
    let nic_drv = ostd::net::active_driver_name();
    let nic_link = ostd::net::snapshot().link_up;
    let pending_nic = ostd::net::pending_realtek_gbe().map_or("", |(_, lbl)| lbl);
    let ip = ostd::net::current_ipv4();
    let gw = ostd::net::current_gateway_ipv4();
    let mode = if ostd::fb_console::is_desktop_mode() {
        "desktop"
    } else {
        "appliance"
    };

    format!(
        "{{\"version\":\"8.1.0-FipSOs\",\"banner\":\"FipSOs v8.1 Hybrid Node\",\"mode\":\"{}\",\
         \"uptime_sec\":{},\"memory\":{{\"total_kib\":{},\"used_kib\":{},\"free_kib\":{},\
         \"total_frames\":{},\"used_frames\":{},\"free_frames\":{}}},\
         \"thermal\":{{\"available\":{},\"celsius\":{},\"tj_max\":{},\"label\":\"{}\"}},\
         \"drivers\":{{\"nic_driver\":\"{}\",\"nic_link\":{},\"e1000e\":{},\"r8169\":{},\"rtl8139\":{},\"pending_nic\":\"{}\",\
         \"r8169_self_test\":{{\"passed\":{},\"checks\":{},\"total\":{}}},\
         \"bot_self_test\":{{\"passed\":{},\"checks\":{},\"total\":{}}},\
         \"ahci\":{},\"nvme\":{},\"xhci\":{},\"ohci\":{},\"ehci\":{},\
         \"xhci_hid\":{{\"kbd\":{},\"mouse\":{},\"kbd_events\":{},\"mouse_events\":{},\"events\":{}}},\
         \"usb_msc\":{{\"present\":{},\"mounted\":{},\"mount_point\":\"{}\",\"fs\":\"{}\",\"vendor\":\"{}\",\"product\":\"{}\",\"capacity_mib\":{}}},\
         \"ip\":\"{}.{}.{}.{}\",\"gw\":\"{}.{}.{}.{}\"}},\
         \"webpanel\":{{\"port\":{},\"active_conns\":{},\"total_requests\":{}}}}}\n",
        mode,
        uptime_sec,
        mem.total_bytes() / 1024,
        mem.used_bytes() / 1024,
        mem.free_bytes() / 1024,
        mem.total_usable_frames,
        mem.used_frames,
        mem.free_frames,
        thermal.available,
        thermal.celsius,
        thermal.tj_max,
        json_escape(thermal.label),
        nic_drv,
        nic_link,
        nic_drv == "e1000e" && nic_link,
        nic_drv == "r8169" && nic_link,
        nic_drv == "rtl8139" && nic_link,
        json_escape(pending_nic),
        r8169_st.passed,
        r8169_st.checks_passed,
        r8169_st.checks_total,
        bot_st.passed,
        bot_st.checks_passed,
        bot_st.checks_total,
        sensors.ahci_ok,
        nvme_ok,
        usb_present(UsbControllerKind::Xhci),
        usb_present(UsbControllerKind::Ohci),
        usb_present(UsbControllerKind::Ehci),
        xhci_tel.hid_keyboards,
        xhci_tel.hid_mice,
        xhci_tel.hid_kbd_events,
        xhci_tel.hid_mouse_events,
        xhci_tel.hid_total_events,
        msc.present,
        msc.mounted,
        json_escape(msc.mount_point),
        json_escape(msc.fs_kind),
        json_escape(&msc.vendor),
        json_escape(&msc.product),
        msc.capacity_mib,
        ip[0], ip[1], ip[2], ip[3],
        gw[0], gw[1], gw[2], gw[3],
        port,
        active_conns,
        total_reqs
    )
}

fn build_caps_json() -> String {
    let slots = ostd::scheduler::occupied_slots_snapshot();
    let mut out = String::from("{\"entries\":[");
    for (idx, s) in slots.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let raw_name = s.name_str();
        let display_name = if raw_name.is_empty() { "?" } else { raw_name };
        let caps_str = super::sandbox::format_cap_mask(s.cap_mask);
        let _ = write!(
            out,
            "{{\"pid\":{},\"name\":\"{}\",\"caps_hex\":\"{:#x}\",\"caps\":\"{}\"}}",
            s.pid,
            json_escape(display_name),
            s.cap_mask,
            json_escape(&caps_str)
        );
    }
    out.push_str("]}\n");
    out
}

struct AppEntry {
    title: String,
    exec: String,
    icon: String,
    keywords: String,
    caps: String,
}

fn parse_apps_conf_into(text: &str, out: &mut Vec<AppEntry>) {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() < 4 || parts.len() > 5 {
            continue;
        }
        let title = parts[0].trim();
        let exec = parts[1].trim();
        let icon = parts[2].trim();
        let keywords = parts[3].trim();
        let caps = if parts.len() == 5 {
            parts[4].trim()
        } else {
            "all"
        };
        if title.is_empty() || !exec.starts_with('/') || caps.is_empty() {
            continue;
        }
        if let Some(existing) = out.iter_mut().find(|a| a.exec == exec) {
            existing.title = String::from(title);
            existing.icon = String::from(icon);
            existing.keywords = String::from(keywords);
            existing.caps = String::from(caps);
        } else if out.len() < 16 {
            out.push(AppEntry {
                title: String::from(title),
                exec: String::from(exec),
                icon: String::from(icon),
                keywords: String::from(keywords),
                caps: String::from(caps),
            });
        }
    }
}

fn build_apps_json() -> String {
    let mut apps = Vec::<AppEntry>::new();
    for path in [
        "/etc/fipsos/apps.conf",
        "/mnt/ext2/etc/fipsos/apps.conf",
        "/disk/apps.conf",
    ] {
        if let Some(bytes) = read_vfs_file_nonblocking(path) {
            if let Ok(text) = core::str::from_utf8(&bytes) {
                parse_apps_conf_into(text, &mut apps);
            }
        }
    }
    let mut out = String::from("{\"apps\":[");
    for (i, app) in apps.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"title\":\"{}\",\"exec\":\"{}\",\"icon\":\"{}\",\"keywords\":\"{}\",\"caps\":\"{}\"}}",
            json_escape(&app.title),
            json_escape(&app.exec),
            json_escape(&app.icon),
            json_escape(&app.keywords),
            json_escape(&app.caps)
        );
    }
    out.push_str("]}\n");
    out
}

/// Dispatches an authenticated `/api/*` HTTP request and returns `(status, content_type, body)`.
pub fn handle_api_request(
    method: &str,
    clean_uri: &str,
    headers: &str,
    body: &[u8],
    port: u16,
    active_conns: usize,
    total_reqs: u64,
) -> (&'static str, &'static str, Vec<u8>) {
    if !auth::is_authorized(headers) {
        return (
            "401 Unauthorized",
            "application/json; charset=utf-8",
            b"{\"error\":\"unauthorized\"}\n".to_vec(),
        );
    }

    match clean_uri {
        "/api/status" => {
            if method != "GET" {
                return (
                    "405 Method Not Allowed",
                    "application/json; charset=utf-8",
                    b"{\"error\":\"method_not_allowed\"}\n".to_vec(),
                );
            }
            let json = build_status_json(port, active_conns, total_reqs);
            ("200 OK", "application/json; charset=utf-8", json.into_bytes())
        }
        "/api/caps" => {
            if method != "GET" {
                return (
                    "405 Method Not Allowed",
                    "application/json; charset=utf-8",
                    b"{\"error\":\"method_not_allowed\"}\n".to_vec(),
                );
            }
            let json = build_caps_json();
            ("200 OK", "application/json; charset=utf-8", json.into_bytes())
        }
        "/api/apps" => {
            if method != "GET" {
                return (
                    "405 Method Not Allowed",
                    "application/json; charset=utf-8",
                    b"{\"error\":\"method_not_allowed\"}\n".to_vec(),
                );
            }
            let json = build_apps_json();
            ("200 OK", "application/json; charset=utf-8", json.into_bytes())
        }
        "/api/exec" => {
            if method != "POST" {
                return (
                    "405 Method Not Allowed",
                    "application/json; charset=utf-8",
                    b"{\"error\":\"method_not_allowed\"}\n".to_vec(),
                );
            }
            let Some(cmd) = extract_exec_cmd(body) else {
                return (
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    b"{\"error\":\"invalid_or_oversized_cmd\"}\n".to_vec(),
                );
            };
            let (ok, exit_code, mut output) = run_diagnostic_command(&cmd);
            let mut truncated = false;
            if output.len() > MAX_EXEC_OUT_LEN {
                let mut end = MAX_EXEC_OUT_LEN;
                while end > 0 && !output.is_char_boundary(end) {
                    end -= 1;
                }
                output.truncate(end);
                truncated = true;
            }
            let resp = format!(
                "{{\"ok\":{},\"exit_code\":{},\"cmd\":\"{}\",\"truncated\":{},\"output\":\"{}\"}}\n",
                ok,
                exit_code,
                json_escape(&cmd),
                truncated,
                json_escape(&output)
            );
            ("200 OK", "application/json; charset=utf-8", resp.into_bytes())
        }
        "/api/power" => {
            if method != "POST" {
                return (
                    "405 Method Not Allowed",
                    "application/json; charset=utf-8",
                    b"{\"error\":\"method_not_allowed\"}\n".to_vec(),
                );
            }
            let Some(action) = extract_power_action(body) else {
                return (
                    "400 Bad Request",
                    "application/json; charset=utf-8",
                    b"{\"error\":\"invalid_power_action\"}\n".to_vec(),
                );
            };
            let code = if action == "reboot" { 2u8 } else { 1u8 };
            PENDING_POWER_DEADLINE.store(ostd::time::tsc_deadline_ms(120), Ordering::Release);
            PENDING_POWER_ACTION.store(code, Ordering::Release);
            let resp = format!("{{\"ok\":true,\"action\":\"{}\",\"sync\":true}}\n", action);
            ("200 OK", "application/json; charset=utf-8", resp.into_bytes())
        }
        _ => (
            "404 Not Found",
            "application/json; charset=utf-8",
            b"{\"error\":\"not_found\"}\n".to_vec(),
        ),
    }
}
