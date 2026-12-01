#![forbid(unsafe_code)]

//! Authenticated REST API for the FipSOs v7.8 Hybrid Node Web Panel.
//! Endpoints: `/api/status`, `/api/caps`, `/api/apps`, `/api/exec`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use ostd::sync::SpinLock;

use crate::vfs::devfs_sysfs;
use super::GLOBAL_VFS;

pub const DEFAULT_WEB_TOKEN: &str = "fipsos-v78-node-token";
const MAX_EXEC_CMD_LEN: usize = 256;
const MAX_EXEC_OUT_LEN: usize = 4096;

static RUNTIME_TOKEN_OVERRIDE: SpinLock<Option<String>> = SpinLock::new(None);

/// Rotates the active web panel token in memory (and persists to `/disk/web_token` if available).
pub fn set_runtime_token(token: &str) -> Result<(), &'static str> {
    let trimmed = token.trim();
    if trimmed.len() < 6 || trimmed.len() > 128 || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err("invalid token (6..=128 printable ASCII chars)");
    }
    *RUNTIME_TOKEN_OVERRIDE.lock() = Some(String::from(trimmed));
    if let Some(mut vfs) = GLOBAL_VFS.try_lock() {
        let mut line = String::from(trimmed);
        line.push('\n');
        let _ = vfs.create_or_update_disk_file("/disk/web_token", line.as_bytes());
    }
    Ok(())
}

/// Clears any runtime token override (used when resetting state cleanly).
pub fn clear_runtime_token() {
    *RUNTIME_TOKEN_OVERRIDE.lock() = None;
}

/// Resolves the active authentication token from runtime override, `/etc/fipsos/web_token`,
/// `/mnt/ext2/etc/fipsos/web_token`, `/disk/web_token`, or the deterministic default.
pub fn active_web_token() -> String {
    if let Some(tok) = RUNTIME_TOKEN_OVERRIDE.try_lock().and_then(|g| g.clone()) {
        if !tok.is_empty() {
            return tok;
        }
    }
    for path in ["/etc/fipsos/web_token", "/mnt/ext2/etc/fipsos/web_token", "/disk/web_token"] {
        if let Some(bytes) = read_vfs_file_nonblocking(path) {
            if let Ok(s) = core::str::from_utf8(&bytes) {
                let t = s.trim();
                if t.len() >= 6 && t.len() <= 128 {
                    return String::from(t);
                }
            }
        }
    }
    String::from(DEFAULT_WEB_TOKEN)
}

fn read_vfs_file_nonblocking(path: &str) -> Option<Vec<u8>> {
    GLOBAL_VFS.try_lock()?.read_all_by_path(path).ok()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_request_token<'a>(headers: &'a str) -> Option<&'a str> {
    for line in headers.split("\r\n").skip(1) {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let n = name.trim();
        let v = val.trim();
        if n.eq_ignore_ascii_case("x-fipsos-token") && !v.is_empty() {
            return Some(v);
        }
        if n.eq_ignore_ascii_case("authorization") {
            if let Some(rest) = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")) {
                let tok = rest.trim();
                if !tok.is_empty() {
                    return Some(tok);
                }
            }
        }
    }
    None
}

fn is_authorized(headers: &str) -> bool {
    let Some(provided) = extract_request_token(headers) else {
        return false;
    };
    let expected = active_web_token();
    constant_time_eq(provided.as_bytes(), expected.as_bytes())
}

fn json_escape(s: &str) -> String {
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
    let xhci_txt = ostd::bus::xhci::summary_text();
    let xhci_ok = !xhci_txt.contains("Ninguno") && !xhci_txt.contains("NO");
    let ip = ostd::net::current_ipv4();
    let gw = ostd::net::current_gateway_ipv4();
    let mode = if ostd::fb_console::is_desktop_mode() {
        "desktop"
    } else {
        "appliance"
    };

    format!(
        "{{\"version\":\"7.8.0-FipSOs\",\"banner\":\"FipSOs v7.8 Hybrid Node\",\"mode\":\"{}\",\
         \"uptime_sec\":{},\"memory\":{{\"total_kib\":{},\"used_kib\":{},\"free_kib\":{},\
         \"total_frames\":{},\"used_frames\":{},\"free_frames\":{}}},\
         \"drivers\":{{\"e1000e\":{},\"ahci\":{},\"nvme\":{},\"xhci\":{},\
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
        sensors.e1000e_ok,
        sensors.ahci_ok,
        nvme_ok,
        xhci_ok,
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

fn extract_exec_cmd(body: &[u8]) -> Option<String> {
    let text = core::str::from_utf8(body).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    let cmd = if text.starts_with('{') {
        let key_pos = text.find("\"cmd\"")?;
        let rest = &text[key_pos + 5..];
        let colon = rest.find(':')?;
        let after = rest[colon + 1..].trim_start();
        if !after.starts_with('"') {
            return None;
        }
        let mut parsed = String::new();
        let mut chars = after[1..].chars();
        while let Some(c) = chars.next() {
            if c == '"' {
                break;
            }
            if c == '\\' {
                if let Some(esc) = chars.next() {
                    match esc {
                        '"' => parsed.push('"'),
                        '\\' => parsed.push('\\'),
                        'n' => parsed.push('\n'),
                        't' => parsed.push('\t'),
                        other => parsed.push(other),
                    }
                }
            } else {
                parsed.push(c);
            }
        }
        parsed
    } else {
        String::from(text)
    };
    let clean = cmd.trim();
    if clean.is_empty() || clean.len() > MAX_EXEC_CMD_LEN {
        return None;
    }
    Some(String::from(clean))
}

fn run_diagnostic_command(cmd: &str) -> (bool, i32, String) {
    let mut parts = cmd.split_whitespace();
    let Some(verb) = parts.next() else {
        return (false, 2, String::from("empty command\n"));
    };
    let arg = parts.next().unwrap_or("");
    match verb {
        "uname" => {
            if arg == "-a" {
                (
                    true,
                    0,
                    String::from("FipSOs fipsos-node 7.8.0-FipSOs #18 SMP x86_64\n"),
                )
            } else if arg == "-r" {
                (true, 0, String::from("7.8.0-FipSOs\n"))
            } else {
                (true, 0, String::from("FipSOs\n"))
            }
        }
        "hwmon" | "sensors" => (true, 0, devfs_sysfs::build_hwmon_text()),
        "caps" => (true, 0, super::sandbox::build_sys_caps_text()),
        "uptime" => (true, 0, devfs_sysfs::build_uptime_text()),
        "free" | "mem" => (true, 0, devfs_sysfs::build_meminfo_text()),
        "ps" => {
            let slots = ostd::scheduler::occupied_slots_snapshot();
            let mut out = String::from("PID   | NAME               | CAPS\n");
            for s in slots {
                let name = if s.name_str().is_empty() { "?" } else { s.name_str() };
                let _ = writeln!(
                    out,
                    "{:<5} | {:<18} | {}",
                    s.pid,
                    name,
                    super::sandbox::format_cap_mask(s.cap_mask)
                );
            }
            (true, 0, out)
        }
        "net" | "ip" => {
            let ip = ostd::net::current_ipv4();
            let gw = ostd::net::current_gateway_ipv4();
            let dns = ostd::net::current_dns_ipv4();
            let snap = ostd::net::snapshot();
            let out = format!(
                "eth0: link={} ip={}.{}.{}.{} gw={}.{}.{}.{} dns={}.{}.{}.{} tx={} rx={}\n",
                if snap.link_up { "UP" } else { "DOWN" },
                ip[0], ip[1], ip[2], ip[3],
                gw[0], gw[1], gw[2], gw[3],
                dns[0], dns[1], dns[2], dns[3],
                snap.tx_packets,
                snap.rx_packets
            );
            (true, 0, out)
        }
        "cat" => {
            if arg.is_empty() || arg.contains("..") || !arg.starts_with('/') {
                return (false, 1, String::from("cat: ruta invalida o denegada\n"));
            }
            if arg == devfs_sysfs::PATH_SYS_CAPS {
                return (true, 0, super::sandbox::build_sys_caps_text());
            }
            if arg == "/sys/fipsos/hwmon" {
                return (true, 0, devfs_sysfs::build_hwmon_text());
            }
            if arg == "/proc/meminfo" {
                return (true, 0, devfs_sysfs::build_meminfo_text());
            }
            if arg == "/proc/uptime" {
                return (true, 0, devfs_sysfs::build_uptime_text());
            }
            if arg == "/proc/version" {
                return (true, 0, devfs_sysfs::build_version_text());
            }
            if arg == "/proc/interrupts" {
                return (true, 0, devfs_sysfs::build_interrupts_text());
            }
            match read_vfs_file_nonblocking(arg) {
                Some(bytes) => {
                    let s = String::from_utf8_lossy(&bytes).into_owned();
                    (true, 0, s)
                }
                None => (false, 1, format!("cat: {}: No such file or busy\n", arg)),
            }
        }
        "ls" => {
            let target = if arg.is_empty() { "/etc/fipsos" } else { arg };
            if target.contains("..") || !target.starts_with('/') {
                return (false, 1, String::from("ls: ruta invalida\n"));
            }
            if let Some(vfs) = GLOBAL_VFS.try_lock() {
                let entries = vfs.list_directory(target);
                if entries.is_empty() {
                    return (false, 1, format!("ls: {}: empty or not found\n", target));
                }
                let mut out = String::new();
                for e in entries {
                    let _ = writeln!(out, "{} {}", if e.is_dir { "DIR " } else { "FILE" }, e.name);
                }
                return (true, 0, out);
            }
            (false, 1, String::from("ls: VFS busy\n"))
        }
        "help" => (
            true,
            0,
            String::from("Comandos permitidos: uname [-a|-r], cat <path>, hwmon, caps, ps, free, uptime, net, ls [dir], help\n"),
        ),
        _ => (
            false,
            127,
            format!(
                "comando no permitido: '{}' (usa: help, uname -a, cat <path>, hwmon, caps, ps, free, uptime, net, ls)\n",
                verb
            ),
        ),
    }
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
    if !is_authorized(headers) {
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
        _ => (
            "404 Not Found",
            "application/json; charset=utf-8",
            b"{\"error\":\"not_found\"}\n".to_vec(),
        ),
    }
}
