#![forbid(unsafe_code)]

//! Unified persistent configuration (`fipsos.cfg`) and `FIPSOS_IOCTL_BOOTCFG_CTL`.
//!
//! Automatically selects the first writable mounted persistent volume (`/mnt/ext2`, `/mnt/fat0`,
//! or `/mnt/usb0`) to store and restore network, webpanel, and boot settings (`<= 2 KiB`).

use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use ostd::boot::{apply_persisted_boot, boot_target, is_quiet_boot, set_boot_target, set_quiet_boot, BootTarget};
use ostd::mm::{read_user_bytes, write_user_bytes};
use ostd::net::{apply_static_config, current_config, NetMode};
use ostd::sync::SpinLock;

use super::{httpd_bg, netcfg_ctl, process, sandbox, web_panel_api};

const BOOTCFG_IOCTL_SIZE: usize = 96;
const MAX_CFG_BYTES: usize = 2048;

const OP_STATUS: u32 = 1;
const OP_SET_TARGET: u32 = 2;
const OP_SET_SPLASH: u32 = 3;
const OP_SAVE: u32 = 4;
const OP_LOAD_APPLY: u32 = 5;
const OP_SET_WEBPANEL_AUTOSTART: u32 = 6;

const PERSIST_PATHS: [&str; 3] = [
    "/mnt/ext2/fipsos.cfg",
    "/mnt/fat0/fipsos.cfg",
    "/mnt/usb0/fipsos.cfg",
];

struct PersistState {
    webpanel_autostart: bool,
    webpanel_port: u16,
    boot_splash: bool,
    cfg_loaded: bool,
    applied_once: bool,
}

static PERSIST: SpinLock<PersistState> = SpinLock::new(PersistState {
    webpanel_autostart: false,
    webpanel_port: 8080,
    boot_splash: false,
    cfg_loaded: false,
    applied_once: false,
});

/// Returns the active writable persistent config file path, if any persistent volume is mounted.
pub fn active_persist_path() -> Option<&'static str> {
    if crate::ext2::is_mounted() && !crate::ext2::is_read_only() {
        Some(PERSIST_PATHS[0])
    } else if crate::fat32::is_mounted() && ostd::boot::internal_rw() {
        Some(PERSIST_PATHS[1])
    } else if crate::fat32::is_usb_mounted() {
        Some(PERSIST_PATHS[2])
    } else {
        None
    }
}

fn read_persist_file(path: &str, out: &mut [u8; MAX_CFG_BYTES + 1]) -> Option<usize> {
    let count = if path.starts_with("/mnt/ext2/") {
        crate::ext2::read_file(path, 0, out).ok()?
    } else {
        crate::fat32::read_small_file(path, &mut out[..MAX_CFG_BYTES]).ok()?
    };
    (count != 0 && count <= MAX_CFG_BYTES).then_some(count)
}

fn write_persist_file(path: &str, data: &[u8]) -> Result<(), i64> {
    if data.len() > MAX_CFG_BYTES {
        return Err(-27); // -EFBIG
    }
    if path.starts_with("/mnt/ext2/") {
        if crate::ext2::write_file(path, 0, data, true, true)? != data.len() {
            return Err(-5); // EIO
        }
    } else {
        crate::fat32::try_write_file(path, data).map_err(|_| -5i64)?;
    }
    let rc = process::sync_all_filesystems();
    if rc == 0 { Ok(()) } else { Err(rc) }
}

fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "true" | "on" => Some(true),
        "0" | "false" | "off" => Some(false),
        _ => None,
    }
}

#[derive(Default)]
struct BootConfig<'a> {
    is_static: bool,
    ip: Option<[u8; 4]>,
    mask: Option<[u8; 4]>,
    gateway: Option<[u8; 4]>,
    dns: Option<Option<[u8; 4]>>,
    web_token: Option<&'a str>,
    web_autostart: Option<bool>,
    web_port: Option<u16>,
    target: Option<BootTarget>,
    splash: Option<bool>,
}

impl<'a> BootConfig<'a> {
    fn parse(bytes: &'a [u8]) -> Self {
        let mut cfg = Self::default();
        for line in bytes.split_inclusive(|&byte| byte == b'\n') {
            // Every saved field ends in LF. An incomplete final record has no effect.
            let Some(line) = line.strip_suffix(b"\n") else { break; };
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let Ok(line) = core::str::from_utf8(line) else { continue; };
            if line.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
                continue;
            }
            let Some((key, raw)) = line.split_once('=') else { continue; };
            let key = key.trim_matches([' ', '\t']);
            let value = raw.trim_matches([' ', '\t']);
            let ipv4 = || value.parse::<core::net::Ipv4Addr>().map(|ip| ip.octets());
            match key {
                "net_mode" if matches!(value, "static" | "dhcp") => cfg.is_static = value == "static",
                "ip" => cfg.ip = ipv4().ok(),
                "mask" => cfg.mask = ipv4().ok(),
                "gw" => cfg.gateway = ipv4().ok(),
                "dns" => cfg.dns = Some(ipv4().ok()),
                "webpanel_token" if (12..=127).contains(&raw.len())
                    && raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) => cfg.web_token = Some(raw),
                "webpanel_autostart" => cfg.web_autostart = parse_bool(value).or(cfg.web_autostart),
                "webpanel_port" if value.bytes().all(|b| b.is_ascii_digit()) => {
                    cfg.web_port = value.parse::<u16>().ok().filter(|&p| p != 0).or(cfg.web_port);
                }
                "boot_target" => {
                    cfg.target = match value {
                        "shell" => Some(BootTarget::Shell),
                        "desktop" => Some(BootTarget::Desktop),
                        "appliance" => Some(BootTarget::Appliance),
                        _ => cfg.target,
                    };
                }
                "boot_splash" => cfg.splash = parse_bool(value).or(cfg.splash),
                _ => {}
            }
        }
        cfg
    }

    fn apply_network(&self) {
        let (Some(ip), Some(mask), Some(gateway)) = (self.ip, self.mask, self.gateway) else { return; };
        if let Some(dns) = self.dns.unwrap_or(Some(gateway)) {
            if apply_static_config(ip, mask, gateway, dns).is_ok() {
                netcfg_ctl::sync_network_vfs();
            }
        }
    }
}

/// Serializes active network, webpanel, and boot settings to `fipsos.cfg` and syncs to disk.
pub fn save_config() -> Result<&'static str, i64> {
    let path = active_persist_path().ok_or(-19i64)?; // -ENODEV
    sandbox::check_write_path_sandbox(path)?;
    let net = current_config();
    let (_, active_port, _, _) = httpd_bg::webpanel_status_snapshot();
    let (autostart, saved_port, splash) = {
        let st = PERSIST.lock();
        (st.webpanel_autostart, st.webpanel_port, st.boot_splash)
    };
    let port = if active_port != 0 { active_port } else { saved_port };
    let mut tok_buf = [0u8; 128];
    web_panel_api::copy_token(&mut tok_buf);
    let tok_len = tok_buf.iter().position(|&b| b == 0).unwrap_or(0);
    let token_str = core::str::from_utf8(&tok_buf[..tok_len]).unwrap_or("");

    let net_mode_str = match net.mode {
        NetMode::Static => "static",
        NetMode::Dhcp | NetMode::Fallback => "dhcp",
    };

    let mut out = String::with_capacity(384);
    let _ = writeln!(out, "net_mode={}", net_mode_str);
    let _ = writeln!(out, "ip={}.{}.{}.{}", net.ip[0], net.ip[1], net.ip[2], net.ip[3]);
    let _ = writeln!(out, "mask={}.{}.{}.{}", net.netmask[0], net.netmask[1], net.netmask[2], net.netmask[3]);
    let _ = writeln!(out, "gw={}.{}.{}.{}", net.gateway[0], net.gateway[1], net.gateway[2], net.gateway[3]);
    let _ = writeln!(out, "dns={}.{}.{}.{}", net.dns[0], net.dns[1], net.dns[2], net.dns[3]);
    let _ = writeln!(out, "webpanel_autostart={}", u8::from(autostart));
    let _ = writeln!(out, "webpanel_port={}", port);
    if !token_str.is_empty() {
        let _ = writeln!(out, "webpanel_token={}", token_str);
    }
    let _ = writeln!(out, "boot_target={}", boot_target().as_str());
    let _ = writeln!(out, "boot_splash={}", u8::from(splash));

    write_persist_file(path, out.as_bytes())?;
    ostd::early_println!("[bootcfg] Configuracion guardada y sincronizada en {} ({} B)", path, out.len());
    Ok(path)
}

/// Loads `fipsos.cfg` from the first persistent volume that has it and applies saved settings once.
pub fn load_and_apply_startup() -> bool {
    {
        let mut st = PERSIST.lock();
        if st.applied_once {
            return st.cfg_loaded;
        }
        st.applied_once = true;
        st.boot_splash = is_quiet_boot();
    }

    let mut bytes = [0; MAX_CFG_BYTES + 1];
    let mut port = 8080;
    let mut want_webpanel = false;
    if let Some((path, count)) = PERSIST_PATHS
        .into_iter()
        .find_map(|path| read_persist_file(path, &mut bytes).map(|count| (path, count)))
    {
        let cfg = BootConfig::parse(&bytes[..count]);
        if cfg.is_static {
            cfg.apply_network();
        }
        if let Some(token) = cfg.web_token {
            let _ = web_panel_api::restore_token(token);
        }
        apply_persisted_boot(cfg.target, cfg.splash);
        port = cfg.web_port.unwrap_or(port);
        want_webpanel = cfg.web_autostart.unwrap_or(false);
        {
            let mut st = PERSIST.lock();
            st.webpanel_autostart = want_webpanel;
            st.webpanel_port = port;
            st.boot_splash = is_quiet_boot();
            st.cfg_loaded = true;
        }
        ostd::early_println!("[bootcfg] Configuracion cargada desde {}", path);
    }

    if want_webpanel || boot_target() == BootTarget::Appliance {
        match httpd_bg::start_webpanel(port) {
            Ok(actual) => ostd::early_println!("[bootcfg] Panel Web auto-iniciado en puerto {}", actual),
            Err(error) => ostd::early_println!("[bootcfg] No se pudo iniciar el Panel Web ({})", error),
        }
    }

    PERSIST.lock().cfg_loaded
}

fn fill_status_buf(buf: &mut [u8; BOOTCFG_IOCTL_SIZE], op: u32) {
    let (_, active_port, _, _) = httpd_bg::webpanel_status_snapshot();
    let st = PERSIST.lock();
    let port = if active_port != 0 { active_port } else { st.webpanel_port };
    let path = active_persist_path().unwrap_or("none");

    buf.fill(0);
    buf[0..4].copy_from_slice(&op.to_le_bytes());
    buf[4..8].copy_from_slice(&(boot_target() as u32).to_le_bytes());
    buf[8..12].copy_from_slice(&u32::from(st.boot_splash || is_quiet_boot()).to_le_bytes());
    buf[12..16].copy_from_slice(&u32::from(st.webpanel_autostart).to_le_bytes());
    buf[16..20].copy_from_slice(&u32::from(port).to_le_bytes());
    buf[20..24].copy_from_slice(&u32::from(ostd::dmesg::com1_present()).to_le_bytes());
    buf[24..28].copy_from_slice(&u32::from(st.cfg_loaded).to_le_bytes());
    let pbytes = path.as_bytes();
    let plen = pbytes.len().min(63);
    buf[32..32 + plen].copy_from_slice(&pbytes[..plen]);
}

/// Returns a formatted diagnostic summary string for `bootcfg status` (used by Web Panel exec).
pub fn status_summary_text() -> String {
    let st = PERSIST.lock();
    let path = active_persist_path().unwrap_or("none");
    format!(
        "[bootcfg] Target={} | Splash={} | WebPanelAutostart={} (port={}) | COM1={} | Persist={}\n",
        boot_target().as_str(),
        if st.boot_splash || is_quiet_boot() { "on" } else { "off" },
        if st.webpanel_autostart { "on" } else { "off" },
        st.webpanel_port,
        if ostd::dmesg::com1_present() { "present" } else { "absent" },
        path
    )
}

/// Dispatches `FIPSOS_IOCTL_BOOTCFG_CTL`.
pub fn handle_bootcfg_ioctl(user_arg: u64) -> Result<u64, i64> {
    sandbox::check_host_admin(kernel_objects::CAP_FS_READ)?;
    if user_arg == 0 {
        return Err(-14); // -EFAULT
    }
    let mut buf = [0u8; BOOTCFG_IOCTL_SIZE];
    read_user_bytes(user_arg, &mut buf).map_err(|_| -14i64)?;
    let op = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let v1 = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let v2 = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let v3 = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);

    match op {
        OP_STATUS => {}
        OP_SET_TARGET => {
            sandbox::check_cap(kernel_objects::CAP_FS_RW)?;
            if v1 > 2 {
                return Err(-22);
            }
            set_boot_target(BootTarget::from_u8(v1 as u8));
        }
        OP_SET_SPLASH => {
            sandbox::check_cap(kernel_objects::CAP_FS_RW)?;
            let enabled = v2 != 0;
            PERSIST.lock().boot_splash = enabled;
            set_quiet_boot(enabled);
        }
        OP_SAVE => {
            sandbox::check_cap(kernel_objects::CAP_FS_RW)?;
            let _ = save_config()?;
        }
        OP_LOAD_APPLY => {
            sandbox::check_cap(kernel_objects::CAP_FS_RW | kernel_objects::CAP_NET)?;
            let _ = load_and_apply_startup();
        }
        OP_SET_WEBPANEL_AUTOSTART => {
            sandbox::check_cap(kernel_objects::CAP_FS_RW | kernel_objects::CAP_NET)?;
            PERSIST.lock().webpanel_autostart = v3 != 0;
        }
        _ => return Err(-22),
    }

    fill_status_buf(&mut buf, op);
    write_user_bytes(user_arg, &buf).map_err(|_| -14i64)?;
    Ok(0)
}
