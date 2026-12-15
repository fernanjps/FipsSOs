#![forbid(unsafe_code)]

//! Authenticated `POST /api/netcfg` JSON parser and deferred network reconfiguration action.

use core::task::Poll;
use ostd::net::{apply_config, dhcp, validate_static_config, NetConfig};
use ostd::sync::SpinLock;

use super::super::netcfg_ctl::sync_network_vfs;

const MAX_NETCFG_BODY_LEN: usize = 320;
static PANEL_DHCP: SpinLock<Option<dhcp::Exchange>> = SpinLock::new(None);

pub(in crate::syscall) fn has_pending_dhcp() -> bool {
    PANEL_DHCP.try_lock().is_some_and(|g| g.is_some())
}

pub(in crate::syscall) fn poll_dhcp() {
    let exchange = PANEL_DHCP.lock().take();
    let Some(mut exchange) = exchange else {
        return;
    };
    match exchange.poll() {
        Poll::Pending => *PANEL_DHCP.lock() = Some(exchange),
        Poll::Ready(Ok(_)) => sync_network_vfs(),
        Poll::Ready(Err(reason)) => ostd::early_println!("[webpanel] DHCPv4: {}", reason),
    }
}

/// Network reconfiguration executed after the HTTP `200 OK` response is acknowledged.
#[derive(Clone, Copy)]
pub(in crate::syscall) enum NetCfgAction {
    Dhcp,
    Static(NetConfig),
}

impl NetCfgAction {
    pub(in crate::syscall) fn execute(self) {
        match self {
            Self::Dhcp => {
                match dhcp::Exchange::start() {
                    Ok(exchange) => *PANEL_DHCP.lock() = Some(exchange),
                    Err(reason) => ostd::early_println!("[webpanel] DHCPv4: {}", reason),
                }
            }
            Self::Static(cfg) => {
                apply_config(cfg);
                sync_network_vfs();
            }
        }
    }

    pub(super) const fn mode_str(self) -> &'static str {
        match self {
            Self::Dhcp => "dhcp",
            Self::Static(_) => "static",
        }
    }
}

fn parse_ipv4_strict(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut count = 0usize;
    for part in s.split('.') {
        if count >= 4 || part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out[count] = part.parse::<u8>().ok()?;
        count += 1;
    }
    (count == 4).then_some(out)
}

fn json_trim(text: &str) -> &str {
    text.trim_matches([' ', '\t', '\r', '\n'])
}

fn unquote_json_str(raw: &str) -> Option<&str> {
    let trimmed = json_trim(raw);
    let inner = trimmed.strip_prefix('"')?.strip_suffix('"')?;
    if inner.bytes().any(|byte| byte < 0x20 || matches!(byte, b'"' | b'\\')) {
        return None;
    }
    Some(inner)
}

/// Strictly parses a flat JSON object for `POST /api/netcfg`:
/// - `{"mode":"dhcp"}`
/// - `{"mode":"static","ip":"...","netmask":"...","gateway":"...","dns":"..."}`
pub(super) fn parse_netcfg_request(body: &[u8]) -> Result<NetCfgAction, &'static str> {
    if body.len() > MAX_NETCFG_BODY_LEN {
        return Err("body_too_large");
    }
    let text = core::str::from_utf8(body).map_err(|_| "invalid_utf8")?;
    let inner = json_trim(text)
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or("invalid_json")?;

    let mut mode: Option<&str> = None;
    let mut ip_s: Option<&str> = None;
    let mut mask_s: Option<&str> = None;
    let mut gw_s: Option<&str> = None;
    let mut dns_s: Option<&str> = None;

    for pair in inner.split(',') {
        let (k_raw, v_raw) = pair.split_once(':').ok_or("invalid_json_pair")?;
        let key = unquote_json_str(k_raw).ok_or("invalid_json_key")?;
        let val = unquote_json_str(v_raw).ok_or("invalid_json_val")?;
        let field = match key {
            "mode" => &mut mode,
            "ip" => &mut ip_s,
            "netmask" | "mask" => &mut mask_s,
            "gateway" | "gw" => &mut gw_s,
            "dns" => &mut dns_s,
            _ => return Err("unknown_field"),
        };
        if field.replace(val).is_some() {
            return Err("duplicate_field");
        }
    }

    match mode {
        Some("dhcp") if [ip_s, mask_s, gw_s, dns_s].iter().all(Option::is_none) => Ok(NetCfgAction::Dhcp),
        Some("static") => {
            let ip = parse_ipv4_strict(ip_s.ok_or("missing_ip")?).ok_or("invalid_ip")?;
            let mask = parse_ipv4_strict(mask_s.ok_or("missing_netmask")?).ok_or("invalid_netmask")?;
            let gw = parse_ipv4_strict(gw_s.ok_or("missing_gateway")?).ok_or("invalid_gateway")?;
            let dns = match dns_s {
                Some(s) if !s.is_empty() => parse_ipv4_strict(s).ok_or("invalid_dns")?,
                _ => gw,
            };
            let cfg = validate_static_config(ip, mask, gw, dns).map_err(|_| "invalid_static_config")?;
            Ok(NetCfgAction::Static(cfg))
        }
        _ => Err("invalid_mode"),
    }
}
