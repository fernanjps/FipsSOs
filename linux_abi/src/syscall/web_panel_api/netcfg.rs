#![forbid(unsafe_code)]

//! Authenticated `POST /api/netcfg` JSON parser and deferred network reconfiguration action.

use ostd::net::{apply_config, dhcp, validate_static_config, NetConfig};

use super::super::netcfg_ctl::sync_network_vfs;

const MAX_NETCFG_BODY_LEN: usize = 320;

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
                if dhcp::renew_dhcp().is_ok() {
                    sync_network_vfs();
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

fn unquote_json_str(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    let inner = trimmed.strip_prefix('"')?.strip_suffix('"')?;
    if inner.contains('"') || inner.contains('\\') {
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
    let inner = text
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or("invalid_json")?;

    let mut mode: Option<&str> = None;
    let mut ip_s: Option<&str> = None;
    let mut mask_s: Option<&str> = None;
    let mut gw_s: Option<&str> = None;
    let mut dns_s: Option<&str> = None;

    for pair in inner.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = pair.split_once(':').ok_or("invalid_json_pair")?;
        let key = unquote_json_str(k_raw).ok_or("invalid_json_key")?;
        let val = unquote_json_str(v_raw).ok_or("invalid_json_val")?;
        match key {
            "mode" => mode = Some(val),
            "ip" => ip_s = Some(val),
            "netmask" | "mask" => mask_s = Some(val),
            "gateway" | "gw" => gw_s = Some(val),
            "dns" => dns_s = Some(val),
            _ => return Err("unknown_field"),
        }
    }

    match mode {
        Some("dhcp") => Ok(NetCfgAction::Dhcp),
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
