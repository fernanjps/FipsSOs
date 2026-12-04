#![forbid(unsafe_code)]

//! Authenticated `GET/POST /api/firewall` endpoints for the FipSOs Web Panel.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use ostd::net::firewall::{self, FwAction, FwProto};

const MAX_FW_BODY_LEN: usize = 320;

fn json_trim(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\r', '\n'])
}

fn unquote_str(raw: &str) -> Option<&str> {
    let inner = json_trim(raw).strip_prefix('"')?.strip_suffix('"')?;
    if inner.bytes().any(|b| b < 0x20 || matches!(b, b'"' | b'\\')) {
        return None;
    }
    Some(inner)
}

fn parse_u32_val(raw: &str) -> Option<u32> {
    let t = json_trim(raw);
    let digits = if let Some(s) = t.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        s
    } else {
        t
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn parse_cidr_strict(s: &str) -> Option<([u8; 4], u8)> {
    if s == "any" || s == "0.0.0.0/0" {
        return Some(([0; 4], 0));
    }
    let (ip_part, pref) = match s.split_once('/') {
        Some((ip_s, p_s)) => {
            if p_s.is_empty() || p_s.len() > 2 || !p_s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let p = p_s.parse::<u8>().ok()?;
            if p > 32 {
                return None;
            }
            (ip_s, p)
        }
        None => (s, 32),
    };
    let mut ip = [0u8; 4];
    let mut idx = 0usize;
    for oct in ip_part.split('.') {
        if idx >= 4 || oct.is_empty() || oct.len() > 3 || !oct.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        ip[idx] = oct.parse::<u8>().ok()?;
        idx += 1;
    }
    (idx == 4).then_some((ip, pref))
}

/// Serializes Ring 0 firewall policy, counters, and rules to JSON (`GET /api/firewall`).
pub(super) fn build_firewall_json() -> String {
    let snap = firewall::snapshot();
    let mut out = format!(
        "{{\"policy\":\"{}\",\"rx_allowed\":{},\"rx_dropped\":{},\"rule_count\":{},\"rules\":[",
        if snap.default_allow { "ALLOW" } else { "DENY" },
        snap.rx_allowed,
        snap.rx_dropped,
        snap.rule_count
    );
    for i in 0..snap.rule_count {
        let r = &snap.rules[i];
        if i > 0 {
            out.push(',');
        }
        let src_str = if r.src_prefix_len == 0 {
            String::from("any")
        } else {
            format!(
                "{}.{}.{}.{}/{}",
                r.src_ip[0], r.src_ip[1], r.src_ip[2], r.src_ip[3], r.src_prefix_len
            )
        };
        let _ = write!(
            out,
            "{{\"id\":{},\"action\":\"{}\",\"proto\":\"{}\",\"src\":\"{}\",\"dst_port\":{},\"hits\":{}}}",
            r.id,
            r.action.as_str(),
            r.proto.as_str(),
            src_str,
            r.dst_port,
            r.hits
        );
    }
    out.push_str("]}\n");
    out
}

/// Handles `POST /api/firewall` (`add` | `del` | `reset`) with strict validation.
pub(super) fn handle_firewall_post(body: &[u8]) -> (&'static str, Vec<u8>) {
    if body.len() > MAX_FW_BODY_LEN {
        return ("400 Bad Request", b"{\"error\":\"body_too_large\"}\n".to_vec());
    }
    let Ok(text) = core::str::from_utf8(body) else {
        return ("400 Bad Request", b"{\"error\":\"invalid_utf8\"}\n".to_vec());
    };
    let Some(inner) = json_trim(text).strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return ("400 Bad Request", b"{\"error\":\"invalid_json\"}\n".to_vec());
    };

    let mut op: Option<&str> = None;
    let mut rule_act: Option<&str> = None;
    let mut proto: Option<&str> = None;
    let mut src: Option<&str> = None;
    let mut dst_port_raw: Option<&str> = None;
    let mut id_raw: Option<&str> = None;

    for pair in inner.split(',') {
        let Some((k_raw, v_raw)) = pair.split_once(':') else {
            return ("400 Bad Request", b"{\"error\":\"invalid_json_pair\"}\n".to_vec());
        };
        let Some(key) = unquote_str(k_raw) else {
            return ("400 Bad Request", b"{\"error\":\"invalid_json_key\"}\n".to_vec());
        };
        let v_trim = json_trim(v_raw);
        match key {
            "action" => op = unquote_str(v_trim),
            "rule_action" | "verdict" | "target" => rule_act = unquote_str(v_trim),
            "proto" | "protocol" => proto = unquote_str(v_trim),
            "src" | "source" => src = unquote_str(v_trim),
            "dst_port" | "port" => dst_port_raw = Some(v_trim),
            "id" => id_raw = Some(v_trim),
            _ => return ("400 Bad Request", b"{\"error\":\"unknown_field\"}\n".to_vec()),
        }
    }

    match op {
        Some("add") => {
            let act = match rule_act {
                Some("allow") | Some("ALLOW") => FwAction::Allow,
                Some("deny") | Some("DENY") => FwAction::Deny,
                _ => return ("400 Bad Request", b"{\"error\":\"invalid_rule_action\"}\n".to_vec()),
            };
            let pr = match proto {
                Some("any") | Some("ANY") => FwProto::Any,
                Some("tcp") | Some("TCP") => FwProto::Tcp,
                Some("udp") | Some("UDP") => FwProto::Udp,
                Some("icmp") | Some("ICMP") => FwProto::Icmp,
                _ => return ("400 Bad Request", b"{\"error\":\"invalid_proto\"}\n".to_vec()),
            };
            let Some((src_ip, prefix)) = parse_cidr_strict(src.unwrap_or("any")) else {
                return ("400 Bad Request", b"{\"error\":\"invalid_src_cidr\"}\n".to_vec());
            };
            let dst_port: u16 = match dst_port_raw {
                None => 0,
                Some(raw) => {
                    if unquote_str(raw) == Some("any") {
                        0
                    } else if let Some(v) = parse_u32_val(raw) {
                        if v > 65535 {
                            return ("400 Bad Request", b"{\"error\":\"invalid_port\"}\n".to_vec());
                        }
                        v as u16
                    } else {
                        return ("400 Bad Request", b"{\"error\":\"invalid_port\"}\n".to_vec());
                    }
                }
            };
            match firewall::add_rule(act, pr, src_ip, prefix, dst_port) {
                Ok(id) => {
                    crate::vfs::devfs_sysfs::invalidate_hwmon_cache();
                    let resp = format!("{{\"ok\":true,\"action\":\"add\",\"id\":{}}}\n", id);
                    ("200 OK", resp.into_bytes())
                }
                Err(_) => ("400 Bad Request", b"{\"error\":\"rule_rejected\"}\n".to_vec()),
            }
        }
        Some("del") => {
            let Some(id) = id_raw.and_then(parse_u32_val).filter(|&v| v > 0) else {
                return ("400 Bad Request", b"{\"error\":\"invalid_id\"}\n".to_vec());
            };
            match firewall::delete_rule(id) {
                Ok(()) => {
                    crate::vfs::devfs_sysfs::invalidate_hwmon_cache();
                    let resp = format!("{{\"ok\":true,\"action\":\"del\",\"id\":{}}}\n", id);
                    ("200 OK", resp.into_bytes())
                }
                Err(_) => ("404 Not Found", b"{\"error\":\"rule_not_found\"}\n".to_vec()),
            }
        }
        Some("reset") => {
            firewall::reset_rules();
            crate::vfs::devfs_sysfs::invalidate_hwmon_cache();
            ("200 OK", b"{\"ok\":true,\"action\":\"reset\"}\n".to_vec())
        }
        _ => ("400 Bad Request", b"{\"error\":\"invalid_action\"}\n".to_vec()),
    }
}
