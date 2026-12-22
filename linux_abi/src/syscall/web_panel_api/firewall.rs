#![forbid(unsafe_code)]

//! Authenticated `GET/POST /api/firewall` endpoints for the FipSOs Web Panel.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use ostd::net::firewall::{self, FwAction, FwProto};
use super::flat_json;

const MAX_FW_BODY_LEN: usize = 320;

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
        "{{\"policy\":\"{}\",\"rx_allowed\":{},\"rx_dropped\":{},\"rule_count\":{},\"auto_bans\":{},\"rate_drops\":{},\"active_bans\":{},\"rules\":[",
        if snap.default_allow { "ALLOW" } else { "DENY" },
        snap.rx_allowed,
        snap.rx_dropped,
        snap.rule_count, snap.auto_bans, snap.rate_drops, snap.active_bans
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
    let Some(fields) = flat_json::object(text) else {
        return ("400 Bad Request", b"{\"error\":\"invalid_json\"}\n".to_vec());
    };
    let mut op = None;
    let mut rule_act = None;
    let mut proto = None;
    let mut src = None;
    let mut dst_port = None;
    let mut id = None;
    for (key, value) in &fields {
        let accepted = match key.as_str() {
            "action" if op.is_none() => {
                op = value.as_str();
                op.is_some()
            }
            "rule_action" | "verdict" | "target" if rule_act.is_none() => {
                rule_act = value.as_str();
                rule_act.is_some()
            }
            "proto" | "protocol" if proto.is_none() => {
                proto = value.as_str();
                proto.is_some()
            }
            "src" | "source" if src.is_none() => {
                src = value.as_str();
                src.is_some()
            }
            "dst_port" | "port" if dst_port.is_none() => {
                dst_port = if value.as_str() == Some("any") {
                    Some(0)
                } else {
                    value.as_u32().and_then(|number| u16::try_from(number).ok())
                };
                dst_port.is_some()
            }
            "id" if id.is_none() => {
                id = value.as_u32().filter(|&number| number != 0);
                id.is_some()
            }
            _ => false,
        };
        if !accepted {
            return ("400 Bad Request", b"{\"error\":\"invalid_field\"}\n".to_vec());
        }
    }

    match op {
        Some("add") if id.is_none() => {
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
            match firewall::add_rule(act, pr, src_ip, prefix, dst_port.unwrap_or(0)) {
                Ok(id) => {
                    crate::vfs::devfs_sysfs::invalidate_hwmon_cache();
                    let resp = format!("{{\"ok\":true,\"action\":\"add\",\"id\":{}}}\n", id);
                    ("200 OK", resp.into_bytes())
                }
                Err(_) => ("400 Bad Request", b"{\"error\":\"rule_rejected\"}\n".to_vec()),
            }
        }
        Some("del") if fields.len() == 2 => {
            let Some(id) = id else {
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
        Some("reset") if fields.len() == 1 => {
            firewall::reset_rules();
            crate::vfs::devfs_sysfs::invalidate_hwmon_cache();
            ("200 OK", b"{\"ok\":true,\"action\":\"reset\"}\n".to_vec())
        }
        Some("policy") if fields.len() == 2 => {
            let allow = match rule_act {
                Some("allow") | Some("ALLOW") => true,
                Some("deny") | Some("DENY") => false,
                _ => return ("400 Bad Request", b"{\"error\":\"invalid_policy\"}\n".to_vec()),
            };
            firewall::set_default_allow(allow);
            crate::vfs::devfs_sysfs::invalidate_hwmon_cache();
            let resp = format!(
                "{{\"ok\":true,\"action\":\"policy\",\"policy\":\"{}\"}}\n",
                if allow { "ALLOW" } else { "DENY" }
            );
            ("200 OK", resp.into_bytes())
        }
        _ => ("400 Bad Request", b"{\"error\":\"invalid_action\"}\n".to_vec()),
    }
}
