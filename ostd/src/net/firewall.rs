//! Zero-Heap Ring 0 IPv4 Packet Firewall (`ostd::net::firewall`).
//! Fixed SMP-safe table of up to 32 priority-ordered rules + default ALLOW policy.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::SpinLock;
use super::arp_ipv4::{IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP};

pub const MAX_FW_RULES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FwAction {
    Allow = 0,
    Deny = 1,
}

impl FwAction {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Allow),
            1 => Some(Self::Deny),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FwProto {
    Any = 0,
    Tcp = 1,
    Udp = 2,
    Icmp = 3,
}

impl FwProto {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Any),
            1 => Some(Self::Tcp),
            2 => Some(Self::Udp),
            3 => Some(Self::Icmp),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
        }
    }

    const fn matches_ip_proto(self, ip_proto: u8) -> bool {
        match self {
            Self::Any => true,
            Self::Tcp => ip_proto == IPPROTO_TCP,
            Self::Udp => ip_proto == IPPROTO_UDP,
            Self::Icmp => ip_proto == IPPROTO_ICMP,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FwRule {
    pub active: bool,
    pub id: u32,
    pub action: FwAction,
    pub proto: FwProto,
    pub src_ip: [u8; 4],
    pub src_prefix_len: u8,
    pub dst_port: u16,
    pub hits: u64,
}

impl FwRule {
    pub const fn empty() -> Self {
        Self {
            active: false,
            id: 0,
            action: FwAction::Allow,
            proto: FwProto::Any,
            src_ip: [0; 4],
            src_prefix_len: 0,
            dst_port: 0,
            hits: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FwSnapshot {
    pub default_allow: bool,
    pub rx_allowed: u64,
    pub rx_dropped: u64,
    pub rule_count: usize,
    pub rules: [FwRule; MAX_FW_RULES],
}

struct FirewallTable {
    rules: [FwRule; MAX_FW_RULES],
    count: usize,
    next_id: u32,
}

impl FirewallTable {
    const fn new() -> Self {
        Self {
            rules: [FwRule::empty(); MAX_FW_RULES],
            count: 0,
            next_id: 1,
        }
    }
}

static FW_TABLE: SpinLock<FirewallTable> = SpinLock::new(FirewallTable::new());
static FW_RX_ALLOWED: AtomicU64 = AtomicU64::new(0);
static FW_RX_DROPPED: AtomicU64 = AtomicU64::new(0);

#[inline]
fn cidr_matches(pkt_ip: [u8; 4], rule_ip: [u8; 4], prefix_len: u8) -> bool {
    if prefix_len == 0 {
        return true;
    }
    let mask = if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    };
    (u32::from_be_bytes(pkt_ip) & mask) == (u32::from_be_bytes(rule_ip) & mask)
}

#[inline]
fn mask_ip(ip: [u8; 4], prefix_len: u8) -> [u8; 4] {
    if prefix_len == 0 {
        return [0; 4];
    }
    let mask = if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    };
    (u32::from_be_bytes(ip) & mask).to_be_bytes()
}

/// Adds a new firewall rule. Validates prefix (`0..=32`) and protocol/port consistency.
pub fn add_rule(
    action: FwAction,
    proto: FwProto,
    src_ip: [u8; 4],
    src_prefix_len: u8,
    dst_port: u16,
) -> Result<u32, i64> {
    if src_prefix_len > 32 {
        return Err(-22); // -EINVAL
    }
    if proto == FwProto::Icmp && dst_port != 0 {
        return Err(-22); // -EINVAL
    }
    let mut tbl = FW_TABLE.lock();
    if tbl.count >= MAX_FW_RULES {
        return Err(-28); // -ENOSPC
    }
    let idx = tbl.count;
    let id = tbl.next_id;
    tbl.next_id = id.checked_add(1).ok_or(-28i64)?;
    tbl.rules[idx] = FwRule {
        active: true,
        id,
        action,
        proto,
        src_ip: mask_ip(src_ip, src_prefix_len),
        src_prefix_len,
        dst_port,
        hits: 0,
    };
    tbl.count += 1;
    Ok(id)
}

/// Deletes a rule by ID, compacting the table to preserve priority order.
pub fn delete_rule(id: u32) -> Result<(), i64> {
    if id == 0 {
        return Err(-22);
    }
    let mut tbl = FW_TABLE.lock();
    let mut pos = None;
    for i in 0..tbl.count {
        if tbl.rules[i].active && tbl.rules[i].id == id {
            pos = Some(i);
            break;
        }
    }
    let Some(idx) = pos else {
        return Err(-2); // -ENOENT
    };
    let last = tbl.count - 1;
    for i in idx..last {
        tbl.rules[i] = tbl.rules[i + 1];
    }
    tbl.rules[last] = FwRule::empty();
    tbl.count = last;
    Ok(())
}

/// Removes all active firewall rules (restoring clean default ALLOW state).
pub fn reset_rules() {
    let mut tbl = FW_TABLE.lock();
    for i in 0..MAX_FW_RULES {
        tbl.rules[i] = FwRule::empty();
    }
    tbl.count = 0;
}

/// Returns a consistent snapshot of firewall policy, counters, and active rules.
pub fn snapshot() -> FwSnapshot {
    let tbl = FW_TABLE.lock();
    let mut rules = [FwRule::empty(); MAX_FW_RULES];
    let count = tbl.count;
    for i in 0..count {
        rules[i] = tbl.rules[i];
    }
    FwSnapshot {
        default_allow: true,
        rx_allowed: FW_RX_ALLOWED.load(Ordering::Relaxed),
        rx_dropped: FW_RX_DROPPED.load(Ordering::Relaxed),
        rule_count: count,
        rules,
    }
}

pub(super) fn record_rx(allowed: bool) -> bool {
    let counter = if allowed { &FW_RX_ALLOWED } else { &FW_RX_DROPPED };
    counter.fetch_add(1, Ordering::Relaxed);
    allowed
}

/// Evaluates a validated IPv4 packet in insertion order before transport delivery.
pub(super) fn evaluate_ipv4_rx(ip_proto: u8, src_ip: [u8; 4], dst_port: Option<u16>) -> bool {
    let allowed = {
        let mut table = FW_TABLE.lock();
        let count = table.count;
        let rule = table.rules[..count].iter_mut().find(|rule| {
            rule.proto.matches_ip_proto(ip_proto)
                && cidr_matches(src_ip, rule.src_ip, rule.src_prefix_len)
                && (rule.dst_port == 0 || dst_port == Some(rule.dst_port))
        });
        rule.is_none_or(|rule| {
            rule.hits = rule.hits.saturating_add(1);
            rule.action == FwAction::Allow
        })
    };
    record_rx(allowed)
}
