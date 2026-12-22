//! Zero-Heap Ring 0 Stateful IPv4 Packet Firewall (`ostd::net::firewall`).
//!
//! Fixed SMP-safe table of up to 32 priority-ordered rules, configurable default policy
//! (`default_allow = true` at boot, toggleable to `default_deny`), bounded 5-tuple outbound
//! `conntrack` table (128 entries, zero heap), and TX/RX evaluation (`L0-27`).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::sync::SpinLock;
use crate::audit::{self, Event};

#[path = "firewall/rate.rs"]
mod rate;
use rate::{Decision, Limiter};

static LIMITER: SpinLock<Limiter> = SpinLock::new(Limiter::new());

/// Change policy atomically. Start fresh windows while retaining lifetime totals.
pub fn configure_rate(threshold: usize, window: u64, duration: u64) -> Result<(), i64> {
    LIMITER.lock().configure(threshold, window, duration)
}

use super::arp_ipv4::{ETHERTYPE_IPV4, IPPROTO_ICMP, IPPROTO_TCP, IPPROTO_UDP};

pub const MAX_FW_RULES: usize = 32;
pub const MAX_CONNTRACK_ENTRIES: usize = 128;
/// Conntrack entry idle lifetime in 100 Hz timer ticks (60 seconds).
pub const CONNTRACK_TTL_TICKS: u64 = 6_000;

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
    pub auto_bans: u64,
    pub rate_drops: u64,
    pub active_bans: usize,
    pub threshold: usize,
    pub window_ticks: u64,
    pub ban_ticks: u64,
    pub tx_allowed: u64,
    pub conntrack_hits: u64,
    pub conntrack_entries: usize,
    pub rule_count: usize,
    pub rules: [FwRule; MAX_FW_RULES],
}

#[derive(Debug, Clone, Copy)]
struct ConntrackEntry {
    active: bool,
    ip_proto: u8,
    local_ip: [u8; 4],
    local_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
    last_tick: u64,
}

impl ConntrackEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            ip_proto: 0,
            local_ip: [0; 4],
            local_port: 0,
            remote_ip: [0; 4],
            remote_port: 0,
            last_tick: 0,
        }
    }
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
static CONNTRACK: SpinLock<[ConntrackEntry; MAX_CONNTRACK_ENTRIES]> =
    SpinLock::new([ConntrackEntry::empty(); MAX_CONNTRACK_ENTRIES]);
static FW_DEFAULT_ALLOW: AtomicBool = AtomicBool::new(true);
static FW_RX_ALLOWED: AtomicU64 = AtomicU64::new(0);
static FW_RX_DROPPED: AtomicU64 = AtomicU64::new(0);
static FW_TX_ALLOWED: AtomicU64 = AtomicU64::new(0);
static FW_CONNTRACK_HITS: AtomicU64 = AtomicU64::new(0);

#[inline]
fn now_ticks() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::idt::timer_ticks()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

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

/// Sets the default fallback policy (`true` = `ALLOW`, `false` = `DENY` with stateful conntrack).
pub fn set_default_allow(allow: bool) {
    FW_DEFAULT_ALLOW.store(allow, Ordering::Release);
}

/// Returns whether default fallback policy is `ALLOW` (`true`) or `DENY` (`false`).
#[inline]
pub fn default_allow() -> bool {
    FW_DEFAULT_ALLOW.load(Ordering::Acquire)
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

/// Removes all active firewall rules, clears conntrack, and restores default `ALLOW` policy.
pub fn reset_rules() {
    {
        let mut tbl = FW_TABLE.lock();
        for i in 0..MAX_FW_RULES {
            tbl.rules[i] = FwRule::empty();
        }
        tbl.count = 0;
    }
    {
        let mut ct = CONNTRACK.lock();
        for entry in ct.iter_mut() {
            *entry = ConntrackEntry::empty();
        }
    }
    LIMITER.lock().clear();
    FW_DEFAULT_ALLOW.store(true, Ordering::Release);
}

/// Snapshot each table independently. RX, control and reporting must never
/// nest the rules, conntrack, limiter or audit locks.
pub fn snapshot() -> FwSnapshot {
    let tbl = FW_TABLE.lock();
    let mut rules = [FwRule::empty(); MAX_FW_RULES];
    let count = tbl.count;
    for i in 0..count {
        rules[i] = tbl.rules[i];
    }
    drop(tbl);
    let active_ct = {
        let ct = CONNTRACK.lock();
        let now = now_ticks();
        ct.iter()
            .filter(|e| e.active && now.wrapping_sub(e.last_tick) <= CONNTRACK_TTL_TICKS)
            .count()
    };
    let rate = LIMITER.lock();
    FwSnapshot {
        auto_bans: rate.auto_bans,
        rate_drops: rate.rate_drops,
        active_bans: rate.active_bans(now_ticks()),
        threshold: rate.threshold,
        window_ticks: rate.window,
        ban_ticks: rate.duration,
        default_allow: FW_DEFAULT_ALLOW.load(Ordering::Acquire),
        rx_allowed: FW_RX_ALLOWED.load(Ordering::Relaxed),
        rx_dropped: FW_RX_DROPPED.load(Ordering::Relaxed),
        tx_allowed: FW_TX_ALLOWED.load(Ordering::Relaxed),
        conntrack_hits: FW_CONNTRACK_HITS.load(Ordering::Relaxed),
        conntrack_entries: active_ct,
        rule_count: count,
        rules,
    }
}

pub(super) fn record_rx(allowed: bool) -> bool {
    let counter = if allowed { &FW_RX_ALLOWED } else { &FW_RX_DROPPED };
    counter.fetch_add(1, Ordering::Relaxed);
    allowed
}

/// Records an outbound 5-tuple flow in the bounded zero-heap conntrack table.
fn track_outbound_flow(
    ip_proto: u8,
    local_ip: [u8; 4],
    local_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
) {
    if remote_ip == [0; 4] || remote_ip == [255; 4] {
        return;
    }
    let mut ct = CONNTRACK.lock();
    let now = now_ticks();
    let mut empty_or_expired: Option<usize> = None;
    // Rotate ties when a burst fills the table in a single timer tick.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let start = NEXT.load(Ordering::Relaxed) as usize % MAX_CONNTRACK_ENTRIES;
    let mut oldest_idx = start;
    let mut oldest_age = 0;

    for step in 0..MAX_CONNTRACK_ENTRIES {
        let idx = (start + step) % MAX_CONNTRACK_ENTRIES;
        let e = &mut ct[idx];
        if e.active
            && e.ip_proto == ip_proto
            && e.local_ip == local_ip
            && e.local_port == local_port
            && e.remote_ip == remote_ip
            && e.remote_port == remote_port
        {
            e.last_tick = now;
            return;
        }
        if !e.active || now.wrapping_sub(e.last_tick) > CONNTRACK_TTL_TICKS {
            if empty_or_expired.is_none() {
                empty_or_expired = Some(idx);
            }
        } else if now.wrapping_sub(e.last_tick) > oldest_age {
            oldest_age = now.wrapping_sub(e.last_tick);
            oldest_idx = idx;
        }
    }
    let target = empty_or_expired.unwrap_or(oldest_idx);
    NEXT.store((target + 1) as u64, Ordering::Relaxed);
    ct[target] = ConntrackEntry {
        active: true,
        ip_proto,
        local_ip,
        local_port,
        remote_ip,
        remote_port,
        last_tick: now,
    };
}

/// Checks if an inbound packet belongs to an active outbound 5-tuple flow in `CONNTRACK`.
fn matches_conntrack_reply(
    ip_proto: u8,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
) -> bool {
    let mut ct = CONNTRACK.lock();
    let now = now_ticks();
    for e in ct.iter_mut() {
        if !e.active {
            continue;
        }
        if now.wrapping_sub(e.last_tick) > CONNTRACK_TTL_TICKS {
            e.active = false;
            continue;
        }
        if e.ip_proto == ip_proto
            && e.remote_ip == src_ip
            && e.local_ip == dst_ip
            && e.remote_port == src_port
            && e.local_port == dst_port
        {
            e.last_tick = now;
            return true;
        }
    }
    false
}

/// Evaluates an outbound IPv4 packet and registers its 5-tuple in `conntrack` so reply
/// traffic continues to flow when `default_deny` is enabled (`L0-27`).
pub fn evaluate_ipv4_tx(
    ip_proto: u8,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: Option<u16>,
    dst_port: Option<u16>,
) -> bool {
    if let (Some(src), Some(dst)) = (src_port, dst_port) {
        track_outbound_flow(ip_proto, src_ip, src, dst_ip, dst);
    }
    FW_TX_ALLOWED.fetch_add(1, Ordering::Relaxed);
    true
}

/// Inspects a raw outbound Ethernet frame before NIC transmission, tracking IPv4 flows in `conntrack`.
pub(super) fn inspect_eth_tx_frame(frame: &[u8]) -> bool {
    if frame.len() < 34 {
        return true;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETHERTYPE_IPV4 {
        return true;
    }
    let ihl = usize::from(frame[14] & 0x0F) * 4;
    if ihl < 20 || 14 + ihl > frame.len() {
        return true;
    }
    let ip_proto = frame[23];
    let src_ip = [frame[26], frame[27], frame[28], frame[29]];
    let dst_ip = [frame[30], frame[31], frame[32], frame[33]];
    let l4 = &frame[14 + ihl..];
    let (src_port, dst_port) = match ip_proto {
        IPPROTO_TCP | IPPROTO_UDP if l4.len() >= 4 => (
            Some(u16::from_be_bytes([l4[0], l4[1]])),
            Some(u16::from_be_bytes([l4[2], l4[3]])),
        ),
        IPPROTO_ICMP if l4.len() >= 6 && l4[0] == 8 => {
            let id = u16::from_be_bytes([l4[4], l4[5]]);
            (Some(id), Some(id))
        }
        _ => (None, None),
    };
    evaluate_ipv4_tx(ip_proto, src_ip, dst_ip, src_port, dst_port)
}

/// Evaluates an inbound IPv4 flow against priority rules, stateful `conntrack`, and default policy.
pub fn evaluate_ipv4_rx_flow(
    ip_proto: u8,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: Option<u16>,
    dst_port: Option<u16>,
) -> bool {
    evaluate_packet(ip_proto, src_ip, dst_ip, src_port, dst_port, false)
}

/// Only wire dispatch knows whether a SYN or a UDP datagram targets a closed port.
pub(super) fn evaluate_packet(
    ip_proto: u8, src_ip: [u8; 4], dst_ip: [u8; 4], src_port: Option<u16>,
    dst_port: Option<u16>, closed: bool,
) -> bool {
    let explicit = {
        let mut table = FW_TABLE.lock();
        let count = table.count;
        table.rules[..count]
            .iter_mut()
            .find(|rule| {
                rule.proto.matches_ip_proto(ip_proto)
                    && cidr_matches(src_ip, rule.src_ip, rule.src_prefix_len)
                    && (rule.dst_port == 0 || dst_port == Some(rule.dst_port))
            })
            .map(|rule| {
                rule.hits = rule.hits.saturating_add(1);
                rule.action == FwAction::Allow
            })
    };
    let allowed = explicit.unwrap_or_else(default_allow);
    if !closed {
        // Preserve explicit services and established replies even behind a shared NAT.
        if explicit == Some(true) {
            return record_rx(true);
        }
        if explicit.is_none() {
            // Keep the 128-entry conntrack scan off the normal default-allow path.
            if allowed && !LIMITER.lock().is_banned(src_ip, now_ticks()) {
                return record_rx(true);
            }
            if let (Some(src), Some(dst)) = (src_port, dst_port) {
                if matches_conntrack_reply(ip_proto, src_ip, dst_ip, src, dst) {
                    FW_CONNTRACK_HITS.fetch_add(1, Ordering::Relaxed);
                    return record_rx(true);
                }
            }
        }
    }
    let decision = {
        let mut rate = LIMITER.lock();
        rate.check(src_ip, now_ticks(), closed || !allowed)
    };
    let port = i64::from(dst_port.unwrap_or(0));
    match decision {
        Decision::Pass => return record_rx(true),
        Decision::RateDrop => audit::emit(Event::RateDrop, port),
        Decision::Deny | Decision::Ban => {
            audit::emit(if allowed { Event::ClosedPort } else { Event::RuleDrop }, port);
            if decision == Decision::Ban {
                audit::emit(Event::AutoBan, i64::from(u32::from_be_bytes(src_ip)));
            }
        }
    }
    record_rx(false)
}

/// Backward-compatible inbound IPv4 evaluation helper (stateless fallback when peer tuple is omitted).
pub(super) fn evaluate_ipv4_rx(ip_proto: u8, src_ip: [u8; 4], dst_port: Option<u16>) -> bool {
    evaluate_ipv4_rx_flow(ip_proto, src_ip, [0; 4], None, dst_port)
}
