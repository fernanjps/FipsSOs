#![forbid(unsafe_code)]
//! Bounded zero-heap 5-tuple outbound IPv4 connection tracking table (`ostd::net::firewall`).
//!
//! Sized to 512 entries (~16 KiB static `.bss`, zero heap allocations) for multi-CDN web
//! streaming and concurrent browser sessions with deterministic TTL expiration and LRU
//! eviction under burst saturation.

pub const MAX_CONNTRACK_ENTRIES: usize = 512;
/// Conntrack idle lifetime for UDP/ICMP in 100 Hz timer ticks (60 seconds).
pub const CONNTRACK_TTL_TICKS: u64 = 6_000;
/// Conntrack idle lifetime for TCP flows in 100 Hz timer ticks (300 seconds = 5 minutes),
/// preserving HTTP/2 and DASH/HLS streaming connections across multi-segment buffer pauses.
pub const CONNTRACK_TCP_TTL_TICKS: u64 = 30_000;

#[inline]
pub const fn ttl_for_proto(ip_proto: u8) -> u64 {
    if ip_proto == 6 {
        CONNTRACK_TCP_TTL_TICKS
    } else {
        CONNTRACK_TTL_TICKS
    }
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
    touch: u64,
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
            touch: 0,
        }
    }
}

pub struct ConntrackTable {
    entries: [ConntrackEntry; MAX_CONNTRACK_ENTRIES],
    next: usize,
    serial: u64,
}

impl ConntrackTable {
    pub const fn new() -> Self {
        Self {
            entries: [ConntrackEntry::empty(); MAX_CONNTRACK_ENTRIES],
            next: 0,
            serial: 0,
        }
    }

    pub fn clear(&mut self) {
        for entry in &mut self.entries {
            *entry = ConntrackEntry::empty();
        }
        self.next = 0;
        self.serial = 0;
    }

    pub fn active_count(&self, now: u64) -> usize {
        self.entries
            .iter()
            .filter(|e| e.active && now.wrapping_sub(e.last_tick) <= ttl_for_proto(e.ip_proto))
            .count()
    }

    /// Tracks or refreshes an outbound 5-tuple flow. Reuses inactive or TTL-expired slots
    /// first; when completely saturated, deterministically evicts the oldest active entry
    /// (use access order for ties, including refreshes within the same tick).
    pub fn track(
        &mut self,
        ip_proto: u8,
        local_ip: [u8; 4],
        local_port: u16,
        remote_ip: [u8; 4],
        remote_port: u16,
        now: u64,
    ) -> bool {
        if remote_ip == [0; 4] || remote_ip == [255; 4] {
            return false;
        }
        let start = self.next % MAX_CONNTRACK_ENTRIES;
        let mut empty_or_expired: Option<usize> = None;
        let mut oldest_idx = start;
        let mut oldest_age = (0, 0);
        self.serial = self.serial.wrapping_add(1);

        for step in 0..MAX_CONNTRACK_ENTRIES {
            let idx = (start + step) % MAX_CONNTRACK_ENTRIES;
            let e = &mut self.entries[idx];
            if e.active
                && e.ip_proto == ip_proto
                && e.local_ip == local_ip
                && e.local_port == local_port
                && e.remote_ip == remote_ip
                && e.remote_port == remote_port
            {
                e.last_tick = now;
                e.touch = self.serial;
                return true;
            }
            let age = now.wrapping_sub(e.last_tick);
            if !e.active || age > ttl_for_proto(e.ip_proto) {
                if empty_or_expired.is_none() {
                    empty_or_expired = Some(idx);
                }
            } else {
                let rank = (age, self.serial.wrapping_sub(e.touch));
                if rank > oldest_age {
                    oldest_age = rank;
                    oldest_idx = idx;
                }
            }
        }

        let target = empty_or_expired.unwrap_or(oldest_idx);
        self.next = (target + 1) % MAX_CONNTRACK_ENTRIES;
        self.entries[target] = ConntrackEntry {
            active: true,
            ip_proto,
            local_ip,
            local_port,
            remote_ip,
            remote_port,
            last_tick: now,
            touch: self.serial,
        };
        true
    }

    /// Checks whether an inbound packet matches an active outbound 5-tuple flow and refreshes TTL.
    pub fn matches_reply(
        &mut self,
        ip_proto: u8,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        now: u64,
    ) -> bool {
        for e in &mut self.entries {
            if !e.active {
                continue;
            }
            if now.wrapping_sub(e.last_tick) > ttl_for_proto(e.ip_proto) {
                e.active = false;
                continue;
            }
            if e.ip_proto == ip_proto
                && e.remote_ip == src_ip
                && e.local_ip == dst_ip
                && e.remote_port == src_port
                && e.local_port == dst_port
            {
                self.serial = self.serial.wrapping_add(1);
                e.last_tick = now;
                e.touch = self.serial;
                return true;
            }
        }
        false
    }
}
