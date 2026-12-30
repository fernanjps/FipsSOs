#![forbid(unsafe_code)]
//! Fixed-size audit history. Producers never format, allocate or access user memory.
//! Readers copy a bounded tail under the same lock and format it after unlocking.

pub const CAPACITY: usize = 256;
pub const RECENT: usize = 24;
// Bound complete JSON records, including six bytes per escaped control.
// The fixed header (decimal counters and labels) fits in 1024 bytes.
const ACTION_CHARS: usize = 16;
const _: () = assert!(1024 + RECENT * (192 + 6 * ACTION_CHARS) < 8192);

struct Label(&'static str);

impl core::fmt::Display for Label {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use core::fmt::Write;
        for ch in self.0.chars().take(ACTION_CHARS) {
            match ch {
                '"' | '\\' => write!(f, "\\{ch}")?,
                '\0'..='\x1f' => write!(f, "\\u{:04x}", ch as u32)?,
                _ => f.write_char(ch)?,
            }
        }
        Ok(())
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Category {
    Seccomp,
    SigreturnAbi,
    Isolation,
    MemoryAbi,
    Firewall,
}

pub(crate) const NAMES: [&str; 5] = ["SECCOMP", "SIGRETURN_ABI", "ISOLATION", "MEMORY_ABI", "FIREWALL"];

#[derive(Debug, Copy, Clone)]
pub struct Entry {
    pub seq: u64,
    pub tick: u64,
    pub pid: u64,
    pub category: Category,
    // Only fixed kernel labels, never user text or pointer values.
    pub action: &'static str,
    pub code: i64,
}

const EMPTY: Entry = Entry {
    seq: 0, tick: 0, pid: 0, category: Category::Seccomp, action: "", code: 0,
};

pub struct Ring {
    entries: [Entry; CAPACITY],
    next: usize,
    len: usize,
    seq: u64,
    counts: [u64; NAMES.len()],
}

impl Ring {
    pub const fn new() -> Self {
        Self {
            entries: [EMPTY; CAPACITY], next: 0, len: 0, seq: 0, counts: [0; NAMES.len()],
        }
    }

    pub fn push(&mut self, tick: u64, pid: u64, category: Category, action: &'static str, code: i64) {
        self.seq = self.seq.wrapping_add(1);
        let count = &mut self.counts[category as usize];
        *count = count.saturating_add(1);
        self.entries[self.next] = Entry { seq: self.seq, tick, pid, category, action, code };
        self.next = (self.next + 1) % CAPACITY;
        self.len = (self.len + 1).min(CAPACITY);
    }

    pub fn tail<const N: usize>(&self) -> Snapshot<N> {
        let len = self.len.min(N);
        let start = (self.next + CAPACITY - len) % CAPACITY;
        let mut entries = [EMPTY; N];
        let first = len.min(CAPACITY - start);
        entries[..first].copy_from_slice(&self.entries[start..start + first]);
        entries[first..len].copy_from_slice(&self.entries[..len - first]);
        Snapshot { seq: self.seq, counts: self.counts, entries, len }
    }
}

pub struct Snapshot<const N: usize> {
    pub seq: u64,
    pub counts: [u64; NAMES.len()],
    entries: [Entry; N],
    len: usize,
}

impl<const N: usize> Snapshot<N> {
    pub fn discard_oldest(&mut self) -> bool {
        if self.len == 0 { return false; }
        self.entries.copy_within(1..self.len, 0);
        self.len -= 1;
        true
    }

    pub fn write_events(&self, out: &mut impl core::fmt::Write) -> core::fmt::Result {
        for (idx, e) in self.recent().iter().enumerate() {
            if idx > 0 { out.write_char(',')?; }
            write!(out, "\n    {{\"seq\":{},\"tick\":{},\"pid\":{},\"category\":\"{}\",\
                \"action\":\"{}\",\"code\":{}}}", e.seq, e.tick, e.pid,
                NAMES[e.category as usize], Label(e.action), e.code)?;
        }
        Ok(())
    }

    pub fn recent(&self) -> &[Entry] {
        &self.entries[..self.len]
    }
}

#[cfg(not(test))]
static HISTORY: ostd::sync::SpinLock<Ring> = ostd::sync::SpinLock::new(Ring::new());

#[cfg(not(test))]
pub(crate) fn record(category: Category, action: &'static str, code: i64) {
    // Network polling may run in any process. Never attribute RX to that process.
    let pid = if category == Category::Firewall { 0 } else {
        let Some(pid) = ostd::scheduler::try_active_pid() else { return; };
        pid
    };
    let Some(mut history) = HISTORY.try_lock() else { return; };
    history.push(ostd::arch::idt::timer_ticks(), pid, category, action, code);
}

#[cfg(not(test))]
pub(crate) fn from_kernel(event: ostd::audit::Event, code: i64) {
    use ostd::audit::Event::*;
    use Category::*;
    let (category, action) = match event {
        InvalidStack => (SigreturnAbi, "INVALID_STACK"),
        SanitizedContext => (SigreturnAbi, "SANITIZED"),
        UserNx => (MemoryAbi, "NX"),
        UserWrite => (MemoryAbi, "READ_ONLY"),
        DemandZeroOom => return crate::alloc_telemetry::record_alloc_failure(
            "demand_zero", crate::alloc_telemetry::AllocFailCause::OomReserve, -12, 4096,
        ),
        UserPageFault => (MemoryAbi, "PAGE_FAULT"),
        LiveRoBlock => (Isolation, "LIVE_RO"),
        RuleDrop => (Firewall, "RULE_DROP"),
        ClosedPort => (Firewall, "CLOSED_PORT"),
        AutoBan => (Firewall, "AUTO_BAN"),
        RateDrop => (Firewall, "RATE_DROP"),
    };
    record(category, action, code);
}

#[cfg(not(test))]
pub(crate) fn record_crash_from_kernel(
    slot: u64,
    pid: u64,
    sig: u8,
    code: i64,
    cause: &'static str,
) -> bool {
    crate::security_audit_crashes::record_from_kernel(slot, pid, sig, code, cause)
}

#[cfg(not(test))]
pub(crate) fn crashes_report() -> alloc::string::String {
    crate::security_audit_crashes::report_text()
}

#[cfg(not(test))]
pub(crate) fn totals() -> [u64; NAMES.len()] {
    HISTORY.lock().counts
}

#[cfg(not(test))]
pub(crate) fn report() -> alloc::string::String {
    // Copy the tail and release HISTORY before touching other subsystems or allocating.
    let tail = { HISTORY.lock().tail::<RECENT>() };
    let crashes = crate::security_audit_crashes::snapshot_recent();
    let fw = ostd::net::firewall::snapshot();
    let live_ro = !ostd::boot::internal_rw();
    let hda = ostd::bus::intel_hda::info();
    let audio = crate::security_report::AudioTelemetry {
        present: hda.present,
        codec: hda.active_codec,
        dac_nid: hda.dac_nid,
        pin_nid: hda.pin_nid,
        dac_gain: hda.dac_gain,
        pin_gain: hda.pin_gain,
        vol_knob_nid: hda.vol_knob_nid,
        eapd_enabled: hda.eapd_enabled,
        active_streams: hda.active_streams,
        dma_bytes_written: hda.dma_bytes_written,
    };
    crate::security_report::render(tail, &crashes, live_ro, fw.default_allow, [
        fw.rule_count as u64, fw.rx_dropped, fw.auto_bans, fw.rate_drops,
        fw.active_bans as u64, fw.threshold as u64, fw.window_ticks, fw.ban_ticks,
    ], crate::seccomp::telemetry_counts(), audio, crate::alloc_telemetry::snapshot())
}

#[cfg(test)]
impl Ring {
    pub fn near_rollover() -> Self {
        Self { seq: u64::MAX - 1, ..Self::new() }
    }
}
