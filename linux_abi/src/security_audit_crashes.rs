#![forbid(unsafe_code)]
//! Fixed-size Blue Team ring buffer for abnormal Ring 3 process terminations
//! (`SIGSEGV`, `SIGBUS`, `SIGILL`, `SIGSYS`, `SIGKILL`, `SIGFPE`, `SIGABRT`).
//! Stores only sanitized process names, signals, and summarized causes — never kernel pointers.

pub const CRASH_CAPACITY: usize = 32;
pub const CRASH_JSON_RECENT: usize = 6;
pub const CRASH_NAME_MAX: usize = 15;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct CrashEntry {
    pub id: u64,
    pub tick: u64,
    pub pid: u64,
    pub sig: u8,
    pub code: i64,
    pub cause: &'static str,
    pub name: [u8; CRASH_NAME_MAX],
    pub name_len: u8,
}

const EMPTY_CRASH: CrashEntry = CrashEntry {
    id: 0,
    tick: 0,
    pid: 0,
    sig: 0,
    code: 0,
    cause: "",
    name: [0; CRASH_NAME_MAX],
    name_len: 0,
};

/// Sanitizes a raw process/path name into at most `CRASH_NAME_MAX` safe printable ASCII bytes.
pub fn sanitize_name(raw: &[u8]) -> ([u8; CRASH_NAME_MAX], u8) {
    let raw = raw.split(|&c| c == 0).next().unwrap_or_default();
    let leaf = match raw.iter().rposition(|&b| b == b'/') {
        Some(pos) if pos + 1 < raw.len() => &raw[pos + 1..],
        _ => raw,
    };
    let mut out = [0u8; CRASH_NAME_MAX];
    let mut len = 0usize;
    for &b in leaf {
        if len >= CRASH_NAME_MAX {
            break;
        }
        let safe = if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+') {
            b
        } else {
            b'_'
        };
        out[len] = safe;
        len += 1;
    }
    if len == 0 {
        out[..4].copy_from_slice(b"user");
        len = 4;
    }
    if out.windows(6).any(|w| w.eq_ignore_ascii_case(b"0xffff")) {
        return sanitize_name(b"user");
    }
    (out, len as u8)
}

impl CrashEntry {
    pub fn name_str(&self) -> &str {
        let n = usize::from(self.name_len).min(CRASH_NAME_MAX);
        core::str::from_utf8(&self.name[..n]).unwrap_or("user")
    }
}

pub struct CrashRing {
    entries: [CrashEntry; CRASH_CAPACITY],
    next: usize,
    len: usize,
    total: u64,
}

impl CrashRing {
    pub const fn new() -> Self {
        Self {
            entries: [EMPTY_CRASH; CRASH_CAPACITY],
            next: 0,
            len: 0,
            total: 0,
        }
    }

    pub fn push(
        &mut self,
        tick: u64,
        pid: u64,
        sig: u8,
        code: i64,
        cause: &'static str,
        raw_name: &[u8],
    ) {
        self.total = self.total.wrapping_add(1);
        let cause = if cause.len() <= 24 && cause.bytes().all(|c| c.is_ascii_uppercase() || c == b'_' || c.is_ascii_digit()) {
            cause
        } else {
            "UNKNOWN"
        };
        let (name, name_len) = sanitize_name(raw_name);
        self.entries[self.next] = CrashEntry {
            id: self.total,
            tick,
            pid,
            sig,
            code,
            cause,
            name,
            name_len,
        };
        self.next = (self.next + 1) % CRASH_CAPACITY;
        self.len = (self.len + 1).min(CRASH_CAPACITY);
    }

    pub fn tail<const N: usize>(&self) -> CrashSnapshot<N> {
        let len = self.len.min(N);
        let start = (self.next + CRASH_CAPACITY - len) % CRASH_CAPACITY;
        let mut entries = [EMPTY_CRASH; N];
        let first = len.min(CRASH_CAPACITY - start);
        entries[..first].copy_from_slice(&self.entries[start..start + first]);
        entries[first..len].copy_from_slice(&self.entries[..len - first]);
        CrashSnapshot { total: self.total, entries, len }
    }
}

pub struct CrashSnapshot<const N: usize> {
    pub total: u64,
    entries: [CrashEntry; N],
    len: usize,
}

impl<const N: usize> CrashSnapshot<N> {
    pub fn recent(&self) -> &[CrashEntry] {
        &self.entries[..self.len]
    }

    pub fn write_json(&self, out: &mut impl core::fmt::Write) -> core::fmt::Result {
        write!(out, "{{\"total\":{},\"recent\":[", self.total)?;
        for (idx, e) in self.recent().iter().enumerate() {
            if idx > 0 {
                out.write_char(',')?;
            }
            write!(
                out,
                "{{\"id\":{},\"tick\":{},\"pid\":{},\"name\":\"{}\",\"sig\":{},\"code\":{},\"cause\":\"{}\"}}",
                e.id,
                e.tick,
                e.pid,
                e.name_str(),
                e.sig,
                e.code,
                e.cause
            )?;
        }
        out.write_str("]}")
    }

    pub fn write_table(&self, out: &mut impl core::fmt::Write) -> core::fmt::Result {
        writeln!(
            out,
            "# FipSOs Blue Team Process Crash Diagnostics (total={}, showing={})",
            self.total, self.len
        )?;
        writeln!(out, "ID   TICK     PID    SIG  NAME             CAUSE             CODE")?;
        for e in self.recent() {
            writeln!(
                out,
                "{:<4} {:<8} {:<6} {:<4} {:<16} {:<17} {}",
                e.id,
                e.tick,
                e.pid,
                e.sig,
                e.name_str(),
                e.cause,
                e.code
            )?;
        }
        Ok(())
    }
}

#[cfg(not(test))]
static CRASHES: ostd::sync::SpinLock<CrashRing> = ostd::sync::SpinLock::new(CrashRing::new());

#[cfg(not(test))]
pub(crate) fn record_from_kernel(slot: u64, pid: u64, sig: u8, code: i64, cause: &'static str) -> bool {
    let (raw_name, name_len) = ostd::scheduler::try_slot_name_bytes(slot);
    let tick = ostd::arch::idt::timer_ticks();
    let Some(mut ring) = CRASHES.try_lock() else { return false; };
    ring.push(tick, pid, sig, code, cause, &raw_name[..name_len]);
    true
}

#[cfg(not(test))]
pub(crate) fn snapshot_recent() -> CrashSnapshot<CRASH_JSON_RECENT> {
    CRASHES.lock().tail::<CRASH_JSON_RECENT>()
}

#[cfg(not(test))]
pub(crate) fn report_text() -> alloc::string::String {
    let snap = CRASHES.lock().tail::<CRASH_CAPACITY>();
    let mut out = alloc::string::String::new();
    let _ = snap.write_table(&mut out);
    out
}
