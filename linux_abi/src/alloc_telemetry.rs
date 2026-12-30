#![forbid(unsafe_code)]

//! Bounded, rate-limited diagnostic telemetry for critical user-space allocation failures
//! (`memfd_create`, `mmap`, `ftruncate`/`fallocate` on `/dev/shm`/`/tmp`, and `SCM_RIGHTS`).
//!
//! Never records or prints kernel virtual/physical pointers — only sanitized operation names,
//! structured cause tags, errnos, PIDs, requested sizes, and KiB free/total counters.

pub const ALLOC_LOG_WINDOW_TICKS: u64 = 100;
pub const ALLOC_LOG_BURST_MAX: u32 = 8;

/// Structured root-cause classification for user allocation failures (`-ENOMEM`/`-ENOSPC`/`-EMFILE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum AllocFailCause {
    VaExhausted = 0,
    VmaLimit = 1,
    ShmTableFull = 2,
    OomReserve = 3,
    NofileLimit = 4,
}

impl AllocFailCause {
    pub const COUNT: usize = 5;

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VaExhausted => "VA_EXHAUSTED",
            Self::VmaLimit => "VMA_LIMIT",
            Self::ShmTableFull => "SHM_TABLE_FULL",
            Self::OomReserve => "OOM_RESERVE",
            Self::NofileLimit => "NOFILE_LIMIT",
        }
    }
}

/// Pure classification of `ostd::mm` VM error messages into structured allocation-failure causes.
pub fn classify_vm_err(msg: &str) -> AllocFailCause {
    if msg.contains("hueco") || msg.contains("espacio mmap") || msg.contains("rango") {
        AllocFailCause::VaExhausted
    } else if msg.contains("VMA") || msg.contains("vma") {
        AllocFailCause::VmaLimit
    } else {
        AllocFailCause::OomReserve
    }
}

/// Pure path predicate for tmpfs / POSIX shared-memory user files (`/dev/shm`, `/tmp`, `memfd`).
pub fn is_shm_or_tmp_path(path: &str) -> bool {
    path.starts_with("/dev/shm/")
        || path.starts_with("/tmp/")
        || path.starts_with("/.fips-tmpfs/")
        || path.starts_with("/memfd:")
}

/// Compact snapshot serialized into `/proc/fipsos/security` and displayed by `/bin/fips_sec_audit`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllocFailSnapshot {
    pub total: u64,
    pub suppressed: u64,
    pub va_exhausted: u64,
    pub vma_limit: u64,
    pub shm_table_full: u64,
    pub oom_reserve: u64,
    pub nofile_limit: u64,
}

/// Outcome returned by `AllocFailTracker::record` telling the caller whether to emit a COM1 log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocLogDecision {
    pub emit: bool,
    pub cause_count: u64,
    pub total: u64,
    pub suppressed_since_last: u64,
}

/// Zero-heap rate-limited failure tracker (unit-tested directly on host in `test_v1014_host.rs`).
pub struct AllocFailTracker {
    counts: [u64; AllocFailCause::COUNT],
    total: u64,
    suppressed_total: u64,
    suppressed_pending: u64,
    window_start_tick: u64,
    window_emitted: u32,
    initialized: bool,
}

impl AllocFailTracker {
    pub const fn new() -> Self {
        Self {
            counts: [0; AllocFailCause::COUNT],
            total: 0,
            suppressed_total: 0,
            suppressed_pending: 0,
            window_start_tick: 0,
            window_emitted: 0,
            initialized: false,
        }
    }

    pub fn suppress(&mut self, idx: usize, count: u64) {
        self.counts[idx] = self.counts[idx].saturating_add(count);
        self.total = self.total.saturating_add(count);
        self.suppressed_total = self.suppressed_total.saturating_add(count);
        self.suppressed_pending = self.suppressed_pending.saturating_add(count);
    }

    pub fn record(&mut self, cause: AllocFailCause, now_tick: u64) -> AllocLogDecision {
        let idx = cause as usize;
        self.counts[idx] = self.counts[idx].saturating_add(1);
        self.total = self.total.saturating_add(1);

        // A delayed SMP sample from before this window is not a clock wrap.
        let elapsed = now_tick.wrapping_sub(self.window_start_tick);
        if !self.initialized || (ALLOC_LOG_WINDOW_TICKS..=i64::MAX as u64).contains(&elapsed) {
            self.initialized = true;
            self.window_start_tick = now_tick;
            self.window_emitted = 0;
        }

        if self.window_emitted < ALLOC_LOG_BURST_MAX {
            self.window_emitted += 1;
            let suppressed_since_last = self.suppressed_pending;
            self.suppressed_pending = 0;
            AllocLogDecision {
                emit: true,
                cause_count: self.counts[idx],
                total: self.total,
                suppressed_since_last,
            }
        } else {
            self.suppressed_total = self.suppressed_total.saturating_add(1);
            self.suppressed_pending = self.suppressed_pending.saturating_add(1);
            AllocLogDecision {
                emit: false,
                cause_count: self.counts[idx],
                total: self.total,
                suppressed_since_last: 0,
            }
        }
    }

    pub fn snapshot(&self) -> AllocFailSnapshot {
        AllocFailSnapshot {
            total: self.total,
            suppressed: self.suppressed_total,
            va_exhausted: self.counts[AllocFailCause::VaExhausted as usize],
            vma_limit: self.counts[AllocFailCause::VmaLimit as usize],
            shm_table_full: self.counts[AllocFailCause::ShmTableFull as usize],
            oom_reserve: self.counts[AllocFailCause::OomReserve as usize],
            nofile_limit: self.counts[AllocFailCause::NofileLimit as usize],
        }
    }
}

#[cfg(not(test))]
mod kernel_bridge {
    use ostd::sync::SpinLock;
    use core::sync::atomic::{AtomicU64, Ordering};

    static PENDING: [AtomicU64; AllocFailCause::COUNT] =
        [const { AtomicU64::new(0) }; AllocFailCause::COUNT];

    fn drain(tracker: &mut AllocFailTracker) {
        for (idx, pending) in PENDING.iter().enumerate() {
            tracker.suppress(idx, pending.swap(0, Ordering::Relaxed));
        }
    }

    use super::{AllocFailCause, AllocFailSnapshot, AllocFailTracker};

    static TRACKER: SpinLock<AllocFailTracker> = SpinLock::new(AllocFailTracker::new());

    /// Records a user allocation failure, updates `/proc/fipsos/security` counters, and emits a
    /// rate-limited COM1 diagnostic line (strictly free of kernel pointers).
    pub(crate) fn record_alloc_failure(
        op: &'static str,
        cause: AllocFailCause,
        errno: i64,
        req_bytes: usize,
    ) {
        let defer = || {
            let _ = PENDING[cause as usize].try_update(Ordering::Relaxed, Ordering::Relaxed,
                |n| Some(n.saturating_add(1)));
        };
        if !ostd::sync::can_run_diagnostics() || op == "demand_zero" {
            defer();
            return;
        }
        let decision = {
            let Some(mut guard) = TRACKER.try_lock() else { return defer(); };
            drain(&mut guard);
            guard.record(cause, ostd::arch::idt::timer_ticks())
        };
        crate::security_audit::record(
            crate::security_audit::Category::MemoryAbi,
            cause.as_str(),
            errno,
        );
        if decision.emit {
            let pid = ostd::scheduler::try_active_pid().unwrap_or(0);
            let op = match op {
                "memfd_create" | "open_shm" | "scm_rights" | "mmap" | "ftruncate" => op,
                _ => "allocation",
            };
            let mem = ostd::mm::memory_stats();
            let free_kib = mem.free_frames.saturating_mul(4);
            let total_kib = mem.total_usable_frames.saturating_mul(4);
            ostd::early_println!(
                "[alloc_fail] op={} cause={} errno={} pid={} req={} free_kib={} total_kib={} count={} suppressed={}",
                op,
                cause.as_str(),
                errno,
                pid,
                req_bytes,
                free_kib,
                total_kib,
                decision.cause_count,
                decision.suppressed_since_last
            );
        }
    }

    pub(crate) fn snapshot() -> AllocFailSnapshot {
        let mut guard = TRACKER.lock();
        drain(&mut guard);
        guard.snapshot()
    }
}

#[cfg(not(test))]
pub(crate) use kernel_bridge::{record_alloc_failure, snapshot};
