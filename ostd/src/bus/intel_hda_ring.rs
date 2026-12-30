//! OSD0 byte positions. The DMA engine owns the interval from LPIB to the writer.
//! Keep a count so an empty ring and a wrap to the same offset are unambiguous.

use core::sync::atomic::{AtomicUsize, Ordering};

static ACTIVE_PLAYERS: AtomicUsize = AtomicUsize::new(0);

/// One per active PCM file description, shared by dup/fork. Closing the last
/// reference permits idle stop without doing any MMIO in the descriptor drop.
pub struct PlaybackSession(());

impl PlaybackSession {
    pub fn begin() -> Self {
        ACTIVE_PLAYERS.fetch_add(1, Ordering::AcqRel);
        Self(())
    }
}

impl Drop for PlaybackSession {
    fn drop(&mut self) {
        ACTIVE_PLAYERS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Returns the number of currently open active PCM playback sessions.
#[inline]
pub fn active_player_count() -> u32 {
    ACTIVE_PLAYERS.load(Ordering::Acquire) as u32
}

pub const PERIOD_BYTES: usize = 4096;
pub const PERIODS: usize = 8;
pub const RING_BYTES: usize = PERIODS * PERIOD_BYTES;
const PREROLL: usize = 3 * PERIOD_BYTES; // 64 ms for asynchronous host audio startup
/// Full 48 kHz 16-bit stereo ring duration is 32768 / 192 = 170.67 ms.
const BYTES_PER_MS: u128 = 192;
/// Maximum elapsed time for which a small backward LPIB readback is treated as hardware jitter.
const JITTER_WINDOW_MS: u64 = 100;
/// Consecutive zero-progress duration before a running stream is treated as wedged and reset.
const ACTIVE_STALL_MS: u64 = 1_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsumeReport {
    pub consumed: usize,
    pub silence_offset: usize,
    pub silence_len: usize,
    pub full_wrap: bool,
    pub stalled: bool,
}

#[derive(Default)]
pub struct OutputRing {
    pub running: bool,
    pub lpib: usize,
    pub queued: usize,
    idle_deadline: u64,
    stalled_until: Option<u64>,
    last_poll_tsc: Option<u64>,
    active_stall_since: Option<u64>,
}

/// Up to two linear transfers, in playback order, including the wrap at CBL.
pub fn spans(offset: usize, len: usize) -> impl Iterator<Item = (usize, usize)> {
    let first = len.min(RING_BYTES - offset);
    [(offset, first), (0, len - first)].into_iter().filter(|&(_, n)| n != 0)
}

/// Use a static zero period, including on the IRQ stack.
pub fn silence<E>(
    offset: usize,
    len: usize,
    mut write: impl FnMut(usize, &[u8]) -> Result<(), E>,
) -> Result<(), E> {
    static ZERO: [u8; PERIOD_BYTES] = [0; PERIOD_BYTES];
    for (mut pos, mut count) in spans(offset, len) {
        while count != 0 {
            let n = count.min(ZERO.len());
            write(pos, &ZERO[..n])?;
            pos += n;
            count -= n;
        }
    }
    Ok(())
}

impl OutputRing {
    pub fn lead(&self) -> usize {
        // After underrun, resume ahead of the hardware FIFO in already cleared space.
        if !self.running { PREROLL } else if self.queued == 0 { PERIOD_BYTES } else { self.queued }
    }

    pub fn free(&self) -> usize {
        // Leave one period between the producer and the hardware read head.
        RING_BYTES - PERIOD_BYTES - self.lead()
    }

    pub fn write_offset(&self) -> usize {
        (self.lpib + self.lead()) % RING_BYTES
    }

    /// Bounded non-negative stereo frame backlog for `DSP_IOCTL_OUTPUT_DELAY`.
    #[inline]
    pub fn delay_frames(&self) -> usize {
        self.queued.min(RING_BYTES) / 4
    }

    pub fn commit(&mut self, len: usize, deadline: u64) {
        debug_assert!(len > 0 && len <= self.free() && len % 4 == 0);
        let was_active = self.running && self.queued > 0;
        self.queued = self.lead() + len;
        self.running = true;
        self.idle_deadline = deadline;
        self.stalled_until = None;
        if !was_active {
            self.active_stall_since = None;
        }
    }

    pub fn commit_at(&mut self, len: usize, now_tsc: u64, deadline: u64) {
        let resume = !self.running || self.queued == 0;
        self.commit(len, deadline);
        if resume {
            self.last_poll_tsc = Some(now_tsc);
            self.active_stall_since = Some(now_tsc);
        }
    }

    /// Retire complete stereo frames only. BCIS alone cannot quantify progress.
    #[allow(dead_code)]
    pub fn consume(&mut self, raw_lpib: usize) -> usize {
        let next = (raw_lpib % RING_BYTES) & !3;
        let delta = (next + RING_BYTES - self.lpib) % RING_BYTES;
        self.lpib = next;
        self.queued = self.queued.saturating_sub(delta);
        delta
    }

    /// Time-aware DMA cursor advancement:
    /// - Rejects small backward LPIB jitter (`<= PERIOD_BYTES` within 100 ms) without wiping live audio.
    /// - Detects full-ring wraps across VM/scheduling stalls (`>= 170.67 ms`) and silences the whole ring.
    /// - Detects a wedged LPIB cursor (`>= 1000 ms` with queued audio and zero progress) for clean reset.
    pub fn consume_timed(&mut self, raw_lpib: usize, now_tsc: u64, tsc_per_ms: u64) -> ConsumeReport {
        let old_lpib = self.lpib;
        let next = (raw_lpib % RING_BYTES) & !3;
        let raw_delta = (next + RING_BYTES - old_lpib) % RING_BYTES;
        // Zero is a valid first timestamp. A stale SMP sample must not shift
        // the baseline backwards or count the same elapsed interval twice.
        let last = self.last_poll_tsc.unwrap_or(now_tsc);
        let gap = now_tsc.saturating_sub(last);
        let now_tsc = now_tsc.max(last);
        self.last_poll_tsc = Some(now_tsc);

        if self.running && tsc_per_ms != 0
            && u128::from(gap) * BYTES_PER_MS >= u128::from(tsc_per_ms) * RING_BYTES as u128
        {
            let drained = self.queued.max(raw_delta).min(RING_BYTES);
            self.lpib = next;
            self.queued = 0;
            self.active_stall_since = None;
            return ConsumeReport {
                consumed: drained,
                silence_offset: 0,
                silence_len: RING_BYTES,
                full_wrap: true,
                stalled: false,
            };
        }

        let backward_jitter = raw_delta >= RING_BYTES - PERIOD_BYTES
            && (tsc_per_ms == 0 || gap < tsc_per_ms.saturating_mul(JITTER_WINDOW_MS));
        let consumed = if backward_jitter {
            0
        } else {
            self.lpib = next;
            self.queued = self.queued.saturating_sub(raw_delta);
            raw_delta
        };

        let stalled = if !self.running || self.queued == 0 || tsc_per_ms == 0 {
            self.active_stall_since = None;
            false
        } else if consumed != 0 {
            self.active_stall_since = Some(now_tsc);
            false
        } else {
            let start = *self.active_stall_since.get_or_insert(now_tsc);
            now_tsc.saturating_sub(start) / tsc_per_ms >= ACTIVE_STALL_MS
        };

        ConsumeReport {
            consumed,
            silence_offset: old_lpib,
            silence_len: consumed,
            full_wrap: false,
            stalled,
        }
    }

    pub fn idle(&self, now: u64) -> bool {
        self.running && now >= self.idle_deadline && ACTIVE_PLAYERS.load(Ordering::Acquire) == 0
    }

    /// After the last close, allow a pending tail to drain as long as
    /// the hardware progresses. A wedged cursor must not keep RUN set forever.
    pub fn should_stop(&mut self, now: u64, delta: usize, grace: u64) -> bool {
        // A closed or explicitly paused final player needs no idle grace
        // once the last DMA byte has retired. Active producers keep RUN.
        if self.running && self.queued == 0 && active_player_count() == 0 {
            return true;
        }
        let idle = self.idle(now);
        if !idle || delta != 0 { self.stalled_until = None; }
        if !idle { return false; }
        self.queued == 0 || now >= *self.stalled_until.get_or_insert(now.saturating_add(grace))
    }

    pub fn stop(&mut self) {
        *self = Self::default();
    }
}
