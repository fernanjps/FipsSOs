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

#[derive(Default)]
pub struct OutputRing {
    pub running: bool,
    pub lpib: usize,
    pub queued: usize,
    idle_deadline: u64,
    stalled_until: Option<u64>,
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
    fn lead(&self) -> usize {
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

    pub fn commit(&mut self, len: usize, deadline: u64) {
        debug_assert!(len > 0 && len <= self.free() && len % 4 == 0);
        self.queued = self.lead() + len;
        self.running = true;
        self.idle_deadline = deadline;
        self.stalled_until = None;
    }

    /// Retire complete stereo frames only. BCIS alone cannot quantify progress.
    pub fn consume(&mut self, raw_lpib: usize) -> usize {
        let next = (raw_lpib % RING_BYTES) & !3;
        let delta = (next + RING_BYTES - self.lpib) % RING_BYTES;
        self.lpib = next;
        self.queued = self.queued.saturating_sub(delta);
        delta
    }

    pub fn idle(&self, now: u64) -> bool {
        self.running && now >= self.idle_deadline && ACTIVE_PLAYERS.load(Ordering::Acquire) == 0
    }

    /// After the last close, allow a pending tail to drain as long as
    /// the hardware progresses. A wedged cursor must not keep RUN set forever.
    pub fn should_stop(&mut self, now: u64, delta: usize, grace: u64) -> bool {
        let idle = self.idle(now);
        if !idle || delta != 0 { self.stalled_until = None; }
        if !idle { return false; }
        self.queued == 0 || now >= *self.stalled_until.get_or_insert(now.saturating_add(grace))
    }

    pub fn stop(&mut self) {
        *self = Self::default();
    }
}
