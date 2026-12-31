#![forbid(unsafe_code)]

//! Fixed-size multi-stream PCM audio mixer (`#![forbid(unsafe_code)]`-clean, zero heap per sample).
//!
//! Supports up to [`MAX_MIXER_STREAMS`] (16) concurrent 48 kHz S16LE stereo playback streams
//! sharing the single Intel HDA `OSD0` circular DMA ring without interfering with each other's
//! playback delay, `RUN` state, or clipping headroom (`i32` saturating accumulation).

use crate::sync::SpinLock;
use super::intel_hda_ring::{PlaybackSession, PERIOD_BYTES, RING_BYTES};

pub(super) static HDA_MIXER: SpinLock<AudioMixer> = SpinLock::new(AudioMixer::new());

struct MixerSlotGuard(StreamId);

impl Drop for MixerSlotGuard {
    fn drop(&mut self) {
        HDA_MIXER.lock().free_slot(self.0);
    }
}

/// Per-open-file-description playback session backed by a fixed slot in [`HDA_MIXER`].
/// Never acquires `HDA_OUT` or performs MMIO inside `Drop`.
pub struct MixerSession {
    slot: SpinLock<Option<MixerSlotGuard>>,
}

impl Default for MixerSession {
    fn default() -> Self {
        Self::new()
    }
}

impl MixerSession {
    pub const fn new() -> Self {
        Self { slot: SpinLock::new(None) }
    }

    /// Reserve before publishing a writable descriptor. No DMA or IoMutex under VFS.
    pub fn try_open() -> Result<Self, i64> {
        let session = Self::new();
        session.ensure_slot()?;
        Ok(session)
    }

    pub(super) fn stream_id(&self) -> Option<StreamId> {
        self.slot.lock().as_ref().map(|g| g.0)
    }

    pub(super) fn ensure_slot(&self) -> Result<StreamId, i64> {
        let mut guard = self.slot.lock();
        if let Some(ref g) = *guard {
            return Ok(g.0);
        }
        let id = HDA_MIXER.lock().alloc_slot().ok_or(-16i64)?; // -EBUSY if >16 active streams
        *guard = Some(MixerSlotGuard(id));
        Ok(id)
    }
}

/// Multiply before clipping, even for an accumulator at either i32 limit.
pub(super) fn scale_sample(sum: i32, gain: u8) -> i16 {
    let scaled = i64::from(sum) * i64::from(gain.min(100)) / 100;
    scaled.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i16
}

pub(super) const MIX_SCRATCH_BYTES: usize = 1024;
const _: () = assert!(MIX_SCRATCH_BYTES <= PERIOD_BYTES && MIX_SCRATCH_BYTES % 4 == 0);

/// Maximum simultaneous open writable `/dev/dsp` / `/dev/audio` playback streams (`16 * 32 KiB = 512 KiB` in `.bss`).
pub const MAX_MIXER_STREAMS: usize = 16;
/// Per-stream circular queue capacity in 48 kHz stereo frames (`8192` frames = `32768` B = `170.7 ms`).
pub const STREAM_RING_FRAMES: usize = 8192;
/// Per-stream circular queue capacity in bytes.
pub const STREAM_RING_BYTES: usize = STREAM_RING_FRAMES * 4;
/// Target mixed lookahead in the hardware HDA DMA ring when all active streams have data ready (`106.7 ms`).
pub const MIX_HIGH_WATER_BYTES: usize = 5 * PERIOD_BYTES;
/// Minimum mixed lookahead maintained even if one of 2-3 concurrent peers stalls (`64.0 ms`).
pub const MIX_LOW_WATER_BYTES: usize = 3 * PERIOD_BYTES;
/// Upper bound on reported per-stream delay in stereo frames.
pub const MAX_STREAM_DELAY_FRAMES: usize = (STREAM_RING_BYTES + RING_BYTES) / 4;

/// Generational handle identifying an allocated stream slot in [`AudioMixer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamId {
    idx: u8,
    generation: u64,
}

struct StreamSlot {
    allocated: bool,
    paused: bool,
    generation: u64,
    keep_alive: Option<PlaybackSession>,
    read_pos: usize,
    len_frames: usize,
    dma_tail_bytes: usize,
    buf: [u32; STREAM_RING_FRAMES],
}

impl StreamSlot {
    const fn empty() -> Self {
        Self {
            allocated: false,
            paused: false,
            generation: 0,
            keep_alive: None,
            read_pos: 0,
            len_frames: 0,
            dma_tail_bytes: 0,
            buf: [0u32; STREAM_RING_FRAMES],
        }
    }

    #[inline]
    fn matches(&self, id: StreamId) -> bool {
        self.allocated && self.generation == id.generation
    }

    #[inline]
    fn queued_bytes(&self) -> usize {
        self.len_frames * 4
    }

    #[inline]
    fn free_frames(&self) -> usize {
        STREAM_RING_FRAMES - self.len_frames
    }

    #[inline]
    fn push_frame(&mut self, packed: u32) {
        let write_pos = (self.read_pos + self.len_frames) % STREAM_RING_FRAMES;
        self.buf[write_pos] = packed;
        self.len_frames += 1;
    }

    #[inline]
    fn pop_frame(&mut self) -> Option<u32> {
        if self.len_frames == 0 {
            return None;
        }
        let frame = self.buf[self.read_pos];
        self.read_pos = (self.read_pos + 1) % STREAM_RING_FRAMES;
        self.len_frames -= 1;
        Some(frame)
    }

    #[inline]
    fn clear_audio(&mut self) {
        self.read_pos = 0;
        self.len_frames = 0;
        self.dma_tail_bytes = 0;
    }
}

/// Pure safe-Rust fixed-size multi-stream PCM mixer.
pub struct AudioMixer {
    slots: [StreamSlot; MAX_MIXER_STREAMS],
    next_generation: u64,
}

impl Default for AudioMixer {
    fn default() -> Self {
        Self::new()
    }
}

impl AudioMixer {
    /// Creates an empty all-zero mixer suitable for `.bss` static placement.
    pub const fn new() -> Self {
        Self {
            slots: [const { StreamSlot::empty() }; MAX_MIXER_STREAMS],
            next_generation: 0,
        }
    }

    /// Allocates a free stream slot, returning `None` if all [`MAX_MIXER_STREAMS`] are occupied.
    pub fn alloc_slot(&mut self) -> Option<StreamId> {
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if !slot.allocated {
                let gen_next = self.next_generation.wrapping_add(1).max(1);
                self.next_generation = gen_next;
                slot.allocated = true;
                slot.paused = false;
                slot.generation = gen_next;
                slot.keep_alive = None;
                slot.clear_audio();
                return Some(StreamId {
                    idx: idx as u8,
                    generation: gen_next,
                });
            }
        }
        None
    }

    /// Releases a stream slot, dropping its keep-alive token without affecting peer streams.
    pub fn free_slot(&mut self, id: StreamId) -> bool {
        let Some(slot) = self.slots.get_mut(id.idx as usize) else {
            return false;
        };
        if !slot.matches(id) {
            return false;
        }
        slot.allocated = false;
        slot.generation = 0;
        slot.keep_alive = None;
        slot.clear_audio();
        true
    }

    /// Sets a stream's `DSP_IOCTL_OUTPUT_ACTIVE` state. Pausing/stopping (`active == false`)
    /// discards only this stream's queued frames and tail without halting active peer streams.
    pub fn set_active(&mut self, id: StreamId, active: bool) -> Result<(), i64> {
        let Some(slot) = self.slots.get_mut(id.idx as usize) else {
            return Err(-9);
        };
        if !slot.matches(id) {
            return Err(-9);
        }
        slot.paused = !active;
        if active {
            slot.keep_alive.get_or_insert_with(PlaybackSession::begin);
        } else {
            slot.keep_alive = None;
            slot.clear_audio();
        }
        Ok(())
    }

    /// Appends 4-byte-aligned 48 kHz S16LE stereo PCM bytes into the stream's private ring.
    /// Returns the number of bytes accepted (`0` if the stream's ring is temporarily full).
    pub fn push_pcm(&mut self, id: StreamId, src: &[u8]) -> Result<usize, i64> {
        if src.len() % 4 != 0 {
            return Err(-22);
        }
        let Some(slot) = self.slots.get_mut(id.idx as usize) else {
            return Err(-9);
        };
        if !slot.matches(id) {
            return Err(-9);
        }
        if slot.paused {
            return Err(-11); // An overlapping write cannot undo OUTPUT_ACTIVE(0).
        }
        let take_frames = (src.len() / 4).min(slot.free_frames());
        for chunk in src[..take_frames * 4].chunks_exact(4) {
            let packed = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            slot.push_frame(packed);
        }
        Ok(take_frames * 4)
    }

    /// Remaining unplayed stereo frames for this specific stream (private queue + in-flight DMA tail).
    pub fn slot_delay_frames(&self, id: StreamId) -> usize {
        let Some(slot) = self.slots.get(id.idx as usize) else {
            return 0;
        };
        if !slot.matches(id) {
            return 0;
        }
        slot.len_frames
            .saturating_add(slot.dma_tail_bytes / 4)
            .min(MAX_STREAM_DELAY_FRAMES)
    }

    /// Bytes currently waiting in this stream's private queue (not yet mixed into DMA).
    pub fn slot_queued_bytes(&self, id: StreamId) -> usize {
        self.slots
            .get(id.idx as usize)
            .filter(|s| s.matches(id))
            .map_or(0, StreamSlot::queued_bytes)
    }

    /// Free capacity in bytes remaining in this stream's private queue.
    pub fn slot_free_bytes(&self, id: StreamId) -> usize {
        self.slots
            .get(id.idx as usize)
            .filter(|s| s.matches(id))
            .map_or(0, |s| s.free_frames() * 4)
    }

    /// Returns `true` if any allocated stream has queued audio awaiting mix-down into DMA.
    pub fn has_queued_data(&self) -> bool {
        self.slots.iter().any(|s| s.allocated && s.len_frames > 0)
    }

    /// Number of allocated streams currently active (keep-alive, queued, or draining in DMA).
    pub fn active_stream_count(&self) -> u32 {
        self.slots
            .iter()
            .filter(|s| {
                s.allocated
                    && (s.keep_alive.is_some() || s.len_frames > 0 || s.dma_tail_bytes > 0)
            })
            .count() as u32
    }

    /// Number of currently allocated stream slots.
    pub fn allocated_count(&self) -> usize {
        self.slots.iter().filter(|s| s.allocated).count()
    }

    /// Retire DMA and session delays as one operation under HDA_OUT -> HDA_MIXER.
    pub(super) fn retire(&mut self, ring: &mut super::intel_hda_ring::OutputRing,
                         lpib: usize, now: u64, per_ms: u64) -> super::intel_hda_ring::ConsumeReport {
        let report = ring.consume_timed(lpib, now, per_ms);
        self.on_dma_consumed(report.consumed, report.full_wrap || report.stalled);
        report
    }

    /// Advances all per-stream in-flight DMA tails when hardware `LPIB` retires `consumed_bytes`
    /// (or zeroes them on a full ring wrap / stream stop).
    pub fn on_dma_consumed(&mut self, consumed_bytes: usize, full_reset: bool) {
        for slot in &mut self.slots {
            if !slot.allocated {
                continue;
            }
            if full_reset {
                slot.dma_tail_bytes = 0;
            } else {
                slot.dma_tail_bytes = slot.dma_tail_bytes.saturating_sub(consumed_bytes);
            }
        }
    }

    /// Computes how many aligned PCM bytes should be mixed into the hardware DMA ring right now.
    pub fn next_mix_bytes(&self, dma_queued: usize, dma_free: usize) -> usize {
        let dma_free = dma_free & !3;
        if dma_free == 0 {
            return 0;
        }
        let mut non_empty = 0usize;
        let mut min_avail = usize::MAX;
        let mut max_avail = 0usize;
        let mut keep_alive_peers = 0usize;

        for slot in &self.slots {
            if !slot.allocated {
                continue;
            }
            if slot.keep_alive.is_some() {
                keep_alive_peers += 1;
            }
            let bytes = slot.queued_bytes();
            if bytes > 0 {
                non_empty += 1;
                min_avail = min_avail.min(bytes);
                max_avail = max_avail.max(bytes);
            }
        }
        if non_empty == 0 {
            return 0;
        }

        let target = if keep_alive_peers > 1 && non_empty < keep_alive_peers {
            MIX_LOW_WATER_BYTES
        } else {
            MIX_HIGH_WATER_BYTES
        };
        let budget = target.saturating_sub(dma_queued).min(dma_free) & !3;
        if budget == 0 {
            return 0;
        }
        if non_empty > 1 {
            min_avail.min(budget)
        } else {
            max_avail.min(budget)
        }
    }

    /// Mixes up to `out.len()` aligned bytes across all non-empty streams using `i32` saturating
    /// accumulation, applies master volume/mute `(vol, muted)`, and updates per-stream DMA tails.
    pub fn mix_into(&mut self, out: &mut [u8], vol: u8, muted: bool, dma_lead_bytes: usize) -> usize {
        let frame_count = out.len() / 4;
        if frame_count == 0 {
            return 0;
        }
        let gain = if muted { 0 } else { vol.min(100) };
        let mut contributed = [0usize; MAX_MIXER_STREAMS];
        let mut produced_frames = 0usize;

        for frame_idx in 0..frame_count {
            let mut acc_l: i32 = 0;
            let mut acc_r: i32 = 0;
            let mut any = false;

            for (slot_idx, slot) in self.slots.iter_mut().enumerate() {
                if !slot.allocated {
                    continue;
                }
                if let Some(packed) = slot.pop_frame() {
                    let l = (packed & 0xFFFF) as u16 as i16;
                    let r = (packed >> 16) as u16 as i16;
                    acc_l = acc_l.saturating_add(i32::from(l));
                    acc_r = acc_r.saturating_add(i32::from(r));
                    contributed[slot_idx] += 1;
                    any = true;
                }
            }
            if !any {
                break;
            }
            let out_l = scale_sample(acc_l, gain);
            let out_r = scale_sample(acc_r, gain);
            let dst = &mut out[frame_idx * 4..frame_idx * 4 + 4];
            dst[0..2].copy_from_slice(&out_l.to_le_bytes());
            dst[2..4].copy_from_slice(&out_r.to_le_bytes());
            produced_frames += 1;
        }

        for (slot_idx, frames) in contributed.iter().enumerate() {
            if *frames > 0 {
                let tail = dma_lead_bytes.saturating_add(frames * 4);
                let slot = &mut self.slots[slot_idx];
                if tail > slot.dma_tail_bytes {
                    slot.dma_tail_bytes = tail;
                }
            }
        }
        produced_frames * 4
    }
}
