//! Intel HDA Output/Input PCM DMA streaming and deterministic sine-wave tone generator.
//!
//! All streaming operations serialize through `IoMutex` (`HDA_OUT` / `HDA_IN`) with `IF=1`
//! and await DMA completion cooperatively via `wait_irq_epoch` so SMP TLB shootdown IPIs
//! and system timers are never blocked during playback or capture (`L0-21`).

use core::sync::atomic::{fence, AtomicBool, AtomicU8, Ordering};
use crate::mm::VirtAddr;


pub use super::intel_hda_mixer::MixerSession;
use super::intel_hda_mixer::{HDA_MIXER, MIX_SCRATCH_BYTES};
use super::intel_hda_ring::{silence, spans, OutputRing, PERIOD_BYTES, PERIODS, RING_BYTES};
use super::intel_hda::{
    ack_stopped_stream, status, irq_epoch_ref, mmio_r32, mmio_w16, mmio_w32, mmio_w8, BdlEntry, HdaStream,
    FMT_48KHZ_16BIT_2CH, HDA_INFO, HDA_OUT, SD_OFF_BDLPL, SD_OFF_BDLPU,
    SD_OFF_CBL, SD_OFF_CTL, SD_OFF_FMT, SD_OFF_LPIB, SD_OFF_LVI, SD_OFF_STS,
};
pub use super::intel_hda_capture::read_pcm;

const MUTE: u8 = 0x80;
static MIXER: AtomicU8 = AtomicU8::new(100);
// HDA_OUT serializes writers. The final timer tick cannot lose the RUN
// transition when the input stream temporarily owns HDA_INFO.
pub(super) static OUTPUT_RUNNING: AtomicBool = AtomicBool::new(false);
pub(super) fn active_mixer_streams() -> u32 {
    HDA_MIXER.lock().active_stream_count()
}

pub fn mixer_state() -> (u8, bool) {
    let state = MIXER.load(Ordering::Relaxed);
    (state & !MUTE, state & MUTE != 0)
}

pub fn set_mixer_volume(vol: u8) -> Result<u8, i64> {
    if vol > 100 {
        return Err(-22); // -EINVAL
    }
    let mut state = MIXER.load(Ordering::Relaxed);
    loop {
        match MIXER.compare_exchange_weak(
            state,
            (state & MUTE) | vol,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return Ok(vol),
            Err(current) => state = current,
        }
    }
}

pub fn set_mixer_mute(muted: bool) -> bool {
    if muted {
        MIXER.fetch_or(MUTE, Ordering::Relaxed);
    } else {
        MIXER.fetch_and(!MUTE, Ordering::Relaxed);
    }
    muted
}

/// Result telemetry for a completed Intel HDA PCM DMA playback operation.
#[derive(Clone, Copy, Debug)]
pub struct HdaPlayStats {
    pub bytes_played: usize,
    pub frames_played: u64,
    pub last_lpib: u32,
    pub sample_rate_hz: u32,
}

/// Quarter-wave sine LUT (64 entries, peak amplitude ~12000 for clean S16LE headroom).
const SINE_QTR: [i16; 65] = [
    0, 294, 589, 883, 1177, 1470, 1762, 2053,
    2343, 2631, 2918, 3203, 3486, 3767, 4046, 4322,
    4595, 4866, 5134, 5399, 5660, 5918, 6172, 6423,
    6670, 6913, 7151, 7385, 7615, 7840, 8060, 8275,
    8485, 8690, 8889, 9083, 9272, 9454, 9631, 9802,
    9967, 10126, 10278, 10424, 10564, 10697, 10824, 10944,
    11057, 11164, 11264, 11357, 11443, 11522, 11594, 11659,
    11717, 11768, 11812, 11849, 11879, 11902, 11918, 11927,
    11930,
];

#[inline]
fn sine_sample_u8(phase: u8) -> i16 {
    let q = phase >> 6;
    let idx = (phase & 0x3F) as usize;
    match q {
        0 => SINE_QTR[idx],
        1 => SINE_QTR[64 - idx],
        2 => -SINE_QTR[idx],
        _ => -SINE_QTR[64 - idx],
    }
}

/// # Safety
/// The stream descriptor must lie inside the pinned HDA BAR owned by the caller.
pub(super) unsafe fn wait_ctl(mmio: VirtAddr, sd: u64, mask: u32, expected: u32) -> Result<(), i64> {
    let deadline = crate::time::tsc_deadline_ms(25);
    while mmio_r32(mmio, sd + SD_OFF_CTL) & mask != expected {
        if crate::time::tsc_expired(deadline) {
            return Err(-110);
        }
        core::hint::spin_loop();
    }
    Ok(())
}

const IDLE_MS: u64 = 300;

pub(super) struct HdaOutput {
    stream: HdaStream,
    ring: OutputRing,
}

impl HdaOutput {
    pub(super) fn new(stream: HdaStream) -> Self {
        Self { stream, ring: OutputRing::default() }
    }

    fn silence(&self, offset: usize, len: usize) -> Result<(), i64> {
        silence(offset, len, |pos, zeros| {
            self.stream.pcm_dma.write_bytes(pos, zeros).map_err(|_| -5i64)
        })
    }

    /// Called only for a stopped stream, before the first write of a burst.
    fn prepare(&self) -> Result<(), i64> {
        let s = &self.stream;
        let (mmio, sd, bdl) = (s.mmio, s.sd_base, s.bdl_dma.paddr());
        if bdl & 127 != 0 || s.pcm_dma.size_bytes() < RING_BYTES {
            return Err(-22);
        }
        // SAFETY: BAR0 and both DMA allocations live under HDA_OUT. Never reuse
        // either allocation until a previous asynchronous RUN clear has landed.
        unsafe {
            wait_ctl(mmio, sd, 2, 0)?;
            mmio_w32(mmio, sd + SD_OFF_CTL, 1);
            {
                let mut info = HDA_INFO.lock();
                info.output_resets = info.output_resets.saturating_add(1);
            }
            let reset = wait_ctl(mmio, sd, 1, 1);
            mmio_w32(mmio, sd + SD_OFF_CTL, 0);
            reset?;
            wait_ctl(mmio, sd, 1, 0)?;
            self.silence(0, RING_BYTES)?;
            for i in 0..PERIODS {
                let entry = BdlEntry {
                    addr: s.pcm_dma.paddr() + (i * PERIOD_BYTES) as u64,
                    len: PERIOD_BYTES as u32,
                    ioc: 1,
                };
                let bytes: [u8; 16] = core::mem::transmute(entry);
                s.bdl_dma.write_bytes(i * 16, &bytes).map_err(|_| -5i64)?;
            }
            ack_stopped_stream(mmio, sd);
            mmio_w32(mmio, sd + SD_OFF_CTL, s.stream_tag << 20);
            mmio_w32(mmio, sd + SD_OFF_CBL, RING_BYTES as u32);
            mmio_w16(mmio, sd + SD_OFF_LVI, (PERIODS - 1) as u16);
            mmio_w16(mmio, sd + SD_OFF_FMT, FMT_48KHZ_16BIT_2CH);
            mmio_w32(mmio, sd + SD_OFF_BDLPL, bdl as u32);
            mmio_w32(mmio, sd + SD_OFF_BDLPU, (bdl >> 32) as u32);
        }
        Ok(())
    }

    /// Advances the hardware DMA cursor, silences retired spans, and notifies `HDA_MIXER`.
    /// When `tick` is true, also pumps pending mixed audio before evaluating idle stop.
    fn service(&mut self, tick: bool) -> Result<(), i64> {
        let (mmio, sd, stream_tag) = (self.stream.mmio, self.stream.sd_base, self.stream.stream_tag);
        // SAFETY: HDA_OUT serializes all OSD0 register accesses.
        let (ctl, lpib) = unsafe {
            let ctl = mmio_r32(mmio, sd + SD_OFF_CTL);
            let lpib = mmio_r32(mmio, sd + SD_OFF_LPIB) as usize;
            (ctl, lpib)
        };
        let sts = (ctl >> 24) as u8;
        let fifoe = (sts & 0x08) != 0;
        let hard_stop = (sts & 0x10) != 0 || ctl & 2 == 0 || lpib > RING_BYTES;

        // Never acknowledge or advance LPIB if the IRQ cannot retire the same
        // bytes from every session. No locks are held across a blocking wait.
        let mut mixer = if tick {
            let Some(m) = HDA_MIXER.try_lock() else { return Ok(()); };
            m
        } else {
            HDA_MIXER.lock()
        };
        let mut info = if tick {
            let Some(info) = HDA_INFO.try_lock() else { return Ok(()); };
            info
        } else {
            HDA_INFO.lock()
        };
        let ack_mask = if hard_stop { 0x1c } else if fifoe { 0x0c } else { 4 };
        let ack = status::stream_ack(sts, ack_mask);
        if ack != 0 {
            // SAFETY: HDA_OUT still owns the descriptor.
            unsafe { mmio_w8(mmio, sd + SD_OFF_STS, ack); }
        }
        let now_tsc = crate::time::read_tsc();
        let tsc_per_ms = crate::time::tsc_cycles_per_ms();
        let rep = if hard_stop {
            mixer.on_dma_consumed(0, true);
            super::intel_hda_ring::ConsumeReport {
                consumed: 0,
                silence_offset: 0,
                silence_len: 0,
                full_wrap: false,
                stalled: false,
            }
        } else {
            mixer.retire(&mut self.ring, lpib, now_tsc, tsc_per_ms)
        };
        info.frames_played = info.frames_played.saturating_add((rep.consumed / 4) as u64);
        if rep.consumed != 0 && lpib != 0 {
            info.last_lpib = lpib as u32;
        }
        drop(info);

        drop(mixer);
        let mut result = if hard_stop || rep.stalled {
            Ok(())
        } else {
            self.silence(rep.silence_offset, rep.silence_len)
        };
        if tick && result.is_ok() && !hard_stop && !rep.stalled {
            result = self.pump_mixer(true);
        }
        let has_pending = if tick {
            HDA_MIXER.try_lock().map_or(true, |m| m.has_queued_data())
        } else {
            false
        };
        let idle_stop = !hard_stop
            && !has_pending
            && tick
            && self.ring.should_stop(now_tsc, rep.consumed, tsc_per_ms.saturating_mul(1000));
        let stop = hard_stop || rep.stalled || idle_stop || result.is_err();
        if stop {
            // SAFETY: RUN is cleared once. Keep BDL and PCM pinned even if hardware is slow.
            unsafe { mmio_w32(mmio, sd + SD_OFF_CTL, stream_tag << 20); }
            self.ring.stop();
            OUTPUT_RUNNING.store(false, Ordering::Release);
            // Normal retirement, stalls and hard stops already cleared the tails.
            if result.is_err() {
                HDA_MIXER.lock().on_dma_consumed(0, true);
            }
        }
        result
    }

    /// Pulls and mixes ready audio from `HDA_MIXER` into `pcm_dma`, starting `OSD0` if needed.
    fn pump_mixer(&mut self, tick: bool) -> Result<(), i64> {
        let result = self.pump_blocks(tick);
        if result.is_err() && !tick {
            // Failed RUN or a partial DMA copy must not leave phantom delays.
            let s = &self.stream;
            // SAFETY: HDA_OUT owns this pinned OSD0 until prepare confirms RUN=0.
            unsafe { mmio_w32(s.mmio, s.sd_base + SD_OFF_CTL, s.stream_tag << 20); }
            self.ring.stop();
            HDA_MIXER.lock().on_dma_consumed(0, true);
            OUTPUT_RUNNING.store(false, Ordering::Release);
        }
        result
    }

    fn pump_blocks(&mut self, tick: bool) -> Result<(), i64> {
        loop {
            let dma_queued = if self.ring.running { self.ring.queued } else { 0 };
            let dma_free = self.ring.free();
            let total = if tick {
                let Some(m) = HDA_MIXER.try_lock() else { return Ok(()); };
                m.next_mix_bytes(dma_queued, dma_free)
            } else {
                HDA_MIXER.lock().next_mix_bytes(dma_queued, dma_free)
            };
            if total == 0 {
                return Ok(());
            }
            let start = !self.ring.running;
            if start {
                if tick {
                    return Ok(());
                }
                self.prepare()?;
            }
            let base_offset = self.ring.write_offset();
            let base_lead = self.ring.lead();
            let (vol, muted) = mixer_state();
            let mut mixed_total = 0usize;
            let mut scratch = [0u8; MIX_SCRATCH_BYTES];
            while mixed_total < total {
                let take = (total - mixed_total).min(scratch.len());
                let produced = if tick {
                    let Some(mut m) = HDA_MIXER.try_lock() else { break; };
                    m.mix_into(&mut scratch[..take], vol, muted, base_lead + mixed_total)
                } else {
                    HDA_MIXER.lock().mix_into(&mut scratch[..take], vol, muted, base_lead + mixed_total)
                };
                if produced == 0 {
                    break;
                }
                let write_pos = (base_offset + mixed_total) % RING_BYTES;
                let mut src = &scratch[..produced];
                for (pos, len) in spans(write_pos, produced) {
                    self.stream.pcm_dma.write_bytes(pos, &src[..len]).map_err(|_| -5i64)?;
                    src = &src[len..];
                }
                mixed_total += produced;
            }
            if mixed_total == 0 {
                return Ok(());
            }
            if start {
                let s = &self.stream;
                fence(Ordering::SeqCst);
                let ctl = (s.stream_tag << 20) | if s.msi_enabled { 6 } else { 2 };
                // SAFETY: descriptors, preroll, and initial mixed frames are visible before RUN.
                unsafe {
                    mmio_w32(s.mmio, s.sd_base + SD_OFF_CTL, ctl);
                    if let Err(e) = wait_ctl(s.mmio, s.sd_base, 2, 2) {
                        mmio_w32(s.mmio, s.sd_base + SD_OFF_CTL, s.stream_tag << 20);
                        return Err(e);
                    }
                }
            }
            let now_tsc = crate::time::read_tsc();
            self.ring.commit_at(mixed_total, now_tsc, crate::time::tsc_deadline_ms(IDLE_MS));
            if let Some(mut info) = if tick { HDA_INFO.try_lock() } else { Some(HDA_INFO.lock()) } {
                if start {
                    info.streams_played = info.streams_played.saturating_add(1);
                    OUTPUT_RUNNING.store(true, Ordering::Release);
                }
                info.output_writes = info.output_writes.saturating_add(1);
                info.dma_bytes_written = info.dma_bytes_written.saturating_add(mixed_total as u64);
            }
        }
    }

    /// Waits briefly for a single hardware `LPIB` advance or interrupt without holding `HDA_MIXER`.
    fn wait_lpib_step(&self, step_deadline: u64) {
        let epoch = irq_epoch_ref();
        let prev = epoch.load(Ordering::Acquire);
        let s = &self.stream;
        // SAFETY: only reads the pinned HDA BAR while IF=1.
        crate::storage::block::wait_irq_epoch(epoch, prev, step_deadline, || unsafe {
            let ctl = mmio_r32(s.mmio, s.sd_base + SD_OFF_CTL);
            let pos = mmio_r32(s.mmio, s.sd_base + SD_OFF_LPIB) as usize;
            ctl & 2 == 0 || (ctl >> 24) & 0x1c != 0 || pos > RING_BYTES
                || (pos % RING_BYTES) & !3 != self.ring.lpib
        });
    }
}

/// BSP timer service keeps the ring mixed and silent during gaps, even with MSI disabled.
pub(crate) fn stop_output_if_idle() {
    let Some(mut guard) = HDA_OUT.try_lock() else { return; };
    let Some(out) = guard.as_mut() else { return; };
    if out.ring.running {
        let _ = out.service(true);
    }
}

/// Global output latency in stereo frames (fallback when no per-descriptor session is supplied).
pub fn output_delay() -> Result<usize, i64> {
    let mut guard = HDA_OUT.lock();
    let out = guard.as_mut().ok_or(-19i64)?;
    if out.ring.running {
        out.service(false)?;
        out.pump_mixer(false)?;
    }
    Ok(out.ring.delay_frames())
}

/// Per-session output latency in 48 kHz stereo frames (private queue + in-flight DMA tail).
pub fn output_delay_session(session: &MixerSession) -> Result<usize, i64> {
    let Some(id) = session.stream_id() else { return Ok(0); };
    let mut guard = HDA_OUT.lock();
    let out = guard.as_mut().ok_or(-19i64)?;
    if out.ring.running {
        out.service(false)?;
    }
    // A previous timer tick may have stopped a wedged stream with software data.
    out.pump_mixer(false)?;
    Ok(HDA_MIXER.lock().slot_delay_frames(id))
}

/// Marks a playback session active or paused/stopped without disrupting peer streams.
pub fn set_session_active(session: &MixerSession, active: bool) -> Result<(), i64> {
    let guard = HDA_OUT.lock();
    if guard.is_none() { return Err(-19); }
    if active {
        let id = session.ensure_slot()?;
        HDA_MIXER.lock().set_active(id, true)?;
    } else if let Some(id) = session.stream_id() {
        HDA_MIXER.lock().set_active(id, false)?;
    }
    Ok(())
}

/// Queues aligned S16LE 48 kHz stereo frames into a session's independent mixer ring and pumps DMA.
pub fn write_pcm_session(session: &MixerSession, data: &[u8]) -> Result<HdaPlayStats, i64> {
    if data.len() % 4 != 0 {
        return Err(-22);
    }
    if HDA_OUT.lock().is_none() {
        return Err(-19);
    }
    let id = session.ensure_slot()?;
    let mut accepted = 0usize;
    let deadline = crate::time::tsc_deadline_ms(500);

    while accepted < data.len() {
        {
            let mut guard = HDA_OUT.lock();
            let out = guard.as_mut().ok_or(-19i64)?;
            let pushed = match HDA_MIXER.lock().push_pcm(id, &data[accepted..]) {
                Err(-11) if accepted != 0 => break,
                result => result?,
            };
            accepted += pushed;
            if out.ring.running {
                out.service(false)?;
            }
            out.pump_mixer(false)?;
            if accepted == data.len() {
                break;
            }
            // Retry push immediately in case pump_mixer just freed space in this slot.
            let more = HDA_MIXER.lock().push_pcm(id, &data[accepted..])?;
            accepted += more;
            if accepted == data.len() {
                out.pump_mixer(false)?;
                break;
            }
            if crate::time::tsc_expired(deadline) {
                if accepted == 0 {
                    return Err(-11); // -EAGAIN
                }
                break;
            }
            if out.ring.running {
                let step = crate::time::tsc_deadline_ms(10).min(deadline);
                out.wait_lpib_step(step);
                out.service(false)?;
                out.pump_mixer(false)?;
            }
        }
    }

    Ok(HdaPlayStats {
        bytes_played: accepted,
        frames_played: (accepted / 4) as u64,
        last_lpib: HDA_INFO.lock().last_lpib,
        sample_rate_hz: 48_000,
    })
}

/// Direct writes own a temporary slot until all accepted frames have reached DMA.
pub fn play_pcm_stats(data: &[u8]) -> Result<HdaPlayStats, i64> {
    let session = MixerSession::try_open()?;
    let stats = write_pcm_session(&session, data)?;
    let id = session.ensure_slot()?;
    let deadline = crate::time::tsc_deadline_ms(500);
    loop {
        let mut guard = HDA_OUT.lock();
        let out = guard.as_mut().ok_or(-19i64)?;
        if out.ring.running { out.service(false)?; }
        out.pump_mixer(false)?;
        if HDA_MIXER.lock().slot_queued_bytes(id) == 0 { return Ok(stats); }
        if crate::time::tsc_expired(deadline) { return Err(-11); }
        out.wait_lpib_step(crate::time::tsc_deadline_ms(10).min(deadline));
    }
}

/// Generates a clean 48 kHz 16-bit stereo sine wave (~200 ms default) without heap allocation
/// and plays it through the multi-stream mixer onto Intel HDA `OSD0` DMA with `IF=1`.
pub fn play_test_tone(freq_hz: u32, duration_ms: u32) -> Result<HdaPlayStats, i64> {
    if HDA_OUT.lock().is_none() {
        return Err(-19);
    }
    let tone_session = MixerSession::new();
    let id = tone_session.ensure_slot()?;
    let freq = if freq_hz == 0 { 440 } else { freq_hz.clamp(100, 4000) };
    let dur_ms = if duration_ms == 0 { 200 } else { duration_ms.clamp(20, 1000) };
    let total_frames = ((48_000u64 * (dur_ms as u64)) / 1000) as usize;
    let phase_step_fp = (((freq as u64) << 24) / 48_000) as u32;

    let mut phase_acc: u32 = 0;
    let mut frames_done = 0usize;
    let mut buf = [0u8; 4096]; // 1024 stereo frames (~21.3 ms) on stack, zero heap

    while frames_done < total_frames {
        let chunk_frames = (total_frames - frames_done).min(buf.len() / 4);
        for i in 0..chunk_frames {
            let s = sine_sample_u8((phase_acc >> 16) as u8);
            let le = s.to_le_bytes();
            let off = i * 4;
            buf[off] = le[0];
            buf[off + 1] = le[1];
            buf[off + 2] = le[0];
            buf[off + 3] = le[1];
            phase_acc = phase_acc.wrapping_add(phase_step_fp);
        }
        let stats = write_pcm_session(&tone_session, &buf[..chunk_frames * 4])?;
        frames_done += stats.bytes_played / 4;
    }
    // Keep the ioctl synchronous until this tone's queued frames and DMA tail drain cleanly.
    let drain_deadline = crate::time::tsc_deadline_ms((dur_ms as u64).saturating_add(500));
    loop {
        let mut guard = HDA_OUT.lock();
        let out = guard.as_mut().ok_or(-19i64)?;
        if out.ring.running {
            out.service(false)?;
        }
        out.pump_mixer(false)?;
        let remaining = HDA_MIXER.lock().slot_delay_frames(id);
        if remaining == 0 || !out.ring.running {
            break;
        }
        if crate::time::tsc_expired(drain_deadline) {
            return Err(-11);
        }
        let step = crate::time::tsc_deadline_ms(10).min(drain_deadline);
        out.wait_lpib_step(step);
    }

    Ok(HdaPlayStats {
        bytes_played: frames_done * 4,
        frames_played: frames_done as u64,
        last_lpib: HDA_INFO.lock().last_lpib,
        sample_rate_hz: 48_000,
    })
}
