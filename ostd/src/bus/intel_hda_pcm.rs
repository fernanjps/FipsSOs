//! Intel HDA Output/Input PCM DMA streaming and deterministic sine-wave tone generator.
//!
//! All streaming operations serialize through `IoMutex` (`HDA_OUT` / `HDA_IN`) with `IF=1`
//! and await DMA completion cooperatively via `wait_irq_epoch` so SMP TLB shootdown IPIs
//! and system timers are never blocked during playback or capture (`L0-21`).

use core::sync::atomic::{fence, AtomicU8, Ordering};
use crate::mm::dma::DmaBuffer;
use crate::mm::VirtAddr;

use super::intel_hda_ring::{silence, spans, OutputRing, PERIOD_BYTES, PERIODS, RING_BYTES};
use super::intel_hda::{
    ack_stopped_stream, status, irq_epoch_ref, mmio_r32, mmio_w16, mmio_w32, mmio_w8, BdlEntry, HdaStream,
    FMT_48KHZ_16BIT_2CH, HDA_IN, HDA_INFO, HDA_OUT, PCM_DMA_BYTES, SD_OFF_BDLPL, SD_OFF_BDLPU,
    SD_OFF_CBL, SD_OFF_CTL, SD_OFF_FMT, SD_OFF_LPIB, SD_OFF_LVI, SD_OFF_STS,
};

const MUTE: u8 = 0x80;
static MIXER: AtomicU8 = AtomicU8::new(100);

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

fn scale_pcm_s16le(src: &[u8], dst: &mut [u8], vol: u8, muted: bool) {
    let gain = if muted { 0 } else { i32::from(vol) };
    for (sample, out) in src.chunks_exact(2).zip(dst.chunks_exact_mut(2)) {
        let sample = i32::from(i16::from_le_bytes([sample[0], sample[1]]));
        let scaled = (sample * gain / 100) as i16;
        out.copy_from_slice(&scaled.to_le_bytes());
    }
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
unsafe fn wait_ctl(mmio: VirtAddr, sd: u64, mask: u32, expected: u32) -> Result<(), i64> {
    let deadline = crate::time::tsc_deadline_ms(25);
    while mmio_r32(mmio, sd + SD_OFF_CTL) & mask != expected {
        if crate::time::tsc_expired(deadline) {
            return Err(-110);
        }
        core::hint::spin_loop();
    }
    Ok(())
}

/// Captures a single BDL DMA transfer on stream descriptor `sd_base` with `IF=1`, awaiting
/// completion cooperatively through `wait_irq_epoch`, then stops the stream cleanly (`RUN=0`).
/// # Safety
/// The input owner holds HDA_IN with interrupts enabled and keeps the stream,
/// BDL and capture buffer pinned through the final RUN acknowledgement.
unsafe fn run_capture_dma(
    mmio: VirtAddr,
    sd_base: u64,
    stream_tag: u32,
    bdl: &DmaBuffer,
    pcm: &DmaBuffer,
    payload_len: usize,
    wait_ms: u64,
    msi_enabled: bool,
) -> Result<u32, i64> {
    mmio_w32(mmio, sd_base + SD_OFF_CTL, 0);
    wait_ctl(mmio, sd_base, 2, 0)?;
    let bdl_phys = bdl.paddr();
    // Intel HDA Spec 3.3.42: BDL base address must be 128-byte aligned.
    if (bdl_phys & 0x7F) != 0 {
        return Err(-22);
    }

    if payload_len == 0 || payload_len > PCM_DMA_BYTES || payload_len % 256 != 0 {
        return Err(-22);
    }
    let pcm_phys = pcm.paddr();
    if payload_len > pcm.size_bytes() { return Err(-22); }
    let half = (payload_len / 2) as u32;
    let e0 = BdlEntry { addr: pcm_phys, len: half, ioc: 0 };
    let e1 = BdlEntry { addr: pcm_phys + half as u64, len: half, ioc: 1 };
    let cbl_len = e0.len + e1.len;
    let b0: [u8; 16] = core::mem::transmute(e0);
    let b1: [u8; 16] = core::mem::transmute(e1);
    bdl.write_bytes(0, &b0).map_err(|_| -5i64)?;
    bdl.write_bytes(16, &b1).map_err(|_| -5i64)?;

    mmio_w32(mmio, sd_base + SD_OFF_CTL, 1);
    let reset = wait_ctl(mmio, sd_base, 1, 1);
    mmio_w32(mmio, sd_base + SD_OFF_CTL, 0);
    if let Err(err) = reset.and_then(|_| wait_ctl(mmio, sd_base, 1, 0)) {
        bdl.write_bytes(0, &[0; 32]).map_err(|_| -5i64)?;
        return Err(err);
    }

    ack_stopped_stream(mmio, sd_base);
    mmio_w32(mmio, sd_base + SD_OFF_CTL, stream_tag << 20);
    mmio_w32(mmio, sd_base + SD_OFF_CBL, cbl_len);
    mmio_w16(mmio, sd_base + SD_OFF_LVI, 1);
    mmio_w16(mmio, sd_base + SD_OFF_FMT, FMT_48KHZ_16BIT_2CH);
    mmio_w32(mmio, sd_base + SD_OFF_BDLPL, bdl_phys as u32);
    mmio_w32(mmio, sd_base + SD_OFF_BDLPU, (bdl_phys >> 32) as u32);
    fence(Ordering::SeqCst);

    let epoch_ref = irq_epoch_ref();
    let prev_epoch = epoch_ref.load(Ordering::Acquire);
    let ioc_flag = if msi_enabled { 0x04 } else { 0 };
    // Start DMA capture (RUN=1, IOCE=1 if MSI is active).
    mmio_w32(mmio, sd_base + SD_OFF_CTL, (stream_tag << 20) | ioc_flag | 0x02);

    let mut max_lpib = 0u32;
    let mut stream_err = false;
    // Leave bounded headroom for the codec FIFO and scheduling latency.
    let deadline = crate::time::tsc_deadline_ms(wait_ms.saturating_add(100));
    let (done, _woke) = crate::storage::block::wait_irq_epoch(epoch_ref, prev_epoch, deadline, || {
        let lpib = mmio_r32(mmio, sd_base + SD_OFF_LPIB);
        max_lpib = max_lpib.max(lpib);
        let sts = mmio_r32(mmio, sd_base + SD_OFF_CTL) >> 24;
        if (sts & 0x18) != 0 {
            stream_err = true;
            return true;
        }
        // IOC marks the last byte of the payload. BCIS is authoritative even
        // if the cyclic position has already wrapped to zero at this sample.
        (sts & 0x04) != 0
    });
    let result = if stream_err {
        Err(-5)
    } else if done {
        Ok(max_lpib)
    } else {
        crate::early_println!("[ostd::hda] DMA timeout SD={:#x} CTL/STS={:#x} LPIB={} CBL={} MSI={}",
            sd_base, mmio_r32(mmio, sd_base + SD_OFF_CTL), max_lpib, cbl_len,
            epoch_ref.load(Ordering::Acquire) != prev_epoch);
        Err(-110)
    };

    mmio_w32(mmio, sd_base + SD_OFF_CTL, stream_tag << 20);
    wait_ctl(mmio, sd_base, 2, 0)?;
    // Do not recycle descriptors until RUN is confirmed clear. The stream
    // owns both buffers for its lifetime, even if the hardware won't stop.
    let final_status = ack_stopped_stream(mmio, sd_base);
    mmio_w32(mmio, sd_base + SD_OFF_BDLPL, 0);
    mmio_w32(mmio, sd_base + SD_OFF_BDLPU, 0);
    mmio_w16(mmio, sd_base + SD_OFF_LVI, 0);
    mmio_w32(mmio, sd_base + SD_OFF_CBL, 0);
    bdl.write_bytes(0, &[0; 32]).map_err(|_| -5i64)?;
    if final_status & 0x18 != 0 { Err(-5) } else { result }
}

const IDLE_MS: u64 = 300;

pub(super) struct HdaOutput {
    stream: HdaStream,
    ring: OutputRing,
    fault: bool,
}

impl HdaOutput {
    pub(super) fn new(stream: HdaStream) -> Self {
        Self { stream, ring: OutputRing::default(), fault: false }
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

    /// Never wait or allocate in the timer. The writer services the ring itself
    /// while it owns HDA_OUT, including during backpressure and tone drain.
    /// Transient `FIFOE` underruns and wedged/stopped stream states recover cleanly
    /// without poisoning subsequent playback with unrecoverable `-EIO`.
    fn service(&mut self, tick: bool) -> Result<(), i64> {
        let s = &self.stream;
        let (mmio, sd) = (s.mmio, s.sd_base);
        // SAFETY: HDA_OUT serializes all OSD0 register accesses.
        let (ctl, lpib) = unsafe {
            let ctl = mmio_r32(mmio, sd + SD_OFF_CTL);
            let lpib = mmio_r32(mmio, sd + SD_OFF_LPIB) as usize;
            (ctl, lpib)
        };
        let sts = (ctl >> 24) as u8;
        let fifoe = (sts & 0x08) != 0;
        let hard_stop = (sts & 0x10) != 0 || ctl & 2 == 0 || lpib > RING_BYTES;

        let mut info = if tick {
            let Some(info) = HDA_INFO.try_lock() else { return Ok(()); };
            info
        } else {
            HDA_INFO.lock()
        };
        // A busy timer defers both accounting and acknowledgement. Only
        // clear the bits sampled above, never a new BCIS while stopping.
        let ack_mask = if hard_stop { 0x1c } else if fifoe { 0x0c } else { 4 };
        let ack = status::stream_ack(sts, ack_mask);
        if ack != 0 {
            // SAFETY: HDA_OUT still owns the descriptor.
            unsafe { mmio_w8(mmio, sd + SD_OFF_STS, ack); }
        }
        let now_tsc = crate::time::read_tsc();
        let tsc_per_ms = crate::time::tsc_cycles_per_ms();
        let rep = if hard_stop {
            super::intel_hda_ring::ConsumeReport {
                consumed: 0,
                silence_offset: 0,
                silence_len: 0,
                full_wrap: false,
                stalled: false,
            }
        } else {
            self.ring.consume_timed(lpib, now_tsc, tsc_per_ms)
        };
        info.frames_played = info.frames_played.saturating_add((rep.consumed / 4) as u64);
        if rep.consumed != 0 && lpib != 0 {
            info.last_lpib = lpib as u32;
        }
        let idle_stop = !hard_stop
            && tick
            && self.ring.should_stop(now_tsc, rep.consumed, tsc_per_ms.saturating_mul(1000));
        let stop = hard_stop || rep.stalled || idle_stop;
        info.output_running = !stop;
        drop(info);
        if stop {
            // SAFETY: RUN is cleared once. Keep BDL and PCM pinned even if
            // hardware is slow to stop. prepare() confirms RUN before reuse.
            unsafe {
                mmio_w32(mmio, sd + SD_OFF_CTL, s.stream_tag << 20);
            }
            self.ring.stop();
            return Ok(());
        }
        self.silence(rep.silence_offset, rep.silence_len)
    }

    /// A shared/late MSI or BCIS is only a wakeup. Reclaim space strictly by LPIB.
    fn wait_for(&mut self, ready: impl Fn(&OutputRing) -> bool) -> Result<(), i64> {
        let epoch = irq_epoch_ref();
        let deadline = crate::time::tsc_deadline_ms(500);
        loop {
            self.service(false)?;
            if ready(&self.ring) { return Ok(()); }
            if crate::time::tsc_expired(deadline) {
                return Err(-11); // EAGAIN, leave RUN and pending audio intact
            }
            let s = &self.stream;
            let prev = epoch.load(Ordering::Acquire);
            // SAFETY: only read the pinned BAR here. Do DMA copies after IF is restored.
            crate::storage::block::wait_irq_epoch(epoch, prev, deadline, || unsafe {
                let ctl = mmio_r32(s.mmio, s.sd_base + SD_OFF_CTL);
                let pos = mmio_r32(s.mmio, s.sd_base + SD_OFF_LPIB) as usize;
                ctl & 2 == 0 || (ctl >> 24) & 0x1c != 0 || pos > RING_BYTES
                    || (pos % RING_BYTES) & !3 != self.ring.lpib
            });
        }
    }

    fn write(&mut self, chunk: &[u8]) -> Result<(), i64> {
        if core::mem::take(&mut self.fault) {
            self.ring.stop();
        }
        if self.ring.running {
            self.wait_for(|ring| !ring.running || ring.free() >= chunk.len())?;
        }
        let start = !self.ring.running;
        if start {
            self.prepare()?;
        }
        let s = &self.stream;
        let (vol, muted) = mixer_state();
        let mut src = chunk;
        for (pos, len) in spans(self.ring.write_offset(), chunk.len()) {
            if !muted && vol == 100 {
                s.pcm_dma.write_bytes(pos, &src[..len]).map_err(|_| -5i64)?;
            } else {
                let mut scaled = [0u8; 512];
                for (i, block) in src[..len].chunks(512).enumerate() {
                    scale_pcm_s16le(block, &mut scaled, vol, muted);
                    s.pcm_dma.write_bytes(pos + i * 512, &scaled[..block.len()]).map_err(|_| -5i64)?;
                }
            }
            src = &src[len..];
        }
        if start {
            fence(Ordering::SeqCst);
            let ctl = (s.stream_tag << 20) | if s.msi_enabled { 6 } else { 2 };
            // SAFETY: the descriptors, preroll and first samples are all visible before RUN.
            unsafe {
                mmio_w32(s.mmio, s.sd_base + SD_OFF_CTL, ctl);
                if let Err(e) = wait_ctl(s.mmio, s.sd_base, 2, 2) {
                    mmio_w32(s.mmio, s.sd_base + SD_OFF_CTL, s.stream_tag << 20);
                    return Err(e);
                }
            }
        }
        let now_tsc = crate::time::read_tsc();
        self.ring.commit_at(chunk.len(), now_tsc, crate::time::tsc_deadline_ms(IDLE_MS));
        let mut info = HDA_INFO.lock();
        if start {
            info.streams_played = info.streams_played.saturating_add(1);
            info.output_running = true;
        }
        info.output_writes = info.output_writes.saturating_add(1);
        info.dma_bytes_written = info.dma_bytes_written.saturating_add(chunk.len() as u64);
        Ok(())
    }
}

/// BSP timer service keeps the ring silent during gaps, even with MSI disabled.
pub(crate) fn stop_output_if_idle() {
    let Some(mut guard) = HDA_OUT.try_lock() else { return; };
    let Some(out) = guard.as_mut() else { return; };
    if out.ring.running && out.service(true).is_err() {
        out.fault = true;
    }
}

/// Remaining output latency in stereo frames, including any unplayed preroll.
pub fn output_delay() -> Result<usize, i64> {
    let mut guard = HDA_OUT.lock();
    let out = guard.as_mut().ok_or(-19i64)?;
    if core::mem::take(&mut out.fault) {
        out.ring.stop();
        return Ok(0);
    }
    if out.ring.running { out.service(false)?; }
    Ok(out.ring.delay_frames())
}

/// Queue aligned S16LE stereo frames. Per-call counts describe accepted data.
/// Cumulative HDA_INFO frames are advanced exclusively by the hardware cursor.
pub fn play_pcm_stats(data: &[u8]) -> Result<HdaPlayStats, i64> {
    if data.len() % 4 != 0 { return Err(-22); }
    let mut guard = HDA_OUT.lock();
    let out = guard.as_mut().ok_or(-19i64)?;
    let mut accepted = 0;
    for chunk in data.chunks(PCM_DMA_BYTES) {
        if let Err(e) = out.write(chunk) {
            if accepted == 0 { return Err(e); }
            break;
        }
        accepted += chunk.len();
    }
    Ok(HdaPlayStats {
        bytes_played: accepted,
        frames_played: (accepted / 4) as u64,
        last_lpib: HDA_INFO.lock().last_lpib,
        sample_rate_hz: 48_000,
    })
}

/// Generates a clean 48 kHz 16-bit stereo sine wave (~200 ms default) without heap allocation
/// and plays it through Intel HDA `OSD0` DMA with `IF=1`, returning verified `LPIB` and frame counts.
pub fn play_test_tone(freq_hz: u32, duration_ms: u32) -> Result<HdaPlayStats, i64> {
    let mut guard = HDA_OUT.lock();
    let out = guard.as_mut().ok_or(-19i64)?;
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
        out.write(&buf[..chunk_frames * 4])?;
        frames_done += chunk_frames;
    }
    // Keep the ioctl synchronous, including short tones that fit in one ring.
    out.wait_for(|ring| !ring.running || ring.queued == 0)?;

    Ok(HdaPlayStats {
        bytes_played: frames_done * 4,
        frames_played: frames_done as u64,
        last_lpib: HDA_INFO.lock().last_lpib,
        sample_rate_hz: 48_000,
    })
}

/// Captures raw PCM samples from the Intel HDA input stream (`ISD0`) BDL DMA engine with `IF=1`.
pub fn read_pcm(dst: &mut [u8]) -> Result<usize, i64> {
    if dst.len() % 4 != 0 {
        return Err(-22);
    }
    let guard = HDA_IN.lock();
    let Some(stream) = guard.as_ref() else {
        return Err(-19);
    };
    if dst.is_empty() {
        return Ok(0);
    }
    let copy_len = dst.len().min(PCM_DMA_BYTES);
    let cbl_len = copy_len.next_multiple_of(256);
    // SAFETY: `HDA_IN` IoMutex exclusively serializes input stream DMA while keeping `IF=1`.
    unsafe {
        run_capture_dma(
            stream.mmio,
            stream.sd_base,
            stream.stream_tag,
            &stream.bdl_dma,
            &stream.pcm_dma,
            cbl_len,
            125,
            stream.msi_enabled,
        )?;
    }
    fence(Ordering::Acquire);
    stream.pcm_dma.read_bytes(0, &mut dst[..copy_len]).map_err(|_| -5i64)?;
    let mut info = HDA_INFO.lock();
    info.frames_captured = info.frames_captured.saturating_add((copy_len / 4) as u64);
    Ok(copy_len)
}
