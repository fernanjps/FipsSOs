//! Intel HDA Output/Input PCM DMA streaming and deterministic sine-wave tone generator.
//!
//! All streaming operations serialize through `IoMutex` (`HDA_OUT` / `HDA_IN`) with `IF=1`
//! and await DMA completion cooperatively via `wait_irq_epoch` so SMP TLB shootdown IPIs
//! and system timers are never blocked during playback or capture (`L0-21`).

use core::sync::atomic::{fence, AtomicU8, Ordering};
use crate::mm::dma::DmaBuffer;
use crate::mm::VirtAddr;

use super::intel_hda::{
    irq_epoch_ref, mmio_r32, mmio_w16, mmio_w32, mmio_w8, BdlEntry, HdaStream,
    FMT_48KHZ_16BIT_2CH, HDA_IN, HDA_INFO, HDA_OUT, PCM_DMA_BYTES, PCM_SILENCE_BYTES, SD_OFF_BDLPL, SD_OFF_BDLPU,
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

/// Runs a single BDL DMA transfer on stream descriptor `sd_base` with `IF=1`, awaiting
/// completion cooperatively through `wait_irq_epoch`, then stops the stream cleanly (`RUN=0`).
pub(super) unsafe fn run_stream_dma(
    mmio: VirtAddr,
    sd_base: u64,
    stream_tag: u32,
    bdl: &DmaBuffer,
    pcm: &DmaBuffer,
    payload_len: usize,
    playback: bool,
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
    let (e0, e1) = if playback {
        // Complete at the end of the submitted audio, before the cyclic
        // position wraps. A late stop then plays silence instead of repeating
        // the first samples. This tail is zeroed on allocation and never filled.
        if pcm.size_bytes() < PCM_DMA_BYTES + PCM_SILENCE_BYTES { return Err(-22); }
        (
            BdlEntry { addr: pcm_phys, len: payload_len as u32, ioc: 1 },
            BdlEntry { addr: pcm_phys + PCM_DMA_BYTES as u64, len: PCM_SILENCE_BYTES as u32, ioc: 0 },
        )
    } else {
        if payload_len > pcm.size_bytes() { return Err(-22); }
        let half = (payload_len / 2) as u32;
        (
            BdlEntry { addr: pcm_phys, len: half, ioc: 0 },
            BdlEntry { addr: pcm_phys + half as u64, len: half, ioc: 1 },
        )
    };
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

    mmio_w8(mmio, sd_base + SD_OFF_STS, 0x1C); // Clear BCIS/FIFOE/DESE
    mmio_w32(mmio, sd_base + SD_OFF_CBL, cbl_len);
    mmio_w16(mmio, sd_base + SD_OFF_LVI, 1);
    mmio_w16(mmio, sd_base + SD_OFF_FMT, FMT_48KHZ_16BIT_2CH);
    mmio_w32(mmio, sd_base + SD_OFF_BDLPL, bdl_phys as u32);
    mmio_w32(mmio, sd_base + SD_OFF_BDLPU, (bdl_phys >> 32) as u32);
    fence(Ordering::SeqCst);

    let epoch_ref = irq_epoch_ref();
    let prev_epoch = epoch_ref.load(Ordering::Acquire);
    let ioc_flag = if msi_enabled { 0x04 } else { 0 };
    // Start DMA playback/capture (RUN=1, IOCE=1 if MSI is active).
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
    mmio_w8(mmio, sd_base + SD_OFF_STS, 0x1C);
    mmio_w32(mmio, sd_base + SD_OFF_BDLPL, 0);
    mmio_w32(mmio, sd_base + SD_OFF_BDLPU, 0);
    mmio_w16(mmio, sd_base + SD_OFF_LVI, 0);
    mmio_w32(mmio, sd_base + SD_OFF_CBL, 0);
    bdl.write_bytes(0, &[0; 32]).map_err(|_| -5i64)?;
    result
}

fn play_chunk_stream(stream: &HdaStream, chunk: &[u8]) -> Result<u32, i64> {
    let copy_len = chunk.len().min(PCM_DMA_BYTES);
    let cbl_len = copy_len.next_multiple_of(256);
    // An earlier stop timeout leaves the buffer owned by the device.
    // SAFETY: `stream.mmio` maps Intel HDA BAR0 registers in Ring 0.
    unsafe { wait_ctl(stream.mmio, stream.sd_base, 2, 0)?; }

    if copy_len < cbl_len {
        let zeros = [0u8; 256];
        stream.pcm_dma.write_bytes(copy_len, &zeros[..cbl_len - copy_len]).map_err(|_| -5i64)?;
    }
    let (vol, muted) = mixer_state();
    if !muted && vol == 100 {
        stream.pcm_dma.write_bytes(0, &chunk[..copy_len]).map_err(|_| -5i64)?;
    } else {
        let mut scaled = [0u8; 512];
        let mut off = 0usize;
        while off < copy_len {
            let blk = (copy_len - off).min(scaled.len());
            scale_pcm_s16le(&chunk[off..off + blk], &mut scaled[..blk], vol, muted);
            stream.pcm_dma.write_bytes(off, &scaled[..blk]).map_err(|_| -5i64)?;
            off += blk;
        }
    }

    let wait_ms = ((cbl_len as u64) * 1000 / 192_000).clamp(15, 100) + 25;
    // SAFETY: `HDA_OUT` IoMutex exclusively serializes output stream DMA while keeping `IF=1`.
    let lpib = unsafe {
        run_stream_dma(
            stream.mmio,
            stream.sd_base,
            stream.stream_tag,
            &stream.bdl_dma,
            &stream.pcm_dma,
            cbl_len,
            true,
            wait_ms,
            stream.msi_enabled,
        )?
    };
    let frames = (copy_len / 4) as u64;
    let mut info = HDA_INFO.lock();
    info.frames_played = info.frames_played.saturating_add(frames);
    if lpib > 0 {
        info.last_lpib = lpib;
    }
    info.streams_played = info.streams_played.saturating_add(1);
    Ok(lpib)
}

/// Plays raw PCM S16LE 48 kHz stereo samples over Intel HDA output stream (`OSD0`) in bounded DMA chunks.
pub fn play_pcm_stats(data: &[u8]) -> Result<HdaPlayStats, i64> {
    if data.len() % 4 != 0 {
        return Err(-22);
    }
    let guard = HDA_OUT.lock();
    let Some(stream) = guard.as_ref() else {
        return Err(-19);
    };
    if data.is_empty() {
        return Ok(HdaPlayStats {
            bytes_played: 0,
            frames_played: 0,
            last_lpib: HDA_INFO.lock().last_lpib,
            sample_rate_hz: 48_000,
        });
    }
    let mut max_lpib = 0u32;
    for chunk in data.chunks(PCM_DMA_BYTES) {
        max_lpib = max_lpib.max(play_chunk_stream(stream, chunk)?);
    }
    Ok(HdaPlayStats {
        bytes_played: data.len(),
        frames_played: (data.len() / 4) as u64,
        last_lpib: max_lpib,
        sample_rate_hz: 48_000,
    })
}

/// Generates a clean 48 kHz 16-bit stereo sine wave (~200 ms default) without heap allocation
/// and plays it through Intel HDA `OSD0` DMA with `IF=1`, returning verified `LPIB` and frame counts.
pub fn play_test_tone(freq_hz: u32, duration_ms: u32) -> Result<HdaPlayStats, i64> {
    let guard = HDA_OUT.lock();
    let Some(stream) = guard.as_ref() else {
        return Err(-19);
    };
    let freq = if freq_hz == 0 { 440 } else { freq_hz.clamp(100, 4000) };
    let dur_ms = if duration_ms == 0 { 200 } else { duration_ms.clamp(20, 1000) };
    let total_frames = ((48_000u64 * (dur_ms as u64)) / 1000) as usize;
    let phase_step_fp = (((freq as u64) << 24) / 48_000) as u32;

    let mut phase_acc: u32 = 0;
    let mut frames_done = 0usize;
    let mut max_lpib = 0u32;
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
        let lpib = play_chunk_stream(stream, &buf[..chunk_frames * 4])?;
        if lpib > max_lpib {
            max_lpib = lpib;
        }
        frames_done += chunk_frames;
    }

    Ok(HdaPlayStats {
        bytes_played: frames_done * 4,
        frames_played: frames_done as u64,
        last_lpib: max_lpib,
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
        run_stream_dma(
            stream.mmio,
            stream.sd_base,
            stream.stream_tag,
            &stream.bdl_dma,
            &stream.pcm_dma,
            cbl_len,
            false,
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
