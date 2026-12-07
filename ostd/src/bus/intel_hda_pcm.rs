//! Intel HDA Output/Input PCM DMA streaming and deterministic sine-wave tone generator.

use core::sync::atomic::{fence, AtomicBool, AtomicU8, Ordering};
use crate::mm::dma::DmaBuffer;
use crate::mm::VirtAddr;

static MIXER_VOLUME: AtomicU8 = AtomicU8::new(100);
static MIXER_MUTE: AtomicBool = AtomicBool::new(false);

pub fn mixer_volume() -> u8 {
    MIXER_VOLUME.load(Ordering::Relaxed).min(100)
}

pub fn mixer_muted() -> bool {
    MIXER_MUTE.load(Ordering::Relaxed)
}

pub fn set_mixer_volume(vol: u8) -> Result<u8, i64> {
    if vol > 100 {
        return Err(-22); // -EINVAL
    }
    MIXER_VOLUME.store(vol, Ordering::Relaxed);
    Ok(vol)
}

pub fn set_mixer_mute(muted: bool) -> bool {
    MIXER_MUTE.store(muted, Ordering::Relaxed);
    muted
}

fn scale_pcm_s16le(src: &[u8], dst: &mut [u8], vol: u8, muted: bool) {
    let n = src.len().min(dst.len());
    if muted || vol == 0 {
        dst[..n].fill(0);
        return;
    }
    if vol >= 100 {
        dst[..n].copy_from_slice(&src[..n]);
        return;
    }
    let pairs = n / 2;
    let v = vol as i32;
    for i in 0..pairs {
        let off = i * 2;
        let s = i16::from_le_bytes([src[off], src[off + 1]]) as i32;
        let scaled = ((s * v) / 100).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
        let le = scaled.to_le_bytes();
        dst[off] = le[0];
        dst[off + 1] = le[1];
    }
    if n % 2 != 0 {
        dst[n - 1] = 0;
    }
}

use super::intel_hda::{
    BdlEntry, HdaController, FMT_48KHZ_16BIT_2CH, HDA, PCM_DMA_BYTES, SD_OFF_BDLPL, SD_OFF_BDLPU,
    SD_OFF_CBL, SD_OFF_CTL, SD_OFF_FMT, SD_OFF_LPIB, SD_OFF_LVI, SD_OFF_STS, mmio_r32, mmio_w16,
    mmio_w32, mmio_w8,
};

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
        if crate::time::tsc_expired(deadline) { return Err(-110); }
        core::hint::spin_loop();
    }
    Ok(())
}

/// Runs a single BDL DMA transfer on stream descriptor `sd_base`, verifies `LPIB` advance,
/// and stops the stream cleanly (`RUN=0`) before returning the maximum observed `LPIB`.
pub(super) unsafe fn run_stream_dma(
    mmio: VirtAddr,
    sd_base: u64,
    stream_tag: u32,
    bdl: &DmaBuffer,
    pcm_phys: u64,
    cbl_len: usize,
    wait_ms: u64,
) -> Result<u32, i64> {
    mmio_w32(mmio, sd_base + SD_OFF_CTL, 0);
    wait_ctl(mmio, sd_base, 2, 0)?;
    let bdl_phys = bdl.paddr();
    // Intel HDA Spec 3.3.42: BDL base address must be 128-byte aligned.
    if (bdl_phys & 0x7F) != 0 {
        return Err(-22);
    }

    let half = (cbl_len / 2) as u32;
    let e0 = BdlEntry { addr: pcm_phys, len: half, ioc: 0 };
    let e1 = BdlEntry { addr: pcm_phys + half as u64, len: (cbl_len as u32) - half, ioc: 1 };
    let b0: [u8; 16] = core::mem::transmute(e0);
    let b1: [u8; 16] = core::mem::transmute(e1);
    bdl.write_bytes(0, &b0).map_err(|_| -5i64)?;
    bdl.write_bytes(16, &b1).map_err(|_| -5i64)?;

    mmio_w32(mmio, sd_base + SD_OFF_CTL, 1);
    let reset = wait_ctl(mmio, sd_base, 1, 1);
    mmio_w32(mmio, sd_base + SD_OFF_CTL, 0);
    reset?;
    wait_ctl(mmio, sd_base, 1, 0)?;

    mmio_w8(mmio, sd_base + SD_OFF_STS, 0x1C); // Clear BCIS/FIFOE/DESE
    mmio_w32(mmio, sd_base + SD_OFF_CBL, cbl_len as u32);
    mmio_w16(mmio, sd_base + SD_OFF_LVI, 1);
    mmio_w16(mmio, sd_base + SD_OFF_FMT, FMT_48KHZ_16BIT_2CH);
    mmio_w32(mmio, sd_base + SD_OFF_BDLPL, bdl_phys as u32);
    mmio_w32(mmio, sd_base + SD_OFF_BDLPU, (bdl_phys >> 32) as u32);
    fence(Ordering::SeqCst);

    // Start DMA playback/capture (RUN=1)
    mmio_w32(mmio, sd_base + SD_OFF_CTL, (stream_tag << 20) | 0x02);

    let mut max_lpib = 0u32;
    let deadline = crate::time::tsc_deadline_ms(wait_ms.max(25));
    let result = loop {
        let lpib = mmio_r32(mmio, sd_base + SD_OFF_LPIB);
        max_lpib = max_lpib.max(lpib);
        let sts = mmio_r32(mmio, sd_base + SD_OFF_CTL) >> 24;
        if sts & 0x18 != 0 { break Err(-5); }
        if sts & 0x04 != 0 && max_lpib > 0 { break Ok(max_lpib); }
        if crate::time::tsc_expired(deadline) { break Err(-110); }
        core::hint::spin_loop();
    };
    mmio_w32(mmio, sd_base + SD_OFF_CTL, stream_tag << 20);
    wait_ctl(mmio, sd_base, 2, 0)?;
    mmio_w8(mmio, sd_base + SD_OFF_STS, 0x1C);
    result
}

fn play_chunk_locked(ctl: &mut HdaController, chunk: &[u8]) -> Result<u32, i64> {
    if !ctl.info.present || ctl.info.oss == 0 {
        return Err(-19); // -ENODEV
    }
    let sd_base = 0x80 + (ctl.info.iss as u64) * 0x20;
    let copy_len = chunk.len().min(PCM_DMA_BYTES);
    let cbl_len = copy_len.next_multiple_of(256);
    // An earlier stop timeout leaves the buffer owned by the device.
    unsafe { wait_ctl(ctl.mmio, sd_base, 2, 0)?; }
    let pcm_phys = {
        let pcm = ctl.pcm_dma.as_ref().ok_or(-19i64)?;
        if copy_len < cbl_len {
            let zeros = [0u8; 256];
            pcm.write_bytes(copy_len, &zeros[..cbl_len - copy_len]).map_err(|_| -5i64)?;
        }
        let vol = mixer_volume();
        let muted = mixer_muted();
        if !muted && vol >= 100 {
            pcm.write_bytes(0, &chunk[..copy_len]).map_err(|_| -5i64)?;
        } else {
            let mut scaled = [0u8; 4096];
            let mut off = 0usize;
            while off < copy_len {
                let blk = (copy_len - off).min(scaled.len());
                scale_pcm_s16le(&chunk[off..off + blk], &mut scaled[..blk], vol, muted);
                pcm.write_bytes(off, &scaled[..blk]).map_err(|_| -5i64)?;
                off += blk;
            }
        }
        pcm.paddr()
    };
    let mmio = ctl.mmio;
    let wait_ms = ((cbl_len as u64) * 1000 / 192_000).clamp(15, 100) + 25;
    let lpib = {
        let bdl = ctl.bdl_dma.as_ref().ok_or(-19i64)?;
        // SAFETY: `mmio` maps Intel HDA BAR0 registers in Ring 0; `bdl` and `pcm_phys` are valid DMA.
        unsafe { run_stream_dma(mmio, sd_base, 1, bdl, pcm_phys, cbl_len, wait_ms)? }
    };
    let frames = (copy_len / 4) as u64;
    ctl.info.frames_played = ctl.info.frames_played.saturating_add(frames);
    if lpib > 0 {
        ctl.info.last_lpib = lpib;
    }
    ctl.info.streams_played = ctl.info.streams_played.saturating_add(1);
    Ok(lpib)
}

/// Plays raw PCM S16LE 48 kHz stereo samples over Intel HDA output stream (`OSD0`) in bounded DMA chunks.
pub fn play_pcm_stats(data: &[u8]) -> Result<HdaPlayStats, i64> {
    let mut ctl = HDA.lock();
    if !ctl.info.present || ctl.info.oss == 0 {
        return Err(-19);
    }
    if data.is_empty() {
        return Ok(HdaPlayStats {
            bytes_played: 0,
            frames_played: 0,
            last_lpib: ctl.info.last_lpib,
            sample_rate_hz: 48_000,
        });
    }
    let mut offset = 0usize;
    let mut max_lpib = 0u32;
    while offset < data.len() {
        let end = (offset + PCM_DMA_BYTES).min(data.len());
        let lpib = play_chunk_locked(&mut ctl, &data[offset..end])?;
        if lpib > max_lpib {
            max_lpib = lpib;
        }
        offset = end;
    }
    Ok(HdaPlayStats {
        bytes_played: data.len(),
        frames_played: (data.len() / 4) as u64,
        last_lpib: max_lpib,
        sample_rate_hz: 48_000,
    })
}

/// Generates a clean 48 kHz 16-bit stereo sine wave (~200 ms default) without heap allocation
/// and plays it through Intel HDA `OSD0` DMA, returning verified `LPIB` and frame counts.
pub fn play_test_tone(freq_hz: u32, duration_ms: u32) -> Result<HdaPlayStats, i64> {
    let mut ctl = HDA.lock();
    if !ctl.info.present || ctl.info.oss == 0 {
        return Err(-19);
    }
    let freq = if freq_hz == 0 { 440 } else { freq_hz.clamp(100, 4000) };
    let dur_ms = if duration_ms == 0 { 200 } else { duration_ms.clamp(20, 1000) };
    let total_frames = ((48_000u64 * (dur_ms as u64)) / 1000) as usize;
    let phase_step_fp = (((freq as u64) << 24) / 48_000) as u32; // 8.16 fixed point (0..256 full wave)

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
        let lpib = play_chunk_locked(&mut ctl, &buf[..chunk_frames * 4])?;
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

/// Captures raw PCM samples from the Intel HDA input stream (`ISD0`) BDL DMA engine.
pub fn read_pcm(dst: &mut [u8]) -> Result<usize, i64> {
    let mut ctl = HDA.lock();
    if !ctl.info.present || ctl.info.iss == 0 {
        return Err(-19);
    }
    if dst.is_empty() {
        return Ok(0);
    }
    let sd_base = 0x80u64;
    let copy_len = dst.len().min(PCM_DMA_BYTES);
    let cbl_len = copy_len.next_multiple_of(256);
    let pcm_phys = ctl.in_pcm_dma.as_ref().ok_or(-19i64)?.paddr();
    let mmio = ctl.mmio;
    {
        let bdl = ctl.in_bdl_dma.as_ref().ok_or(-19i64)?;
        // SAFETY: Configuring HDA input stream descriptor `ISD0` mapped at `mmio`.
        unsafe {
            run_stream_dma(mmio, sd_base, 2, bdl, pcm_phys, cbl_len, 125)?;
        }
    }
    fence(Ordering::SeqCst);
    {
        let pcm = ctl.in_pcm_dma.as_ref().ok_or(-19i64)?;
        pcm.read_bytes(0, &mut dst[..copy_len]).map_err(|_| -5i64)?;
    }
    ctl.info.frames_captured = ctl.info.frames_captured.saturating_add((copy_len / 4) as u64);
    Ok(copy_len)
}
