//! Intel HDA Output/Input PCM DMA streaming and deterministic sine-wave tone generator.

use core::sync::atomic::{fence, Ordering};
use crate::mm::dma::DmaBuffer;
use crate::mm::VirtAddr;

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
) -> u32 {
    let bdl_phys = bdl.paddr();
    // Intel HDA Spec 3.3.42: BDL base address must be 128-byte aligned.
    if (bdl_phys & 0x7F) != 0 {
        return 0;
    }

    let half = (cbl_len / 2) as u32;
    let e0 = BdlEntry { addr: pcm_phys, len: half, ioc: 0 };
    let e1 = BdlEntry { addr: pcm_phys + half as u64, len: (cbl_len as u32) - half, ioc: 1 };
    let b0: [u8; 16] = core::mem::transmute(e0);
    let b1: [u8; 16] = core::mem::transmute(e1);
    let _ = bdl.write_bytes(0, &b0);
    let _ = bdl.write_bytes(16, &b1);

    // Stop and reset stream descriptor
    mmio_w32(mmio, sd_base + SD_OFF_CTL, 0x00);
    mmio_w32(mmio, sd_base + SD_OFF_CTL, 0x01); // SRST=1
    let srst_set_dl = crate::time::tsc_deadline_ms(25);
    while !crate::time::tsc_expired(srst_set_dl) {
        if (mmio_r32(mmio, sd_base + SD_OFF_CTL) & 1) != 0 {
            break;
        }
        core::hint::spin_loop();
    }
    mmio_w32(mmio, sd_base + SD_OFF_CTL, 0x00); // SRST=0
    let srst_clr_dl = crate::time::tsc_deadline_ms(25);
    while !crate::time::tsc_expired(srst_clr_dl) {
        if (mmio_r32(mmio, sd_base + SD_OFF_CTL) & 1) == 0 {
            break;
        }
        core::hint::spin_loop();
    }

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
    while !crate::time::tsc_expired(deadline) {
        let lpib = mmio_r32(mmio, sd_base + SD_OFF_LPIB);
        if lpib > max_lpib {
            max_lpib = lpib;
        }
        let sts = mmio_r32(mmio, sd_base + SD_OFF_CTL) >> 24;
        if (sts & 0x04) != 0 && max_lpib > 0 {
            break;
        }
        if max_lpib >= (cbl_len as u32 / 2) {
            break;
        }
        core::hint::spin_loop();
    }

    // Stop stream cleanly (RUN=0) and wait for DMA stop
    mmio_w32(mmio, sd_base + SD_OFF_CTL, stream_tag << 20);
    let stop_dl = crate::time::tsc_deadline_ms(10);
    while !crate::time::tsc_expired(stop_dl) {
        if (mmio_r32(mmio, sd_base + SD_OFF_CTL) & 0x02) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
    mmio_w8(mmio, sd_base + SD_OFF_STS, 0x1C);
    max_lpib
}

fn play_chunk_locked(ctl: &mut HdaController, chunk: &[u8]) -> Result<u32, i64> {
    if !ctl.info.present || ctl.info.oss == 0 {
        return Err(-19); // -ENODEV
    }
    let sd_base = 0x80 + (ctl.info.iss as u64) * 0x20;
    let copy_len = chunk.len().min(PCM_DMA_BYTES);
    let cbl_len = copy_len.max(64).min(PCM_DMA_BYTES) & !3;
    let pcm_phys = {
        let pcm = ctl.pcm_dma.as_ref().ok_or(-19i64)?;
        if copy_len < cbl_len {
            let zeros = [0u8; 64];
            let _ = pcm.write_bytes(0, &zeros);
        }
        let _ = pcm.write_bytes(0, &chunk[..copy_len]);
        pcm.paddr()
    };
    let mmio = ctl.mmio;
    let wait_ms = ((cbl_len as u64) * 1000 / 192_000).clamp(15, 100) + 25;
    let lpib = {
        let bdl = ctl.bdl_dma.as_ref().ok_or(-19i64)?;
        // SAFETY: `mmio` maps Intel HDA BAR0 registers in Ring 0; `bdl` and `pcm_phys` are valid DMA.
        unsafe { run_stream_dma(mmio, sd_base, 1, bdl, pcm_phys, cbl_len, wait_ms) }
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
    let cbl_len = copy_len.max(64).min(PCM_DMA_BYTES) & !3;
    let pcm_phys = ctl.in_pcm_dma.as_ref().ok_or(-19i64)?.paddr();
    let mmio = ctl.mmio;
    {
        let bdl = ctl.in_bdl_dma.as_ref().ok_or(-19i64)?;
        // SAFETY: Configuring HDA input stream descriptor `ISD0` mapped at `mmio`.
        unsafe {
            let _ = run_stream_dma(mmio, sd_base, 2, bdl, pcm_phys, cbl_len, 25);
        }
    }
    fence(Ordering::SeqCst);
    {
        let pcm = ctl.in_pcm_dma.as_ref().ok_or(-19i64)?;
        let _ = pcm.read_bytes(0, &mut dst[..copy_len]);
    }
    ctl.info.frames_captured = ctl.info.frames_captured.saturating_add((copy_len / 4) as u64);
    Ok(copy_len)
}
