//! Intel HDA Input Stream (`ISD0`) PCM DMA capture (`ostd::bus::intel_hda_capture`).

use core::sync::atomic::{fence, Ordering};
use crate::mm::dma::DmaBuffer;
use crate::mm::VirtAddr;

use super::intel_hda::{
    ack_stopped_stream, irq_epoch_ref, mmio_r32, mmio_w16, mmio_w32, BdlEntry, FMT_48KHZ_16BIT_2CH,
    HDA_IN, HDA_INFO, PCM_DMA_BYTES, SD_OFF_BDLPL, SD_OFF_BDLPU, SD_OFF_CBL, SD_OFF_CTL,
    SD_OFF_FMT, SD_OFF_LPIB, SD_OFF_LVI,
};
use super::intel_hda_pcm::wait_ctl;

/// Captures a single BDL DMA transfer on stream descriptor `sd_base` with `IF=1`, awaiting
/// completion cooperatively through `wait_irq_epoch`, then stops the stream cleanly (`RUN=0`).
/// # Safety
/// The input owner holds `HDA_IN` with interrupts enabled and keeps the stream,
/// BDL, and capture buffer pinned through the final `RUN` acknowledgement.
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
    if (bdl_phys & 0x7F) != 0 {
        return Err(-22);
    }
    if payload_len == 0 || payload_len > PCM_DMA_BYTES || payload_len % 256 != 0 {
        return Err(-22);
    }
    let pcm_phys = pcm.paddr();
    if payload_len > pcm.size_bytes() {
        return Err(-22);
    }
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
    mmio_w32(mmio, sd_base + SD_OFF_CTL, (stream_tag << 20) | ioc_flag | 0x02);

    let mut max_lpib = 0u32;
    let mut stream_err = false;
    let deadline = crate::time::tsc_deadline_ms(wait_ms.saturating_add(100));
    let (done, _woke) = crate::storage::block::wait_irq_epoch(epoch_ref, prev_epoch, deadline, || {
        let lpib = mmio_r32(mmio, sd_base + SD_OFF_LPIB);
        max_lpib = max_lpib.max(lpib);
        let sts = mmio_r32(mmio, sd_base + SD_OFF_CTL) >> 24;
        if (sts & 0x18) != 0 {
            stream_err = true;
            return true;
        }
        (sts & 0x04) != 0
    });
    let result = if stream_err {
        Err(-5)
    } else if done {
        Ok(max_lpib)
    } else {
        crate::early_println!(
            "[ostd::hda] DMA timeout SD={:#x} CTL/STS={:#x} LPIB={} CBL={} MSI={}",
            sd_base,
            mmio_r32(mmio, sd_base + SD_OFF_CTL),
            max_lpib,
            cbl_len,
            epoch_ref.load(Ordering::Acquire) != prev_epoch
        );
        Err(-110)
    };

    mmio_w32(mmio, sd_base + SD_OFF_CTL, stream_tag << 20);
    wait_ctl(mmio, sd_base, 2, 0)?;
    let final_status = ack_stopped_stream(mmio, sd_base);
    mmio_w32(mmio, sd_base + SD_OFF_BDLPL, 0);
    mmio_w32(mmio, sd_base + SD_OFF_BDLPU, 0);
    mmio_w16(mmio, sd_base + SD_OFF_LVI, 0);
    mmio_w32(mmio, sd_base + SD_OFF_CBL, 0);
    bdl.write_bytes(0, &[0; 32]).map_err(|_| -5i64)?;
    if final_status & 0x18 != 0 { Err(-5) } else { result }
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
