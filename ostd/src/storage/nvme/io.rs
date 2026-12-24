//! Namespace transfers, flushes and I/O queue recovery.

use super::{
    NVME_BOUNCE_BYTES, NVME_FLUSHES, NVME_IO_BUSY, NVME_READY, NVME_SECTOR_SIZE,
    NVME_STATE, NVM_OPC_FLUSH, NVM_OPC_READ, NVM_OPC_WRITE, SECTORS_READ, SECTORS_WRITTEN,
};
use crate::mm::{VirtAddr, PAGE_SIZE};
use crate::storage::{
    block::BlockIoGuard,
    nvme_queue::{
        create_io_queues, next_command_id, submit_cmd, submit_cmd_raw, NvmeCmdError,
        NvmeQueueCursors, ADMIN_OPC_DELETE_IOCQ, ADMIN_OPC_DELETE_IOSQ,
    },
};
use core::sync::atomic::Ordering;

/// Resets I/O Queue Pair 1 via Admin Delete/Create after a command timeout so no stale CQE remains.
fn reset_io_queue_after_timeout() {
    // NVME_IO_BUSY remains held. Do not poll admin commands under the state spinlock.
    NVME_READY.store(false, Ordering::Release);
    let Some(mut state) = NVME_STATE.lock().take() else { return; };
    let mmio = state.mmio_base;
    let dstrd = state.dstrd;
    let tmo = state.cmd_timeout_ms;
    // SAFETY: Caller holds NVME_IO_BUSY so no concurrent I/O queue command is in flight.
    unsafe {
        state.telemetry.io_queues_ready = false;
        for op in [ADMIN_OPC_DELETE_IOSQ, ADMIN_OPC_DELETE_IOCQ] {
            let cid = next_command_id(&mut state.next_cid);
            if submit_cmd(mmio, dstrd, &mut state.admin_q, cid, op, 0, 0, 0, 1, 0, 0, tmo).is_err() {
                *NVME_STATE.lock() = Some(state); // retain DMA while ownership is uncertain
                return;
            }
        }
        state.io_q.reset_rings();
        let ok = create_io_queues(mmio, dstrd, &mut state.admin_q, &state.io_q, state.irq_on, &mut state.next_cid, tmo);
        state.telemetry.io_queues_ready = ok;
        *NVME_STATE.lock() = Some(state);
        NVME_READY.store(ok, Ordering::Release);
    }
}

#[derive(Clone, Copy)]
struct NvmeIoCtx {
    mmio_base: VirtAddr,
    dstrd: u8,
    cmd_timeout_ms: u64,
    active_nsid: u32,
    lba_shift: u8,
    max_xfer_bytes: usize,
    bounce_vaddr: VirtAddr,
    bounce_paddr: u64,
    cur: NvmeQueueCursors,
    next_cid: u16,
}

fn acquire_io_ctx(lba: u64, sector_count: usize) -> Result<NvmeIoCtx, &'static str> {
    let guard = NVME_STATE.lock();
    let state = guard.as_ref().ok_or("Controladora NVMe no inicializada")?;
    if !state.telemetry.io_queues_ready {
        return Err("Colas NVMe I/O (IOSQ/IOCQ) no activas");
    }
    if sector_count > 0
        && state.telemetry.total_sectors > 0
        && lba.checked_add(sector_count as u64).is_none_or(|end| end > state.telemetry.total_sectors)
    {
        return Err("LBA NVMe fuera de rango");
    }
    Ok(NvmeIoCtx {
        mmio_base: state.mmio_base,
        dstrd: state.dstrd,
        cmd_timeout_ms: state.cmd_timeout_ms,
        active_nsid: state.active_nsid,
        lba_shift: state.lba_shift,
        max_xfer_bytes: state.max_xfer_bytes,
        bounce_vaddr: state.bounce_buf.vaddr(),
        bounce_paddr: state.bounce_buf.paddr(),
        cur: state.io_q.as_cursors(),
        next_cid: state.next_cid,
    })
}

fn commit_io_ctx(ctx: &NvmeIoCtx) {
    let mut guard = NVME_STATE.lock();
    if let Some(state) = guard.as_mut() {
        state.io_q.sync_cursors(&ctx.cur);
        state.next_cid = ctx.next_cid;
    }
}

#[inline]
unsafe fn issue_native_io(
    ctx: &mut NvmeIoCtx,
    opcode: u8,
    native_lba: u64,
    native_blocks: usize,
    xfer_bytes: usize,
) -> Result<(), NvmeCmdError> {
    let cid = next_command_id(&mut ctx.next_cid);
    let prp1 = ctx.bounce_paddr;
    let prp2 = if xfer_bytes > 2 * PAGE_SIZE {
        // PRP1 covers page zero. PRP2 points to the list for pages 1..N.
        // SAFETY: DmaBuffer is page aligned, MDTS is capped at NVME_BOUNCE_BYTES
        // and the final page lies outside the controller data transfer.
        let list = (ctx.bounce_vaddr + NVME_BOUNCE_BYTES as u64) as *mut u64;
        for page in 1..xfer_bytes.div_ceil(PAGE_SIZE) {
            list.add(page - 1).write_volatile((prp1 + (page * PAGE_SIZE) as u64).to_le());
        }
        prp1 + NVME_BOUNCE_BYTES as u64
    } else if xfer_bytes > PAGE_SIZE {
        prp1 + PAGE_SIZE as u64
    } else {
        0
    };
    let cdw10 = native_lba as u32;
    let cdw11 = (native_lba >> 32) as u32;
    let cdw12 = (native_blocks as u32).saturating_sub(1);
    submit_cmd_raw(
        ctx.mmio_base,
        ctx.dstrd,
        &mut ctx.cur,
        cid,
        opcode,
        ctx.active_nsid,
        prp1,
        prp2,
        cdw10,
        cdw11,
        cdw12,
        ctx.cmd_timeout_ms,
    )?;
    Ok(())
}

/// Executes NVM Read (`0x02`) or Write (`0x01`), translating logical 512-byte sectors to native
/// namespace blocks (`1 << lba_shift`) with read-modify-write for unaligned 4Kn writes and `PRP2`.
fn transfer_sectors_internal(
    lba: u64,
    sector_count: usize,
    mut read_dst: Option<&mut [u8]>,
    write_src: Option<&[u8]>,
) -> Result<(), &'static str> {
    if sector_count == 0 {
        return Ok(());
    }
    let required_bytes = sector_count.checked_mul(NVME_SECTOR_SIZE).ok_or("Overflow de sectores NVMe")?;
    let is_write = write_src.is_some();
    if let Some(src) = write_src {
        if src.len() < required_bytes {
            return Err("Buffer origen insuficiente para escritura NVMe");
        }
    }
    if let Some(dst) = read_dst.as_ref() {
        if dst.len() < required_bytes {
            return Err("Buffer destino insuficiente para lectura NVMe");
        }
    }

    let _io = BlockIoGuard::lock(&NVME_IO_BUSY);
    let mut ctx = acquire_io_ctx(lba, sector_count)?;
    let native_bytes = 1usize << ctx.lba_shift;
    let sec_per_blk = native_bytes / NVME_SECTOR_SIZE;
    let max_native_blks = (ctx.max_xfer_bytes / native_bytes).max(1);

    let mut cur_lba = lba;
    let mut offset = 0usize;
    let mut remaining = sector_count;
    let mut transfer_res: Result<(), NvmeCmdError> = Ok(());

    while remaining > 0 {
        let native_lba = cur_lba / (sec_per_blk as u64);
        let sub_sec = (cur_lba % (sec_per_blk as u64)) as usize;
        let aligned_full = sub_sec == 0 && remaining >= sec_per_blk;

        let step_secs = if aligned_full {
            let n_blks = (remaining / sec_per_blk).min(max_native_blks);
            let xfer_bytes = n_blks * native_bytes;
            if let Some(src) = write_src {
                // SAFETY: `_io` owns the contiguous bounce buffer; `xfer_bytes <= NVME_BOUNCE_BYTES`.
                unsafe {
                    core::ptr::copy_nonoverlapping(src[offset..].as_ptr(), ctx.bounce_vaddr as *mut u8, xfer_bytes);
                }
            }
            let opc = if is_write { NVM_OPC_WRITE } else { NVM_OPC_READ };
            // SAFETY: Valid I/O cursors and bounce DMA buffer under `_io`.
            if let Err(e) = unsafe { issue_native_io(&mut ctx, opc, native_lba, n_blks, xfer_bytes) } {
                transfer_res = Err(e);
                break;
            }
            if let Some(dst) = read_dst.as_deref_mut() {
                // SAFETY: `_io` owns `bounce_vaddr`; `xfer_bytes` matches `n_blks * native_bytes`.
                unsafe {
                    core::ptr::copy_nonoverlapping(ctx.bounce_vaddr as *const u8, dst[offset..].as_mut_ptr(), xfer_bytes);
                }
            }
            n_blks * sec_per_blk
        } else {
            let take_secs = remaining.min(sec_per_blk - sub_sec);
            let sub_byte_off = sub_sec * NVME_SECTOR_SIZE;
            let take_bytes = take_secs * NVME_SECTOR_SIZE;
            // SAFETY: Read one full native block into `bounce_vaddr` for partial read or RMW write.
            if let Err(e) = unsafe { issue_native_io(&mut ctx, NVM_OPC_READ, native_lba, 1, native_bytes) } {
                transfer_res = Err(e);
                break;
            }
            if let Some(src) = write_src {
                // SAFETY: Patch target 512 B slice inside the native block and write it back.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        src[offset..].as_ptr(),
                        (ctx.bounce_vaddr + sub_byte_off as u64) as *mut u8,
                        take_bytes,
                    );
                }
                // SAFETY: _io still owns the same native block and bounce buffer read above.
                if let Err(e) = unsafe { issue_native_io(&mut ctx, NVM_OPC_WRITE, native_lba, 1, native_bytes) } {
                    transfer_res = Err(e);
                    break;
                }
            } else if let Some(dst) = read_dst.as_deref_mut() {
                // SAFETY: Extract requested 512 B slice from the native block in `bounce_vaddr`.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        (ctx.bounce_vaddr + sub_byte_off as u64) as *const u8,
                        dst[offset..].as_mut_ptr(),
                        take_bytes,
                    );
                }
            }
            take_secs
        };

        cur_lba += step_secs as u64;
        offset += step_secs * NVME_SECTOR_SIZE;
        remaining -= step_secs;
    }

    commit_io_ctx(&ctx);
    if let Err(err) = transfer_res {
        if err == NvmeCmdError::Timeout {
            reset_io_queue_after_timeout();
        }
        return Err(err.as_str());
    }

    if is_write {
        SECTORS_WRITTEN.fetch_add(sector_count as u64, Ordering::Relaxed);
    } else {
        SECTORS_READ.fetch_add(sector_count as u64, Ordering::Relaxed);
    }
    Ok(())
}

/// Issues `NVM FLUSH (0x00)` to commit volatile controller write cache to non-volatile media.
pub fn flush() -> Result<(), &'static str> {
    if !crate::boot::internal_rw() { return Ok(()); }
    let _io = BlockIoGuard::lock(&NVME_IO_BUSY);
    let mut ctx = acquire_io_ctx(0, 0)?;
    let cid = next_command_id(&mut ctx.next_cid);
    // SAFETY: Valid I/O cursors under `_io`; NVM FLUSH transfers no data (PRP1=0, PRP2=0).
    let res = unsafe {
        submit_cmd_raw(
            ctx.mmio_base,
            ctx.dstrd,
            &mut ctx.cur,
            cid,
            NVM_OPC_FLUSH,
            ctx.active_nsid,
            0,
            0,
            0,
            0,
            0,
            ctx.cmd_timeout_ms,
        )
    };
    commit_io_ctx(&ctx);
    if let Err(err) = res {
        if err == NvmeCmdError::Timeout {
            reset_io_queue_after_timeout();
        }
        return Err(err.as_str());
    }
    NVME_FLUSHES.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

pub fn read_sectors(lba: u64, sector_count: usize, dst: &mut [u8]) -> Result<(), &'static str> {
    transfer_sectors_internal(lba, sector_count, Some(dst), None)
}

pub fn write_sectors(lba: u64, sector_count: usize, src: &[u8]) -> Result<(), &'static str> {
    if !crate::boot::internal_rw() { return Err("EROFS"); }
    transfer_sectors_internal(lba, sector_count, None, Some(src))
}

pub fn read_sector(lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
    if buf.len() < NVME_SECTOR_SIZE {
        return Err("Buffer < 512 bytes para read_sector NVMe");
    }
    read_sectors(lba, 1, &mut buf[..NVME_SECTOR_SIZE])
}

pub fn write_sector(lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
    if buf.len() < NVME_SECTOR_SIZE {
        return Err("Buffer < 512 bytes para write_sector NVMe");
    }
    write_sectors(lba, 1, &buf[..NVME_SECTOR_SIZE])
}
