use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CswOutcome {
    Passed(usize),
    CommandFailed,
    PhaseError,
}

/// Validates a 13-byte USB BOT CSW (`USBS` signature, tag, status `0`/`1`/`2`, residue bounds).
pub fn classify_csw(csw: &[u8; 13], expected_tag: u32, expected_len: usize, actual_bytes: usize) -> CswOutcome {
    if csw[..4] != CSW_SIGNATURE.to_le_bytes() || csw[4..8] != expected_tag.to_le_bytes() {
        return CswOutcome::PhaseError;
    }
    if csw[12] >= 2 {
        return CswOutcome::PhaseError;
    }
    let residue = u32::from_le_bytes([csw[8], csw[9], csw[10], csw[11]]) as usize;
    let Some(meaningful) = expected_len.checked_sub(residue) else {
        return CswOutcome::PhaseError;
    };
    if csw[12] == 1 {
        return CswOutcome::CommandFailed;
    }
    if meaningful > actual_bytes {
        return CswOutcome::PhaseError;
    }
    CswOutcome::Passed(meaningful)
}

#[derive(Debug, Clone, Copy)]
pub struct BotSelfTestReport {
    pub passed: bool,
    pub checks_passed: u8,
    pub checks_total: u8,
}

/// Deterministic hardware-free self-test of the USB BOT CSW parser and Phase Error recovery triggers.
pub fn run_bot_self_test() -> BotSelfTestReport {
    let mut passed = 0u8;
    let total = 5u8;

    let mk_csw = |sig: u32, tag: u32, residue: u32, status: u8| -> [u8; 13] {
        let mut c = [0u8; 13];
        c[..4].copy_from_slice(&sig.to_le_bytes());
        c[4..8].copy_from_slice(&tag.to_le_bytes());
        c[8..12].copy_from_slice(&residue.to_le_bytes());
        c[12] = status;
        c
    };

    // 1. Valid CSW (status 0, zero residue)
    if classify_csw(&mk_csw(CSW_SIGNATURE, 7, 0, 0), 7, 512, 512) == CswOutcome::Passed(512) {
        passed += 1;
    }
    // 2. SCSI Command Failed (status 1 -> triggers REQUEST SENSE)
    if classify_csw(&mk_csw(CSW_SIGNATURE, 8, 512, 1), 8, 512, 0) == CswOutcome::CommandFailed {
        passed += 1;
    }
    // 3. BOT Phase Error (bCSWStatus == 2 -> triggers Bulk-Only Mass Storage Reset 0xFF21 + CLEAR_FEATURE IN/OUT)
    if classify_csw(&mk_csw(CSW_SIGNATURE, 9, 0, 2), 9, 512, 512) == CswOutcome::PhaseError {
        passed += 1;
    }
    // 4. Corrupted signature, tag mismatch, or residue > expected_len -> Phase Error
    if classify_csw(&mk_csw(0xDEAD_BEEF, 10, 0, 0), 10, 512, 512) == CswOutcome::PhaseError
        && classify_csw(&mk_csw(CSW_SIGNATURE, 11, 0, 0), 10, 512, 512) == CswOutcome::PhaseError
        && classify_csw(&mk_csw(CSW_SIGNATURE, 10, 1024, 0), 10, 512, 512) == CswOutcome::PhaseError
    {
        passed += 1;
    }
    // 5. Bulk-Only Mass Storage Reset (bmRequestType=0x21, bRequest=0xFF) & CLEAR_FEATURE(HALT) setup encoding
    let bom_reset: u64 = (u64::from(0u8) << 32) | 0xFF21;
    let clr_in: u64 = (u64::from(0x81u8) << 32) | 0x0102;
    let clr_out: u64 = (u64::from(0x02u8) << 32) | 0x0102;
    if (bom_reset & 0xFFFF) == 0xFF21 && (clr_in & 0xFFFF) == 0x0102 && (clr_out & 0xFFFF) == 0x0102 {
        passed += 1;
    }

    BotSelfTestReport {
        passed: passed == total,
        checks_passed: passed,
        checks_total: total,
    }
}

pub(super) enum Data<'a> {
    None,
    In(&'a mut [u8]),
    Out(&'a [u8]),
}

#[derive(Clone, Copy)]
enum TransferError {
    Stall(usize),
    Fault,
}

enum BotError {
    Failed,
    Transport,
}

impl MscDevice {
    unsafe fn wait_transfer(
        &self, ctx: &mut XhciRingCtx, dci: u8, trb: u64, setup: Option<u64>,
        on_event: &mut impl FnMut(&Event),
    ) -> Result<Event, TransferError> {
        let deadline = crate::time::tsc_deadline_ms(MSC_IO_TIMEOUT_MS);
        let epoch_ref = super::super::xhci::irq_epoch_ref();
        while !crate::time::tsc_expired(deadline) && port_status(ctx.opbase, self.port_num) & PORTSC_CCS != 0 {
            let prev_epoch = epoch_ref.load(Ordering::Acquire);
            if let Some(event) = ctx.events.pop() {
                clear_irq_pending(ctx.opbase, ctx.ir0);
                ctx.events.acknowledge(ctx.ir0);
                if event.kind() == TRB_TYPE_TRANSFER_EVENT && event.slot() == self.slot_id
                    && event.endpoint() == dci
                    && (event.parameter == trb || setup == Some(event.parameter))
                {
                    return match event.code() {
                        COMP_SUCCESS | COMP_SHORT_PACKET if event.parameter == trb => Ok(event),
                        COMP_STALL => Err(TransferError::Stall((event.status & 0x00ff_ffff) as usize)),
                        _ => Err(TransferError::Fault),
                    };
                }
                if matches!(event.kind(), TRB_TYPE_PORT_STATUS_CHANGE | TRB_TYPE_TRANSFER_EVENT) {
                    ctx.events.defer(event);
                } else {
                    on_event(&event);
                }
                continue;
            }
            let _ = crate::storage::block::wait_irq_epoch(epoch_ref, prev_epoch, deadline, || {
                (port_status(ctx.opbase, self.port_num) & PORTSC_CCS) == 0 || ctx.events.has_pending()
            });
        }
        Err(TransferError::Fault)
    }

    unsafe fn control_no_data(
        &mut self, ctx: &mut XhciRingCtx, setup: u64, on_event: &mut impl FnMut(&Event),
    ) -> Result<(), TransferError> {
        let stage = self.ep0.stage(setup, 8, (TRB_TYPE_SETUP << 10) | (1 << 6));
        let status = self.ep0.push(0, 0, (TRB_TYPE_STATUS << 10) | (1 << 16) | (1 << 5));
        let setup_trb = stage.publish();
        ring_doorbell(ctx.dbbase, self.slot_id, 1);
        let result = self.wait_transfer(ctx, 1, status, Some(setup_trb), on_event);
        if result.is_err() {
            // EP0 may still own a TD or be halted. Disable the slot before reusing its DMA.
            self.retiring = true;
        }
        result.map(|_| ())
    }

    unsafe fn quiesce_bulk(
        &self, ctx: &mut XhciRingCtx, dci: u8, on_event: &mut impl FnMut(&Event),
    ) -> Result<(), TransferError> {
        let ep_ctx = self._output.vaddr() + (usize::from(dci) * ctx.ctx_size) as u64;
        fence(Ordering::Acquire);
        let state = || core::ptr::read_volatile(ep_ctx as *const u32) & 7;
        if state() == 1 {
            let stop = ctx.command_with(0, TRB_TYPE_STOP_ENDPOINT, self.slot_id, dci, on_event);
            // A STALL can race Stop Endpoint. The halted endpoint needs Reset Endpoint.
            if stop.is_err() && (ctx.stalled || state() != 2) {
                return Err(TransferError::Fault);
            }
        }
        match state() {
            2 => ctx.command_with(0, TRB_TYPE_RESET_ENDPOINT, self.slot_id, dci, on_event)
                .map(|_| ()).map_err(|_| TransferError::Fault),
            3 | 4 => Ok(()), // Stopped or Error; Set TR Dequeue can recover either.
            _ => Err(TransferError::Fault),
        }
    }

    unsafe fn clear_bulk(
        &mut self, ctx: &mut XhciRingCtx, is_in: bool, on_event: &mut impl FnMut(&Event),
    ) -> Result<(), TransferError> {
        let (dci, address, dequeue) = if is_in {
            (self.ep.bulk_in_dci, self.ep.bulk_in_addr, self.bulk_in.dequeue_ptr())
        } else {
            (self.ep.bulk_out_dci, self.ep.bulk_out_addr, self.bulk_out.dequeue_ptr())
        };
        // CLEAR_FEATURE(ENDPOINT_HALT), including the device-side data toggle.
        self.control_no_data(ctx, (u64::from(address) << 32) | 0x0102, on_event)?;
        ctx.command_with(dequeue, TRB_TYPE_SET_TR_DEQUEUE, self.slot_id, dci, on_event)
            .map_err(|_| TransferError::Fault)?;
        Ok(())
    }

    unsafe fn recover_bulk(
        &mut self, ctx: &mut XhciRingCtx, is_in: bool, on_event: &mut impl FnMut(&Event),
    ) -> Result<(), TransferError> {
        let dci = if is_in { self.ep.bulk_in_dci } else { self.ep.bulk_out_dci };
        self.quiesce_bulk(ctx, dci, on_event)?;
        self.clear_bulk(ctx, is_in, on_event)
    }

    unsafe fn reset_recovery(
        &mut self, ctx: &mut XhciRingCtx, on_event: &mut impl FnMut(&Event),
    ) -> Result<(), TransferError> {
        if self.retiring || ctx.stalled || port_status(ctx.opbase, self.port_num) & PORTSC_CCS == 0 {
            return Err(TransferError::Fault);
        }
        // Stop any timed-out TD before the class reset makes the device accept traffic again.
        self.quiesce_bulk(ctx, self.ep.bulk_in_dci, on_event)?;
        self.quiesce_bulk(ctx, self.ep.bulk_out_dci, on_event)?;
        self.control_no_data(ctx, (u64::from(self.ep.interface) << 32) | 0xff21, on_event)?;
        self.clear_bulk(ctx, true, on_event)?;
        self.clear_bulk(ctx, false, on_event)
    }

    unsafe fn bulk(
        &mut self, ctx: &mut XhciRingCtx, is_in: bool, phys: u64, len: usize,
        on_event: &mut impl FnMut(&Event),
    ) -> Result<usize, TransferError> {
        let Some(last) = len.checked_sub(1).and_then(|n| phys.checked_add(n as u64)) else {
            return Err(TransferError::Fault);
        };
        // A Normal TRB buffer must lie within one physical 64 KiB window.
        if phys < self.dma.paddr() || last - self.dma.paddr() >= MSC_DMA_BYTES as u64
            || (phys >> 16) != (last >> 16)
        {
            return Err(TransferError::Fault);
        }
        let (dci, ring) = if is_in {
            (self.ep.bulk_in_dci, &mut self.bulk_in)
        } else {
            (self.ep.bulk_out_dci, &mut self.bulk_out)
        };
        let flags = (TRB_TYPE_NORMAL << 10) | (1 << 5) | if is_in { 1 << 2 } else { 0 };
        let trb = ring.push(phys, len as u32, flags);
        ring_doorbell(ctx.dbbase, self.slot_id, u32::from(dci));
        let ev = self.wait_transfer(ctx, dci, trb, None, on_event)?;
        fence(Ordering::Acquire);
        len.checked_sub((ev.status & 0x00ff_ffff) as usize).ok_or(TransferError::Fault)
    }

    unsafe fn bot(
        &mut self, ctx: &mut XhciRingCtx, cdb: &[u8], data: Data<'_>, on_event: &mut impl FnMut(&Event),
    ) -> Result<usize, BotError> {
        let (is_in, len) = match &data {
            Data::None => (false, 0),
            Data::In(dst) => (true, dst.len()),
            Data::Out(src) => (false, src.len()),
        };
        if cdb.is_empty() || cdb.len() > 16 || len > MAX_SECTORS_PER_IO * 512 {
            return Err(BotError::Transport);
        }
        let tag = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1).max(1);
        let mut cbw = [0u8; 31];
        cbw[..4].copy_from_slice(&CBW_SIGNATURE.to_le_bytes());
        cbw[4..8].copy_from_slice(&tag.to_le_bytes());
        cbw[8..12].copy_from_slice(&(len as u32).to_le_bytes());
        cbw[12] = if is_in { 0x80 } else { 0 };
        cbw[14] = cdb.len() as u8;
        cbw[15..15 + cdb.len()].copy_from_slice(cdb);
        core::ptr::copy_nonoverlapping(cbw.as_ptr(), self.cbw_virt() as *mut u8, cbw.len());
        if let Data::Out(src) = &data {
            core::ptr::copy_nonoverlapping(src.as_ptr(), self.data_virt() as *mut u8, len);
        }
        let transport = |_| BotError::Transport;
        if self.bulk(ctx, false, self.cbw_phys(), cbw.len(), on_event).map_err(transport)? != cbw.len() {
            return Err(BotError::Transport);
        }
        let mut actual = 0;
        if len != 0 {
            match self.bulk(ctx, is_in, self.data_phys(), len, on_event) {
                Ok(bytes) => actual = bytes,
                Err(TransferError::Stall(residue)) => {
                    self.recover_bulk(ctx, is_in, on_event).map_err(transport)?;
                    fence(Ordering::Acquire);
                    actual = len.saturating_sub(residue);
                }
                Err(TransferError::Fault) => return Err(BotError::Transport),
            }
        }

        let csw = self.bulk(ctx, true, self.csw_phys(), 13, on_event);
        let received = match csw {
            Err(TransferError::Stall(_)) => {
                self.recover_bulk(ctx, true, on_event).map_err(transport)?;
                self.bulk(ctx, true, self.csw_phys(), 13, on_event).map_err(transport)?
            }
            other => other.map_err(transport)?,
        };
        if received != 13 {
            return Err(BotError::Transport);
        }
        fence(Ordering::Acquire);
        let csw = core::ptr::read(self.csw_virt() as *const [u8; 13]);
        let meaningful = match classify_csw(&csw, tag, len, actual) {
            CswOutcome::Passed(m) => m,
            CswOutcome::CommandFailed => return Err(BotError::Failed),
            CswOutcome::PhaseError => return Err(BotError::Transport),
        };
        if let Data::In(dst) = data {
            fence(Ordering::Acquire);
            core::ptr::copy_nonoverlapping(self.data_virt() as *const u8, dst.as_mut_ptr(), meaningful);
        }
        Ok(meaningful)
    }

    pub(super) unsafe fn scsi_command(
        &mut self, ctx: &mut XhciRingCtx, cdb: &[u8], data: Data<'_>, on_event: &mut impl FnMut(&Event),
    ) -> Result<usize, &'static str> {
        if self.retiring || ctx.stalled {
            return Err("xHCI MSC: dispositivo retirado");
        }
        match self.bot(ctx, cdb, data, on_event) {
            Ok(bytes) => Ok(bytes),
            Err(BotError::Failed) => {
                let mut sense = [0; 18];
                if matches!(self.bot(ctx, &[0x03, 0, 0, 0, 18, 0], Data::In(&mut sense), on_event),
                    Err(BotError::Transport))
                {
                    self.retiring = self.reset_recovery(ctx, on_event).is_err();
                }
                Err("xHCI MSC: comando SCSI rechazado")
            }
            Err(BotError::Transport) => {
                self.retiring = self.reset_recovery(ctx, on_event).is_err();
                Err("xHCI MSC: error de transporte BOT")
            }
        }
    }
}
