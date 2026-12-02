use super::*;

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
        &self, ctx: &mut XhciRingCtx, dci: u8, trb: u64, on_event: &mut impl FnMut(&Event),
    ) -> Result<Event, TransferError> {
        let deadline = crate::time::tsc_deadline_ms(MSC_IO_TIMEOUT_MS);
        while !crate::time::tsc_expired(deadline) && port_status(ctx.opbase, self.port_num) & PORTSC_CCS != 0 {
            if let Some(event) = ctx.events.pop() {
                ctx.events.acknowledge(ctx.ir0);
                if event.kind() == TRB_TYPE_TRANSFER_EVENT && event.slot() == self.slot_id
                    && event.endpoint() == dci && event.parameter == trb
                {
                    return match event.code() {
                        COMP_SUCCESS | COMP_SHORT_PACKET => Ok(event),
                        COMP_STALL => Err(TransferError::Stall((event.status & 0x00ff_ffff) as usize)),
                        _ => Err(TransferError::Fault),
                    };
                }
                on_event(&event);
            } else {
                core::hint::spin_loop();
            }
        }
        Err(TransferError::Fault)
    }

    unsafe fn control_no_data(
        &mut self, ctx: &mut XhciRingCtx, setup: u64, on_event: &mut impl FnMut(&Event),
    ) -> Result<(), TransferError> {
        let stage = self.ep0.stage(setup, 8, (TRB_TYPE_SETUP << 10) | (1 << 6));
        let status = self.ep0.push(0, 0, (TRB_TYPE_STATUS << 10) | (1 << 16) | (1 << 5));
        stage.publish();
        ring_doorbell(ctx.dbbase, self.slot_id, 1);
        self.wait_transfer(ctx, 1, status, on_event)?;
        Ok(())
    }

    unsafe fn recover_bulk(
        &mut self, ctx: &mut XhciRingCtx, is_in: bool, on_event: &mut impl FnMut(&Event),
    ) -> Result<(), TransferError> {
        const STOP_ENDPOINT: u32 = 15;
        let (dci, address, dequeue) = if is_in {
            (self.ep.bulk_in_dci, self.ep.bulk_in_addr, self.bulk_in.dequeue_ptr())
        } else {
            (self.ep.bulk_out_dci, self.ep.bulk_out_addr, self.bulk_out.dequeue_ptr())
        };
        let ep_ctx = self._output.vaddr() + (usize::from(dci) * ctx.ctx_size) as u64;
        fence(Ordering::Acquire);
        let state = core::ptr::read_volatile(ep_ctx as *const u32) & 7;
        let command = match state {
            1 => Some(STOP_ENDPOINT),
            2 => Some(TRB_TYPE_RESET_ENDPOINT),
            3 => None,
            _ => return Err(TransferError::Fault),
        };
        if let Some(op) = command {
            ctx.command_with(0, op, self.slot_id, dci, on_event).map_err(|_| TransferError::Fault)?;
        }
        // CLEAR_FEATURE(ENDPOINT_HALT), including the device-side data toggle.
        self.control_no_data(ctx, (u64::from(address) << 32) | 0x0102, on_event)?;
        ctx.command_with(dequeue, TRB_TYPE_SET_TR_DEQUEUE, self.slot_id, dci, on_event)
            .map_err(|_| TransferError::Fault)?;
        Ok(())
    }

    unsafe fn reset_recovery(
        &mut self, ctx: &mut XhciRingCtx, on_event: &mut impl FnMut(&Event),
    ) -> Result<(), TransferError> {
        if ctx.stalled || port_status(ctx.opbase, self.port_num) & PORTSC_CCS == 0 {
            return Err(TransferError::Fault);
        }
        self.control_no_data(ctx, (u64::from(self.ep.interface) << 32) | 0xff21, on_event)?;
        self.recover_bulk(ctx, true, on_event)?;
        self.recover_bulk(ctx, false, on_event)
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
        let ev = self.wait_transfer(ctx, dci, trb, on_event)?;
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
        let csw = core::ptr::read(self.csw_virt() as *const [u8; 13]);
        if csw[..4] != CSW_SIGNATURE.to_le_bytes() || csw[4..8] != tag.to_le_bytes() {
            return Err(BotError::Transport);
        }
        if csw[12] >= 2 {
            return Err(BotError::Transport);
        }
        let residue = u32::from_le_bytes([csw[8], csw[9], csw[10], csw[11]]) as usize;
        let meaningful = len.checked_sub(residue).ok_or(BotError::Transport)?;
        if csw[12] == 1 {
            return Err(BotError::Failed);
        }
        if meaningful > actual {
            return Err(BotError::Transport);
        }
        if let Data::In(dst) = data {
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
