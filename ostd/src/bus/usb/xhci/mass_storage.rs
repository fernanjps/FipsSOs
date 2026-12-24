//! Exclusive access to an online xHCI mass-storage slot during block I/O.

use super::DRIVERS;
use crate::bus::usb::{
    msc::{self, MscDevice},
    xhci_enum::{port_status, XhciRingCtx},
    xhci_regs::{Event, PORTSC_CCS, TRB_TYPE_CMD_COMPLETION},
};

fn with_msc(
    f: impl FnOnce(&mut MscDevice, &mut XhciRingCtx, &mut dyn FnMut(&Event))
        -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let deadline = crate::time::tsc_deadline_ms(1000);
    let (index, mut driver) = loop {
        if !msc::is_msc_ready() { return Err("USB Mass Storage no presente"); }
        let found = DRIVERS.lock().iter_mut().enumerate().find_map(|(index, entry)| {
            let d = entry.as_ref()?;
            if d.controller.halted || d.controller.dma.as_ref()?.msc.as_ref()?.retiring {
                return None;
            }
            Some((index, entry.take()?))
        });
        if let Some(pair) = found { break pair; }
        if crate::time::tsc_expired(deadline) { return Err("xHCI ocupado"); }
        crate::mm::vm_space::service_pending_tlb_shootdown();
        core::hint::spin_loop();
    };
    // No early return can discard the live DMA. BOT defers HID and port
    // events to the ordered drain, forwarding only command completions here.
    let result = (|| {
        let dma = driver.controller.dma.as_mut().ok_or("xHCI DMA no disponible")?;
        let msc = dma.msc.as_mut().ok_or("USB Mass Storage no presente")?;
        if dma.rings.stalled || port_status(dma.rings.opbase, msc.port_num) & PORTSC_CCS == 0 {
            msc.retiring = true;
            msc::set_offline();
            return Err("USB Mass Storage desconectado");
        }
        let mut on_event = |ev: &Event| {
            if ev.kind() == TRB_TYPE_CMD_COMPLETION
                && driver.disable.as_ref().is_some_and(|p| p.trb == ev.parameter)
            {
                driver.disable_event = Some(*ev);
            }
        };
        let result = f(msc, &mut dma.rings, &mut on_event);
        if msc.retiring { msc::set_offline(); }
        result
    })();
    DRIVERS.lock()[index] = Some(driver);
    result
}

pub(in crate::bus::usb) fn msc_read_sectors(lba: u64, count: usize, dst: &mut [u8]) -> Result<(), &'static str> {
    // SAFETY: with_msc grants exclusive access to the live slot and its DMA rings.
    with_msc(|msc, ctx, mut on_event| unsafe { msc.read_sectors_inner(ctx, lba, count, dst, &mut on_event) })
}

pub(in crate::bus::usb) fn msc_write_sectors(lba: u64, count: usize, src: &[u8]) -> Result<(), &'static str> {
    // SAFETY: with_msc grants exclusive access to the live slot and its DMA rings.
    with_msc(|msc, ctx, mut on_event| unsafe { msc.write_sectors_inner(ctx, lba, count, src, &mut on_event) })
}

pub(in crate::bus::usb) fn msc_synchronize_cache() -> Result<(), &'static str> {
    // SAFETY: with_msc grants exclusive access to the live slot and its DMA rings.
    with_msc(|msc, ctx, mut on_event| unsafe { msc.synchronize_cache_inner(ctx, &mut on_event) })
}
