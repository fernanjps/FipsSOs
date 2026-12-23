//! Root-port enumeration and USB HID boot endpoints.

use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

use crate::mm::dma::VmFrame;
use crate::mm::VirtAddr;
use super::msc::{alloc_msc_dma, parse_msc_endpoints, MscDevice, BulkEndpoints};
use super::xhci_regs::*;

use super::descriptors::{parse_boot_endpoints, BootEndpoint};
pub use super::descriptors::HidDeviceKind;

pub struct HidPipe {
    pub kind: HidDeviceKind,
    dci: u8,
    max_packet: u16,
    frame: VmFrame,
    ring: ProducerRing,
    pending: Option<u64>,
    pub prev_kbd_keys: [u8; 6],
    pub prev_kbd_mod: u8,
    pub super_combo_used: bool,
    pub caps_lock: bool,
    pub num_lock: bool,
}

impl HidPipe {
    fn new(ep: BootEndpoint, limit: u64) -> Result<Self, &'static str> {
        let frame = VmFrame::allocate_below(limit).map_err(|_| "sin DMA para HID")?;
        let ring = ProducerRing::new(frame.vaddr(), frame.paddr(), EP_RING_USABLE);
        Ok(Self {
            kind: ep.kind, dci: ep.dci, max_packet: ep.max_packet, frame, ring, pending: None,
            prev_kbd_keys: [0; 6], prev_kbd_mod: 0, super_combo_used: false,
            caps_lock: false, num_lock: true,
        })
    }
}

pub struct XhciHidSlot {
    pub slot_id: u8,
    pub port_num: u8,
    output: VmFrame,
    input: VmFrame,
    buffers: VmFrame,
    ep0: ProducerRing,
    pub(super) pipes: Vec<HidPipe>,
    pub retiring: bool,
    pub(super) net: Option<super::net::Device>,
}

impl XhciHidSlot {
    fn allocate(port: u8, limit: u64) -> Result<Self, &'static str> {
        // Independent pages fit the full 32-entry device context and 33-entry input context.
        let alloc = || VmFrame::allocate_below(limit).map_err(|_| "sin memoria DMA para Slot");
        let output = alloc()?;
        let input = alloc()?;
        let buffers = alloc()?;
        // EP0 and the descriptor buffer are inside one aligned 4 KiB page.
        let ep0 = ProducerRing::new(buffers.vaddr(), buffers.paddr(), EP_RING_USABLE);
        Ok(Self {
            slot_id: 0, port_num: port, output, input, buffers, ep0,
            pipes: Vec::new(), retiring: false, net: None,
        })
    }

    fn data_phys(&self) -> u64 { self.buffers.paddr() + 0x800 }
    pub(super) fn data_virt(&self) -> VirtAddr { self.buffers.vaddr() + 0x800 }
    pub(super) fn has(&self, kind: HidDeviceKind) -> bool {
        self.pipes.iter().any(|pipe| pipe.kind == kind)
    }

    pub(super) unsafe fn arm(&mut self, dbbase: VirtAddr) {
        if self.retiring { return; }
        if let Some(net) = &mut self.net { net.pump(dbbase, self.slot_id); }
        for ep in &mut self.pipes {
            if ep.pending.is_some() { continue; }
            ep.pending = Some(ep.ring.push(ep.frame.paddr() + 0x400, u32::from(ep.max_packet),
                (TRB_TYPE_NORMAL << 10) | (1 << 5) | (1 << 2)));
            ring_doorbell(dbbase, self.slot_id, u32::from(ep.dci));
        }
    }

    pub(super) unsafe fn finish_report(&mut self, event: &Event, out: &mut [u8; 64]) -> Option<(usize, usize)> {
        if self.retiring { return None; }
        let idx = self.pipes.iter().position(|ep|
            ep.dci == event.endpoint() && ep.pending == Some(event.parameter))?;
        let ep = &mut self.pipes[idx];
        ep.pending = None;
        let len = super::descriptors::report_bytes(ep.max_packet, event.status & 0x00ff_ffff);
        let Some(len) = len.filter(|_| matches!(event.code(), COMP_SUCCESS | COMP_SHORT_PACKET)) else {
            self.retiring = true;
            return None;
        };
        // Completion transferred ownership. VmFrame bounds the volatile copy and acquires DMA.
        ep.frame.read_bytes(0x400, &mut out[..len]).ok()?;
        Some((idx, len))
    }
}

pub(super) struct XhciRingCtx {
    pub opbase: VirtAddr,
    pub ir0: VirtAddr,
    pub dbbase: VirtAddr,
    pub ctx_size: usize,
    pub max_slots: u8,
    pub dma_limit: u64,
    pub dcbaa_vaddr: VirtAddr,
    pub commands: ProducerRing,
    pub events: EventRing,
    pub stalled: bool,
}

impl XhciRingCtx {
    pub unsafe fn queue_disable(&mut self, slot: u8) -> u64 {
        self.queue_command(0, TRB_TYPE_DISABLE_SLOT, slot, 0)
    }

    pub unsafe fn clear_slot(&self, slot: u8) {
        core::ptr::write_volatile((self.dcbaa_vaddr + u64::from(slot) * 8) as *mut u64, 0);
    }

    unsafe fn queue_command(&mut self, input: u64, opcode: u32, slot: u8, dci: u8) -> u64 {
        let trb = self.commands.push(input, 0, (opcode << 10) | (u32::from(dci) << 16) | (u32::from(slot) << 24));
        ring_doorbell(self.dbbase, 0, 0);
        trb
    }

    unsafe fn command(&mut self, input: u64, opcode: u32, slot: u8) -> Result<u8, &'static str> {
        self.command_with(input, opcode, slot, 0, &mut |_| {})
    }

    pub(super) unsafe fn command_with(
        &mut self, input: u64, opcode: u32, slot: u8, dci: u8, on_event: &mut impl FnMut(&Event),
    ) -> Result<u8, &'static str> {
        if self.stalled {
            return Err("Command Ring detenido");
        }
        let trb = self.queue_command(input, opcode, slot, dci);
        let event = wait_event(self, |ev| {
            if ev.kind() == TRB_TYPE_CMD_COMPLETION && ev.parameter == trb {
                true
            } else {
                if ev.kind() == TRB_TYPE_CMD_COMPLETION { on_event(ev); }
                false
            }
        });
        let Some(event) = event else {
            // A missing completion leaves the command TRB hardware-owned.
            // Do not wrap into it or accept a late completion for a reused slot.
            self.stalled = true;
            return Err("timeout esperando Command Completion");
        };
        let returned = event.slot();
        if event.code() != COMP_SUCCESS {
            return Err("comando rechazado por xHCI");
        }
        if returned == 0 || returned > self.max_slots || (slot != 0 && returned != slot) {
            self.stalled = true;
            return Err("Command Completion con Slot ID invalido");
        }
        Ok(returned)
    }
}

unsafe fn wait_event(ctx: &mut XhciRingCtx, mut matches: impl FnMut(&Event) -> bool) -> Option<Event> {
    let deadline = crate::time::tsc_deadline_ms(XHCI_TX_TIMEOUT_MS);
    let epoch_ref = super::xhci::irq_epoch_ref();
    while !crate::time::tsc_expired(deadline) {
        let prev_epoch = epoch_ref.load(Ordering::Acquire);
        if let Some(event) = ctx.events.pop() {
            clear_irq_pending(ctx.opbase, ctx.ir0);
            ctx.events.acknowledge(ctx.ir0);
            if matches(&event) {
                return Some(event);
            }
            if event.kind() == TRB_TYPE_PORT_STATUS_CHANGE || (event.kind() == TRB_TYPE_TRANSFER_EVENT && event.endpoint() != 1) {
                ctx.events.defer(event);
            }
            continue;
        }
        let _ = crate::storage::block::wait_irq_epoch(epoch_ref, prev_epoch, deadline, || {
            ctx.events.has_pending()
        });
    }
    None
}

pub(super) fn port_status(opbase: VirtAddr, port: u8) -> u32 {
    // SAFETY: port comes from a validated 1-based root port in the mapped BAR.
    unsafe { core::ptr::read_volatile((opbase + REG_PORT_BASE + u64::from(port - 1) * PORT_REG_STRIDE) as *const u32) }
}

unsafe fn reset_root_port(opbase: VirtAddr, port: u8) -> Result<u8, &'static str> {
    const WPR: u32 = 1 << 31;
    const WRC: u32 = 1 << 19;
    let register = (opbase + REG_PORT_BASE + u64::from(port - 1) * PORT_REG_STRIDE) as *mut u32;
    let initial = core::ptr::read_volatile(register);
    if initial & PORTSC_CCS == 0 {
        return Err("puerto desconectado");
    }
    let clean = initial & !(PORTSC_PED | PORTSC_RW1C_MASK);
    let superspeed = (initial >> 10) & 0x0f >= 4;
    if !superspeed || initial & PORTSC_PED == 0 {
        core::ptr::write_volatile(register, clean | if superspeed { WPR } else { PORTSC_PR });
    }

    let deadline = crate::time::tsc_deadline_ms(XHCI_TX_TIMEOUT_MS);
    while !crate::time::tsc_expired(deadline) {
        let now = core::ptr::read_volatile(register);
        if now & PORTSC_CCS == 0 {
            return Err("puerto desconectado");
        }
        if now & (PORTSC_PR | WPR) == 0 && now & PORTSC_PED != 0 {
            core::ptr::write_volatile(register, (now & !(PORTSC_PED | PORTSC_RW1C_MASK)) | (now & (PORTSC_PRC | WRC)));
            crate::time::tsc_delay_us(10_000);
            return Ok(((now >> 10) & 0x0f) as u8);
        }
        core::hint::spin_loop();
    }
    Err("timeout esperando reset de puerto")
}

pub(super) unsafe fn control(ctx: &mut XhciRingCtx, slot: &mut XhciHidSlot, setup: u64, data_len: u16) -> Result<usize, &'static str> {
    if data_len > 2048 || setup >> 48 != u64::from(data_len) { return Err("longitud de control invalida"); }
    let read = data_len != 0 && setup & 0x80 != 0;
    let trt = if read { 3 << 16 } else if data_len != 0 { 2 << 16 } else { 0 };
    let setup_trb = slot.ep0.stage(setup, 8, (TRB_TYPE_SETUP << 10) | trt | (1 << 6));
    let requested = usize::from(data_len);
    let mut actual = None;
    let mut data_trb = None;
    if data_len > 0 {
        if read { core::ptr::write_bytes(slot.data_virt() as *mut u8, 0, requested); }
        let flags = if read { (1 << 16) | (1 << 2) } else { 0 };
        data_trb = Some(slot.ep0.push(slot.data_phys(), u32::from(data_len), (TRB_TYPE_DATA << 10) | flags));
    }
    let direction = if read { 0 } else { 1 << 16 };
    let status_trb = slot.ep0.push(0, 0, (TRB_TYPE_STATUS << 10) | direction | (1 << 5));
    setup_trb.publish();
    ring_doorbell(ctx.dbbase, slot.slot_id, 1);
    let event = wait_event(ctx, |ev| {
        if ev.kind() != TRB_TYPE_TRANSFER_EVENT || ev.slot() != slot.slot_id || ev.endpoint() != 1 {
            return false;
        }
        if read && Some(ev.parameter) == data_trb && ev.code() == COMP_SHORT_PACKET {
            // Abort EP0 on duplicate or impossible residual, otherwise wait for Status.
            let residual = (ev.status & 0xffffff) as usize;
            return !super::xhci_transfer::short_data(&mut actual, requested, residual);
        }
        true
    }).ok_or("timeout en transferencia de control")?;
    if event.parameter != status_trb || event.code() != COMP_SUCCESS || event.status & 0xffffff != 0 {
        return Err("transferencia de control rechazada");
    }
    fence(Ordering::Acquire);
    Ok(actual.unwrap_or(requested))
}

unsafe fn configure_slot(ctx: &mut XhciRingCtx, slot: &mut XhciHidSlot, speed: u8, hid_budget: usize) -> Result<Option<BulkEndpoints>, &'static str> {
    let cs = ctx.ctx_size as u64;
    let input = slot.input.vaddr();
    let ep0 = input + 2 * cs;
    let slot_ctx = input + cs;
    let mut max_pkt0 = match speed { 1 | 2 => 8, 3 => 64, _ => 512 };
    let ep0_flags = (3 << 1) | (4 << 3);
    core::ptr::write_volatile((input + 4) as *mut u32, 3);
    core::ptr::write_volatile(slot_ctx as *mut u32, (u32::from(speed) << 20) | (1 << 27));
    core::ptr::write_volatile((slot_ctx + 4) as *mut u32, u32::from(slot.port_num) << 16);
    core::ptr::write_volatile((ep0 + 4) as *mut u32, ep0_flags | (max_pkt0 << 16));
    write_mmio_u64(ep0 + 8, slot.buffers.paddr() | 1);
    core::ptr::write_volatile((ep0 + 16) as *mut u32, 8);
    ctx.command(slot.input.paddr(), TRB_TYPE_ADDRESS_DEVICE, slot.slot_id)?;

    if control(ctx, slot, (8u64 << 48) | 0x0100_0680, 8)? != 8 {
        return Err("descriptor inicial USB truncado");
    }
    if speed == 1 {
        fence(Ordering::Acquire);
        let packet = u32::from(core::ptr::read_volatile((slot.data_virt() + 7) as *const u8));
        if !matches!(packet, 8 | 16 | 32 | 64) {
            return Err("bMaxPacketSize0 invalido");
        }
        if packet != max_pkt0 {
            max_pkt0 = packet;
            core::ptr::write_volatile((input + 4) as *mut u32, 2);
            core::ptr::write_volatile((ep0 + 4) as *mut u32, ep0_flags | (max_pkt0 << 16));
            ctx.command(slot.input.paddr(), TRB_TYPE_EVALUATE_CONTEXT, slot.slot_id)?;
        }
    }
    // A dual-mode gadget can offer RNDIS and ECM in separate configurations.
    // Preserve the first usable HID/MSC configuration and bound control traffic.
    if control(ctx, slot, (18u64 << 48) | 0x0100_0680, 18)? != 18 {
        return Err("descriptor de dispositivo USB truncado");
    }
    let configs = core::ptr::read_volatile((slot.data_virt() + 17) as *const u8).min(8);
    let mut net = None;
    let mut endpoints = Vec::new();
    for index in 0..configs {
        let setup = 0x0200_0680 | (u64::from(index) << 16);
        if control(ctx, slot, (9u64 << 48) | setup, 9)? != 9 { return Err("configuracion USB truncada"); }
        let descriptor = slot.data_virt() as *const u8;
        let total = u16::from_le_bytes([core::ptr::read_volatile(descriptor.add(2)),
            core::ptr::read_volatile(descriptor.add(3))]);
        if !(9..=2048).contains(&total) { continue; }
        if control(ctx, slot, (u64::from(total) << 48) | setup, total)? != usize::from(total) {
            return Err("configuracion USB incompleta");
        }
        let descriptor = core::slice::from_raw_parts(descriptor, usize::from(total));
        if net.is_none() {
            endpoints = parse_boot_endpoints(descriptor);
            if !endpoints.is_empty() { break; }
            if let Some(msc_ep) = parse_msc_endpoints(descriptor) { return Ok(Some(msc_ep)); }
        }
        if let Some(function) = super::net_wire::parse(descriptor) {
            net = Some(function);
            if !super::PREFER_ECM.load(Ordering::Acquire)
                || matches!(function.protocol, super::net_wire::Protocol::Ecm(_)) { break; }
        }
    }
    if let Some(endpoint) = endpoints.first() {
        if endpoints.len() > hid_budget { return Err("sin espacio para eventos HID"); }
        slot.pipes.try_reserve_exact(endpoints.len()).map_err(|_| "sin memoria HID")?;
        control(ctx, slot, (u64::from(endpoint.configuration) << 16) | 0x0900, 0)?;
        for endpoint in &endpoints {
            let mut boot = endpoint.is_boot;
            let mouse = endpoint.kind == HidDeviceKind::Mouse;
            if !boot || (mouse && endpoint.max_packet >= 4 && (1..=2048).contains(&endpoint.report_len)) {
                let setup = (u64::from(endpoint.report_len) << 48) | (u64::from(endpoint.interface) << 32) | 0x2200_0681;
                control(ctx, slot, setup, endpoint.report_len)?;
                fence(Ordering::Acquire);
                let report = core::slice::from_raw_parts(slot.data_virt() as *const u8, usize::from(endpoint.report_len));
                if mouse {
                    boot = !super::descriptors::wheel_layout(report);
                } else if !super::hid_gamepad::is_gamepad_report_descriptor(report) {
                    return Err("HID sin uso de gamepad o joystick");
                }
            }
            if boot {
                control(ctx, slot, (u64::from(endpoint.interface) << 32) | 0x0b21, 0)?;
            }
            slot.pipes.push(HidPipe::new(*endpoint, ctx.dma_limit)?);
        }
        core::ptr::write_bytes(input as *mut u8, 0, slot.input.size_bytes());
        let mask = endpoints.iter().fold(1u32, |mask, ep| mask | (1 << ep.dci));
        core::ptr::write_volatile((input + 4) as *mut u32, mask);
        fence(Ordering::Acquire);
        core::ptr::copy_nonoverlapping(slot.output.vaddr() as *const u8, slot_ctx as *mut u8, ctx.ctx_size);
        let dw0 = core::ptr::read_volatile(slot_ctx as *const u32);
        core::ptr::write_volatile(slot_ctx as *mut u32, (dw0 & !(0x1f << 27)) | ((31 - mask.leading_zeros()) << 27));
        for (endpoint, pipe) in endpoints.iter().zip(&slot.pipes) {
            let interval = if speed >= 3 {
                u32::from(endpoint.interval.clamp(1, 16) - 1)
            } else {
                (u32::from(endpoint.interval) * 8).ilog2().min(10)
            };
            let ep = input + (u64::from(endpoint.dci) + 1) * cs;
            let mps = u32::from(endpoint.max_packet);
            core::ptr::write_volatile(ep as *mut u32, interval << 16);
            core::ptr::write_volatile((ep + 4) as *mut u32, (3 << 1) | (7 << 3) | (mps << 16));
            write_mmio_u64(ep + 8, pipe.ring.dequeue_ptr());
            core::ptr::write_volatile((ep + 16) as *mut u32, mps | (mps << 16));
        }
        ctx.command(slot.input.paddr(), TRB_TYPE_CONFIGURE_ENDPOINT, slot.slot_id)?;
        for endpoint in endpoints {
            if endpoint.kind == HidDeviceKind::Gamepad { super::hid_gamepad::set_connected(true); }
            crate::early_println!(
                "[ostd::bus::xhci::hid] Puerto {} -> Slot {} (Speed={}) enumerado: {} (Usage={:#04x}, DCI={}, MaxPkt={})",
                slot.port_num, slot.slot_id, speed, endpoint.kind.label(), endpoint.kind.usage_id(),
                endpoint.dci, endpoint.max_packet
            );
        }
        return Ok(None);
    }

    if let Some(function) = net {
        if hid_budget < 2 { return Err("sin espacio para eventos Bulk"); }
        super::net::configure(ctx, slot, function)?;
        return Ok(None);
    }
    Err("interfaz sin HID Boot, Mass Storage BOT ni Ethernet USB")
}

pub(super) unsafe fn configure_bulk_endpoints(
    ctx: &mut XhciRingCtx,
    slot: &mut XhciHidSlot,
    msc_ep: BulkEndpoints,
    ring_phys: u64,
) -> Result<u8, &'static str> {
    control(ctx, slot, (u64::from(msc_ep.configuration) << 16) | 0x0900, 0)?;

    let cs = ctx.ctx_size as u64;
    let input = slot.input.vaddr();
    let slot_ctx = input + cs;
    let max_dci = msc_ep.bulk_in_dci.max(msc_ep.bulk_out_dci);

    core::ptr::write_bytes(input as *mut u8, 0, slot.input.size_bytes());
    core::ptr::write_volatile(
        (input + 4) as *mut u32,
        1 | (1 << msc_ep.bulk_out_dci) | (1 << msc_ep.bulk_in_dci),
    );
    fence(Ordering::Acquire);
    core::ptr::copy_nonoverlapping(slot.output.vaddr() as *const u8, slot_ctx as *mut u8, ctx.ctx_size);
    let dw0 = core::ptr::read_volatile(slot_ctx as *const u32);
    core::ptr::write_volatile(slot_ctx as *mut u32, (dw0 & !(0x1f << 27)) | (u32::from(max_dci) << 27));

    // Bulk OUT Endpoint Context (EP Type = 2)
    let ep_out = input + (u64::from(msc_ep.bulk_out_dci) + 1) * cs;
    core::ptr::write_volatile((ep_out + 4) as *mut u32, (3 << 1) | (2 << 3) | (u32::from(msc_ep.bulk_out_mps) << 16));
    write_mmio_u64(ep_out + 8, ring_phys | 1);
    core::ptr::write_volatile((ep_out + 16) as *mut u32, 512);

    // Bulk IN Endpoint Context (EP Type = 6)
    let ep_in = input + (u64::from(msc_ep.bulk_in_dci) + 1) * cs;
    core::ptr::write_volatile((ep_in + 4) as *mut u32, (3 << 1) | (6 << 3) | (u32::from(msc_ep.bulk_in_mps) << 16));
    write_mmio_u64(ep_in + 8, (ring_phys + 0x400) | 1);
    core::ptr::write_volatile((ep_in + 16) as *mut u32, 512);

    ctx.command(slot.input.paddr(), TRB_TYPE_CONFIGURE_ENDPOINT, slot.slot_id)
}

unsafe fn disable_probe_slot(ctx: &mut XhciRingCtx, id: u8) -> bool {
    if ctx.command(0, TRB_TYPE_DISABLE_SLOT, id).is_ok() {
        ctx.clear_slot(id);
        crate::early_println!("[ostd::bus::xhci] Disable Slot completado durante enumeracion (Slot={})", id);
        true
    } else {
        // Isolate the failing slot without stalling unrelated slots unless the Command Ring itself died.
        crate::early_println!("[ostd::bus::xhci] Disable Slot rechazado en enumeracion (Slot={}); aislando slot", id);
        false
    }
}

pub(super) unsafe fn enumerate_port(
    ctx: &mut XhciRingCtx,
    port: u8,
    slots: &mut Vec<XhciHidSlot>,
    msc_slot: &mut Option<MscDevice>,
    quarantined_slots: &mut Vec<XhciHidSlot>,
    quarantined_msc: &mut Vec<MscDevice>,
) -> Result<(), &'static str> {
    let speed = reset_root_port(ctx.opbase, port)?;
    let mut slot = XhciHidSlot::allocate(port, ctx.dma_limit)?;
    let id = ctx.command(0, TRB_TYPE_ENABLE_SLOT, 0)?;
    if slots.iter().chain(quarantined_slots.iter()).any(|s| s.slot_id == id)
        || msc_slot.iter().chain(quarantined_msc.iter()).any(|m| m.slot_id == id)
    {
        ctx.stalled = true;
        return Err("Slot ID en uso o aislado");
    }
    slot.slot_id = id;
    core::ptr::write_volatile((ctx.dcbaa_vaddr + u64::from(id) * 8) as *mut u64, slot.output.paddr());
    // One outstanding TRB per HID pipe. Leave room for port changes,
    // command/control completions and BOT on this same interrupter.
    let armed: usize = slots.iter().chain(quarantined_slots.iter()).map(|s| s.pipes.len() + 2 * usize::from(s.net.is_some())).sum();
    let budget = (EVENT_RING_ENTRIES - 64 - 8).saturating_sub(armed);
    match configure_slot(ctx, &mut slot, speed, budget) {
        Ok(None) => {
            slots.push(slot);
            Ok(())
        }
        Ok(Some(msc_ep)) if msc_slot.is_none() && !super::msc::is_msc_ready() => {
            let (bulk_frame, dma) = match alloc_msc_dma(ctx.dma_limit) {
                Ok(dma) => dma,
                Err(error) => {
                    if !disable_probe_slot(ctx, id) {
                        slot.retiring = true;
                        quarantined_slots.push(slot);
                    }
                    return Err(error);
                }
            };
            let configured = configure_bulk_endpoints(ctx, &mut slot, msc_ep, bulk_frame.paddr());
            let mut msc = MscDevice::new(
                id, port, slot.output, slot.input, slot.buffers, slot.ep0, bulk_frame, dma, msc_ep,
            );
            if let Err(error) = configured.and_then(|_| msc.init_scsi(ctx)) {
                if !disable_probe_slot(ctx, id) {
                    msc.retiring = true;
                    quarantined_msc.push(msc);
                }
                return Err(error);
            }
            *msc_slot = Some(msc);
            Ok(())
        }
        other => {
            if !disable_probe_slot(ctx, id) {
                slot.retiring = true;
                quarantined_slots.push(slot);
            }
            Err(other.err().unwrap_or("dispositivo MSC secundario omitido"))
        }
    }
}
