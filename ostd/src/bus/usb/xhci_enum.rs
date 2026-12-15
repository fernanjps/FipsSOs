//! Root-port enumeration and USB HID boot endpoints.

use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

use crate::mm::dma::VmFrame;
use crate::mm::VirtAddr;
use super::msc::{alloc_msc_dma, parse_msc_endpoints, MscDevice, MscEndpoints};
use super::xhci_regs::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidDeviceKind {
    Keyboard,
    Mouse,
    Gamepad,
}

impl HidDeviceKind {
    pub const fn usage_id(self) -> u8 {
        match self {
            Self::Keyboard => 0x06,
            Self::Mouse => 0x02,
            Self::Gamepad => 0x05,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Keyboard => "Teclado USB HID",
            Self::Mouse => "Raton USB HID",
            Self::Gamepad => "Gamepad USB HID",
        }
    }
}

struct BootEndpoint {
    configuration: u8,
    interface: u8,
    kind: HidDeviceKind,
    is_boot: bool,
    report_len: u16,
    dci: u8,
    max_packet: u16,
    interval: u8,
}

pub struct XhciHidSlot {
    pub slot_id: u8,
    pub port_num: u8,
    output: VmFrame,
    input: VmFrame,
    buffers: VmFrame,
    ep0: ProducerRing,
    interrupt: ProducerRing,
    endpoint: Option<BootEndpoint>,
    pending_trb: Option<u64>,
    pub retiring: bool,
    pub prev_kbd_keys: [u8; 6],
    pub prev_kbd_mod: u8,
    pub super_combo_used: bool,
    pub caps_lock: bool,
    pub num_lock: bool,
}

impl XhciHidSlot {
    fn allocate(port: u8, limit: u64) -> Result<Self, &'static str> {
        // Independent pages fit the full 32-entry device context and 33-entry input context.
        let alloc = || VmFrame::allocate_below(limit).map_err(|_| "sin memoria DMA para Slot");
        let output = alloc()?;
        let input = alloc()?;
        let buffers = alloc()?;
        // Two transfer segments and the data buffer are inside one aligned 4 KiB page.
        let ep0 = ProducerRing::new(buffers.vaddr(), buffers.paddr(), EP_RING_USABLE);
        let interrupt = ProducerRing::new(buffers.vaddr() + 0x400, buffers.paddr() + 0x400, EP_RING_USABLE);
        Ok(Self {
            slot_id: 0, port_num: port, output, input, buffers, ep0, interrupt,
            endpoint: None, pending_trb: None, retiring: false,
            prev_kbd_keys: [0; 6], prev_kbd_mod: 0, super_combo_used: false,
            caps_lock: false, num_lock: true,
        })
    }

    fn data_phys(&self) -> u64 { self.buffers.paddr() + 0x800 }
    fn data_virt(&self) -> VirtAddr { self.buffers.vaddr() + 0x800 }
    pub(super) fn kind(&self) -> Option<HidDeviceKind> { self.endpoint.as_ref().map(|ep| ep.kind) }

    pub(super) unsafe fn arm(&mut self, dbbase: VirtAddr) {
        let Some(ep) = &self.endpoint else { return; };
        if self.retiring || self.pending_trb.is_some() {
            return;
        }
        let dci = ep.dci;
        let max_packet = ep.max_packet;
        let trb = self.interrupt.push(self.data_phys(), u32::from(max_packet),
            (TRB_TYPE_NORMAL << 10) | (1 << 5) | (1 << 2));
        self.pending_trb = Some(trb);
        ring_doorbell(dbbase, self.slot_id, u32::from(dci));
    }

    /// Accepts only the completion of the currently armed interrupt IN TRB.
    pub(super) unsafe fn finish_report(&mut self, event: &Event, out: &mut [u8; 64]) -> Option<usize> {
        let ep = self.endpoint.as_ref()?;
        if self.retiring || event.endpoint() != ep.dci || self.pending_trb != Some(event.parameter) {
            return None;
        }
        self.pending_trb = None;
        let residual = (event.status & 0x00ff_ffff) as usize;
        if !matches!(event.code(), COMP_SUCCESS | COMP_SHORT_PACKET) || residual > usize::from(ep.max_packet) {
            self.retiring = true;
            return None;
        }
        let len = usize::from(ep.max_packet) - residual;
        if len > out.len() { self.retiring = true; return None; }
        fence(Ordering::Acquire);
        core::ptr::copy_nonoverlapping(self.data_virt() as *const u8, out.as_mut_ptr(), len);
        Some(len)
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
            // Disable owns only the retiring slot. Keep its DMA pinned and
            // leave active HID/MSC transfer rings running on a missing reply.
            if opcode != TRB_TYPE_DISABLE_SLOT { self.stalled = true; }
            return Err("timeout esperando Command Completion");
        };
        let returned = event.slot();
        if event.code() != COMP_SUCCESS {
            return Err("comando rechazado por xHCI");
        }
        if returned == 0 || returned > self.max_slots || (slot != 0 && returned != slot) {
            if opcode != TRB_TYPE_DISABLE_SLOT { self.stalled = true; }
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
            if matches!(event.kind(), TRB_TYPE_PORT_STATUS_CHANGE | TRB_TYPE_TRANSFER_EVENT) {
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

unsafe fn control(ctx: &mut XhciRingCtx, slot: &mut XhciHidSlot, setup: u64, data_len: u16) -> Result<(), &'static str> {
    if data_len > 2048 { return Err("datos de control demasiado largos"); }
    let data = slot.data_phys();
    let trt = if data_len > 0 { 3 << 16 } else { 0 };
    let setup_trb = slot.ep0.stage(setup, 8, (TRB_TYPE_SETUP << 10) | trt | (1 << 6));
    if data_len > 0 {
        core::ptr::write_bytes(slot.data_virt() as *mut u8, 0, usize::from(data_len));
        slot.ep0.push(data, u32::from(data_len), (TRB_TYPE_DATA << 10) | (1 << 16));
    }
    let direction = if data_len > 0 { 0 } else { 1 << 16 };
    let status_trb = slot.ep0.push(0, 0, (TRB_TYPE_STATUS << 10) | direction | (1 << 5));
    setup_trb.publish();
    ring_doorbell(ctx.dbbase, slot.slot_id, 1);
    let event = wait_event(ctx, |ev| ev.kind() == TRB_TYPE_TRANSFER_EVENT
        && ev.slot() == slot.slot_id && ev.endpoint() == 1
        && (ev.parameter == status_trb || !matches!(ev.code(), COMP_SUCCESS | COMP_SHORT_PACKET)))
        .ok_or("timeout en transferencia de control")?;
    if event.parameter != status_trb || !matches!(event.code(), COMP_SUCCESS | COMP_SHORT_PACKET) {
        return Err("transferencia de control rechazada");
    }
    Ok(())
}

fn parse_boot_endpoint(buf: &[u8]) -> Option<BootEndpoint> {
    if buf.len() < 9 || buf[0] < 9 || buf[1] != 2 || buf[5] == 0 {
        return None;
    }
    let mut i = 0;
    let mut interface: Option<(u8, HidDeviceKind, bool)> = None;
    let mut gamepad_fallback: Option<BootEndpoint> = None;
    let mut report_len = 0;
    while i + 2 <= buf.len() {
        let len = usize::from(buf[i]);
        if len < 2 || i + len > buf.len() {
            break;
        }
        match buf[i + 1] {
            4 => {
                interface = None;
                report_len = 0;
                if len >= 9 && buf[i + 3] == 0 && buf[i + 5] == 3 {
                    if buf[i + 6] == 1 {
                        interface = match buf[i + 7] {
                            1 => Some((buf[i + 2], HidDeviceKind::Keyboard, true)),
                            2 => Some((buf[i + 2], HidDeviceKind::Mouse, true)),
                            _ => None,
                        };
                    } else if buf[i + 6] == 0 && buf[i + 7] == 0 {
                        interface = Some((buf[i + 2], HidDeviceKind::Gamepad, false));
                    }
                }
            }
            0x21 if len >= 6 => {
                let entries = usize::from(buf[i + 5]);
                if entries <= (len - 6) / 3 {
                    for entry in buf[i + 6..i + 6 + entries * 3].chunks_exact(3) {
                        if entry[0] == 0x22 { report_len = u16::from_le_bytes([entry[1], entry[2]]); }
                    }
                }
            }
            5 if len >= 7 => {
                if let Some((iface, kind, is_boot)) = interface {
                    let address = buf[i + 2];
                    let number = address & 0xf;
                    let max_packet = u16::from_le_bytes([buf[i + 4], buf[i + 5]]) & 0x7ff;
                    let min = match kind {
                        HidDeviceKind::Keyboard => 8,
                        HidDeviceKind::Mouse => 3,
                        HidDeviceKind::Gamepad => 4,
                    };
                    if address & 0x80 != 0 && number != 0 && buf[i + 3] & 3 == 3
                        && (min..=64).contains(&max_packet) && buf[i + 6] != 0
                        && (is_boot || (1..=2048).contains(&report_len))
                    {
                        let ep = BootEndpoint {
                            configuration: buf[5], interface: iface, kind, is_boot, report_len,
                            dci: number * 2 + 1, max_packet, interval: buf[i + 6],
                        };
                        if is_boot {
                            return Some(ep);
                        } else if gamepad_fallback.is_none() {
                            gamepad_fallback = Some(ep);
                        }
                    }
                }
            }
            _ => {}
        }
        i += len;
    }
    gamepad_fallback
}

unsafe fn configure_slot(ctx: &mut XhciRingCtx, slot: &mut XhciHidSlot, speed: u8) -> Result<Option<MscEndpoints>, &'static str> {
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

    control(ctx, slot, (8u64 << 48) | 0x0100_0680, 8)?;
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
    control(ctx, slot, (9u64 << 48) | 0x0200_0680, 9)?;
    fence(Ordering::Acquire);
    let descriptor = slot.data_virt() as *const u8;
    let total = u16::from_le_bytes([core::ptr::read_volatile(descriptor.add(2)),
        core::ptr::read_volatile(descriptor.add(3))]);
    if !(9..=2048).contains(&total) {
        return Err("longitud invalida del descriptor USB");
    }
    control(ctx, slot, (u64::from(total) << 48) | 0x0200_0680, total)?;
    fence(Ordering::Acquire);
    let descriptor = core::slice::from_raw_parts(slot.data_virt() as *const u8, usize::from(total));
    if let Some(endpoint) = parse_boot_endpoint(descriptor) {
        control(ctx, slot, (u64::from(endpoint.configuration) << 16) | 0x0900, 0)?;
        if endpoint.is_boot {
            control(ctx, slot, (u64::from(endpoint.interface) << 32) | 0x0b21, 0)?;
        }
        if endpoint.kind == HidDeviceKind::Gamepad {
            let setup = (u64::from(endpoint.report_len) << 48) | (u64::from(endpoint.interface) << 32) | 0x2200_0681;
            control(ctx, slot, setup, endpoint.report_len)?;
            fence(Ordering::Acquire);
            let report = core::slice::from_raw_parts(slot.data_virt() as *const u8, usize::from(endpoint.report_len));
            if !super::hid_gamepad::is_gamepad_report_descriptor(report) { return Err("HID sin uso de gamepad o joystick"); }
        }

        core::ptr::write_bytes(input as *mut u8, 0, slot.input.size_bytes());
        core::ptr::write_volatile((input + 4) as *mut u32, 1 | (1 << endpoint.dci));
        fence(Ordering::Acquire);
        core::ptr::copy_nonoverlapping(slot.output.vaddr() as *const u8, slot_ctx as *mut u8, ctx.ctx_size);
        let dw0 = core::ptr::read_volatile(slot_ctx as *const u32);
        core::ptr::write_volatile(slot_ctx as *mut u32, (dw0 & !(0x1f << 27)) | (u32::from(endpoint.dci) << 27));
        let interval = if speed >= 3 {
            u32::from(endpoint.interval.clamp(1, 16) - 1)
        } else {
            (u32::from(endpoint.interval) * 8).ilog2().min(10)
        };
        let ep = input + (u64::from(endpoint.dci) + 1) * cs;
        let mps = u32::from(endpoint.max_packet);
        core::ptr::write_volatile(ep as *mut u32, interval << 16);
        core::ptr::write_volatile((ep + 4) as *mut u32, (3 << 1) | (7 << 3) | (mps << 16));
        write_mmio_u64(ep + 8, (slot.buffers.paddr() + 0x400) | 1);
        core::ptr::write_volatile((ep + 16) as *mut u32, mps | (mps << 16));
        ctx.command(slot.input.paddr(), TRB_TYPE_CONFIGURE_ENDPOINT, slot.slot_id)?;
        if endpoint.kind == HidDeviceKind::Gamepad { super::hid_gamepad::set_connected(true); }
        crate::early_println!(
            "[ostd::bus::xhci::hid] Puerto {} -> Slot {} (Speed={}) enumerado: {} (Usage={:#04x}, DCI={}, MaxPkt={})",
            slot.port_num, slot.slot_id, speed, endpoint.kind.label(), endpoint.kind.usage_id(),
            endpoint.dci, endpoint.max_packet
        );
        slot.endpoint = Some(endpoint);
        return Ok(None);
    }

    if let Some(msc_ep) = parse_msc_endpoints(descriptor) {
        return Ok(Some(msc_ep));
    }
    Err("interfaz sin HID Boot ni Mass Storage BOT")
}

unsafe fn configure_msc_endpoints(
    ctx: &mut XhciRingCtx,
    slot: &mut XhciHidSlot,
    msc_ep: MscEndpoints,
    bulk_frame: &VmFrame,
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
    write_mmio_u64(ep_out + 8, bulk_frame.paddr() | 1);
    core::ptr::write_volatile((ep_out + 16) as *mut u32, 512);

    // Bulk IN Endpoint Context (EP Type = 6)
    let ep_in = input + (u64::from(msc_ep.bulk_in_dci) + 1) * cs;
    core::ptr::write_volatile((ep_in + 4) as *mut u32, (3 << 1) | (6 << 3) | (u32::from(msc_ep.bulk_in_mps) << 16));
    write_mmio_u64(ep_in + 8, (bulk_frame.paddr() + 0x400) | 1);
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
        return Err("Slot ID en uso o aislado");
    }
    slot.slot_id = id;
    core::ptr::write_volatile((ctx.dcbaa_vaddr + u64::from(id) * 8) as *mut u64, slot.output.paddr());
    match configure_slot(ctx, &mut slot, speed) {
        Ok(None) => {
            slots.push(slot);
            Ok(())
        }
        Ok(Some(msc_ep)) if msc_slot.is_none() => {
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
            let configured = configure_msc_endpoints(ctx, &mut slot, msc_ep, &bulk_frame);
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
