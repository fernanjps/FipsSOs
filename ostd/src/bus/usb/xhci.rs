//! Serialized xHCI event draining and USB HID input delivery.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::bus::pcie::DiscoveredUsbDevice;
use crate::mm::PhysAddr;
use crate::sync::{IoMutex, SpinLock};
use super::msc::{self, MscDevice};
use super::xhci_enum::{enumerate_port, port_status, HidDeviceKind};
use super::xhci_init::{halt_confirmed, request_halt, status, Controller, FATAL_STATUS, HALT_TIMEOUT_MS};
use super::xhci_regs::{clear_irq_pending, COMP_SUCCESS, PORTSC_CCS, PORTSC_PED, PORTSC_RW1C_MASK,
    PORT_REG_STRIDE, REG_PORT_BASE, TRB_TYPE_CMD_COMPLETION, TRB_TYPE_PORT_STATUS_CHANGE,
    TRB_TYPE_TRANSFER_EVENT, XHCI_TX_TIMEOUT_MS};
use super::{UsbControllerKind, UsbControllerTelemetry, USB_INITIALIZED};

pub use super::hid::{
    decode_hid_boot_keycode, decode_hid_boot_keycode_with_locks, parse_hid_mouse_report,
    process_hid_boot_report,
};
use super::hid::{handle_hid_kbd_report, HidMouseReport};

const DRAIN_BUDGET: usize = 16;
const HID_BUFFER_CAPACITY: usize = 256;

static MSI_IRQS: AtomicU64 = AtomicU64::new(0);
static XHCI_IRQ_EPOCH: AtomicU64 = AtomicU64::new(0);
static HOTPLUG_EVENTS: AtomicU64 = AtomicU64::new(0);
static KBD_EVENTS: AtomicU64 = AtomicU64::new(0);
static MOUSE_EVENTS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, Default)]
pub struct XhciTelemetry {
    pub present: bool,
    pub vendor_id: u16,
    pub device_id: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub bar0_phys: PhysAddr,
    pub version: u16,
    pub max_slots: u8,
    pub max_ports: u8,
    pub active_ports: u8,
    pub hid_keyboards: u8,
    pub hid_mice: u8,
    pub hid_kbd_events: u64,
    pub hid_mouse_events: u64,
    pub hid_total_events: u64,
    pub msi_irqs: u64,
    pub halted: bool,
}

struct PendingDisable {
    slot: u8,
    trb: u64,
    deadline: u64,
}

struct Driver {
    controller: Controller,
    disable: Option<PendingDisable>,
    disable_event: Option<super::xhci_regs::Event>,
    pending_hotplug_mask: u64,
}

// Append only during single-owner boot. Take the entire controller out for
// sleeping operations. Pollers skip the vacant index and drain other rings.
static DRIVERS: IoMutex<Vec<Option<Driver>>> = IoMutex::new(Vec::new());
static HOTPLUG_BUSY: AtomicBool = AtomicBool::new(false);
// Serialize publishing input as well as reading events, so two CPUs cannot reorder reports.
static DRAIN: IoMutex<()> = IoMutex::new(());

struct TtyQueue {
    bytes: [u8; HID_BUFFER_CAPACITY],
    head: usize,
    len: usize,
}

static TTY: SpinLock<TtyQueue> = SpinLock::new(TtyQueue {
    bytes: [0; HID_BUFFER_CAPACITY], head: 0, len: 0,
});

/// The MSI handler never takes controller or input queue locks.
pub fn on_msi_irq() {
    XHCI_IRQ_EPOCH.fetch_add(1, Ordering::Release);
    MSI_IRQS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub(super) fn irq_epoch_ref() -> &'static AtomicU64 {
    &XHCI_IRQ_EPOCH
}

#[inline]
pub fn hotplug_events() -> u64 {
    HOTPLUG_EVENTS.load(Ordering::Relaxed)
}

pub(super) fn init_xhci(usb: &DiscoveredUsbDevice) -> UsbControllerTelemetry {
    let mut controller = Controller::new(usb);
    // Keep independent DCBAA, command/event rings and slot namespaces per PCI function.
    let reserved = {
        let mut drivers = DRIVERS.lock();
        !drivers.iter().flatten().any(|d| {
            let other = d.controller.usb;
            let bdf = other.dev;
            (bdf.bus, bdf.device, bdf.function) == (usb.dev.bus, usb.dev.device, usb.dev.function)
                || (usb.bar0_phys < other.bar0_phys.saturating_add(other.bar0_size as u64)
                    && other.bar0_phys < usb.bar0_phys.saturating_add(usb.bar0_size as u64))
        }) && drivers.try_reserve(1).is_ok()
    };
    if !reserved {
        crate::early_println!("[ostd::bus::xhci] Controlador duplicado o sin memoria");
    } else {
        // SAFETY: USB init is single-owner and the BAR is exclusive. start
        // validates register bounds and retains DMA until a confirmed halt.
        if let Err(reason) = unsafe { controller.start() } {
            crate::early_println!("[ostd::bus::xhci] Inicializacion detenida: {}", reason);
        }
    }

    let telemetry = UsbControllerTelemetry {
        kind: UsbControllerKind::Xhci,
        bus: usb.dev.bus,
        device: usb.dev.device,
        function: usb.dev.function,
        vendor_id: usb.dev.vendor_id,
        device_id: usb.dev.device_id,
        bar0_phys: usb.bar0_phys,
        version: controller.version,
        max_ports: controller.max_ports,
        active_ports: controller.active_ports,
        halted: controller.halted,
    };
    if controller.dma.is_some() {
        let msc_ready = !controller.halted && controller.dma.as_ref().is_some_and(|dma| dma.msc.is_some());
        DRIVERS.lock().push(Some(Driver {
            controller,
            disable: None,
            disable_event: None,
            pending_hotplug_mask: 0,
        }));
        if msc_ready {
            msc::publish_online();
        }
    }
    telemetry
}

struct InputBatch {
    keys: [(u8, u8, bool, bool); 6 * DRAIN_BUDGET],
    key_count: usize,
    gui: [u16; 7 * DRAIN_BUDGET],
    gui_count: usize,
    mouse: [HidMouseReport; DRAIN_BUDGET + 1],
    mouse_count: usize,
}

impl InputBatch {
    fn new() -> Self {
        Self {
            keys: [(0, 0, false, true); 6 * DRAIN_BUDGET],
            key_count: 0,
            gui: [0; 7 * DRAIN_BUDGET],
            gui_count: 0,
            mouse: [HidMouseReport::default(); DRAIN_BUDGET + 1],
            mouse_count: 0,
        }
    }

    fn emit(&self) {
        for &(modifier, key, caps, num) in &self.keys[..self.key_count] {
            decode_hid_boot_keycode_with_locks(modifier, key, caps, num);
        }
        for &ev in &self.gui[..self.gui_count] {
            crate::arch::x86_64::keyboard::push_gui_event(ev);
        }
        for m in &self.mouse[..self.mouse_count] {
            crate::arch::mouse::inject_usb_hid_report(m.buttons, m.dx, m.dy, m.wheel);
        }
    }

    fn mouse(&mut self, mouse: HidMouseReport) {
        if let Some(dst) = self.mouse.get_mut(self.mouse_count) {
            *dst = mouse;
            self.mouse_count += 1;
        }
    }
}

impl Driver {
    unsafe fn drain(&mut self, input: &mut InputBatch) {
        let controller = &mut self.controller;
        let Some(dma) = controller.dma.as_mut() else { return; };
        let op = dma.rings.opbase;
        if let Some(deadline) = controller.halting {
            if halt_confirmed(op) {
                controller.release_halted();
            } else if crate::time::tsc_expired(deadline) {
                controller.halting = None;
                controller.quarantine_dma();
            }
            return;
        }
        if controller.halted {
            // A late halt can release a previously quarantined startup allocation.
            if halt_confirmed(op) { controller.release_halted(); }
            return;
        }

        let ir0 = dma.rings.ir0;
        let op_status = status(op);
        clear_irq_pending(op, ir0);

        let mut fault = dma.rings.stalled || op_status & (FATAL_STATUS | 1) != 0;
        let mut isolated_disable_slot: Option<u8> = None;
        for _ in 0..DRAIN_BUDGET {
            if fault {
                break;
            }
            let Some(event) = self.disable_event.take().or_else(|| dma.rings.events.next_for_drain()) else { break; };
            match event.kind() {
                TRB_TYPE_CMD_COMPLETION => {
                    if let Some(pending) = self.disable.as_ref().filter(|p| p.trb == event.parameter) {
                        let target_slot = pending.slot;
                        if event.code() == COMP_SUCCESS && event.slot() == target_slot && target_slot != 0 {
                            dma.rings.clear_slot(target_slot);
                            dma.slots.retain(|slot| slot.slot_id != target_slot);
                            if dma.msc.as_ref().is_some_and(|msc| msc.slot_id == target_slot) {
                                dma.msc = None;
                            }
                            self.disable = None;
                            crate::early_println!("[ostd::bus::xhci] Disable Slot completado (Slot={})", target_slot);
                        } else {
                            // Isolate failing slot instead of halting the entire xHCI controller.
                            isolated_disable_slot = Some(target_slot);
                            self.disable = None;
                        }
                    }
                }
                TRB_TYPE_TRANSFER_EVENT => {
                    dispatch_other_event(&mut dma.slots, dma.rings.dbbase, &event, input);
                }
                TRB_TYPE_PORT_STATUS_CHANGE => {
                    let port_id = ((event.parameter >> 24) & 0xFF) as u8;
                    HOTPLUG_EVENTS.fetch_add(1, Ordering::Relaxed);
                    if port_id >= 1 && port_id <= controller.max_ports {
                        let reg = (op + REG_PORT_BASE + u64::from(port_id - 1) * PORT_REG_STRIDE) as *mut u32;
                        let ps = core::ptr::read_volatile(reg);
                        core::ptr::write_volatile(reg, (ps & !(PORTSC_PED | PORTSC_RW1C_MASK)) | (ps & PORTSC_RW1C_MASK));
                        if (ps & PORTSC_CCS) == 0 {
                            for s in &mut dma.slots {
                                if s.port_num == port_id && !s.retiring {
                                    s.retiring = true;
                                }
                            }
                            if let Some(m) = dma.msc.as_mut() {
                                if m.port_num == port_id && !m.retiring {
                                    m.retiring = true;
                                    msc::set_offline();
                                }
                            }
                        } else if port_id <= 64 && ps & (1 << 17) != 0 {
                            // Only CSC signals a new attach. A port reset completion
                            // must not re-probe an unsupported or failed function.
                            self.pending_hotplug_mask |= 1u64 << (port_id - 1);
                        }
                    }
                }
                _ => {}
            }
        }
        dma.rings.events.acknowledge(ir0);
        if isolated_disable_slot.is_none()
            && self.disable.as_ref().is_some_and(|p| crate::time::tsc_expired(p.deadline))
        {
            if let Some(p) = self.disable.take() {
                // The command may still be in flight. Never recycle its TRB.
                dma.rings.stalled = true;
                fault = true;
                isolated_disable_slot = Some(p.slot);
            }
        }
        if let Some(bad_slot) = isolated_disable_slot {
            if let Some(pos) = dma.slots.iter().position(|s| s.slot_id == bad_slot) {
                let mut s = dma.slots.remove(pos);
                s.retiring = true;
                dma.quarantined_slots.push(s);
            }
            if dma.msc.as_ref().is_some_and(|m| m.slot_id == bad_slot) {
                if let Some(mut m) = dma.msc.take() {
                    m.retiring = true;
                    dma.quarantined_msc.push(m);
                }
            }
            crate::early_println!(
                "[ostd::bus::xhci] Disable Slot fallo/timeout (Slot={}); DMA del slot aislado.",
                bad_slot
            );
        }
        for slot in &mut dma.slots {
            if !slot.retiring && port_status(op, slot.port_num) & PORTSC_CCS == 0 {
                slot.retiring = true;
            }
            if let Some(net) = &mut slot.net {
                // Retire via Disable Slot. A deadline never transfers DMA ownership.
                if net.tx_expired() { slot.retiring = true; }
                if fault || slot.retiring { net.offline(); }
                else { net.pump(dma.rings.dbbase, slot.slot_id); }
            }
        }
        if let Some(msc) = dma.msc.as_mut() {
            if !msc.retiring && port_status(op, msc.port_num) & PORTSC_CCS == 0 {
                msc.retiring = true;
                msc::set_offline();
            }
        }
        if fault {
            if dma.slots.iter().any(|slot| slot.has(HidDeviceKind::Mouse)) {
                input.mouse(HidMouseReport::default());
            }
            if dma.msc.as_ref().is_some_and(|m| !m.retiring) { msc::set_offline(); }
            if dma.slots.iter().any(|slot| slot.has(HidDeviceKind::Gamepad)) {
                super::hid_gamepad::set_connected(false);
            }
            request_halt(op);
            controller.halted = true;
            controller.halting = Some(crate::time::tsc_deadline_ms(HALT_TIMEOUT_MS));
            crate::early_println!("[ostd::bus::xhci] Detenido por error fatal del controlador xHCI.");
        } else if self.disable.is_none() {
            if let Some(msc) = dma.msc.as_ref().filter(|msc| msc.retiring) {
                if port_status(op, msc.port_num) & PORTSC_CCS == 0 {
                    controller.active_ports = controller.active_ports.saturating_sub(1);
                }
                self.disable = Some(PendingDisable {
                    slot: msc.slot_id, trb: dma.rings.queue_disable(msc.slot_id),
                    deadline: crate::time::tsc_deadline_ms(XHCI_TX_TIMEOUT_MS),
                });
            } else if let Some(slot) = dma.slots.iter().find(|slot| slot.retiring) {
                if port_status(op, slot.port_num) & PORTSC_CCS == 0 {
                    controller.active_ports = controller.active_ports.saturating_sub(1);
                }
                if slot.has(HidDeviceKind::Mouse) {
                    input.mouse(HidMouseReport::default());
                }
                if slot.has(HidDeviceKind::Gamepad)
                    && !dma.slots.iter().any(|other| !other.retiring && other.has(HidDeviceKind::Gamepad))
                {
                    super::hid_gamepad::set_connected(false);
                }
                let trb = dma.rings.queue_disable(slot.slot_id);
                self.disable = Some(PendingDisable {
                    slot: slot.slot_id, trb, deadline: crate::time::tsc_deadline_ms(XHCI_TX_TIMEOUT_MS),
                });
            }
        }
    }

    unsafe fn service_hotplug(&mut self) {
        let controller = &mut self.controller;
        let Some(dma) = controller.dma.as_mut() else { return; };
        if controller.halted || self.disable.is_some() || dma.rings.stalled
            || dma.slots.iter().any(|s| s.retiring)
            || dma.msc.as_ref().is_some_and(|m| m.retiring)
        {
            return;
        }
        let op = dma.rings.opbase;
        for slot in &mut dma.slots {
            if slot.net.as_ref().is_some_and(|n| n.stalled != 0)
                && super::net::recover(&mut dma.rings, slot).is_err() {
                slot.retiring = true;
                if let Some(net) = &mut slot.net { net.offline(); }
                return;
            }
        }
        if self.pending_hotplug_mask != 0 {
            let bit = self.pending_hotplug_mask.trailing_zeros() as u8;
            self.pending_hotplug_mask &= !(1u64 << bit);
            let port = bit + 1;
            let already_bound = dma.slots.iter().any(|s| s.port_num == port && !s.retiring)
                || dma.msc.as_ref().is_some_and(|m| m.port_num == port && !m.retiring);
            let isolated = dma.quarantined_slots.iter().any(|s| s.port_num == port)
                || dma.quarantined_msc.iter().any(|m| m.port_num == port);
            if !isolated && !already_bound && port <= controller.max_ports && (port_status(op, port) & PORTSC_CCS) != 0 {
                let prev_slots = dma.slots.len();
                let had_msc = dma.msc.is_some();
                if enumerate_port(
                    &mut dma.rings, port, &mut dma.slots, &mut dma.msc,
                    &mut dma.quarantined_slots, &mut dma.quarantined_msc,
                ).is_ok() {
                    controller.active_ports = controller.active_ports.saturating_add(1);
                    for slot in &mut dma.slots[prev_slots..] {
                        slot.arm(dma.rings.dbbase);
                    }
                    if !had_msc && dma.msc.is_some() {
                        msc::publish_online();
                    }
                    crate::early_println!("[ostd::bus::xhci] Hot-plug enumerado en Puerto {}", port);
                }
            }
        }
    }
}

/// Port resets and control transfers may wait. Run only from a background
/// context, never from the bounded keyboard/mouse/network event drain.
pub(crate) fn service_hotplug() {
    if !USB_INITIALIZED.load(Ordering::Acquire) { return; }
    if HOTPLUG_BUSY.swap(true, Ordering::AcqRel) { return; }
    let count = DRIVERS.lock().len();
    for index in 0..count {
        let mut driver = {
            let mut drivers = DRIVERS.lock();
            let Some(entry) = drivers.get_mut(index) else { continue; };
            if !entry.as_ref().is_some_and(|d| d.pending_hotplug_mask != 0 ||
                d.controller.dma.as_ref().is_some_and(|dma|
                    dma.slots.iter().any(|s| s.net.as_ref().is_some_and(|n| n.stalled != 0)))) { continue; }
            let Some(driver) = entry.take() else { continue; };
            driver
        };
        // SAFETY: exclusive controller ownership, no table lock during port waits.
        unsafe { driver.service_hotplug(); }
        DRIVERS.lock()[index] = Some(driver);
    }
    HOTPLUG_BUSY.store(false, Ordering::Release);
}

/// Try-lock from all pollers. Hardware events are drained in bounded batches,
/// and PS/2 and TTY input is published after releasing the controller lock.
pub fn poll_xhci_events() {
    if !USB_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let Some(_drain) = DRAIN.try_lock() else { return; };
    // MSI is a hint. Poll every ring with its own budget, even when a
    // different controller delivered the interrupt or a ring is busy.
    let Some(guard) = DRIVERS.try_lock() else { return; };
    let count = guard.len();
    drop(guard);
    for index in 0..count {
        let mut input = InputBatch::new();
        if let Some(mut guard) = DRIVERS.try_lock() {
            if let Some(Some(driver)) = guard.get_mut(index) {
                // SAFETY: the table owns this controller. drain does not wait for MMIO.
                unsafe { driver.drain(&mut input); }
            }
        }
        input.emit();
    }
}

pub fn poll_ports() -> (u8, u8) {
    DRIVERS.lock().iter().flatten().fold((0u8, 0u8), |(max, active), d| {
        (max.saturating_add(d.controller.max_ports), active.saturating_add(d.controller.active_ports))
    })
}

pub fn push_hid_bytes(bytes: &[u8]) {
    let mut queue = TTY.lock();
    if bytes.len() <= HID_BUFFER_CAPACITY - queue.len {
        for &b in bytes {
            let tail = (queue.head + queue.len) % HID_BUFFER_CAPACITY;
            queue.bytes[tail] = b;
            queue.len += 1;
        }
    }
}

pub fn push_hid_byte(byte: u8) { push_hid_bytes(&[byte]); }

pub fn pop_hid_byte() -> Option<u8> {
    poll_xhci_events();
    let mut queue = TTY.lock();
    if queue.len == 0 {
        return None;
    }
    let byte = queue.bytes[queue.head];
    queue.head = (queue.head + 1) % HID_BUFFER_CAPACITY;
    queue.len -= 1;
    Some(byte)
}

unsafe fn dispatch_other_event(
    slots: &mut [super::xhci_enum::XhciHidSlot],
    dbbase: crate::mm::VirtAddr,
    ev: &super::xhci_regs::Event,
    input: &mut InputBatch,
) {
    if ev.kind() != TRB_TYPE_TRANSFER_EVENT {
        return;
    }
    let Some(slot) = slots.iter_mut().find(|s| s.slot_id == ev.slot()) else { return; };
    if slot.retiring { return; }
    if let Some(net) = &mut slot.net {
        if !net.finish(ev, dbbase, slot.slot_id) { slot.retiring = true; }
        return;
    }
    let mut report = [0u8; 64];
    let Some((index, len)) = slot.finish_report(ev, &mut report) else { return; };
    slot.arm(dbbase);
    let pipe = &mut slot.pipes[index];
    match pipe.kind {
        HidDeviceKind::Keyboard if len == 8 => {
            KBD_EVENTS.fetch_add(1, Ordering::Relaxed);
            handle_hid_kbd_report(
                pipe,
                &report[..len],
                &mut input.keys,
                &mut input.key_count,
                &mut input.gui,
                &mut input.gui_count,
            );
        }
        HidDeviceKind::Mouse => {
            if let Some(mouse) = parse_hid_mouse_report(&report[..len]) {
                if input.mouse_count < input.mouse.len() {
                    MOUSE_EVENTS.fetch_add(1, Ordering::Relaxed);
                    input.mouse(mouse);
                }
            }
        }
        HidDeviceKind::Gamepad => {
            super::hid_gamepad::on_usb_hid_report(&report[..len]);
        }
        _ => {}
    }
}

fn with_msc(
    f: impl FnOnce(&mut MscDevice, &mut super::xhci_enum::XhciRingCtx, &mut dyn FnMut(&super::xhci_regs::Event))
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
        let mut on_event = |ev: &super::xhci_regs::Event| {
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

pub(super) fn msc_read_sectors(lba: u64, count: usize, dst: &mut [u8]) -> Result<(), &'static str> {
    // SAFETY: with_msc grants exclusive access to the live slot and its DMA rings.
    with_msc(|msc, ctx, mut on_event| unsafe { msc.read_sectors_inner(ctx, lba, count, dst, &mut on_event) })
}

pub(super) fn msc_write_sectors(lba: u64, count: usize, src: &[u8]) -> Result<(), &'static str> {
    // SAFETY: with_msc grants exclusive access to the live slot and its DMA rings.
    with_msc(|msc, ctx, mut on_event| unsafe { msc.write_sectors_inner(ctx, lba, count, src, &mut on_event) })
}

pub(super) fn msc_synchronize_cache() -> Result<(), &'static str> {
    // SAFETY: with_msc grants exclusive access to the live slot and its DMA rings.
    with_msc(|msc, ctx, mut on_event| unsafe { msc.synchronize_cache_inner(ctx, &mut on_event) })
}

pub fn snapshot() -> XhciTelemetry {
    let guard = DRIVERS.lock();
    let Some(driver) = guard.iter().flatten().max_by_key(|d| (!d.controller.halted, d.controller.active_ports)) else {
        return XhciTelemetry { halted: true, ..XhciTelemetry::default() };
    };
    let ctrl = &driver.controller;
    let (mut kbd, mut mouse) = (0u8, 0u8);
    for d in guard.iter().flatten().filter(|d| !d.controller.halted) {
        if let Some(dma) = &d.controller.dma {
            for slot in dma.slots.iter().filter(|s| !s.retiring) {
                for pipe in &slot.pipes {
                    match pipe.kind {
                        HidDeviceKind::Keyboard => kbd = kbd.saturating_add(1),
                        HidDeviceKind::Mouse => mouse = mouse.saturating_add(1),
                        HidDeviceKind::Gamepad => {}
                    }
                }
            }
        }
    }
    let kbd_events = KBD_EVENTS.load(Ordering::Relaxed);
    let mouse_events = MOUSE_EVENTS.load(Ordering::Relaxed);
    let dev = ctrl.usb.dev;
    XhciTelemetry {
        present: true, vendor_id: dev.vendor_id, device_id: dev.device_id, bus: dev.bus,
        device: dev.device, function: dev.function, bar0_phys: ctrl.usb.bar0_phys,
        version: ctrl.version, max_slots: ctrl.max_slots, max_ports: ctrl.max_ports, active_ports: ctrl.active_ports,
        hid_keyboards: kbd, hid_mice: mouse, hid_kbd_events: kbd_events, hid_mouse_events: mouse_events,
        hid_total_events: kbd_events.saturating_add(mouse_events), msi_irqs: MSI_IRQS.load(Ordering::Relaxed),
        halted: ctrl.halted,
    }
}
