//! Serialized xHCI event draining and USB HID input delivery.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::bus::pcie::DiscoveredUsbDevice;
use crate::mm::PhysAddr;
use crate::sync::{IoMutex, SpinLock};
use super::msc::{self, MscDevice};
use super::xhci_enum::{port_status, HidDeviceKind};
use super::xhci_init::{halt_confirmed, request_halt, status, Controller, FATAL_STATUS, HALT_TIMEOUT_MS};
use super::xhci_regs::{COMP_SUCCESS, PORTSC_CCS, REG_USBSTS, TRB_TYPE_CMD_COMPLETION,
    TRB_TYPE_TRANSFER_EVENT, XHCI_TX_TIMEOUT_MS};
use super::{UsbControllerKind, UsbControllerTelemetry, USB_INITIALIZED};

pub use super::hid::{decode_hid_boot_keycode, parse_hid_mouse_report, process_hid_boot_report};
use super::hid::{handle_hid_kbd_report, HidMouseReport};

const DRAIN_BUDGET: usize = 16;
const HID_BUFFER_CAPACITY: usize = 256;

static CLAIMED: AtomicBool = AtomicBool::new(false);
static MSI_IRQS: AtomicU64 = AtomicU64::new(0);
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
}

static DRIVER: IoMutex<Option<Driver>> = IoMutex::new(None);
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
    MSI_IRQS.fetch_add(1, Ordering::Relaxed);
}

pub fn init_xhci(usb: &DiscoveredUsbDevice) -> UsbControllerTelemetry {
    let mut controller = Controller::new(usb);
    let claimed = CLAIMED.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok();
    if claimed {
        // SAFETY: The PCI probe enabled MMIO and this CPU owns the controller through init.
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
    if claimed {
        let release = controller.halted && controller.dma.is_none();
        let msc_ready = !controller.halted && controller.dma.as_ref().is_some_and(|dma| dma.msc.is_some());
        *DRIVER.lock() = Some(Driver { controller, disable: None, disable_event: None });
        if msc_ready {
            msc::publish_online();
        }
        if release {
            CLAIMED.store(false, Ordering::Release);
        }
    }
    telemetry
}

struct InputBatch {
    keys: [(u8, u8); 6 * DRAIN_BUDGET],
    key_count: usize,
    gui: [u16; 7 * DRAIN_BUDGET],
    gui_count: usize,
    mouse: [HidMouseReport; DRAIN_BUDGET + 1],
    mouse_count: usize,
}

impl InputBatch {
    fn new() -> Self {
        Self {
            keys: [(0, 0); 6 * DRAIN_BUDGET],
            key_count: 0,
            gui: [0; 7 * DRAIN_BUDGET],
            gui_count: 0,
            mouse: [HidMouseReport::default(); DRAIN_BUDGET + 1],
            mouse_count: 0,
        }
    }

    fn emit(&self) {
        for &(modifier, key) in &self.keys[..self.key_count] {
            decode_hid_boot_keycode(modifier, key);
        }
        for &ev in &self.gui[..self.gui_count] {
            crate::arch::x86_64::keyboard::push_gui_event(ev);
        }
        for m in &self.mouse[..self.mouse_count] {
            crate::arch::mouse::inject_usb_hid_report(m.buttons, m.dx, m.dy, m.wheel);
        }
    }

    fn mouse(&mut self, mouse: HidMouseReport) {
        self.mouse[self.mouse_count] = mouse;
        self.mouse_count += 1;
    }
}

impl Driver {
    unsafe fn drain(&mut self, input: &mut InputBatch) {
        let controller = &mut self.controller;
        let Some(dma) = controller.dma.as_mut() else { return; };
        let op = dma.rings.opbase;
        if let Some(deadline) = controller.halting {
            if halt_confirmed(op) {
                controller.dma = None;
                controller.halting = None;
            } else if crate::time::tsc_expired(deadline) {
                controller.halting = None;
                controller.quarantine_dma();
            }
            return;
        }
        if controller.halted {
            return;
        }

        let ir0 = dma.rings.ir0;
        let op_status = status(op);
        if op_status & (1 << 3) != 0 {
            core::ptr::write_volatile((op + REG_USBSTS) as *mut u32, 1 << 3);
        }
        let iman = core::ptr::read_volatile(ir0 as *const u32);
        if iman & 1 != 0 {
            core::ptr::write_volatile(ir0 as *mut u32, (iman & 2) | 1);
        }

        let mut fault = dma.rings.stalled || op_status & (FATAL_STATUS | 1) != 0;
        for _ in 0..DRAIN_BUDGET {
            if fault {
                break;
            }
            let Some(event) = self.disable_event.take().or_else(|| dma.rings.events.pop()) else { break; };
            match event.kind() {
                TRB_TYPE_CMD_COMPLETION => {
                    if self.disable.as_ref().is_some_and(|pending| pending.trb == event.parameter) {
                        if event.code() == COMP_SUCCESS && event.slot() != 0
                            && self.disable.as_ref().is_some_and(|pending| pending.slot == event.slot())
                        {
                            dma.rings.clear_slot(event.slot());
                            dma.slots.retain(|slot| slot.slot_id != event.slot());
                            if dma.msc.as_ref().is_some_and(|msc| msc.slot_id == event.slot()) {
                                dma.msc = None;
                            }
                            self.disable = None;
                            crate::early_println!("[ostd::bus::xhci] Disable Slot completado (Slot={})", event.slot());
                        } else {
                            fault = true;
                        }
                    }
                }
                TRB_TYPE_TRANSFER_EVENT => {
                    let Some(slot) = dma.slots.iter_mut().find(|slot| slot.slot_id == event.slot()) else { continue; };
                    let mut report = [0; 64];
                    let Some(len) = slot.finish_report(&event, &mut report) else { continue; };
                    slot.arm(dma.rings.dbbase);
                    match slot.kind() {
                        Some(HidDeviceKind::Keyboard) if len == 8 => {
                            KBD_EVENTS.fetch_add(1, Ordering::Relaxed);
                            handle_hid_kbd_report(slot, &report[..len], &mut input.keys,
                                &mut input.key_count, &mut input.gui, &mut input.gui_count);
                        }
                        Some(HidDeviceKind::Mouse) => {
                            if let Some(mouse) = parse_hid_mouse_report(&report[..len]) {
                                MOUSE_EVENTS.fetch_add(1, Ordering::Relaxed);
                                input.mouse(mouse);
                            }
                        }
                        Some(HidDeviceKind::Gamepad) => {
                            super::hid_gamepad::on_usb_hid_report(&report[..len]);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        dma.rings.events.acknowledge(ir0);
        for slot in &mut dma.slots {
            if !slot.retiring && port_status(op, slot.port_num) & PORTSC_CCS == 0 {
                slot.retiring = true;
            }
        }
        if let Some(msc) = dma.msc.as_mut() {
            if port_status(op, msc.port_num) & PORTSC_CCS == 0 {
                msc.retiring = true;
            }
            if msc.retiring {
                msc::set_offline();
            }
        }
        if fault || self.disable.as_ref().is_some_and(|p| crate::time::tsc_expired(p.deadline)) {
            if dma.slots.iter().any(|slot| slot.kind() == Some(HidDeviceKind::Mouse)) {
                input.mouse(HidMouseReport::default());
            }
            msc::set_offline();
            if dma.slots.iter().any(|slot| slot.kind() == Some(HidDeviceKind::Gamepad)) {
                super::hid_gamepad::set_connected(false);
            }
            request_halt(op);
            controller.halted = true;
            controller.halting = Some(crate::time::tsc_deadline_ms(HALT_TIMEOUT_MS));
            crate::early_println!("[ostd::bus::xhci] Detenido por error de controlador o de Disable Slot.");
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
                if slot.kind() == Some(HidDeviceKind::Mouse) {
                    input.mouse(HidMouseReport::default());
                }
                if slot.kind() == Some(HidDeviceKind::Gamepad)
                    && !dma.slots.iter().any(|other| !other.retiring && other.kind() == Some(HidDeviceKind::Gamepad))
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
}

/// Try-lock from all pollers. Hardware events are drained in bounded batches,
/// and PS/2 and TTY input is published after releasing the controller lock.
pub fn poll_xhci_events() {
    if !USB_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let Some(_drain) = DRAIN.try_lock() else { return; };
    let mut input = InputBatch::new();
    if let Some(mut guard) = DRIVER.try_lock() {
        if let Some(driver) = guard.as_mut() {
            unsafe { driver.drain(&mut input); }
        }
    }
    input.emit();
}

pub fn poll_ports() -> (u8, u8) {
    DRIVER.lock().as_ref().map_or((0, 0), |driver| {
        (driver.controller.max_ports, driver.controller.active_ports)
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
    let mut report = [0u8; 64];
    let Some(len) = slot.finish_report(ev, &mut report) else { return; };
    slot.arm(dbbase);
    match slot.kind() {
        Some(HidDeviceKind::Keyboard) if len == 8 => {
            KBD_EVENTS.fetch_add(1, Ordering::Relaxed);
            handle_hid_kbd_report(
                slot,
                &report[..len],
                &mut input.keys,
                &mut input.key_count,
                &mut input.gui,
                &mut input.gui_count,
            );
        }
        Some(HidDeviceKind::Mouse) => {
            if let Some(mouse) = parse_hid_mouse_report(&report[..len]) {
                if input.mouse_count < input.mouse.len() {
                    MOUSE_EVENTS.fetch_add(1, Ordering::Relaxed);
                    input.mouse(mouse);
                }
            }
        }
        Some(HidDeviceKind::Gamepad) => {
            super::hid_gamepad::on_usb_hid_report(&report[..len]);
        }
        _ => {}
    }
}

fn with_msc(
    f: impl FnOnce(&mut MscDevice, &mut super::xhci_enum::XhciRingCtx, &mut dyn FnMut(&super::xhci_regs::Event))
        -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let _drain = DRAIN.lock();
    let mut input = InputBatch::new();
    let result = {
        let mut guard = DRIVER.lock();
        let driver = guard.as_mut().ok_or("xHCI no inicializado")?;
        if driver.controller.halted {
            return Err("xHCI detenido");
        }
        let dma = driver.controller.dma.as_mut().ok_or("xHCI DMA no disponible")?;
        let msc = dma.msc.as_mut().filter(|msc| !msc.retiring).ok_or("USB Mass Storage no presente")?;
        if port_status(dma.rings.opbase, msc.port_num) & PORTSC_CCS == 0 {
            msc.retiring = true;
            msc::set_offline();
            return Err("USB Mass Storage desconectado");
        }
        let dbbase = dma.rings.dbbase;
        let mut on_event = |ev: &super::xhci_regs::Event| {
            if ev.kind() == TRB_TYPE_CMD_COMPLETION
                && driver.disable.as_ref().is_some_and(|pending| pending.trb == ev.parameter)
            {
                driver.disable_event = Some(*ev);
            } else {
                unsafe { dispatch_other_event(&mut dma.slots, dbbase, ev, &mut input); }
            }
        };
        let result = f(msc, &mut dma.rings, &mut on_event);
        if msc.retiring {
            msc::set_offline();
        }
        result
    };
    input.emit();
    result
}

pub(super) fn msc_read_sectors(lba: u64, count: usize, dst: &mut [u8]) -> Result<(), &'static str> {
    with_msc(|msc, ctx, mut on_event| unsafe { msc.read_sectors_inner(ctx, lba, count, dst, &mut on_event) })
}

pub(super) fn msc_write_sectors(lba: u64, count: usize, src: &[u8]) -> Result<(), &'static str> {
    with_msc(|msc, ctx, mut on_event| unsafe { msc.write_sectors_inner(ctx, lba, count, src, &mut on_event) })
}

pub(super) fn msc_synchronize_cache() -> Result<(), &'static str> {
    with_msc(|msc, ctx, mut on_event| unsafe { msc.synchronize_cache_inner(ctx, &mut on_event) })
}

pub fn snapshot() -> XhciTelemetry {
    let guard = DRIVER.lock();
    let Some(driver) = guard.as_ref() else {
        return XhciTelemetry { halted: true, ..XhciTelemetry::default() };
    };
    let ctrl = &driver.controller;
    let (mut kbd, mut mouse) = (0, 0);
    if let Some(dma) = ctrl.dma.as_ref().filter(|_| !ctrl.halted) {
        for slot in &dma.slots {
            match slot.kind().filter(|_| !slot.retiring) {
                Some(HidDeviceKind::Keyboard) => kbd += 1,
                Some(HidDeviceKind::Mouse) => mouse += 1,
                Some(HidDeviceKind::Gamepad) | None => {}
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
