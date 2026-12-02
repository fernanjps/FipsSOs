//! xHCI USB 3.0 Host Controller Driver (`PCI Class 0x0C:0x03:0x30`).
//!
//! Manages controller reset (`USBCMD.HCRST`), DCBAA, Scratchpad Buffers, Command/Event Rings,
//! ERST, MSI vector `0x44`, root port HID Boot enumeration, and non-blocking Event Ring draining.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::bus::pcie::{DiscoveredUsbDevice, PciDevice};
use crate::mm::dma::VmFrame;
use crate::mm::{map_kernel_mmio, PhysAddr, VirtAddr};
use crate::sync::SpinLock;

pub use super::hid::{decode_hid_boot_keycode, handle_hid_kbd_report, parse_hid_mouse_report, process_hid_boot_report};
use super::xhci_enum::{arm_interrupt_in, enumerate_port, HidDeviceKind, XhciHidSlot, XhciRingCtx};
use super::xhci_regs::{
    perform_bios_handoff, write_mmio_u64, COMP_SHORT_PACKET, COMP_STALL, COMP_SUCCESS,
    COMP_USB_TX_ERR, EVENT_RING_ENTRIES, PORT_REG_STRIDE, PORTSC_CCS, PORTSC_PP, REG_CAP_VER,
    REG_CONFIG, REG_CRCR, REG_DBOFF, REG_DCBAAP, REG_HCCPARAMS1, REG_HCSPARAMS1, REG_HCSPARAMS2,
    REG_PORT_BASE, REG_RTSOFF, REG_USBCMD, REG_USBSTS, TRB_TYPE_TRANSFER_EVENT, XHCI_MMIO_SIZE,
};
use super::{UsbControllerKind, UsbControllerTelemetry, USB_CTRL_TIMEOUT_MS, USB_INITIALIZED};

const HID_BUFFER_CAPACITY: usize = 256;
const MAX_SCRATCHPAD_BUFS: usize = 64;

static XHCI_IRQ_PENDING: AtomicBool = AtomicBool::new(false);
static XHCI_MSI_IRQS: AtomicU64 = AtomicU64::new(0);
static XHCI_HID_KBD_EVENTS: AtomicU64 = AtomicU64::new(0);
static XHCI_HID_MOUSE_EVENTS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy)]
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

struct XhciState {
    pci_dev: Option<PciDevice>,
    bar0_phys: PhysAddr,
    capbase: VirtAddr,
    opbase: VirtAddr,
    rtbase: VirtAddr,
    dbbase: VirtAddr,
    version: u16,
    max_slots: u8,
    max_ports: u8,
    active_ports: u8,
    halted: bool,
    _dcbaa_frame: Option<VmFrame>,
    _scratchpad_array: Option<VmFrame>,
    _scratchpad_bufs: Vec<VmFrame>,
    _cmd_ring_frame: Option<VmFrame>,
    event_ring_frame: Option<VmFrame>,
    _erst_frame: Option<VmFrame>,
    event_dequeue_idx: usize,
    event_cycle_state: u32,
    hid_slots: Vec<XhciHidSlot>,
    hid_buf: [u8; HID_BUFFER_CAPACITY],
    hid_head: usize,
    hid_tail: usize,
    hid_len: usize,
}

impl XhciState {
    const fn new() -> Self {
        Self {
            pci_dev: None,
            bar0_phys: 0,
            capbase: 0,
            opbase: 0,
            rtbase: 0,
            dbbase: 0,
            version: 0,
            max_slots: 0,
            max_ports: 0,
            active_ports: 0,
            halted: true,
            _dcbaa_frame: None,
            _scratchpad_array: None,
            _scratchpad_bufs: Vec::new(),
            _cmd_ring_frame: None,
            event_ring_frame: None,
            _erst_frame: None,
            event_dequeue_idx: 0,
            event_cycle_state: 1,
            hid_slots: Vec::new(),
            hid_buf: [0; HID_BUFFER_CAPACITY],
            hid_head: 0,
            hid_tail: 0,
            hid_len: 0,
        }
    }

    fn push_byte(&mut self, b: u8) {
        if self.hid_len < HID_BUFFER_CAPACITY {
            self.hid_buf[self.hid_tail] = b;
            self.hid_tail = (self.hid_tail + 1) % HID_BUFFER_CAPACITY;
            self.hid_len += 1;
        }
    }

    fn pop_byte(&mut self) -> Option<u8> {
        if self.hid_len == 0 {
            return None;
        }
        let b = self.hid_buf[self.hid_head];
        self.hid_head = (self.hid_head + 1) % HID_BUFFER_CAPACITY;
        self.hid_len -= 1;
        Some(b)
    }
}

static XHCI_DRIVER: SpinLock<XhciState> = SpinLock::new(XhciState::new());

/// Lock-free xHCI MSI/MSI-X ISR hook (vector `0x44`).
pub fn on_msi_irq() {
    XHCI_IRQ_PENDING.store(true, Ordering::Release);
    XHCI_MSI_IRQS.fetch_add(1, Ordering::Relaxed);
}

/// Allocates xHCI Scratchpad Buffer Array and backing pages if `Max Scratchpad Bufs > 0`.
fn setup_scratchpads(dcbaa: &VmFrame, hcsparams2: u32) -> (Option<VmFrame>, Vec<VmFrame>) {
    let hi = ((hcsparams2 >> 21) & 0x1F) as usize;
    let lo = ((hcsparams2 >> 27) & 0x1F) as usize;
    let count = ((hi << 5) | lo).min(MAX_SCRATCHPAD_BUFS);
    if count == 0 {
        return (None, Vec::new());
    }
    let Ok(arr_frame) = VmFrame::allocate() else {
        return (None, Vec::new());
    };
    let mut bufs = Vec::with_capacity(count);
    unsafe {
        core::ptr::write_bytes(arr_frame.vaddr() as *mut u8, 0, 4096);
        let arr_ptr = arr_frame.vaddr() as *mut u64;
        for i in 0..count {
            let Ok(page) = VmFrame::allocate() else {
                break;
            };
            core::ptr::write_bytes(page.vaddr() as *mut u8, 0, 4096);
            core::ptr::write_volatile(arr_ptr.add(i), page.paddr());
            bufs.push(page);
        }
        core::ptr::write_volatile(dcbaa.vaddr() as *mut u64, arr_frame.paddr());
    }
    (Some(arr_frame), bufs)
}

pub fn init_xhci(usb: &DiscoveredUsbDevice) -> UsbControllerTelemetry {
    let capbase = map_kernel_mmio(usb.bar0_phys, XHCI_MMIO_SIZE);

    let (caplength, hciversion, hcsparams1, hcsparams2, hccparams1, dboff, rtsoff) = unsafe {
        let cap_ptr = capbase as *const u8;
        let cap_ver = core::ptr::read_volatile(cap_ptr.add(REG_CAP_VER as usize) as *const u32);
        let raw_caplen = (cap_ver & 0xFF) as u8;
        let caplen = if raw_caplen >= 0x20 { raw_caplen } else { 0x40 };
        let ver = ((cap_ver >> 16) & 0xFFFF) as u16;
        let hcs1 = core::ptr::read_volatile(cap_ptr.add(REG_HCSPARAMS1 as usize) as *const u32);
        let hcs2 = core::ptr::read_volatile(cap_ptr.add(REG_HCSPARAMS2 as usize) as *const u32);
        let hcc1 = core::ptr::read_volatile(cap_ptr.add(REG_HCCPARAMS1 as usize) as *const u32);
        let db = core::ptr::read_volatile(cap_ptr.add(REG_DBOFF as usize) as *const u32);
        let rts = core::ptr::read_volatile(cap_ptr.add(REG_RTSOFF as usize) as *const u32);
        (caplen as u64, ver, hcs1, hcs2, hcc1, db, rts)
    };

    let opbase = capbase + caplength;
    let dbbase = capbase + ((dboff & 0xFFFF_FFFC) as u64);
    let rtbase = capbase + ((rtsoff & 0xFFFF_FFE0) as u64);
    let max_slots = (hcsparams1 & 0xFF) as u8;
    let max_ports = (((hcsparams1 >> 24) & 0xFF) as u8).min(64);
    let ctx_size = if (hccparams1 & (1 << 2)) != 0 { 64 } else { 32 };

    let xecp = ((hccparams1 >> 16) & 0xFFFF) as u16;
    perform_bios_handoff(capbase, xecp);

    // Halt & Reset Host Controller (USBCMD.HCRST)
    unsafe {
        let usbcmd = core::ptr::read_volatile((opbase + REG_USBCMD) as *const u32);
        core::ptr::write_volatile((opbase + REG_USBCMD) as *mut u32, usbcmd & !0x01);
        let halt_dl = crate::time::tsc_deadline_ms(USB_CTRL_TIMEOUT_MS);
        while !crate::time::tsc_expired(halt_dl) {
            if (core::ptr::read_volatile((opbase + REG_USBSTS) as *const u32) & 0x01) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        core::ptr::write_volatile((opbase + REG_USBCMD) as *mut u32, 1 << 1);
        let reset_dl = crate::time::tsc_deadline_ms(USB_CTRL_TIMEOUT_MS);
        while !crate::time::tsc_expired(reset_dl) {
            let cmd = core::ptr::read_volatile((opbase + REG_USBCMD) as *const u32);
            let sts = core::ptr::read_volatile((opbase + REG_USBSTS) as *const u32);
            if (cmd & (1 << 1)) == 0 && (sts & (1 << 11)) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    let dcbaa_frame = VmFrame::allocate().ok();
    let cmd_ring_frame = VmFrame::allocate().ok();
    let event_ring_frame = VmFrame::allocate().ok();
    let erst_frame = VmFrame::allocate().ok();
    let mut scratchpad_array = None;
    let mut scratchpad_bufs = Vec::new();

    if let (Some(ref dcbaa), Some(ref cmd_ring), Some(ref ev_ring), Some(ref erst)) =
        (&dcbaa_frame, &cmd_ring_frame, &event_ring_frame, &erst_frame)
    {
        unsafe {
            core::ptr::write_bytes(dcbaa.vaddr() as *mut u8, 0, 4096);
            core::ptr::write_bytes(cmd_ring.vaddr() as *mut u8, 0, 4096);
            core::ptr::write_bytes(ev_ring.vaddr() as *mut u8, 0, 4096);
            core::ptr::write_bytes(erst.vaddr() as *mut u8, 0, 4096);
        }
        let (sp_arr, sp_bufs) = setup_scratchpads(dcbaa, hcsparams2);
        let sp_count = sp_bufs.len();
        scratchpad_array = sp_arr;
        scratchpad_bufs = sp_bufs;

        unsafe {
            core::ptr::write_volatile((opbase + REG_CONFIG) as *mut u32, max_slots as u32);
            write_mmio_u64(opbase + REG_DCBAAP, dcbaa.paddr());
            write_mmio_u64(opbase + REG_CRCR, cmd_ring.paddr() | 1);

            let erst_ptr = erst.vaddr() as *mut u64;
            core::ptr::write_volatile(erst_ptr, ev_ring.paddr());
            core::ptr::write_volatile(erst.vaddr().wrapping_add(8) as *mut u32, EVENT_RING_ENTRIES as u32);

            let ir0 = rtbase + 0x20;
            core::ptr::write_volatile((ir0 + 0x08) as *mut u32, 1); // ERSTSZ
            write_mmio_u64(ir0 + 0x10, erst.paddr()); // ERSTBA
            write_mmio_u64(ir0 + 0x18, ev_ring.paddr() | (1 << 3)); // ERDP
            core::ptr::write_volatile((ir0 + 0x04) as *mut u32, 4000); // IMOD
            core::ptr::write_volatile((ir0 + 0x00) as *mut u32, 0x02); // IMAN IE=1
        }
        crate::early_println!(
            "[ostd::bus::xhci] Anillos DMA xHCI configurados (DCBAAP={:#x}, CRCR={:#x}, ERSTBA={:#x}, Scratchpads={})",
            dcbaa.paddr(), cmd_ring.paddr(), erst.paddr(), sp_count
        );
    }

    // Attempt MSI/MSI-X binding on vector 0x44 (graceful fallback to polling if unavailable)
    let dest_apic = crate::arch::x86_64::ioapic::bsp_apic_id();
    let _ = crate::bus::msi::enable_msi_or_msix(usb.dev, 0x44, dest_apic, false, "xhci-usb3");

    // Start Host Controller (USBCMD: RS = 1, INTE = 1)
    let is_running = unsafe {
        let cmd = core::ptr::read_volatile((opbase + REG_USBCMD) as *const u32);
        core::ptr::write_volatile((opbase + REG_USBCMD) as *mut u32, cmd | 0x05);
        let sts = core::ptr::read_volatile((opbase + REG_USBSTS) as *const u32);
        (sts & 0x01) == 0
    };

    let mut active_ports = 0u8;
    let mut hid_slots = Vec::new();
    let mut ev_dequeue = 0usize;
    let mut ev_cycle = 1u32;

    if is_running {
        if let (Some(ref dcbaa), Some(ref cmd_ring), Some(ref ev_ring)) =
            (&dcbaa_frame, &cmd_ring_frame, &event_ring_frame)
        {
            let mut ring_ctx = XhciRingCtx {
                opbase,
                rtbase,
                dbbase,
                ctx_size,
                dcbaa_vaddr: dcbaa.vaddr(),
                cmd_vaddr: cmd_ring.vaddr(),
                cmd_paddr: cmd_ring.paddr(),
                cmd_enqueue: 0,
                cmd_cycle: 1,
                ev_vaddr: ev_ring.vaddr(),
                ev_paddr: ev_ring.paddr(),
                ev_dequeue: 0,
                ev_cycle: 1,
            };

            for p in 0..max_ports {
                let port_ptr = (opbase + REG_PORT_BASE + (p as u64) * PORT_REG_STRIDE) as *mut u32;
                unsafe {
                    let portsc = core::ptr::read_volatile(port_ptr);
                    if (portsc & PORTSC_PP) == 0 {
                        core::ptr::write_volatile(port_ptr, (portsc & !0x00FE_0002) | PORTSC_PP);
                    }
                    let updated = core::ptr::read_volatile(port_ptr);
                    if (updated & PORTSC_CCS) != 0 {
                        active_ports += 1;
                        match enumerate_port(&mut ring_ctx, p) {
                            Ok(slot) => hid_slots.push(slot),
                            Err(reason) => {
                                crate::early_println!("[ostd::bus::xhci] Puerto {} {}: abortado limpio.", p + 1, reason);
                            }
                        }
                    }
                }
            }
            ev_dequeue = ring_ctx.ev_dequeue;
            ev_cycle = ring_ctx.ev_cycle;
        }
    }

    let status_str = if is_running { "RUNNING" } else { "HALTED" };
    crate::early_println!(
        "[ostd::bus::xhci] xHCI USB 3.0 {:02x}:{:02x}.{} (Vendor={:#06x} Device={:#06x}, CMD={:#06x}) BAR0={:#x} | HCI={:#x} ({}.{}) | Slots={} Ports={} (Activos={}, HID={}) | Estado={}",
        usb.dev.bus, usb.dev.device, usb.dev.function, usb.dev.vendor_id, usb.dev.device_id, usb.pci_cmd,
        usb.bar0_phys, hciversion, (hciversion >> 8) & 0xFF, (hciversion & 0xFF) as u8, max_slots, max_ports, active_ports, hid_slots.len(), status_str
    );

    {
        let mut guard = XHCI_DRIVER.lock();
        guard.pci_dev = Some(usb.dev);
        guard.bar0_phys = usb.bar0_phys;
        guard.capbase = capbase;
        guard.opbase = opbase;
        guard.rtbase = rtbase;
        guard.dbbase = dbbase;
        guard.version = hciversion;
        guard.max_slots = max_slots;
        guard.max_ports = max_ports;
        guard.active_ports = active_ports;
        guard.halted = !is_running;
        guard._dcbaa_frame = dcbaa_frame;
        guard._scratchpad_array = scratchpad_array;
        guard._scratchpad_bufs = scratchpad_bufs;
        guard._cmd_ring_frame = cmd_ring_frame;
        guard.event_ring_frame = event_ring_frame;
        guard._erst_frame = erst_frame;
        guard.event_dequeue_idx = ev_dequeue;
        guard.event_cycle_state = ev_cycle;
        guard.hid_slots = hid_slots;
    }

    UsbControllerTelemetry {
        kind: UsbControllerKind::Xhci,
        bus: usb.dev.bus,
        device: usb.dev.device,
        function: usb.dev.function,
        vendor_id: usb.dev.vendor_id,
        device_id: usb.dev.device_id,
        bar0_phys: usb.bar0_phys,
        version: hciversion,
        max_ports,
        active_ports,
        halted: !is_running,
    }
}

/// Non-blocking Event Ring drainer safe to invoke from keyboard/mouse polling or AP worker loops.
pub fn poll_xhci_events() {
    if !USB_INITIALIZED.load(Ordering::Relaxed) {
        return;
    }
    XHCI_IRQ_PENDING.store(false, Ordering::Relaxed);

    let mut mouse_events = [(0u8, 0i8, 0i8, 0i8); 16];
    let mut mouse_count = 0usize;
    let mut kbd_keys = [(0u8, 0u8); 16];
    let mut kbd_count = 0usize;
    let mut gui_events = [0u16; 16];
    let mut gui_ev_count = 0usize;

    {
        let mut guard = match XHCI_DRIVER.try_lock() {
            Some(g) => g,
            None => return,
        };
        if guard.event_ring_frame.is_none() || guard.rtbase == 0 {
            return;
        }

        let (vaddr, paddr) = {
            let ev = guard.event_ring_frame.as_ref().unwrap();
            (ev.vaddr(), ev.paddr())
        };
        let dbbase = guard.dbbase;
        let ir0 = guard.rtbase + 0x20;
        let erdp_addr = ir0 + 0x18;

        // Clear Interrupt Pending (IP) in IMAN and EINT in USBSTS if asserted
        unsafe {
            let iman = core::ptr::read_volatile(ir0 as *const u32);
            if (iman & 1) != 0 {
                core::ptr::write_volatile(ir0 as *mut u32, iman | 1);
            }
            let sts = core::ptr::read_volatile((guard.opbase + REG_USBSTS) as *const u32);
            if (sts & (1 << 3)) != 0 {
                core::ptr::write_volatile((guard.opbase + REG_USBSTS) as *mut u32, 1 << 3);
            }
        }

        for _ in 0..16 {
            let idx = guard.event_dequeue_idx % EVENT_RING_ENTRIES;
            let trb_ptr = (vaddr + (idx as u64) * 16) as *const u32;

            let (dw0, _dw1, dw2, dw3) = unsafe {
                let d0 = core::ptr::read_volatile(trb_ptr);
                let d1 = core::ptr::read_volatile(trb_ptr.add(1));
                let d2 = core::ptr::read_volatile(trb_ptr.add(2));
                let d3 = core::ptr::read_volatile(trb_ptr.add(3));
                (d0, d1, d2, d3)
            };

            if (dw3 & 1) != guard.event_cycle_state {
                break;
            }

            let trb_type = (dw3 >> 10) & 0x3F;
            let slot_id = ((dw3 >> 24) & 0xFF) as u8;
            let comp_code = ((dw2 >> 24) & 0xFF) as u8;

            if trb_type == TRB_TYPE_TRANSFER_EVENT && (comp_code == COMP_STALL || comp_code == COMP_USB_TX_ERR) {
                // Skip stalled/failed endpoint event cleanly without re-arming or spinning.
            } else if trb_type == TRB_TYPE_TRANSFER_EVENT && (comp_code == COMP_SUCCESS || comp_code == COMP_SHORT_PACKET) {
                if let Some(slot) = guard.hid_slots.iter_mut().find(|s| s.slot_id == slot_id) {
                    let mut rep = [0u8; 8];
                    unsafe {
                        core::ptr::copy_nonoverlapping(slot.data_vaddr() as *const u8, rep.as_mut_ptr(), 8);
                        core::ptr::write_bytes(slot.data_vaddr() as *mut u8, 0, 8);
                        arm_interrupt_in(dbbase, slot);
                    }
                    match slot.kind {
                        HidDeviceKind::Keyboard => {
                            XHCI_HID_KBD_EVENTS.fetch_add(1, Ordering::Relaxed);
                            handle_hid_kbd_report(
                                slot,
                                &rep,
                                &mut kbd_keys,
                                &mut kbd_count,
                                &mut gui_events,
                                &mut gui_ev_count,
                            );
                        }
                        HidDeviceKind::Mouse => {
                            XHCI_HID_MOUSE_EVENTS.fetch_add(1, Ordering::Relaxed);
                            let m = parse_hid_mouse_report(&rep);
                            if mouse_count < mouse_events.len() {
                                mouse_events[mouse_count] = (m.buttons, m.dx, m.dy, m.wheel);
                                mouse_count += 1;
                            }
                        }
                    }
                } else {
                    let keycode = (dw0 & 0xFF) as u8;
                    let modifier = ((dw0 >> 8) & 0xFF) as u8;
                    if keycode != 0 && kbd_count < kbd_keys.len() {
                        XHCI_HID_KBD_EVENTS.fetch_add(1, Ordering::Relaxed);
                        kbd_keys[kbd_count] = (modifier, keycode);
                        kbd_count += 1;
                    }
                }
            }

            guard.event_dequeue_idx += 1;
            if guard.event_dequeue_idx % EVENT_RING_ENTRIES == 0 {
                guard.event_cycle_state ^= 1;
            }
            let next_trb_paddr = paddr + ((guard.event_dequeue_idx % EVENT_RING_ENTRIES) as u64) * 16;
            unsafe {
                write_mmio_u64(erdp_addr, next_trb_paddr | (1 << 3));
            }
        }
    }

    for &(modifier, keycode) in &kbd_keys[..kbd_count] {
        decode_hid_boot_keycode(modifier, keycode);
    }
    for &ev in &gui_events[..gui_ev_count] {
        crate::arch::x86_64::keyboard::push_gui_event(ev);
    }
    for &(buttons, dx, dy, wheel) in &mouse_events[..mouse_count] {
        crate::arch::mouse::inject_usb_hid_report(buttons, dx, dy, wheel);
    }
}

pub fn poll_ports() -> (u8, u8) {
    if !USB_INITIALIZED.load(Ordering::Acquire) {
        return (0, 0);
    }
    let mut guard = XHCI_DRIVER.lock();
    if guard.opbase == 0 || guard.max_ports == 0 {
        return (0, 0);
    }
    let mut active = 0u8;
    for p in 0..guard.max_ports {
        let port_offset = guard.opbase + REG_PORT_BASE + (p as u64) * PORT_REG_STRIDE;
        unsafe {
            if (core::ptr::read_volatile(port_offset as *const u32) & PORTSC_CCS) != 0 {
                active += 1;
            }
        }
    }
    guard.active_ports = active;
    (guard.max_ports, active)
}

pub fn push_hid_bytes(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let mut guard = XHCI_DRIVER.lock();
    if guard.hid_len + bytes.len() <= HID_BUFFER_CAPACITY {
        for &b in bytes {
            guard.push_byte(b);
        }
    }
}

pub fn push_hid_byte(b: u8) {
    push_hid_bytes(&[b]);
}

pub fn pop_hid_byte() -> Option<u8> {
    if !USB_INITIALIZED.load(Ordering::Relaxed) {
        return None;
    }
    poll_xhci_events();
    XHCI_DRIVER.lock().pop_byte()
}

pub fn snapshot() -> XhciTelemetry {
    let kbd_ev = XHCI_HID_KBD_EVENTS.load(Ordering::Relaxed);
    let mouse_ev = XHCI_HID_MOUSE_EVENTS.load(Ordering::Relaxed);
    let msi_irqs = XHCI_MSI_IRQS.load(Ordering::Relaxed);
    let guard = XHCI_DRIVER.lock();
    if let Some(dev) = guard.pci_dev {
        let mut kbds = 0u8;
        let mut mice = 0u8;
        for s in &guard.hid_slots {
            match s.kind {
                HidDeviceKind::Keyboard => kbds += 1,
                HidDeviceKind::Mouse => mice += 1,
            }
        }
        return XhciTelemetry {
            present: true,
            vendor_id: dev.vendor_id,
            device_id: dev.device_id,
            bus: dev.bus,
            device: dev.device,
            function: dev.function,
            bar0_phys: guard.bar0_phys,
            version: guard.version,
            max_slots: guard.max_slots,
            max_ports: guard.max_ports,
            active_ports: guard.active_ports,
            hid_keyboards: kbds,
            hid_mice: mice,
            hid_kbd_events: kbd_ev,
            hid_mouse_events: mouse_ev,
            hid_total_events: kbd_ev.saturating_add(mouse_ev),
            msi_irqs,
            halted: guard.halted,
        };
    }
    XhciTelemetry {
        present: false,
        vendor_id: 0,
        device_id: 0,
        bus: 0,
        device: 0,
        function: 0,
        bar0_phys: 0,
        version: 0,
        max_slots: 0,
        max_ports: 0,
        active_ports: 0,
        hid_keyboards: 0,
        hid_mice: 0,
        hid_kbd_events: 0,
        hid_mouse_events: 0,
        hid_total_events: 0,
        msi_irqs: 0,
        halted: true,
    }
}
