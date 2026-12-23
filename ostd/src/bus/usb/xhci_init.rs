//! xHCI bring-up and ownership of hardware-visible DMA allocations.

use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

use crate::bus::pcie::{pci_set_command, DiscoveredUsbDevice};
use crate::mm::dma::{DmaBuffer, VmFrame};
use crate::mm::VirtAddr;
use super::msc::MscDevice;
use super::xhci_enum::{enumerate_port, XhciHidSlot, XhciRingCtx};
use super::xhci_regs::*;

const HCH: u32 = 1;
const RESET: u32 = 1 << 1;
const CNR: u32 = 1 << 11;
pub(super) const FATAL_STATUS: u32 = (1 << 2) | (1 << 12);
pub(super) const HALT_TIMEOUT_MS: u64 = 100;

struct Scratchpads {
    array: DmaBuffer,
    _pages: Vec<VmFrame>,
}

impl Scratchpads {
    fn allocate(params: u32, limit: u64) -> Result<Option<Self>, &'static str> {
        let count = (((params >> 21) & 0x1f) << 5) | ((params >> 27) & 0x1f);
        if count == 0 {
            return Ok(None);
        }
        let len = count as usize * 8;
        let array = DmaBuffer::allocate_below(len, limit, len.div_ceil(4096).next_power_of_two())
            .map_err(|_| "sin DMA para array Scratchpad")?;
        let mut pages = Vec::new();
        pages.try_reserve_exact(count as usize).map_err(|_| "sin memoria para Scratchpad")?;
        for i in 0..count as usize {
            let page = VmFrame::allocate_below(limit).map_err(|_| "sin DMA para pagina Scratchpad")?;
            // SAFETY: the array has count aligned u64 entries, still CPU-owned.
            unsafe { core::ptr::write_volatile((array.vaddr() as *mut u64).add(i), page.paddr()); }
            pages.push(page);
        }
        Ok(Some(Self { array, _pages: pages }))
    }
}

pub(super) struct RunningDma {
    _dcbaa: VmFrame,
    _command: VmFrame,
    _event: VmFrame,
    _erst: VmFrame,
    _scratch: Option<Scratchpads>,
    pub rings: XhciRingCtx,
    pub slots: Vec<XhciHidSlot>,
    pub msc: Option<MscDevice>,
    pub quarantined_slots: Vec<XhciHidSlot>,
    pub quarantined_msc: Vec<MscDevice>,
}

pub(super) struct Controller {
    pub usb: DiscoveredUsbDevice,
    pub version: u16,
    pub max_slots: u8,
    pub max_ports: u8,
    pub active_ports: u8,
    pub halted: bool,
    pub dma: Option<RunningDma>,
    pub halting: Option<u64>,
}

pub(super) unsafe fn request_halt(opbase: VirtAddr) {
    let command = (opbase + REG_USBCMD) as *mut u32;
    let old = core::ptr::read_volatile(command);
    core::ptr::write_volatile(command, old & !0x05);
}

pub(super) fn status(opbase: VirtAddr) -> u32 {
    // SAFETY: callers use the validated USBSTS address of a mapped controller.
    unsafe { core::ptr::read_volatile((opbase + REG_USBSTS) as *const u32) }
}

pub(super) fn halt_confirmed(opbase: VirtAddr) -> bool {
    let sts = status(opbase);
    sts != u32::MAX && sts & HCH != 0
}

fn wait_until(ms: u64, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = crate::time::tsc_deadline_ms(ms);
    loop {
        if condition() {
            return true;
        }
        if crate::time::tsc_expired(deadline) {
            return false;
        }
        core::hint::spin_loop();
    }
}

impl Controller {
    pub fn new(usb: &DiscoveredUsbDevice) -> Self {
        Self { usb: *usb, version: 0, max_slots: 0, max_ports: 0, active_ports: 0,
            halted: true, dma: None, halting: None }
    }

    pub unsafe fn start(&mut self) -> Result<(), &'static str> {
        let mmio_size = self.usb.bar0_size;
        if !(4096..=XHCI_MAX_MMIO_SIZE).contains(&mmio_size)
            || !mmio_size.is_power_of_two()
            || self.usb.bar0_phys & (mmio_size as u64 - 1) != 0
            || self.usb.bar0_phys.checked_add(mmio_size as u64).is_none()
        {
            return Err("BAR0 xHCI invalido");
        }
        // Enable MMIO Space before reset; Bus Master DMA is enabled only after HCRST completes.
        if pci_set_command(self.usb.dev, 2, 4) & 6 != 2 { return Err("xHCI PCI MMIO"); }
        let cap = crate::mm::vm_space::mmio::try_map_kernel_mmio(self.usb.bar0_phys, mmio_size)
            .ok_or("sin espacio MMIO para xHCI")?;
        let read = |offset| core::ptr::read_volatile((cap + offset) as *const u32);
        let capver = read(REG_CAP_VER);
        let caplen = u64::from(capver & 0xff);
        let hcs1 = read(REG_HCSPARAMS1);
        let hcs2 = read(REG_HCSPARAMS2);
        let hcc1 = read(REG_HCCPARAMS1);
        let dboff = u64::from(read(REG_DBOFF) & !3);
        let rtsoff = u64::from(read(REG_RTSOFF) & !0x1f);
        self.version = (capver >> 16) as u16;
        self.max_slots = hcs1 as u8;
        self.max_ports = ((hcs1 >> 24) as u8).min(64);
        let interrupters = ((hcs1 >> 8) & 0x7ff) as usize;
        let windows = super::descriptors::RegisterWindows([
            (caplen as usize, (caplen + REG_PORT_BASE + u64::from(hcs1 >> 24) * PORT_REG_STRIDE) as usize),
            (dboff as usize, dboff as usize + (usize::from(self.max_slots) + 1) * 4),
            (rtsoff as usize, rtsoff as usize + 0x20 * (1 + interrupters)),
        ]);
        if matches!(self.version, 0 | u16::MAX) || caplen % 4 != 0 || self.max_slots == 0
            || self.max_ports == 0 || !(1..=1024).contains(&interrupters)
            || hcc1 == u32::MAX || hcs2 == u32::MAX
            || dboff < caplen || rtsoff < caplen || !windows.valid(mmio_size)
        {
            return Err("registros de capacidad invalidos");
        }
        let op = cap + caplen;
        let db = cap + dboff;
        let ir0 = cap + rtsoff + 0x20;
        if !perform_bios_handoff(cap, (hcc1 >> 16) as u16, mmio_size, &windows) {
            return Err("timeout de cesion BIOS/OS");
        }
        if !wait_until(1000, || status(op) & CNR == 0) {
            return Err("timeout CNR antes de detener xHCI");
        }
        request_halt(op);
        if !wait_until(HALT_TIMEOUT_MS, || halt_confirmed(op)) {
            return Err("timeout esperando HCH antes del reset");
        }
        let cmd = (op + REG_USBCMD) as *mut u32;
        core::ptr::write_volatile(cmd, RESET);
        crate::time::tsc_delay_us(1_000);
        if !wait_until(1_000, || core::ptr::read_volatile(cmd) & RESET == 0 && status(op) & CNR == 0) {
            return Err("timeout de reset HCRST/CNR");
        }
        if read(caplen + REG_PAGESIZE) & 1 == 0 {
            return Err("xHCI no admite paginas DMA de 4 KiB");
        }
        let limit = if hcc1 & 1 != 0 { u64::MAX } else { 1 << 32 };
        let alloc = || VmFrame::allocate_below(limit).map_err(|_| "sin pagina DMA xHCI");
        let dcbaa = alloc()?;
        let command = alloc()?;
        let event = alloc()?;
        let erst = alloc()?;
        let scratch = Scratchpads::allocate(hcs2, limit)?;
        let mut slots = Vec::new();
        slots.try_reserve_exact(usize::from(self.max_ports)).map_err(|_| "sin memoria para Slots")?;
        let mut quarantined_slots = Vec::new();
        let mut quarantined_msc = Vec::new();
        quarantined_slots.try_reserve_exact(self.max_slots as usize).map_err(|_| "sin reserva HID")?;
        quarantined_msc.try_reserve_exact(self.max_slots as usize).map_err(|_| "sin reserva MSC")?;
        // Each ring, ERST and DCBAA resides in its own 4-KiB page. Segment sizes
        // are <= 4 KiB, so every segment is aligned and stays within a 64-KiB region.
        if let Some(sp) = &scratch {
            core::ptr::write_volatile(dcbaa.vaddr() as *mut u64, sp.array.paddr());
        }
        core::ptr::write_volatile(erst.vaddr() as *mut u64, event.paddr());
        core::ptr::write_volatile((erst.vaddr() + 8) as *mut u32, EVENT_RING_ENTRIES as u32);
        let rings = XhciRingCtx {
            opbase: op, dbbase: db, ir0, ctx_size: if hcc1 & (1 << 2) != 0 { 64 } else { 32 },
            max_slots: self.max_slots, dma_limit: limit, dcbaa_vaddr: dcbaa.vaddr(),
            commands: ProducerRing::new(command.vaddr(), command.paddr(), CMD_RING_USABLE),
            events: EventRing::new(event.vaddr(), event.paddr())?, stalled: false,
        };
        // A failed allocation must leave the device unable to initiate DMA.
        if pci_set_command(self.usb.dev, 6, 0) & 6 != 6 {
            pci_set_command(self.usb.dev, 0, 4);
            return Err("xHCI PCI DMA");
        }
        fence(Ordering::SeqCst);
        core::ptr::write_volatile((op + REG_CONFIG) as *mut u32, u32::from(self.max_slots));
        write_mmio_u64(op + REG_DCBAAP, dcbaa.paddr());
        write_mmio_u64(op + REG_CRCR, command.paddr() | 1);
        core::ptr::write_volatile((ir0 + 8) as *mut u32, 1);
        write_mmio_u64(ir0 + 0x18, event.paddr());
        write_mmio_u64(ir0 + 0x10, erst.paddr());
        core::ptr::write_volatile((ir0 + 4) as *mut u32, 4000);
        let dest = crate::arch::x86_64::ioapic::bsp_apic_id();
        let msi = crate::bus::msi::enable_msi_or_msix(self.usb.dev, 0x44, dest, false, "xhci-usb3").is_some();
        core::ptr::write_volatile(ir0 as *mut u32, if msi { 3 } else { 1 });
        self.dma = Some(RunningDma {
            _dcbaa: dcbaa, _command: command, _event: event, _erst: erst,
            _scratch: scratch, rings, slots, msc: None,
            quarantined_slots, quarantined_msc,
        });
        core::ptr::write_volatile(cmd, if msi { 5 } else { 1 });
        if !wait_until(100, || status(op) & (HCH | FATAL_STATUS) == 0) {
            self.stop_after_start_failure();
            return Err("timeout arrancando xHCI");
        }

        let Some(dma) = self.dma.as_mut() else { return Err("anillos DMA ausentes"); };
        let mut powered = false;
        for p in 0..self.max_ports {
            let reg = (op + REG_PORT_BASE + u64::from(p) * PORT_REG_STRIDE) as *mut u32;
            let value = core::ptr::read_volatile(reg);
            if value & PORTSC_PP == 0 {
                core::ptr::write_volatile(reg, (value & !(PORTSC_PED | PORTSC_RW1C_MASK)) | PORTSC_PP);
                powered = true;
            }
        }
        if powered {
            crate::time::tsc_delay_us(20_000);
        }
        for p in 0..self.max_ports {
            let reg = (op + REG_PORT_BASE + u64::from(p) * PORT_REG_STRIDE) as *const u32;
            if core::ptr::read_volatile(reg) & PORTSC_CCS != 0 {
                self.active_ports += 1;
                if let Err(reason) = enumerate_port(
                    &mut dma.rings, p + 1, &mut dma.slots, &mut dma.msc,
                    &mut dma.quarantined_slots, &mut dma.quarantined_msc,
                ) {
                    crate::early_println!("[ostd::bus::xhci] Puerto {}: {}", p + 1, reason);
                }
                if dma.rings.stalled {
                    self.stop_after_start_failure();
                    return Err("Command Ring no sincronizado");
                }
            }
        }
        for slot in &mut dma.slots {
            slot.arm(db);
        }
        self.halted = false;
        Ok(())
    }

    unsafe fn stop_after_start_failure(&mut self) {
        if let Some(dma) = &mut self.dma {
            for slot in &mut dma.slots {
                if let Some(net) = &mut slot.net { net.offline(); }
            }
            let opbase = dma.rings.opbase;
            request_halt(opbase);
            if wait_until(HALT_TIMEOUT_MS, || halt_confirmed(opbase)) {
                self.release_halted();
            } else {
                self.quarantine_dma();
            }
        }
    }

    pub fn release_halted(&mut self) {
        // HCH was observed after requesting a halt. Revoke DMA before RAII drop.
        pci_set_command(self.usb.dev, 0, 4);
        fence(Ordering::SeqCst);
        self.dma = None;
        self.halting = None;
    }

    pub fn quarantine_dma(&self) {
        // Bus mastering is disabled as a second barrier. Keep the pages owned
        // until hardware has acknowledged halt, even if the PCI device wedged.
        pci_set_command(self.usb.dev, 0, 4);
        crate::early_println!("[ostd::bus::xhci] Halt no confirmado, DMA en cuarentena.");
    }
}
