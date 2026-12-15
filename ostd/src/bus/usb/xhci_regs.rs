//! xHCI USB 3.0 MMIO Register Constants, TRB Definitions & Low-Level Ring Primitives.

use core::sync::atomic::{fence, Ordering};
use crate::mm::VirtAddr;

pub const XHCI_MAX_MMIO_SIZE: usize = 16 * 1024 * 1024;

// Capability Register Offsets
pub const REG_CAP_VER: u64 = 0x00;
pub const REG_HCSPARAMS1: u64 = 0x04;
pub const REG_HCSPARAMS2: u64 = 0x08;
pub const REG_HCCPARAMS1: u64 = 0x10;
pub const REG_DBOFF: u64 = 0x14;
pub const REG_RTSOFF: u64 = 0x18;

// Operational Register Offsets
pub const REG_USBCMD: u64 = 0x00;
pub const REG_USBSTS: u64 = 0x04;
pub const REG_PAGESIZE: u64 = 0x08;
pub const REG_CRCR: u64 = 0x18;
pub const REG_DCBAAP: u64 = 0x30;
pub const REG_CONFIG: u64 = 0x38;
pub const REG_PORT_BASE: u64 = 0x400;
pub const PORT_REG_STRIDE: u64 = 0x10;

// PORTSC Bits
pub const PORTSC_CCS: u32 = 1 << 0;
pub const PORTSC_PED: u32 = 1 << 1;
pub const PORTSC_PR: u32 = 1 << 4;
pub const PORTSC_PP: u32 = 1 << 9;
pub const PORTSC_PRC: u32 = 1 << 21;
pub const PORTSC_RW1C_MASK: u32 = 0x00FE_0000;

// TRB Type Codes (xHCI 1.2 Table 6-91)
pub const TRB_TYPE_NORMAL: u32 = 1;
pub const TRB_TYPE_SETUP: u32 = 2;
pub const TRB_TYPE_DATA: u32 = 3;
pub const TRB_TYPE_STATUS: u32 = 4;
pub const TRB_TYPE_LINK: u32 = 6;
pub const TRB_TYPE_ENABLE_SLOT: u32 = 9;
pub const TRB_TYPE_DISABLE_SLOT: u32 = 10;
pub const TRB_TYPE_ADDRESS_DEVICE: u32 = 11;
pub const TRB_TYPE_CONFIGURE_ENDPOINT: u32 = 12;
pub const TRB_TYPE_EVALUATE_CONTEXT: u32 = 13;
pub const TRB_TYPE_RESET_ENDPOINT: u32 = 14;
pub const TRB_TYPE_STOP_ENDPOINT: u32 = 15;
pub const TRB_TYPE_SET_TR_DEQUEUE: u32 = 16;
pub const TRB_TYPE_TRANSFER_EVENT: u32 = 32;
pub const TRB_TYPE_CMD_COMPLETION: u32 = 33;
pub const TRB_TYPE_PORT_STATUS_CHANGE: u32 = 34;

// Completion Codes
pub const COMP_SUCCESS: u8 = 1;
pub const COMP_USB_TX_ERR: u8 = 4;
pub const COMP_STALL: u8 = 6;
pub const COMP_SHORT_PACKET: u8 = 13;

pub const XHCI_TX_TIMEOUT_MS: u64 = 150;
pub const EVENT_RING_ENTRIES: usize = 64;
pub const CMD_RING_USABLE: usize = 63;
pub const EP_RING_USABLE: usize = 31;

/// Writes a 64-bit xHCI MMIO register as two 32-bit little-endian volatile writes.
#[inline]
pub(crate) unsafe fn write_mmio_u64(addr: VirtAddr, val: u64) {
    let ptr = addr as *mut u32;
    core::ptr::write_volatile(ptr, val as u32);
    core::ptr::write_volatile(ptr.add(1), (val >> 32) as u32);
}

/// Writes a 16-byte TRB to `base_vaddr + idx * 16`, publishing `dw3` (Cycle bit) last with Release fence.
#[inline]
pub unsafe fn write_trb(base_vaddr: VirtAddr, idx: usize, dw0: u32, dw1: u32, dw2: u32, dw3: u32) {
    let ptr = (base_vaddr + (idx as u64) * 16) as *mut u32;
    core::ptr::write_volatile(ptr, dw0);
    core::ptr::write_volatile(ptr.add(1), dw1);
    core::ptr::write_volatile(ptr.add(2), dw2);
    fence(Ordering::Release);
    core::ptr::write_volatile(ptr.add(3), dw3);
}

/// Rings an xHCI doorbell register (`slot_id == 0` for Host Controller Command Ring).
#[inline]
pub unsafe fn ring_doorbell(dbbase: VirtAddr, slot_id: u8, target: u32) {
    fence(Ordering::SeqCst);
    let ptr = (dbbase + (slot_id as u64) * 4) as *mut u32;
    core::ptr::write_volatile(ptr, target);
}

/// Writes a Link TRB with Toggle Cycle (`TC = 1`) wrapping a ring back to `ring_paddr`.
pub unsafe fn init_link_trb(ring_vaddr: VirtAddr, ring_paddr: u64, link_idx: usize, cycle: u32) {
    write_trb(
        ring_vaddr,
        link_idx,
        ring_paddr as u32,
        (ring_paddr >> 32) as u32,
        0,
        (TRB_TYPE_LINK << 10) | (1 << 1) | (cycle & 1),
    );
}

#[derive(Clone, Copy)]
pub(super) struct ProducerRing {
    virt: VirtAddr,
    phys: u64,
    usable: usize,
    next: usize,
    cycle: u32,
}

impl ProducerRing {
    pub const fn new(virt: VirtAddr, phys: u64, usable: usize) -> Self {
        Self { virt, phys, usable, next: 0, cycle: 1 }
    }

    pub const fn dequeue_ptr(&self) -> u64 {
        (self.phys + (self.next as u64) * 16) | (self.cycle as u64)
    }

    /// The caller keeps at most one command or transfer outstanding on this ring.
    pub unsafe fn push(&mut self, parameter: u64, status: u32, control: u32) -> u64 {
        self.stage(parameter, status, control).publish()
    }

    /// Holds ownership of the first TRB until all stages of a control transfer are ready.
    pub unsafe fn stage(&mut self, parameter: u64, status: u32, control: u32) -> StagedTrb {
        let idx = self.next;
        let cycle = self.cycle;
        self.next += 1;
        if self.next == self.usable {
            // Publish the owned Link with the outgoing cycle before the preceding TRB.
            init_link_trb(self.virt, self.phys, self.usable, cycle);
            self.next = 0;
            self.cycle ^= 1;
        }
        let control = (control & !1) | cycle;
        write_trb(self.virt, idx, parameter as u32, (parameter >> 32) as u32, status, control ^ 1);
        StagedTrb { virt: self.virt + idx as u64 * 16 + 12, phys: self.phys + idx as u64 * 16, control }
    }
}

pub(super) struct StagedTrb {
    virt: VirtAddr,
    phys: u64,
    control: u32,
}

impl StagedTrb {
    pub unsafe fn publish(&self) -> u64 {
        fence(Ordering::Release);
        core::ptr::write_volatile(self.virt as *mut u32, self.control);
        self.phys
    }
}

#[derive(Clone, Copy)]
pub(super) struct Event {
    pub parameter: u64,
    pub status: u32,
    control: u32,
}

impl Event {
    pub fn kind(&self) -> u32 { (self.control >> 10) & 0x3f }
    pub fn slot(&self) -> u8 { (self.control >> 24) as u8 }
    pub fn endpoint(&self) -> u8 { ((self.control >> 16) & 0x1f) as u8 }
    pub fn code(&self) -> u8 { (self.status >> 24) as u8 }
}

pub(super) struct EventRing {
    virt: VirtAddr,
    phys: u64,
    index: usize,
    cycle: u32,
    deferred: alloc::collections::VecDeque<Event>,
}

impl EventRing {
    pub fn new(virt: VirtAddr, phys: u64) -> Result<Self, &'static str> {
        // One outstanding HID TRB per port and one coalesced change per port.
        let mut deferred = alloc::collections::VecDeque::new();
        deferred.try_reserve_exact(128).map_err(|_| "sin cola de eventos xHCI")?;
        Ok(Self { virt, phys, index: 0, cycle: 1, deferred })
    }

    pub fn defer(&mut self, ev: Event) {
        if ev.kind() == TRB_TYPE_PORT_STATUS_CHANGE {
            let port = (ev.parameter >> 24) & 255;
            if !(1..=64).contains(&port) || self.deferred.iter().any(|e| {
                e.kind() == ev.kind() && (e.parameter >> 24) & 255 == port
            }) { return; }
        }
        if self.deferred.len() < 128 { self.deferred.push_back(ev); }
    }

    pub unsafe fn next_for_drain(&mut self) -> Option<Event> {
        self.deferred.pop_front().or_else(|| self.pop())
    }

    #[inline]
    pub unsafe fn has_pending(&self) -> bool {
        let ptr = (self.virt + self.index as u64 * 16) as *const u32;
        let control = core::ptr::read_volatile(ptr.add(3));
        if (control & 1) == self.cycle {
            fence(Ordering::Acquire);
            true
        } else {
            false
        }
    }

    pub unsafe fn pop(&mut self) -> Option<Event> {
        let ptr = (self.virt + self.index as u64 * 16) as *const u32;
        let control = core::ptr::read_volatile(ptr.add(3));
        if control & 1 != self.cycle {
            return None;
        }
        fence(Ordering::Acquire);
        let lo = core::ptr::read_volatile(ptr);
        let hi = core::ptr::read_volatile(ptr.add(1));
        let status = core::ptr::read_volatile(ptr.add(2));
        // Event rings have no Link TRB. Toggle CCS after the final ERST segment.
        self.index += 1;
        if self.index == EVENT_RING_ENTRIES {
            self.index = 0;
            self.cycle ^= 1;
        }
        Some(Event { parameter: (u64::from(hi) << 32) | u64::from(lo), status, control })
    }

    pub unsafe fn acknowledge(&self, ir0: VirtAddr) {
        // ERDP advances after the CPU has finished reading the event.
        fence(Ordering::Release);
        write_mmio_u64(ir0 + 0x18, (self.phys + self.index as u64 * 16) | (1 << 3));
    }
}

/// Clears latched xHCI interrupt status bits (`USBSTS.EINT` and `IMAN.IP`) so subsequent MSI edges fire.
#[inline]
pub(crate) unsafe fn clear_irq_pending(opbase: VirtAddr, ir0: VirtAddr) {
    let op_status = core::ptr::read_volatile((opbase + REG_USBSTS) as *const u32);
    if (op_status & (1 << 3)) != 0 {
        core::ptr::write_volatile((opbase + REG_USBSTS) as *mut u32, 1 << 3);
    }
    let iman = core::ptr::read_volatile(ir0 as *const u32);
    if (iman & 1) != 0 {
        core::ptr::write_volatile(ir0 as *mut u32, (iman & 2) | 1);
    }
}

/// Performs xHCI BIOS-to-OS Legacy Support Handoff via Extended Capabilities (`xECP` in BAR0).
pub(crate) fn perform_bios_handoff(capbase: u64, xecp_dwords: u16, mmio_size: usize) -> bool {
    if xecp_dwords == 0 {
        return true;
    }
    let mut rel_offset = (xecp_dwords as usize) * 4;
    for _ in 0..256 {
        if rel_offset + 8 > mmio_size {
            return false;
        }
        let cap_addr = capbase + (rel_offset as u64);
        let cap_dword = unsafe { core::ptr::read_volatile(cap_addr as *const u32) };
        let cap_id = (cap_dword & 0xFF) as u8;
        let next_dwords = ((cap_dword >> 8) & 0xFF) as usize;
        if cap_id == 1 {
            unsafe {
                core::ptr::write_volatile(cap_addr as *mut u32, cap_dword | (1 << 24));
                let ho_deadline = crate::time::tsc_deadline_ms(1_000);
                while !crate::time::tsc_expired(ho_deadline) {
                    if (core::ptr::read_volatile(cap_addr as *const u32) & (1 << 16)) == 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
                if core::ptr::read_volatile(cap_addr as *const u32) & (1 << 16) != 0 {
                    return false;
                }
                // Disable legacy SMI sources and acknowledge their W1C status bits.
                let ctlsts = core::ptr::read_volatile((cap_addr + 4) as *const u32);
                core::ptr::write_volatile((cap_addr + 4) as *mut u32, ctlsts & 0xE01F_0000);
            }
            return true;
        }
        if next_dwords == 0 {
            return true;
        }
        rel_offset = rel_offset.saturating_add(next_dwords * 4);
    }
    false
}
