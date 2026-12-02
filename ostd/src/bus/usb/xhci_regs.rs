//! xHCI USB 3.0 MMIO Register Constants, TRB Definitions & Low-Level Ring Primitives.

use core::sync::atomic::{fence, Ordering};
use crate::mm::VirtAddr;
use super::USB_CTRL_TIMEOUT_MS;

pub const XHCI_MMIO_SIZE: usize = 0x10000;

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
pub const TRB_TYPE_TRANSFER_EVENT: u32 = 32;
pub const TRB_TYPE_CMD_COMPLETION: u32 = 33;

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

/// Performs xHCI BIOS-to-OS Legacy Support Handoff via Extended Capabilities (`xECP` in BAR0).
pub(crate) fn perform_bios_handoff(capbase: u64, xecp_dwords: u16) {
    if xecp_dwords == 0 {
        return;
    }
    let mut rel_offset = (xecp_dwords as usize) * 4;
    for _ in 0..16 {
        if rel_offset + 8 > XHCI_MMIO_SIZE {
            break;
        }
        let cap_addr = capbase + (rel_offset as u64);
        let cap_dword = unsafe { core::ptr::read_volatile(cap_addr as *const u32) };
        let cap_id = (cap_dword & 0xFF) as u8;
        let next_dwords = ((cap_dword >> 8) & 0xFF) as usize;
        if cap_id == 1 {
            unsafe {
                core::ptr::write_volatile(cap_addr as *mut u32, cap_dword | (1 << 24));
                let ho_deadline = crate::time::tsc_deadline_ms(USB_CTRL_TIMEOUT_MS);
                while !crate::time::tsc_expired(ho_deadline) {
                    if (core::ptr::read_volatile(cap_addr as *const u32) & (1 << 16)) == 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
                let ctlsts = core::ptr::read_volatile((cap_addr + 4) as *const u32);
                core::ptr::write_volatile((cap_addr + 4) as *mut u32, ctlsts & 0xFFFF_0000);
            }
            return;
        }
        if next_dwords == 0 {
            break;
        }
        rel_offset = rel_offset.saturating_add(next_dwords * 4);
    }
}
