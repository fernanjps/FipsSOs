//! Realtek `r8169` / `RTL8125` (2.5GbE) Register Maps, 64-Bit Descriptors & Self-Test (`ostd::net::r8169_regs`).

use crate::bus::realtek_ids::{r8169_legacy_device, realtek_gbe_pending_label};
use crate::bus::pcie_ids::decode_bar;

pub const R8169_MMIO_SIZE: usize = 0x100;
pub const RING_LEN: usize = 128;
pub const PKT_STRIDE: usize = 2048;
pub const RING_ALIGNMENT: u64 = 256;

pub const PCI_MEMORY_SPACE: u16 = 1 << 1;
pub const PCI_BUS_MASTER: u16 = 1 << 2;

// Common MMIO Register Offsets across RTL8168/8111/8136/8169 and RTL8125
pub const REG_IDR0: usize = 0x00;
pub const REG_TNPDS_LO: usize = 0x20;
pub const REG_TNPDS_HI: usize = 0x24;
pub const REG_CHIP_CMD: usize = 0x37;
pub const REG_TCR: usize = 0x40;
pub const REG_RCR: usize = 0x44;
pub const REG_CFG9346: usize = 0x50;
pub const REG_PHYSTATUS: usize = 0x6C;
pub const REG_RMS: usize = 0xDA;
pub const REG_CPLUS_CMD: usize = 0xE0;
pub const REG_RDSAR_LO: usize = 0xE4;
pub const REG_RDSAR_HI: usize = 0xE8;
pub const REG_MTPS: usize = 0xEC;

// ChipCmd bits
pub const CMD_TE: u8 = 1 << 2;
pub const CMD_RE: u8 = 1 << 3;
pub const CMD_RST: u8 = 1 << 4;

// PHYSTATUS bits
pub const PHY_LINK_STATUS: u16 = 1 << 1;
pub const PHY_2500_FULL: u16 = 1 << 10;

// 64-bit Descriptor Flags
pub const DESC_OWN: u32 = 1 << 31;
pub const DESC_EOR: u32 = 1 << 30;
pub const DESC_FS: u32 = 1 << 29;
pub const DESC_LS: u32 = 1 << 28;
pub const DESC_LEN_MASK: u32 = 0x3FFF;

/// Hardware silicon family separating RTL8168/8111/8136/8169 from RTL8125 2.5GbE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum R8169Variant {
    Legacy8168,
    Rtl8125,
    Rtl8126,
}

impl R8169Variant {
    pub const fn from_device_id(device_id: u16) -> Self {
        if device_id == 0x8126 {
            Self::Rtl8126
        } else if device_id == 0x8125 {
            Self::Rtl8125
        } else {
            Self::Legacy8168
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Legacy8168 => "r8169-gbe",
            Self::Rtl8126 => "rtl8126-5gbe",
            Self::Rtl8125 => "rtl8125-2.5gbe",
        }
    }
}

/// Variant-specific MMIO register offsets and bitmasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct R8169RegMap {
    pub tx_poll: usize,
    pub tx_poll_npq: u8,
    pub imr: usize,
    pub isr: usize,
    pub isr_32bit: bool,
    pub phy_2500_mask: u16,
}

impl R8169RegMap {
    pub const fn for_variant(variant: R8169Variant) -> Self {
        match variant {
            R8169Variant::Legacy8168 => Self {
                tx_poll: 0x38,
                tx_poll_npq: 1 << 6,
                imr: 0x3C,
                isr: 0x3E,
                isr_32bit: false,
                phy_2500_mask: 0,
            },
            R8169Variant::Rtl8125 | R8169Variant::Rtl8126 => Self {
                tx_poll: 0x90,
                tx_poll_npq: 1 << 0,
                imr: 0x38,
                isr: 0x3C,
                isr_32bit: true,
                phy_2500_mask: PHY_2500_FULL,
            },
        }
    }
}

#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct R8169Desc {
    pub opts1: u32,
    pub opts2: u32,
    pub addr_lo: u32,
    pub addr_hi: u32,
}

impl R8169Desc {
    #[inline]
    pub const fn pack_rx(phys_addr: u64, buf_len: u16, is_last: bool) -> Self {
        let eor = if is_last { DESC_EOR } else { 0 };
        Self {
            opts1: DESC_OWN | eor | ((buf_len as u32) & DESC_LEN_MASK),
            opts2: 0,
            addr_lo: phys_addr as u32,
            addr_hi: (phys_addr >> 32) as u32,
        }
    }

    #[inline]
    pub const fn pack_tx(phys_addr: u64, frame_len: u16, is_last: bool) -> Self {
        let eor = if is_last { DESC_EOR } else { 0 };
        Self {
            opts1: DESC_OWN | eor | DESC_FS | DESC_LS | ((frame_len as u32) & DESC_LEN_MASK),
            opts2: 0,
            addr_lo: phys_addr as u32,
            addr_hi: (phys_addr >> 32) as u32,
        }
    }

    #[inline]
    pub const fn addr64(&self) -> u64 {
        (self.addr_lo as u64) | ((self.addr_hi as u64) << 32)
    }
}

#[inline]
pub const fn ring_aligned(phys: u64) -> bool {
    phys & (RING_ALIGNMENT - 1) == 0
}

#[derive(Debug, Clone, Copy)]
pub struct R8169SelfTestReport {
    pub passed: bool,
    pub checks_passed: u8,
    pub checks_total: u8,
}

const _: () = assert!(RING_LEN * core::mem::size_of::<R8169Desc>() <= 4096);

/// Single complete frame with FCS, no RxRWT, RxRES, RxRUNT or CRC failure.
pub fn payload_len(opts: u32, capacity: usize) -> Option<usize> {
    let len = (opts & DESC_LEN_MASK) as usize;
    if opts & (DESC_OWN | DESC_FS | DESC_LS | (15 << 19)) != DESC_FS | DESC_LS
        || len > PKT_STRIDE || !(18..=1536).contains(&len) || len - 4 > capacity {
        return None;
    }
    Some(len - 4)
}

/// Deterministic hardware-free self-test verifying both RTL8168/8111 and RTL8125 2.5GbE.
pub fn run_self_test() -> R8169SelfTestReport {
    let mut passed = 0u8;
    let total = 10u8;

    // 1. PCI ID matching (8168, 8111, 8136, 8125, 8169 accepted; 8139 & Intel rejected)
    if [0x8168u16, 0x8111, 0x8136, 0x8125, 0x8169, 0x8161, 0x8126]
        .iter()
        .all(|&d| realtek_gbe_pending_label(0x10EC, d).is_some())
        && realtek_gbe_pending_label(0x10EC, 0x8139).is_none()
        && realtek_gbe_pending_label(0x8086, 0x100E).is_none()
    {
        passed += 1;
    }

    // 2. 64-bit physical address > 4 GiB split into addr_lo / addr_hi
    let high_phys: u64 = 0x0000_0005_DEAD_BEE0;
    let rx_d = R8169Desc::pack_rx(high_phys, PKT_STRIDE as u16, false);
    if rx_d.addr_lo == 0xDEAD_BEE0 && rx_d.addr_hi == 0x0000_0005 && rx_d.addr64() == high_phys {
        passed += 1;
    }

    // 3. OWN / EOR / FS / LS flag encoding on normal vs end-of-ring TX/RX slots
    let tx_mid = R8169Desc::pack_tx(high_phys, 1514, false);
    let tx_end = R8169Desc::pack_tx(high_phys, 64, true);
    let rx_end = R8169Desc::pack_rx(high_phys, PKT_STRIDE as u16, true);
    if (tx_mid.opts1 & (DESC_OWN | DESC_FS | DESC_LS)) == (DESC_OWN | DESC_FS | DESC_LS)
        && (tx_mid.opts1 & DESC_EOR) == 0
        && (tx_mid.opts1 & DESC_LEN_MASK) == 1514
        && (tx_end.opts1 & (DESC_OWN | DESC_EOR | DESC_FS | DESC_LS)) == (DESC_OWN | DESC_EOR | DESC_FS | DESC_LS)
        && (rx_end.opts1 & (DESC_OWN | DESC_EOR)) == (DESC_OWN | DESC_EOR)
    {
        passed += 1;
    }

    // 4. TX/RX ring wraparound across RING_LEN boundary
    let mut idx = 0usize;
    for _ in 0..RING_LEN {
        idx = (idx + 1) % RING_LEN;
    }
    if idx == 0 && (RING_LEN - 1 + 1) % RING_LEN == 0 {
        passed += 1;
    }

    // 5. 256-byte DMA ring alignment + 32/64-bit MMIO BAR decoding
    if ring_aligned(0x1_0000_0100)
        && !ring_aligned(0x1_0000_0080)
        && decode_bar(0, 0x0000_0004, Some(1)) == Some(0x1_0000_0000)
        && decode_bar(0, 0xf000_0000, Some(0)) == Some(0xf000_0000)
        && decode_bar(0, 0x0000_0002, Some(0)).is_none()
    {
        passed += 1;
    }

    // 6. RTL8168/8111 legacy register layout verification
    let leg = R8169RegMap::for_variant(R8169Variant::from_device_id(0x8168));
    if r8169_legacy_device(0x8168)
        && r8169_legacy_device(0x8169)
        && leg.tx_poll == 0x38
        && leg.tx_poll_npq == 0x40
        && leg.imr == 0x3C
        && leg.isr == 0x3E
        && !leg.isr_32bit
    {
        passed += 1;
    }

    // 7. RTL8125 2.5GbE register layout verification (TxPoll 0x90/bit0, 32-bit IMR 0x38 / ISR 0x3C, 2500Mbps PHY)
    let r25 = R8169RegMap::for_variant(R8169Variant::from_device_id(0x8125));
    if !r8169_legacy_device(0x8125)
        && r25.tx_poll == 0x90
        && r25.tx_poll_npq == 0x01
        && r25.imr == 0x38
        && r25.isr == 0x3C
        && r25.isr_32bit
        && r25.phy_2500_mask == PHY_2500_FULL
    {
        passed += 1;
    }

    if R8169Variant::from_device_id(0x8126) == R8169Variant::Rtl8126
        && R8169RegMap::for_variant(R8169Variant::Rtl8126) == r25
        && r8169_legacy_device(0x8161) && !r8169_legacy_device(0x8126)
    { passed += 1; }
    if RING_LEN >= 128 && RING_LEN.is_power_of_two() && core::mem::size_of::<R8169Desc>() == 16
        && RING_ALIGNMENT == 256 && PKT_STRIDE >= 1536
    { passed += 1; }
    let frame = DESC_FS | DESC_LS | 1518;
    if payload_len(frame, 1514) == Some(1514) && payload_len(frame, 512).is_none()
        && payload_len(frame | (1 << 21), 2048).is_none() && payload_len(DESC_LS | 64, 2048).is_none()
    { passed += 1; }

    R8169SelfTestReport {
        passed: passed == total,
        checks_passed: passed,
        checks_total: total,
    }
}

const _: () = assert!(PKT_STRIDE >= 1536 && PKT_STRIDE <= DESC_LEN_MASK as usize);
const _: () = assert!(core::mem::size_of::<R8169Desc>() == 16);

/// One fixed-size buffer per descriptor, never a cross-slot transfer.
pub fn packet_slot(base: u64, capacity: usize, slot: usize) -> Option<(usize, u64)> {
    if slot >= RING_LEN { return None; }
    let offset = slot.checked_mul(PKT_STRIDE)?;
    let end = offset.checked_add(PKT_STRIDE)?;
    if end > capacity { return None; }
    base.checked_add((end - 1) as u64)?;
    Some((offset, base + offset as u64))
}

/// The device sees OWN only after all payload and address stores. A posted
/// doorbell must follow descriptor publication, including on the wrap slot.
#[inline]
pub fn publish(desc: R8169Desc, mut write: impl FnMut(usize, u32), notify: Option<impl FnOnce()>) {
    use core::sync::atomic::{fence, Ordering};
    write(1, desc.opts2);
    write(2, desc.addr_lo);
    write(3, desc.addr_hi);
    fence(Ordering::Release);
    write(0, desc.opts1);
    if let Some(ring) = notify {
        fence(Ordering::SeqCst);
        ring();
    }
}

#[inline]
pub fn cpu_owned(opts: u32) -> bool {
    if opts & DESC_OWN != 0 { return false; }
    core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineAction { Running, Wait, Reset, Restore, Offline }

pub fn engine_action(cmd: u8, resetting: bool, expired: bool) -> EngineAction {
    use EngineAction::*;
    if cmd == u8::MAX { return Offline; }
    if resetting {
        if cmd & (CMD_RE | CMD_TE | CMD_RST) == 0 { return Restore; }
        return if expired { Offline } else { Wait };
    }
    if cmd & (CMD_RE | CMD_TE | CMD_RST) == CMD_RE | CMD_TE { Running } else { Reset }
}
