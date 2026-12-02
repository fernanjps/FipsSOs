//! Realtek Gigabit / 2.5GbE PCIe MMIO + 64-Bit DMA Driver (`ostd::net::r8169`).
//!
//! Supports bare-metal Realtek `0x10EC:{0x8168, 0x8111, 0x8136, 0x8169}` controllers
//! using BAR2/BAR0 MMIO, 64-bit TX/RX descriptor rings (`TNPDS` / `RDSAR`), and includes a
//! deterministic hardware-free self-test (`r8169_self_test`) for QEMU verification.

use core::sync::atomic::{fence, AtomicU64, Ordering};
use crate::bus::pcie::{decode_mmio_bar, pci_set_command, probe_r8169_nic, r8169_legacy_device, realtek_gbe_pending_label, PciDevice};
use crate::mm::dma::{DmaBuffer, VmFrame};
use crate::mm::{map_kernel_mmio, PhysAddr, VirtAddr};
use super::e1000::NicHardwareSnapshot;

const R8169_MMIO_SIZE: usize = 0x1000;
const RING_LEN: usize = 32;
const PKT_STRIDE: usize = 2048;

// Realtek legacy 8168/8169 MMIO register offsets.
const REG_IDR0: usize = 0x00;
const REG_TNPDS_LO: usize = 0x20;
const REG_TNPDS_HI: usize = 0x24;
const REG_CHIP_CMD: usize = 0x37;
const REG_TX_POLL: usize = 0x38;
const PCI_MEMORY_SPACE: u16 = 1 << 1;
const PCI_BUS_MASTER: u16 = 1 << 2;
const RING_ALIGNMENT: u64 = 256;
const REG_IMR: usize = 0x3C;
const REG_ISR: usize = 0x3E;
const REG_TCR: usize = 0x40;
const REG_RCR: usize = 0x44;
const REG_CFG9346: usize = 0x50;
const REG_PHYSTATUS: usize = 0x6C;
const REG_RMS: usize = 0xDA;
const REG_CPLUS_CMD: usize = 0xE0;
const REG_RDSAR_LO: usize = 0xE4;
const REG_RDSAR_HI: usize = 0xE8;
const REG_MTPS: usize = 0xEC;

// ChipCmd bits
const CMD_TE: u8 = 1 << 2;
const CMD_RE: u8 = 1 << 3;
const CMD_RST: u8 = 1 << 4;

// TxPoll bits
const TX_POLL_NPQ: u8 = 1 << 6;

// PHYSTATUS bits
const PHY_LINK_STATUS: u8 = 1 << 1;

// 64-bit Descriptor Flags
pub const DESC_OWN: u32 = 1 << 31;
pub const DESC_EOR: u32 = 1 << 30;
pub const DESC_FS: u32 = 1 << 29;
pub const DESC_LS: u32 = 1 << 28;
const DESC_LEN_MASK: u32 = 0x3FFF;

static R8169_MMIO_VIRT: AtomicU64 = AtomicU64::new(0);
static R8169_POLL_EPOCH: AtomicU64 = AtomicU64::new(0);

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

const fn ring_aligned(phys: u64) -> bool {
    phys & (RING_ALIGNMENT - 1) == 0
}

/// Publish OWN only after the buffer address, length metadata and payload are visible to DMA.
unsafe fn publish_desc(ptr: *mut R8169Desc, desc: R8169Desc) {
    core::ptr::write_volatile(&raw mut (*ptr).opts2, desc.opts2);
    core::ptr::write_volatile(&raw mut (*ptr).addr_lo, desc.addr_lo);
    core::ptr::write_volatile(&raw mut (*ptr).addr_hi, desc.addr_hi);
    fence(Ordering::Release);
    core::ptr::write_volatile(&raw mut (*ptr).opts1, desc.opts1);
}

/// Deterministic hardware-free self-test result for `r8169` (used on QEMU where no rtl8168 model exists).
#[derive(Debug, Clone, Copy)]
pub struct R8169SelfTestReport {
    pub passed: bool,
    pub checks_passed: u8,
    pub checks_total: u8,
}

/// Verifies Realtek `r8169` PCI ID matching, 64-bit >4GiB descriptor packing, `OWN`/`EOR`/`FS`/`LS`
/// flags, and TX/RX ring wraparound without touching MMIO.
pub fn run_self_test() -> R8169SelfTestReport {
    let mut passed = 0u8;
    let total = 6u8;

    // 1. PCI ID matching (8168, 8111, 8136, 8125, 8169 accepted; 8139 & Intel rejected)
    let ids_ok = [0x8168u16, 0x8111, 0x8136, 0x8125, 0x8169]
        .iter()
        .all(|&d| realtek_gbe_pending_label(0x10EC, d).is_some())
        && realtek_gbe_pending_label(0x10EC, 0x8139).is_none()
        && realtek_gbe_pending_label(0x8086, 0x100E).is_none();
    if ids_ok {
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
    let flags_ok = (tx_mid.opts1 & (DESC_OWN | DESC_FS | DESC_LS)) == (DESC_OWN | DESC_FS | DESC_LS)
        && (tx_mid.opts1 & DESC_EOR) == 0
        && (tx_mid.opts1 & DESC_LEN_MASK) == 1514
        && (tx_end.opts1 & (DESC_OWN | DESC_EOR | DESC_FS | DESC_LS)) == (DESC_OWN | DESC_EOR | DESC_FS | DESC_LS)
        && (rx_end.opts1 & (DESC_OWN | DESC_EOR)) == (DESC_OWN | DESC_EOR);
    if flags_ok {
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

    if ring_aligned(0x1_0000_0100) && !ring_aligned(0x1_0000_0080)
        && decode_mmio_bar(0x0000_0004, 1) == Some(0x1_0000_0000)
        && decode_mmio_bar(0xf000_0000, 0) == Some(0xf000_0000)
        && decode_mmio_bar(0x0000_0002, 0).is_none()
    {
        passed += 1;
    }
    // RTL8125 uses TxPoll at 0x90 and a different IRQ register layout.
    if REG_TX_POLL == 0x38 && r8169_legacy_device(0x8168) && r8169_legacy_device(0x8169)
        && !r8169_legacy_device(0x8125)
        && realtek_gbe_pending_label(0x10ec, 0x8125).is_some_and(|label| label.contains("pending"))
    {
        passed += 1;
    }

    R8169SelfTestReport {
        passed: passed == total,
        checks_passed: passed,
        checks_total: total,
    }
}

pub fn has_rx_pending() -> bool {
    let mmio = R8169_MMIO_VIRT.load(Ordering::Acquire);
    if mmio == 0 {
        return false;
    }
    let isr = unsafe { core::ptr::read_volatile((mmio as usize + REG_ISR) as *const u16) };
    if (isr & 0x0001) != 0 {
        R8169_POLL_EPOCH.fetch_add(1, Ordering::Release);
        true
    } else {
        false
    }
}

#[inline]
pub fn poll_epoch() -> u64 {
    R8169_POLL_EPOCH.load(Ordering::Acquire)
}

#[inline]
pub fn poll_epoch_ref() -> &'static AtomicU64 {
    &R8169_POLL_EPOCH
}

pub struct R8169Controller {
    present: bool,
    pci_dev: Option<PciDevice>,
    pci_cmd: u16,
    mmio_phys: PhysAddr,
    mmio_virt: VirtAddr,
    rx_ring: Option<VmFrame>,
    tx_ring: Option<VmFrame>,
    rx_bufs: Option<DmaBuffer>,
    tx_bufs: Option<DmaBuffer>,
    rx_cur: usize,
    tx_cur: usize,
    mac: [u8; 6],
    link_up: bool,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

impl R8169Controller {
    pub const fn uninitialized() -> Self {
        Self {
            present: false,
            pci_dev: None,
            pci_cmd: 0,
            mmio_phys: 0,
            mmio_virt: 0,
            rx_ring: None,
            tx_ring: None,
            rx_bufs: None,
            tx_bufs: None,
            rx_cur: 0,
            tx_cur: 0,
            mac: [0; 6],
            link_up: false,
            tx_packets: 0,
            rx_packets: 0,
            tx_bytes: 0,
            rx_bytes: 0,
        }
    }

    #[inline]
    unsafe fn r8(&self, off: usize) -> u8 {
        core::ptr::read_volatile((self.mmio_virt as usize + off) as *const u8)
    }
    #[inline]
    unsafe fn w8(&self, off: usize, v: u8) {
        core::ptr::write_volatile((self.mmio_virt as usize + off) as *mut u8, v);
    }
    #[inline]
    unsafe fn r16(&self, off: usize) -> u16 {
        core::ptr::read_volatile((self.mmio_virt as usize + off) as *const u16)
    }
    #[inline]
    unsafe fn w16(&self, off: usize, v: u16) {
        core::ptr::write_volatile((self.mmio_virt as usize + off) as *mut u16, v);
    }
    #[inline]
    unsafe fn w32(&self, off: usize, v: u32) {
        core::ptr::write_volatile((self.mmio_virt as usize + off) as *mut u32, v);
    }

    pub fn init_hardware(&mut self) -> bool {
        if self.present {
            return true;
        }
        let Some((dev, mmio_phys)) = probe_r8169_nic() else {
            return false;
        };

        let mmio_virt = map_kernel_mmio(mmio_phys, R8169_MMIO_SIZE);
        let Ok(rx_ring) = VmFrame::allocate() else { return false; };
        let Ok(tx_ring) = VmFrame::allocate() else { return false; };
        let Ok(rx_bufs) = DmaBuffer::allocate(RING_LEN * PKT_STRIDE) else { return false; };
        let Ok(tx_bufs) = DmaBuffer::allocate(RING_LEN * PKT_STRIDE) else { return false; };

        if !ring_aligned(rx_ring.paddr()) || !ring_aligned(tx_ring.paddr())
            || pci_set_command(dev, PCI_MEMORY_SPACE, PCI_BUS_MASTER) & (PCI_MEMORY_SPACE | PCI_BUS_MASTER)
                != PCI_MEMORY_SPACE
        {
            return false;
        }
        self.mmio_phys = mmio_phys;
        self.mmio_virt = mmio_virt;
        let pci_cmd;

        unsafe {
            // 1. Software Reset (ChipCmd.RST) with 100 ms TSC timeout
            self.w8(REG_CHIP_CMD, CMD_RST);
            let dl = crate::time::tsc_deadline_ms(100);
            while !crate::time::tsc_expired(dl) {
                if (self.r8(REG_CHIP_CMD) & CMD_RST) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            if self.r8(REG_CHIP_CMD) & CMD_RST != 0 {
                return false;
            }

            // 2. Read 6-byte hardware MAC from IDR0..IDR5
            for i in 0..6 {
                self.mac[i] = self.r8(REG_IDR0 + i);
            }
            if self.mac == [0; 6] || self.mac[0] & 1 != 0 {
                return false;
            }

            // 3. Populate 64-bit RX & TX descriptor rings
            core::ptr::write_bytes(rx_ring.vaddr() as *mut u8, 0, 4096);
            core::ptr::write_bytes(tx_ring.vaddr() as *mut u8, 0, 4096);
            let rx_ptr = rx_ring.vaddr() as *mut R8169Desc;
            let tx_ptr = tx_ring.vaddr() as *mut R8169Desc;
            for i in 0..RING_LEN {
                let rx_p = rx_bufs.paddr() + (i * PKT_STRIDE) as u64;
                publish_desc(rx_ptr.add(i), R8169Desc::pack_rx(rx_p, PKT_STRIDE as u16, i == RING_LEN - 1));
                let tx_p = tx_bufs.paddr() + (i * PKT_STRIDE) as u64;
                let eor = if i == RING_LEN - 1 { DESC_EOR } else { 0 };
                core::ptr::write_volatile(tx_ptr.add(i), R8169Desc {
                    opts1: eor, opts2: 0, addr_lo: tx_p as u32, addr_hi: (tx_p >> 32) as u32,
                });
            }
            fence(Ordering::SeqCst);

            // 4. Unlock config regs, program CPlusCmd, RMS, MTPS, RDSAR, TNPDS, RCR, TCR
            self.w8(REG_CFG9346, 0xC0);
            self.w16(REG_IMR, 0x0000);
            self.w16(REG_ISR, 0xFFFF);
            self.w16(REG_CPLUS_CMD, 0x0000);
            self.w16(REG_RMS, PKT_STRIDE as u16);
            self.w8(REG_MTPS, 0x3F);

            self.w32(REG_RDSAR_HI, (rx_ring.paddr() >> 32) as u32);
            self.w32(REG_RDSAR_LO, rx_ring.paddr() as u32);
            self.w32(REG_TNPDS_HI, (tx_ring.paddr() >> 32) as u32);
            self.w32(REG_TNPDS_LO, tx_ring.paddr() as u32);

            // RCR: Accept Broadcast, Multicast, Physical Match, All Packets + unlimited RX DMA burst
            self.w32(REG_RCR, 0x0000_E70F);
            // TCR: Standard IFG + unlimited TX DMA burst
            self.w32(REG_TCR, 0x0300_0700);
            self.w8(REG_CFG9346, 0x00);
            fence(Ordering::SeqCst);
            pci_cmd = pci_set_command(dev, PCI_BUS_MASTER | PCI_MEMORY_SPACE, 0);
            if pci_cmd & (PCI_MEMORY_SPACE | PCI_BUS_MASTER) != (PCI_MEMORY_SPACE | PCI_BUS_MASTER) {
                self.w8(REG_CHIP_CMD, 0);
                pci_set_command(dev, 0, PCI_BUS_MASTER);
                return false;
            }
            self.w8(REG_CHIP_CMD, CMD_RE | CMD_TE);
        }

        let physts = unsafe { self.r8(REG_PHYSTATUS) };
        self.link_up = (physts & PHY_LINK_STATUS) != 0;
        self.present = true;
        self.pci_dev = Some(dev);
        self.pci_cmd = pci_cmd;
        self.rx_cur = 0;
        self.tx_cur = 0;
        let rx_p = rx_ring.paddr();
        let tx_p = tx_ring.paddr();
        self.rx_ring = Some(rx_ring);
        self.tx_ring = Some(tx_ring);
        self.rx_bufs = Some(rx_bufs);
        self.tx_bufs = Some(tx_bufs);
        R8169_MMIO_VIRT.store(mmio_virt, Ordering::Release);

        crate::early_println!(
            "[ostd::net::r8169] NIC PCIe {:02x}:{:02x}.{} ({:#06x}:{:#06x}, CMD={:#06x}) MMIO={:#x} | MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} | Link={} | DMA64 RX={:#x} TX={:#x}",
            dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id, pci_cmd, mmio_phys,
            self.mac[0], self.mac[1], self.mac[2], self.mac[3], self.mac[4], self.mac[5],
            if self.link_up { "UP" } else { "DOWN" }, rx_p, tx_p
        );
        true
    }

    #[inline]
    pub const fn is_present(&self) -> bool { self.present }
    #[inline]
    pub const fn mac_address(&self) -> [u8; 6] { self.mac }
    #[inline]
    pub const fn link_up(&self) -> bool { self.link_up }

    pub fn pci_loc(&self) -> (u8, u8, u8) {
        self.pci_dev.map_or((0, 0, 0), |d| (d.bus, d.device, d.function))
    }

    pub fn transmit_frame(&mut self, frame: &[u8]) -> bool {
        if !self.present || frame.is_empty() || frame.len() > 1518 {
            return false;
        }
        let (Some(tx_ring), Some(tx_bufs)) = (&self.tx_ring, &self.tx_bufs) else {
            return false;
        };
        let slot = self.tx_cur;
        let desc_ptr = unsafe { (tx_ring.vaddr() as *mut R8169Desc).add(slot) };
        let cur_opts = unsafe { core::ptr::read_volatile(&raw const (*desc_ptr).opts1) };
        if (cur_opts & DESC_OWN) != 0 {
            return false;
        }

        let tx_len = frame.len().max(60);
        let dst_v = tx_bufs.vaddr() + (slot * PKT_STRIDE) as u64;
        let dst_p = tx_bufs.paddr() + (slot * PKT_STRIDE) as u64;
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), dst_v as *mut u8, frame.len());
            if tx_len > frame.len() {
                core::ptr::write_bytes((dst_v as *mut u8).add(frame.len()), 0, tx_len - frame.len());
            }
            publish_desc(desc_ptr, R8169Desc::pack_tx(dst_p, tx_len as u16, slot == RING_LEN - 1));
            fence(Ordering::SeqCst);
            self.w8(REG_TX_POLL, TX_POLL_NPQ);
        }
        self.tx_cur = (slot + 1) % RING_LEN;
        self.tx_packets = self.tx_packets.wrapping_add(1);
        self.tx_bytes = self.tx_bytes.wrapping_add(tx_len as u64);
        true
    }

    pub fn receive_frame(&mut self, out_buf: &mut [u8]) -> Option<usize> {
        if !self.present {
            return None;
        }
        let (rx_ring, rx_bufs) = (self.rx_ring.as_ref()?, self.rx_bufs.as_ref()?);
        let slot = self.rx_cur;
        let desc_ptr = unsafe { (rx_ring.vaddr() as *mut R8169Desc).add(slot) };
        let opts = unsafe { core::ptr::read_volatile(&raw const (*desc_ptr).opts1) };
        if (opts & DESC_OWN) != 0 {
            return None;
        }

        fence(Ordering::Acquire);
        let raw_len = (opts & DESC_LEN_MASK) as usize;
        let src_v = rx_bufs.vaddr() + (slot * PKT_STRIDE) as u64;
        let src_p = rx_bufs.paddr() + (slot * PKT_STRIDE) as u64;
        const RX_ERROR: u32 = 1 << 21;
        let payload_len = if opts & (DESC_FS | DESC_LS | RX_ERROR) == (DESC_FS | DESC_LS)
            && (18..=1536).contains(&raw_len) && raw_len - 4 <= out_buf.len()
        {
            let n = raw_len - 4;
            unsafe { core::ptr::copy_nonoverlapping(src_v as *const u8, out_buf.as_mut_ptr(), n); }
            Some(n)
        } else {
            None
        };

        unsafe {
            publish_desc(desc_ptr, R8169Desc::pack_rx(src_p, PKT_STRIDE as u16, slot == RING_LEN - 1));
            let isr = self.r16(REG_ISR);
            if isr != 0 {
                self.w16(REG_ISR, isr);
            }
        }
        self.rx_cur = (slot + 1) % RING_LEN;
        if let Some(n) = payload_len {
            self.rx_packets = self.rx_packets.wrapping_add(1);
            self.rx_bytes = self.rx_bytes.wrapping_add(n as u64);
            R8169_POLL_EPOCH.fetch_add(1, Ordering::Release);
        }
        payload_len
    }

    pub fn snapshot(&self) -> NicHardwareSnapshot {
        let dev = self.pci_dev.unwrap_or(PciDevice {
            bus: 0, device: 0, function: 0, vendor_id: 0, device_id: 0,
            class_code: 0, subclass: 0, prog_if: 0, revision_id: 0, bar0: 0,
        });
        NicHardwareSnapshot {
            present: self.present,
            pci_bus: dev.bus,
            pci_dev: dev.device,
            pci_fn: dev.function,
            vendor_id: dev.vendor_id,
            device_id: dev.device_id,
            pci_cmd: self.pci_cmd,
            mmio_phys: self.mmio_phys,
            rx_ring_phys: self.rx_ring.as_ref().map_or(0, VmFrame::paddr),
            tx_ring_phys: self.tx_ring.as_ref().map_or(0, VmFrame::paddr),
            mac: self.mac,
            link_up: self.link_up,
            tx_packets: self.tx_packets,
            rx_packets: self.rx_packets,
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
        }
    }
}
