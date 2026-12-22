//! Realtek Gigabit (`RTL8168/8111/8136/8169`) & 2.5/5GbE (`RTL8125/8126`) PCIe MMIO + 64-Bit DMA Driver.

use core::sync::atomic::{fence, AtomicBool, AtomicU64, Ordering};
use crate::bus::pcie::{pci_set_command, probe_r8169_nic, PciDevice};
use crate::mm::dma::{DmaBuffer, VmFrame};
use crate::mm::{PhysAddr, VirtAddr};
use super::e1000::NicHardwareSnapshot;
pub use super::r8169_regs::{
    run_self_test, R8169Desc, R8169RegMap, R8169SelfTestReport, R8169Variant, DESC_EOR, DESC_FS,
    DESC_LS, DESC_OWN,
};
use super::r8169_regs::{
    ring_aligned, CMD_RE, CMD_RST, CMD_TE, payload_len, PCI_BUS_MASTER,
    PCI_MEMORY_SPACE, PHY_LINK_STATUS, PKT_STRIDE, R8169_MMIO_SIZE, REG_CFG9346, REG_CHIP_CMD,
    REG_CPLUS_CMD, REG_IDR0, REG_MTPS, REG_PHYSTATUS, REG_RCR, REG_RDSAR_HI, REG_RDSAR_LO,
    REG_RMS, REG_TCR, REG_TNPDS_HI, REG_TNPDS_LO, RING_LEN,
};

/// Publishes OWN only after buffer address, length metadata, and payload are visible to DMA.
unsafe fn publish_desc(ptr: *mut R8169Desc, desc: R8169Desc) {
    core::ptr::write_volatile(&raw mut (*ptr).opts2, desc.opts2);
    core::ptr::write_volatile(&raw mut (*ptr).addr_lo, desc.addr_lo);
    core::ptr::write_volatile(&raw mut (*ptr).addr_hi, desc.addr_hi);
    fence(Ordering::Release);
    core::ptr::write_volatile(&raw mut (*ptr).opts1, desc.opts1);
}

static R8169_MMIO_VIRT: AtomicU64 = AtomicU64::new(0);
static R8169_WIDE_ISR: AtomicBool = AtomicBool::new(false);
static R8169_POLL_EPOCH: AtomicU64 = AtomicU64::new(0);

pub fn has_rx_pending() -> bool {
    let mmio = R8169_MMIO_VIRT.load(Ordering::Acquire);
    if mmio == 0 {
        return false;
    }
    let rx_ok = if R8169_WIDE_ISR.load(Ordering::Acquire) {
        let isr = unsafe { core::ptr::read_volatile((mmio as usize + 0x3C) as *const u32) };
        isr != 0 && isr != u32::MAX
    } else {
        let isr = unsafe { core::ptr::read_volatile((mmio as usize + 0x3E) as *const u16) };
        isr != 0 && isr != u16::MAX
    };
    if rx_ok {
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
    variant: R8169Variant,
    regs: R8169RegMap,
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
    link_2500: bool,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_drops: u64,
    pub rx_drops: u64,
}

impl R8169Controller {
    pub const fn uninitialized() -> Self {
        Self {
            present: false,
            pci_dev: None,
            pci_cmd: 0,
            variant: R8169Variant::Legacy8168,
            regs: R8169RegMap::for_variant(R8169Variant::Legacy8168),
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
            link_2500: false,
            tx_packets: 0,
            rx_packets: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_drops: 0,
            rx_drops: 0,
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
    unsafe fn r32(&self, off: usize) -> u32 {
        core::ptr::read_volatile((self.mmio_virt as usize + off) as *const u32)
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

        let variant = R8169Variant::from_device_id(dev.device_id);
        let regs = R8169RegMap::for_variant(variant);
        let Some(mmio_virt) = crate::mm::vm_space::mmio::try_map_kernel_mmio(mmio_phys, R8169_MMIO_SIZE)
            else { return false; };
        let Ok(rx_ring) = VmFrame::allocate() else { return false; };
        let Ok(tx_ring) = VmFrame::allocate() else { return false; };
        let Ok(rx_bufs) = DmaBuffer::allocate(RING_LEN * PKT_STRIDE) else { return false; };
        let Ok(tx_bufs) = DmaBuffer::allocate(RING_LEN * PKT_STRIDE) else { return false; };

        if !ring_aligned(rx_ring.paddr())
            || !ring_aligned(tx_ring.paddr())
            || pci_set_command(dev, PCI_MEMORY_SPACE, PCI_BUS_MASTER) & (PCI_MEMORY_SPACE | PCI_BUS_MASTER)
                != PCI_MEMORY_SPACE
        {
            return false;
        }
        self.variant = variant;
        self.regs = regs;
        self.mmio_phys = mmio_phys;
        self.mmio_virt = mmio_virt;
        let pci_cmd;

        unsafe {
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

            for i in 0..6 {
                self.mac[i] = self.r8(REG_IDR0 + i);
            }
            if self.mac == [0; 6] || self.mac[0] & 1 != 0 {
                return false;
            }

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

            self.w8(REG_CFG9346, 0xC0);
            if regs.isr_32bit {
                self.w32(regs.imr, 0x0000_0000);
                self.w32(regs.isr, 0xFFFF_FFFF);
            } else {
                self.w16(regs.imr, 0x0000);
                self.w16(regs.isr, 0xFFFF);
            }
            self.w16(REG_CPLUS_CMD, 0x0000);
            self.w16(REG_RMS, PKT_STRIDE as u16);
            self.w8(REG_MTPS, 0x3F);

            self.w32(REG_RDSAR_HI, (rx_ring.paddr() >> 32) as u32);
            self.w32(REG_RDSAR_LO, rx_ring.paddr() as u32);
            self.w32(REG_TNPDS_HI, (tx_ring.paddr() >> 32) as u32);
            self.w32(REG_TNPDS_LO, tx_ring.paddr() as u32);

            // Disable promiscuous mode (`AAP` bit 0 cleared -> APM | AM | AB + DMA/FIFO thresholds).
            self.w32(REG_RCR, if regs.isr_32bit { (8 << 27) | 0x70e } else { 0xe70e });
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

        let physts = unsafe {
            if regs.isr_32bit {
                self.r16(REG_PHYSTATUS)
            } else {
                u16::from(self.r8(REG_PHYSTATUS))
            }
        };
        self.link_up = (physts & PHY_LINK_STATUS) != 0;
        self.link_2500 = self.link_up && (physts & regs.phy_2500_mask) != 0;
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
        R8169_WIDE_ISR.store(regs.isr_32bit, Ordering::Release);
        R8169_MMIO_VIRT.store(mmio_virt, Ordering::Release);

        crate::early_println!(
            "[ostd::net::r8169] NIC PCIe {:02x}:{:02x}.{} ({:#06x}:{:#06x}, {}, CMD={:#06x}) MMIO={:#x} | MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} | Link={} | DMA64 RX={:#x} TX={:#x}",
            dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id, variant.label(), pci_cmd, mmio_phys,
            self.mac[0], self.mac[1], self.mac[2], self.mac[3], self.mac[4], self.mac[5],
            if self.link_2500 { "UP (2.5Gbps)" } else if self.link_up { "UP" } else { "DOWN" }, rx_p, tx_p
        );
        true
    }

    #[inline]
    pub const fn is_present(&self) -> bool { self.present }
    #[inline]
    pub const fn mac_address(&self) -> [u8; 6] { self.mac }
    #[inline]
    pub fn link_up(&self) -> bool {
        if !self.present || self.mmio_virt == 0 {
            return false;
        }
        // SAFETY: `mmio_virt` maps the Realtek MMIO register aperture initialized during probe.
        let physts = unsafe {
            if self.regs.isr_32bit {
                self.r16(REG_PHYSTATUS)
            } else {
                u16::from(self.r8(REG_PHYSTATUS))
            }
        };
        (physts & PHY_LINK_STATUS) != 0
    }

    pub fn pci_loc(&self) -> (u8, u8, u8) {
        self.pci_dev.map_or((0, 0, 0), |d| (d.bus, d.device, d.function))
    }

    pub fn transmit_frame(&mut self, frame: &[u8]) -> bool {
        if !self.present || frame.is_empty() || frame.len() > 1518 {
            return false;
        }
        let (Some(tx_ring), Some(tx_bufs)) = (self.tx_ring.as_ref(), self.tx_bufs.as_ref()) else {
            return false;
        };
        let slot = self.tx_cur;
        let desc_ptr = unsafe { (tx_ring.vaddr() as *mut R8169Desc).add(slot) };
        let cur_opts = unsafe { core::ptr::read_volatile(&raw const (*desc_ptr).opts1) };
        if (cur_opts & DESC_OWN) != 0 {
            self.tx_drops = self.tx_drops.wrapping_add(1);
            return false;
        }

        fence(Ordering::Acquire);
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
            if self.regs.isr_32bit {
                self.w16(self.regs.tx_poll, u16::from(self.regs.tx_poll_npq));
            } else {
                self.w8(self.regs.tx_poll, self.regs.tx_poll_npq);
            }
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
        // W1C before reading ownership. An arrival after this ACK must leave
        // a new pending bit even if the ring was empty at the last poll.
        unsafe {
            if self.regs.isr_32bit {
                let bits = self.r32(self.regs.isr);
                if bits == u32::MAX { return None; }
                if bits != 0 { self.w32(self.regs.isr, bits); }
            } else {
                let bits = self.r16(self.regs.isr);
                if bits == u16::MAX { return None; }
                if bits != 0 { self.w16(self.regs.isr, bits); }
            }
        }
        let up = self.link_up();
        if up != self.link_up {
            self.link_up = up;
            crate::early_println!("[ostd::net::r8169] Link {}", if up { "UP" } else { "DOWN" });
        }
        let (rx_ring, rx_bufs) = (self.rx_ring.as_ref()?, self.rx_bufs.as_ref()?);
        for _ in 0..RING_LEN {
            let slot = self.rx_cur;
            let desc_ptr = unsafe { (rx_ring.vaddr() as *mut R8169Desc).add(slot) };
            let opts = unsafe { core::ptr::read_volatile(&raw const (*desc_ptr).opts1) };
            if (opts & DESC_OWN) != 0 {
                return None;
            }
            fence(Ordering::Acquire);

            let src_v = rx_bufs.vaddr() + (slot * PKT_STRIDE) as u64;
            let src_p = rx_bufs.paddr() + (slot * PKT_STRIDE) as u64;
            let payload_len = if let Some(n) = payload_len(opts, out_buf.len()) {
                unsafe { core::ptr::copy_nonoverlapping(src_v as *const u8, out_buf.as_mut_ptr(), n); }
                Some(n)
            } else {
                self.rx_drops = self.rx_drops.wrapping_add(1);
                None
            };

            unsafe {
                publish_desc(desc_ptr, R8169Desc::pack_rx(src_p, PKT_STRIDE as u16, slot == RING_LEN - 1));
            }
            self.rx_cur = (slot + 1) % RING_LEN;
            if let Some(n) = payload_len {
                self.rx_packets = self.rx_packets.wrapping_add(1);
                self.rx_bytes = self.rx_bytes.wrapping_add(n as u64);
                R8169_POLL_EPOCH.fetch_add(1, Ordering::Release);
                return Some(n);
            }
        }
        None
    }

    pub fn snapshot(&self) -> NicHardwareSnapshot {
        let dev = self.pci_dev.unwrap_or(PciDevice {
            bus: 0, device: 0, function: 0, vendor_id: 0, device_id: 0,
            class_code: 0, subclass: 0, prog_if: 0, revision_id: 0, bar0: 0,
        });
        NicHardwareSnapshot {
            present: self.present, pci_bus: dev.bus, pci_dev: dev.device, pci_fn: dev.function,
            vendor_id: dev.vendor_id, device_id: dev.device_id, pci_cmd: self.pci_cmd,
            mmio_phys: self.mmio_phys,
            rx_ring_phys: self.rx_ring.as_ref().map_or(0, VmFrame::paddr),
            tx_ring_phys: self.tx_ring.as_ref().map_or(0, VmFrame::paddr),
            mac: self.mac, link_up: self.link_up(), tx_packets: self.tx_packets,
            rx_packets: self.rx_packets, tx_bytes: self.tx_bytes, rx_bytes: self.rx_bytes,
            tx_drops: self.tx_drops, rx_drops: self.rx_drops,
        }
    }
}
