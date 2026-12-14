//! Realtek RTL8139 (`0x10EC:0x8139`) PCI Fast Ethernet DMA Driver (`ostd::net::rtl8139`).
//!
//! Uses BAR0 I/O registers, a contiguous 12 KiB DMA RX ring (8 KiB + wrap overflow),
//! and 4 rotating 2 KiB TX descriptor buffers for full ARP/IPv4/UDP/TCP wire traffic.

use core::sync::atomic::{fence, AtomicU16, AtomicU64, Ordering};
use crate::bus::pcie::{pci_set_command, probe_rtl8139_nic, PciDevice};
use crate::mm::dma::DmaBuffer;
use super::e1000::NicHardwareSnapshot;

// RTL8139 I/O Register Offsets
const REG_IDR0: u16 = 0x00;
const REG_TSD0: u16 = 0x10;
const REG_TSAD0: u16 = 0x20;
const REG_RBSTART: u16 = 0x30;
const REG_CMD: u16 = 0x37;
const REG_CAPR: u16 = 0x38;
const REG_IMR: u16 = 0x3C;
const REG_ISR: u16 = 0x3E;
const REG_TCR: u16 = 0x40;
const REG_RCR: u16 = 0x44;
const REG_CONFIG1: u16 = 0x52;
const REG_MEDIA_STATUS: u16 = 0x58;

// CMD Register Bits
const CMD_BUFE: u8 = 1 << 0;
const CMD_TE: u8 = 1 << 2;
const CMD_RE: u8 = 1 << 3;
const CMD_RST: u8 = 1 << 4;

// ISR/IMR Bits
const ISR_ROK: u16 = 1 << 0;
const ISR_RER: u16 = 1 << 1;
const ISR_TOK: u16 = 1 << 2;
const ISR_TER: u16 = 1 << 3;
const ISR_RXOVW: u16 = 1 << 4;
const ISR_FIFOOVW: u16 = 1 << 6;
const RX_OVERFLOW: u16 = ISR_RXOVW | ISR_FIFOOVW;

// TSD Bits
const TSD_OWN: u32 = 1 << 13;
const TSD_TUN: u32 = 1 << 14;
const TSD_TOK: u32 = 1 << 15;
const TSD_TABT: u32 = 1 << 30;
const TCR_CLEAR_ABORT: u32 = 1;

// Broadcast and physical-match receive, linear spill at wrap, 8 KiB ring.
const RCR_CONFIG: u32 = 0x0000_068A;
// TCR: Interframe Gap 9.6us (bits 25:24 = 11) + MXDMA 1024B (bits 10:8 = 110)
const TCR_CONFIG: u32 = 0x0300_0600;

const RX_RING_SIZE: usize = 8192;
const RX_ALLOC_BYTES: usize = 12 * 1024; // 8 KiB + 16 + 1500 wrap overflow -> 3 contiguous frames
const EARLY_RX_LEN: usize = 0xfff0;
const MAX_FRAME_LEN: usize = 1518;
const DMA32_LIMIT: u64 = 1 << 32;
const TX_SLOT_COUNT: usize = 4;
const TX_BUF_STRIDE: usize = 2048;
const TX_ALLOC_BYTES: usize = TX_SLOT_COUNT * TX_BUF_STRIDE; // 8 KiB -> 2 contiguous frames

static RTL8139_IO_BASE: AtomicU16 = AtomicU16::new(0);
static RTL8139_POLL_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Fast lock-free check used by the HAL background loop to see if the RTL8139 RX ring has data.
pub fn has_rx_pending() -> bool {
    let io = RTL8139_IO_BASE.load(Ordering::Acquire);
    if io == 0 {
        return false;
    }
    // SAFETY: `io` was validated from PCI BAR0 during `init_hardware`.
    let cmd = unsafe { inb(io + REG_CMD) };
    if (cmd & CMD_BUFE) == 0 || (unsafe { inw(io + REG_ISR) } & RX_OVERFLOW) != 0 {
        RTL8139_POLL_EPOCH.fetch_add(1, Ordering::Release);
        true
    } else {
        false
    }
}

#[inline]
pub fn poll_epoch() -> u64 {
    RTL8139_POLL_EPOCH.load(Ordering::Acquire)
}

#[inline]
pub fn poll_epoch_ref() -> &'static AtomicU64 {
    &RTL8139_POLL_EPOCH
}

pub struct Rtl8139Controller {
    present: bool,
    pci_dev: Option<PciDevice>,
    pci_cmd: u16,
    io_base: u16,
    rx_dma: Option<DmaBuffer>,
    tx_dma: Option<DmaBuffer>,
    rx_offset: usize,
    tx_cur: usize,
    tx_started: [bool; TX_SLOT_COUNT],
    mac: [u8; 6],
    link_up: bool,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

impl Rtl8139Controller {
    pub const fn uninitialized() -> Self {
        Self {
            present: false,
            pci_dev: None,
            pci_cmd: 0,
            io_base: 0,
            rx_dma: None,
            tx_dma: None,
            rx_offset: 0,
            tx_cur: 0,
            tx_started: [false; TX_SLOT_COUNT],
            mac: [0; 6],
            link_up: false,
            tx_packets: 0,
            rx_packets: 0,
            tx_bytes: 0,
            rx_bytes: 0,
        }
    }

    pub fn init_hardware(&mut self) -> bool {
        if self.present {
            return true;
        }
        let Some((dev, io_base)) = probe_rtl8139_nic() else {
            return false;
        };
        let Ok(rx_dma) = DmaBuffer::allocate_below(RX_ALLOC_BYTES, DMA32_LIMIT, 1) else {
            crate::early_println!("[ostd::net::rtl8139] Sin DMA32 contiguo para RX.");
            return false;
        };
        let Ok(tx_dma) = DmaBuffer::allocate_below(TX_ALLOC_BYTES, DMA32_LIMIT, 1) else {
            crate::early_println!("[ostd::net::rtl8139] Sin DMA32 contiguo para TX.");
            return false;
        };
        // Enable I/O decoding while keeping DMA off until reset succeeds.
        if pci_set_command(dev, 1, 4) & 5 != 1 {
            return false;
        }
        unsafe {
            outb(io_base + REG_CONFIG1, 0);
            if !Self::reset(io_base) {
                crate::early_println!("[ostd::net::rtl8139] Timeout de reset.");
                return false;
            }
            for (i, byte) in self.mac.iter_mut().enumerate() {
                *byte = inb(io_base + REG_IDR0 + i as u16);
            }
            Self::program_dma(io_base, &rx_dma, &tx_dma);
        }
        let pci_cmd = pci_set_command(dev, 5, 0);
        if pci_cmd & 5 != 5 {
            return false;
        }

        let media = unsafe { inb(io_base + REG_MEDIA_STATUS) };
        // Bit 2 of MSR is LINKB (active-low: 0 = link up)
        self.link_up = (media & (1 << 2)) == 0;
        self.present = true;
        self.pci_dev = Some(dev);
        self.pci_cmd = pci_cmd;
        self.io_base = io_base;
        self.rx_offset = 0;
        self.tx_cur = 0;
        self.tx_started = [false; TX_SLOT_COUNT];

        let rx_paddr = rx_dma.paddr();
        let tx_paddr = tx_dma.paddr();
        self.rx_dma = Some(rx_dma);
        self.tx_dma = Some(tx_dma);

        RTL8139_IO_BASE.store(io_base, Ordering::Release);

        crate::early_println!(
            "[ostd::net::rtl8139] NIC PCIe {:02x}:{:02x}.{} ({:#06x}:{:#06x}, CMD={:#06x}) IO={:#06x} | MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} | Link={} | DMA RX={:#x} TX={:#x}",
            dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id, pci_cmd, io_base,
            self.mac[0], self.mac[1], self.mac[2], self.mac[3], self.mac[4], self.mac[5],
            if self.link_up { "UP" } else { "DOWN" },
            rx_paddr, tx_paddr
        );
        crate::fb_println!(
            "[ostd::net::rtl8139] NIC {:02x}:{:02x}.{} ({:#06x}:{:#06x}) MAC={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} Link={}",
            dev.bus, dev.device, dev.function, dev.vendor_id, dev.device_id,
            self.mac[0], self.mac[1], self.mac[2], self.mac[3], self.mac[4], self.mac[5],
            if self.link_up { "UP" } else { "DOWN" }
        );
        true
    }

    unsafe fn reset(io: u16) -> bool {
        outw(io + REG_IMR, 0);
        outb(io + REG_CMD, CMD_RST);
        let deadline = crate::time::tsc_deadline_ms(100);
        while !crate::time::tsc_expired(deadline) {
            if inb(io + REG_CMD) & CMD_RST == 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        false
    }

    unsafe fn program_dma(io: u16, rx: &DmaBuffer, tx: &DmaBuffer) {
        fence(Ordering::SeqCst);
        // The allocator checks the entire page-rounded extent against 4 GiB.
        outl(io + REG_RBSTART, rx.paddr() as u32);
        for slot in 0..TX_SLOT_COUNT {
            outl(io + REG_TSAD0 + slot as u16 * 4, (tx.paddr() + (slot * TX_BUF_STRIDE) as u64) as u32);
        }
        outw(io + REG_ISR, u16::MAX);
        outb(io + REG_CMD, CMD_RE | CMD_TE);
        outl(io + REG_RCR, RCR_CONFIG);
        outl(io + REG_TCR, TCR_CONFIG);
        outw(io + REG_CAPR, 0u16.wrapping_sub(16));
    }

    fn recover_rx(&mut self) {
        let (Some(rx), Some(tx)) = (&self.rx_dma, &self.tx_dma) else { return; };
        unsafe {
            if !Self::reset(self.io_base) {
                // Keep the original DMA buffers owned if the device will not stop.
                if let Some(dev) = self.pci_dev {
                    self.pci_cmd = pci_set_command(dev, 0, 4);
                }
                self.present = false;
                self.link_up = false;
                RTL8139_IO_BASE.store(0, Ordering::Release);
                return;
            }
            Self::program_dma(self.io_base, rx, tx);
        }
        self.rx_offset = 0;
        self.tx_cur = 0;
        self.tx_started = [false; TX_SLOT_COUNT];
    }

    #[inline]
    pub const fn is_present(&self) -> bool {
        self.present
    }

    #[inline]
    pub const fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    #[inline]
    pub fn link_up(&self) -> bool {
        if !self.present || self.io_base == 0 {
            return false;
        }
        // SAFETY: `io_base` was validated from PCI BAR0 during `init_hardware`.
        // Bit 2 of REG_MEDIA_STATUS is LINKB (active-low: 0 = link up).
        let media = unsafe { inb(self.io_base + REG_MEDIA_STATUS) };
        (media & (1 << 2)) == 0
    }

    pub fn pci_loc(&self) -> (u8, u8, u8) {
        self.pci_dev.map_or((0, 0, 0), |d| (d.bus, d.device, d.function))
    }

    pub fn transmit_frame(&mut self, frame: &[u8]) -> bool {
        if !self.present || frame.is_empty() || frame.len() > MAX_FRAME_LEN {
            return false;
        }
        let Some(ref tx_dma) = self.tx_dma else {
            return false;
        };

        let slot = self.tx_cur;
        let tsd_port = self.io_base + REG_TSD0 + (slot as u16) * 4;
        if self.tx_started[slot] {
            let status = unsafe { inl(tsd_port) };
            if status & TSD_TABT != 0 {
                unsafe { outl(self.io_base + REG_TCR, TCR_CONFIG | TCR_CLEAR_ABORT); }
            }
            if status & TSD_OWN == 0 || status & (TSD_TOK | TSD_TUN | TSD_TABT) == 0 {
                return false;
            }
        }

        let tx_len = frame.len().max(60);
        let offset = slot * TX_BUF_STRIDE;
        let dst_vaddr = tx_dma.vaddr() + offset as u64;

        // SAFETY: `offset + tx_len <= TX_ALLOC_BYTES` and `tx_dma` is mapped in HHDM.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), dst_vaddr as *mut u8, frame.len());
            if tx_len > frame.len() {
                core::ptr::write_bytes((dst_vaddr as *mut u8).add(frame.len()), 0, tx_len - frame.len());
            }
            fence(Ordering::SeqCst);
            outl(tsd_port, (tx_len as u32) & 0x1FFF);
            // Acknowledge any pending TOK/TER bits
            let isr = inw(self.io_base + REG_ISR);
            if (isr & (ISR_TOK | ISR_TER)) != 0 {
                outw(self.io_base + REG_ISR, isr & (ISR_TOK | ISR_TER));
            }
        }

        self.tx_started[slot] = true;
        self.tx_cur = (slot + 1) % TX_SLOT_COUNT;
        self.tx_packets = self.tx_packets.wrapping_add(1);
        self.tx_bytes = self.tx_bytes.wrapping_add(tx_len as u64);
        true
    }

    pub fn receive_frame(&mut self, out_buf: &mut [u8]) -> Option<usize> {
        if !self.present {
            return None;
        }
        let io = self.io_base;
        // Overflow invalidates our view of the ring. Reset before reading any DMA bytes.
        if unsafe { inw(io + REG_ISR) } & RX_OVERFLOW != 0 {
            self.recover_rx();
            return None;
        }

        let rx_dma = self.rx_dma.as_ref()?;
        for _ in 0..4 {
            unsafe {
                if inb(io + REG_CMD) & CMD_BUFE != 0 {
                    return None;
                }
                fence(Ordering::Acquire);
                let hdr = (rx_dma.vaddr() + self.rx_offset as u64) as *const u16;
                let status = u16::from_le(core::ptr::read_volatile(hdr));
                let raw_len = usize::from(u16::from_le(core::ptr::read_volatile(hdr.add(1))));
                if raw_len == EARLY_RX_LEN {
                    return None;
                }
                if !(18..=MAX_FRAME_LEN + 4).contains(&raw_len)
                    || self.rx_offset + 4 + raw_len > rx_dma.size_bytes()
                {
                    self.recover_rx();
                    return None;
                }
                let len = raw_len - 4;
                let valid = status & 0x3f == 1 && len >= 60 && len <= out_buf.len();
                if valid {
                    core::ptr::copy_nonoverlapping(hdr.add(2).cast::<u8>(), out_buf.as_mut_ptr(), len);
                }
                // CAPR gives DMA permission to reuse the record only after the copy.
                self.rx_offset = (self.rx_offset + 4 + raw_len).next_multiple_of(4) % RX_RING_SIZE;
                fence(Ordering::Release);
                outw(io + REG_CAPR, (self.rx_offset as u16).wrapping_sub(16));
                outw(io + REG_ISR, ISR_ROK | ISR_RER);
                if valid {
                    self.rx_packets = self.rx_packets.wrapping_add(1);
                    self.rx_bytes = self.rx_bytes.wrapping_add(len as u64);
                    RTL8139_POLL_EPOCH.fetch_add(1, Ordering::Release);
                    return Some(len);
                }
            }
        }
        None
    }

    pub fn snapshot(&self) -> NicHardwareSnapshot {
        let dev = self.pci_dev.unwrap_or(PciDevice {
            bus: 0,
            device: 0,
            function: 0,
            vendor_id: 0,
            device_id: 0,
            class_code: 0,
            subclass: 0,
            prog_if: 0,
            revision_id: 0,
            bar0: 0,
        });
        NicHardwareSnapshot {
            present: self.present,
            pci_bus: dev.bus,
            pci_dev: dev.device,
            pci_fn: dev.function,
            vendor_id: dev.vendor_id,
            device_id: dev.device_id,
            pci_cmd: self.pci_cmd,
            mmio_phys: self.io_base as u64,
            rx_ring_phys: self.rx_dma.as_ref().map_or(0, DmaBuffer::paddr),
            tx_ring_phys: self.tx_dma.as_ref().map_or(0, DmaBuffer::paddr),
            mac: self.mac,
            link_up: self.link_up(),
            tx_packets: self.tx_packets,
            rx_packets: self.rx_packets,
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            tx_drops: 0,
            rx_drops: 0,
        }
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    core::arch::asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack, preserves_flags));
    val
}

#[inline]
unsafe fn inw(port: u16) -> u16 {
    let val: u16;
    core::arch::asm!("in ax, dx", out("ax") val, in("dx") port, options(nomem, nostack, preserves_flags));
    val
}

#[inline]
unsafe fn inl(port: u16) -> u32 {
    let val: u32;
    core::arch::asm!("in eax, dx", out("eax") val, in("dx") port, options(nomem, nostack, preserves_flags));
    val
}

#[inline]
unsafe fn outb(port: u16, val: u8) {
    core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
}

#[inline]
unsafe fn outw(port: u16, val: u16) {
    core::arch::asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags));
}

#[inline]
unsafe fn outl(port: u16, val: u32) {
    core::arch::asm!("out dx, eax", in("dx") port, in("eax") val, options(nomem, nostack, preserves_flags));
}
