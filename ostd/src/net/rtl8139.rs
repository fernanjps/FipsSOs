//! Realtek RTL8139 (`0x10EC:0x8139`) PCI Fast Ethernet DMA Driver (`ostd::net::rtl8139`).
//!
//! Uses BAR0 I/O registers, a contiguous 12 KiB DMA RX ring (8 KiB + wrap overflow),
//! and 4 rotating 2 KiB TX descriptor buffers for full ARP/IPv4/UDP/TCP wire traffic.

use core::sync::atomic::{fence, AtomicU16, AtomicU64, Ordering};
use crate::bus::pcie::{probe_rtl8139_nic, PciDevice};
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

// TSD Bits
const TSD_OWN: u32 = 1 << 13;
const TSD_TOK: u32 = 1 << 15;

// RCR: Accept Broadcast, Multicast, Physical Match, All Packets + WRAP (bit 7) + 8K ring (RBLEN=00) + MXDMA=1024B
const RCR_CONFIG: u32 = 0x0000_068F;
// TCR: Interframe Gap 9.6us (bits 25:24 = 11) + MXDMA 1024B (bits 10:8 = 110)
const TCR_CONFIG: u32 = 0x0300_0600;

const RX_RING_SIZE: usize = 8192;
const RX_ALLOC_BYTES: usize = 12 * 1024; // 8 KiB + 16 + 1500 wrap overflow -> 3 contiguous frames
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
    if (cmd & CMD_BUFE) == 0 {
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
        let Some((dev, io_base, pci_cmd)) = probe_rtl8139_nic() else {
            return false;
        };

        let Ok(rx_dma) = DmaBuffer::allocate(RX_ALLOC_BYTES) else {
            crate::early_println!("[ostd::net::rtl8139] Error: sin memoria DMA contigua para anillo RX.");
            return false;
        };
        let Ok(tx_dma) = DmaBuffer::allocate(TX_ALLOC_BYTES) else {
            crate::early_println!("[ostd::net::rtl8139] Error: sin memoria DMA contigua para buffers TX.");
            return false;
        };

        if rx_dma.paddr() > u32::MAX as u64 || tx_dma.paddr() + (TX_ALLOC_BYTES as u64) > u32::MAX as u64 {
            crate::early_println!("[ostd::net::rtl8139] Error: DMA fuera del rango 32-bit de RTL8139.");
            return false;
        }

        // SAFETY: Programming Realtek RTL8139 I/O registers on validated PCI BAR0.
        unsafe {
            // 1. Power on device (LWAKE + LWPTN active low)
            outb(io_base + REG_CONFIG1, 0x00);

            // 2. Software Reset with 100 ms TSC timeout
            outb(io_base + REG_CMD, CMD_RST);
            let dl = crate::time::tsc_deadline_ms(100);
            while !crate::time::tsc_expired(dl) {
                if (inb(io_base + REG_CMD) & CMD_RST) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }

            // 3. Read 6-byte hardware MAC from IDR0..IDR5
            for i in 0..6u16 {
                self.mac[i as usize] = inb(io_base + REG_IDR0 + i);
            }

            // 4. Zero DMA buffers and program RBSTART
            core::ptr::write_bytes(rx_dma.vaddr() as *mut u8, 0, rx_dma.size_bytes());
            core::ptr::write_bytes(tx_dma.vaddr() as *mut u8, 0, tx_dma.size_bytes());
            fence(Ordering::SeqCst);

            outl(io_base + REG_RBSTART, rx_dma.paddr() as u32);
            outw(io_base + REG_IMR, 0x0000); // Pure non-blocking polling; keep INTx masked
            outw(io_base + REG_ISR, 0xFFFF); // Clear any stale status bits

            // 5. Configure RX (8 KiB + WRAP) and TX, then enable RE + TE
            outl(io_base + REG_RCR, RCR_CONFIG);
            outl(io_base + REG_TCR, TCR_CONFIG);
            outb(io_base + REG_CMD, CMD_RE | CMD_TE);
            outw(io_base + REG_CAPR, 0xFFF0); // Initial CAPR = 0 - 16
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

    #[inline]
    pub const fn is_present(&self) -> bool {
        self.present
    }

    #[inline]
    pub const fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    #[inline]
    pub const fn link_up(&self) -> bool {
        self.link_up
    }

    pub fn pci_loc(&self) -> (u8, u8, u8) {
        self.pci_dev.map_or((0, 0, 0), |d| (d.bus, d.device, d.function))
    }

    pub fn transmit_frame(&mut self, frame: &[u8]) -> bool {
        if !self.present || frame.is_empty() || frame.len() > 1518 {
            return false;
        }
        let Some(ref tx_dma) = self.tx_dma else {
            return false;
        };

        let slot = self.tx_cur;
        let tsd_port = self.io_base + REG_TSD0 + (slot as u16) * 4;
        let tsad_port = self.io_base + REG_TSAD0 + (slot as u16) * 4;

        // Wait briefly if this descriptor was previously armed and NIC hasn't finished yet
        if self.tx_started[slot] {
            let dl = crate::time::tsc_deadline_ms(10);
            while !crate::time::tsc_expired(dl) {
                let tsd = unsafe { inl(tsd_port) };
                if (tsd & (TSD_OWN | TSD_TOK)) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }
        }

        let tx_len = frame.len().max(60);
        let offset = slot * TX_BUF_STRIDE;
        let dst_vaddr = tx_dma.vaddr() + offset as u64;
        let dst_paddr = tx_dma.paddr() + offset as u64;

        // SAFETY: `offset + tx_len <= TX_ALLOC_BYTES` and `tx_dma` is mapped in HHDM.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), dst_vaddr as *mut u8, frame.len());
            if tx_len > frame.len() {
                core::ptr::write_bytes((dst_vaddr as *mut u8).add(frame.len()), 0, tx_len - frame.len());
            }
            fence(Ordering::SeqCst);
            outl(tsad_port, dst_paddr as u32);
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
        let rx_dma = self.rx_dma.as_ref()?;

        // SAFETY: Reading RTL8139 CMD/ISR and HHDM-mapped RX ring.
        unsafe {
            let cmd = inb(self.io_base + REG_CMD);
            if (cmd & CMD_BUFE) != 0 {
                return None;
            }

            fence(Ordering::Acquire);
            let hdr_ptr = (rx_dma.vaddr() + self.rx_offset as u64) as *const u8;
            let status = u16::from_le_bytes([
                core::ptr::read_volatile(hdr_ptr),
                core::ptr::read_volatile(hdr_ptr.add(1)),
            ]);
            let raw_len = u16::from_le_bytes([
                core::ptr::read_volatile(hdr_ptr.add(2)),
                core::ptr::read_volatile(hdr_ptr.add(3)),
            ]) as usize;

            let valid = (status & 0x01) != 0 && (18..=1536).contains(&raw_len);
            let payload_len = if valid {
                let n = (raw_len - 4).min(out_buf.len());
                core::ptr::copy_nonoverlapping(hdr_ptr.add(4), out_buf.as_mut_ptr(), n);
                Some(n)
            } else {
                None
            };

            // Advance 4-byte aligned offset and wrap within 8 KiB ring
            self.rx_offset = (self.rx_offset + raw_len + 4 + 3) & !3;
            self.rx_offset %= RX_RING_SIZE;
            outw(self.io_base + REG_CAPR, (self.rx_offset as u16).wrapping_sub(16));

            let isr = inw(self.io_base + REG_ISR);
            if (isr & (ISR_ROK | ISR_RER | ISR_RXOVW)) != 0 {
                outw(self.io_base + REG_ISR, isr & (ISR_ROK | ISR_RER | ISR_RXOVW));
            }

            if let Some(n) = payload_len {
                self.rx_packets = self.rx_packets.wrapping_add(1);
                self.rx_bytes = self.rx_bytes.wrapping_add(n as u64);
                RTL8139_POLL_EPOCH.fetch_add(1, Ordering::Release);
            }
            payload_len
        }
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
            link_up: self.link_up,
            tx_packets: self.tx_packets,
            rx_packets: self.rx_packets,
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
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
