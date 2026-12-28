//! Intel 82540EM / 82574L (`e1000` / `e1000e`, `0x8086:0x100e` / `0x10d3`) PCIe Gigabit Ethernet
//! Hardware Driver with Contiguous Physical `RxDesc` / `TxDesc` DMA Rings (`ostd::net::e1000`).

use core::sync::atomic::{AtomicU64, Ordering};

use crate::bus::pcie::PciDevice;
use crate::mm::{PhysAddr, VirtAddr};

pub(super) static E1000_MMIO_VIRT: AtomicU64 = AtomicU64::new(0);
pub(super) static E1000_MSI_IRQS: AtomicU64 = AtomicU64::new(0);
pub(super) static E1000_IRQ_EPOCH: AtomicU64 = AtomicU64::new(0);
pub(super) static E1000_RX_PENDING: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Size of the Intel `e1000`/`e1000e` `BAR0` MMIO register aperture (128 KiB).
pub const E1000_MMIO_SIZE: usize = 128 * 1024;

/// Number of descriptors per hardware ring (`256 * 16 B = 4096 B`, `128 * 16 B = 2048 B`, multiple of 128 B).
pub const RX_RING_LEN: usize = 256;
const _: () = assert!(RX_RING_LEN * core::mem::size_of::<E1000RxDesc>() <= 4096);
pub const TX_RING_LEN: usize = 128;
const _: () = assert!(TX_RING_LEN * core::mem::size_of::<E1000TxDesc>() <= 4096);

/// Size of each DMA packet buffer (`2048 B`, matching `RCTL.BSIZE = 00b`).
pub const PKT_BUF_SIZE: usize = 2048;

// Intel e1000 / e1000e MMIO Register Offsets
pub(super) const REG_CTRL: usize = 0x0000;
pub(super) const REG_STATUS: usize = 0x0008;
pub(super) const REG_EERD: usize = 0x0014;
pub(super) const REG_ICR: usize = 0x00C0;
pub(super) const REG_IMS: usize = 0x00D0;
pub(super) const REG_IMC: usize = 0x00D8;
pub(super) const REG_RCTL: usize = 0x0100;
pub(super) const REG_TCTL: usize = 0x0400;
pub(super) const REG_TIPG: usize = 0x0410;

pub(super) const REG_RDBAL: usize = 0x2800;
pub(super) const REG_RDBAH: usize = 0x2804;
pub(super) const REG_RDLEN: usize = 0x2808;
pub(super) const REG_RDH: usize = 0x2810;
pub(super) const REG_RDT: usize = 0x2818;

pub(super) const REG_TDBAL: usize = 0x3800;
pub(super) const REG_TDBAH: usize = 0x3804;
pub(super) const REG_TDLEN: usize = 0x3808;
pub(super) const REG_TDH: usize = 0x3810;
pub(super) const REG_TDT: usize = 0x3818;
pub(super) const REG_TXDCTL: usize = 0x3828;

pub(super) const REG_MTA_BASE: usize = 0x5200;
pub(super) const REG_RAL0: usize = 0x5400;
pub(super) const REG_RAH0: usize = 0x5404;

// Control / Status / Ring bitmasks
pub(super) const CTRL_LRST: u32 = 1 << 3;
pub(super) const CTRL_SLU: u32 = 1 << 6;
pub(super) const CTRL_ILOS: u32 = 1 << 7;
pub(super) const CTRL_RST: u32 = 1 << 26;
pub(super) const CTRL_VME: u32 = 1 << 30;
pub(super) const CTRL_PHY_RST: u32 = 1 << 31;
pub(super) const STATUS_LU: u32 = 1 << 1;

pub(super) const RCTL_EN: u32 = 1 << 1;
pub(super) const RCTL_BAM: u32 = 1 << 15;
pub(super) const RCTL_SECRC: u32 = 1 << 26;

pub(super) const TCTL_EN: u32 = 1 << 1;
pub(super) const TCTL_PSP: u32 = 1 << 3;
pub(super) const TCTL_CT_SHIFT: u32 = 4;
pub(super) const TCTL_COLD_SHIFT: u32 = 12;

pub(super) const TX_CMD_EOP: u8 = 1 << 0;
pub(super) const TX_CMD_IFCS: u8 = 1 << 1;
pub(super) const TX_CMD_RS: u8 = 1 << 3;
pub(super) const DESC_STATUS_DD: u8 = 1 << 0;
pub(super) const DESC_STATUS_EOP: u8 = 1 << 1;

pub(super) const RAH_AV: u32 = 1 << 31;

/// 16-byte Hardware Legacy Receive Descriptor (`RxDesc`).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct E1000RxDesc {
    pub buffer_addr: u64,
    pub length: u16,
    pub checksum: u16,
    pub status: u8,
    pub errors: u8,
    pub special: u16,
}

/// 16-byte Hardware Legacy Transmit Descriptor (`TxDesc`).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct E1000TxDesc {
    pub buffer_addr: u64,
    pub length: u16,
    pub cso: u8,
    pub cmd: u8,
    pub status: u8,
    pub css: u8,
    pub special: u16,
}

/// Hardware snapshot of the PCIe NIC controller and its DMA counters.
#[derive(Debug, Clone, Copy)]
pub struct NicHardwareSnapshot {
    pub present: bool,
    pub pci_bus: u8,
    pub pci_dev: u8,
    pub pci_fn: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub pci_cmd: u16,
    pub mmio_phys: PhysAddr,
    pub rx_ring_phys: PhysAddr,
    pub tx_ring_phys: PhysAddr,
    pub mac: [u8; 6],
    pub link_up: bool,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_drops: u64,
    pub rx_drops: u64,
}

/// Stateful Ring 0 Intel `e1000`/`e1000e` PCIe NIC controller.
pub struct E1000Controller {
    pub(super) present: bool,
    pub(super) pci_dev: Option<PciDevice>,
    pub(super) pci_cmd: u16,
    pub(super) mmio_phys: PhysAddr,
    pub(super) mmio_virt: VirtAddr,
    pub(super) rx_ring_phys: PhysAddr,
    pub(super) rx_ring_virt: VirtAddr,
    pub(super) tx_ring_phys: PhysAddr,
    pub(super) tx_ring_virt: VirtAddr,
    pub(super) rx_buf_phys: [PhysAddr; RX_RING_LEN],
    pub(super) rx_buf_virt: [VirtAddr; RX_RING_LEN],
    pub(super) tx_buf_phys: [PhysAddr; TX_RING_LEN],
    pub(super) tx_buf_virt: [VirtAddr; TX_RING_LEN],
    pub(super) rx_tail: usize,
    pub(super) rx_discard_chain: bool,
    pub(super) tx_tail: usize,
    pub(super) mac: [u8; 6],
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_drops: u64,
    pub rx_drops: u64,
}

impl E1000Controller {
    pub const fn uninitialized() -> Self {
        Self {
            present: false,
            pci_dev: None,
            pci_cmd: 0,
            mmio_phys: 0,
            mmio_virt: 0,
            rx_ring_phys: 0,
            rx_ring_virt: 0,
            tx_ring_phys: 0,
            tx_ring_virt: 0,
            rx_buf_phys: [0; RX_RING_LEN],
            rx_buf_virt: [0; RX_RING_LEN],
            tx_buf_phys: [0; TX_RING_LEN],
            tx_buf_virt: [0; TX_RING_LEN],
            rx_tail: RX_RING_LEN - 1,
            rx_discard_chain: false,
            tx_tail: 0,
            mac: [0; 6],
            tx_packets: 0,
            rx_packets: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_drops: 0,
            rx_drops: 0,
        }
    }

    pub fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    pub fn is_present(&self) -> bool {
        self.present
    }

    pub fn driver_name(&self) -> &'static str {
        if self.pci_dev.is_some_and(|dev| init::is_e1000e_device(dev.device_id)) {
            "e1000e"
        } else {
            "e1000"
        }
    }

    pub fn link_up(&self) -> bool {
        self.present && self.read_reg(REG_STATUS) & STATUS_LU != 0
    }

    pub fn snapshot(&self) -> NicHardwareSnapshot {
        let (bus, device, function, vendor_id, device_id) = match self.pci_dev {
            Some(d) => (d.bus, d.device, d.function, d.vendor_id, d.device_id),
            None => (0, 0, 0, 0, 0),
        };
        NicHardwareSnapshot {
            present: self.present,
            pci_bus: bus,
            pci_dev: device,
            pci_fn: function,
            vendor_id,
            device_id,
            pci_cmd: self.pci_cmd,
            mmio_phys: self.mmio_phys,
            rx_ring_phys: self.rx_ring_phys,
            tx_ring_phys: self.tx_ring_phys,
            mac: self.mac,
            link_up: self.link_up(),
            tx_packets: self.tx_packets,
            rx_packets: self.rx_packets,
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            tx_drops: self.tx_drops,
            rx_drops: self.rx_drops,
        }
    }

    #[inline]
    pub(super) fn read_reg(&self, offset: usize) -> u32 {
        // SAFETY: `mmio_virt` maps the 128 KiB `BAR0` MMIO aperture with `NO_CACHE`.
        unsafe { core::ptr::read_volatile((self.mmio_virt + (offset as u64)) as *const u32) }
    }

    #[inline]
    pub(super) fn write_reg(&self, offset: usize, val: u32) {
        // SAFETY: `mmio_virt` maps the 128 KiB `BAR0` MMIO aperture with `NO_CACHE`.
        unsafe {
            core::ptr::write_volatile((self.mmio_virt + (offset as u64)) as *mut u32, val);
        }
    }
}

#[inline]
pub(super) fn is_valid_unicast_mac(mac: &[u8; 6]) -> bool {
    let all_zero = mac.iter().all(|&b| b == 0x00);
    let all_ff = mac.iter().all(|&b| b == 0xFF);
    !all_zero && !all_ff && (mac[0] & 0x01) == 0
}

mod init;
mod irq;
mod tx_rx;
pub use irq::{has_rx_pending, irq_epoch, irq_epoch_ref, msi_irq_count, on_msi_irq, take_rx_pending};
