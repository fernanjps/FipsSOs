//! Intel ICH9 / Standard SATA AHCI (`00:1f.2`, `Class 0x01:0x06`) Hardware Driver
//! with BIOS/OS Handoff (`BOHC`), `CAP.S64A` DMA bounds, multi-port enumeration,
//! `ATA FLUSH CACHE EXT (0xEA)`, PRDBC write errata tolerance, and COMRESET recovery.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::bus::pcie::PciDevice;
use crate::mm::dma::{DmaBuffer, VmFrame};
use crate::mm::VirtAddr;
use crate::sync::SpinLock;

pub mod cmd;
pub mod init;
mod irq;
pub mod recovery;

pub use init::init;
pub use irq::{irq_wakeup_count, msi_irq_count, on_msi_irq};

/// Size of the AHCI ABAR MMIO aperture mapped in Ring 0 (16 KiB = supports up to 32 ports).
pub const AHCI_MMIO_SIZE: usize = 64 * 1024;

/// Bounce buffer size for DMA sector transfers (16 KiB = 32 sectors of 512 bytes).
pub const AHCI_DMA_BUF_SIZE: usize = 16 * 1024;
pub const AHCI_MAX_CHUNK_SECTORS: usize = AHCI_DMA_BUF_SIZE / 512;

// AHCI Generic Host Control Register Offsets (relative to ABAR)
pub(super) const REG_CAP: usize = 0x00;
pub(super) const REG_GHC: usize = 0x04;
pub(super) const REG_IS: usize = 0x08;
pub(super) const REG_PI: usize = 0x0C;
pub(super) const REG_CAP2: usize = 0x24;
pub(super) const REG_BOHC: usize = 0x28;

// CAP / CAP2 / BOHC / GHC bit definitions
pub(super) const CAP_S64A: u32 = 1 << 31;
pub(super) const CAP2_BOH: u32 = 1 << 0;
pub(super) const BOHC_BOS: u32 = 1 << 0;
pub(super) const BOHC_OOS: u32 = 1 << 1;
pub(super) const BOHC_BB: u32 = 1 << 4;
pub(super) const GHC_IE: u32 = 1 << 1;
pub(super) const GHC_AE: u32 = 1 << 31;

// Port Register Offsets (relative to Port MMIO = ABAR + 0x100 + port * 0x80)
pub(super) const PORT_REG_CLB: usize = 0x00;
pub(super) const PORT_REG_CLBU: usize = 0x04;
pub(super) const PORT_REG_FB: usize = 0x08;
pub(super) const PORT_REG_FBU: usize = 0x0C;
pub(super) const PORT_REG_IS: usize = 0x10;
pub(super) const PORT_REG_IE: usize = 0x14;
pub(super) const PORT_REG_CMD: usize = 0x18;
pub(super) const PORT_REG_TFD: usize = 0x20;
pub(super) const PORT_REG_SIG: usize = 0x24;
pub(super) const PORT_REG_SSTS: usize = 0x28;
pub(super) const PORT_REG_SCTL: usize = 0x2C;
pub(super) const PORT_REG_SERR: usize = 0x30;
pub(super) const PORT_REG_CI: usize = 0x38;

// Port CMD Register Bits
pub(super) const PORT_CMD_ST: u32 = 1 << 0;
pub(super) const PORT_CMD_FRE: u32 = 1 << 4;
pub(super) const PORT_CMD_FR: u32 = 1 << 14;
pub(super) const PORT_CMD_CR: u32 = 1 << 15;

// Port TFD Register Status Bits
pub(super) const ATA_DEV_BUSY: u32 = 1 << 7;
pub(super) const ATA_DEV_DF: u32 = 1 << 5;
pub(super) const ATA_DEV_DRQ: u32 = 1 << 3;
pub(super) const ATA_DEV_ERR: u32 = 1 << 0;

// ATA Commands & AHCI Signatures
pub(super) const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
pub(super) const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;
pub(super) const ATA_CMD_FLUSH_CACHE_EXT: u8 = 0xEA;
pub(super) const ATA_CMD_IDENTIFY_DEVICE: u8 = 0xEC;
pub(super) const FIS_TYPE_REG_H2D: u8 = 0x27;
pub(super) const AHCI_SIG_ATA: u32 = 0x0000_0101;
pub(super) const AHCI_SIG_ATAPI: u32 = 0xEB14_0101;
pub(super) const PORT_IS_TFES: u32 = 1 << 30;
pub(super) const AHCI_CMD_TIMEOUT_MS: u64 = 1_500;
pub(super) const AHCI_TRANSFER_TIMEOUT_MS: u64 = 10_000;

pub(super) static AHCI_READY: AtomicBool = AtomicBool::new(false);
pub(super) static SECTORS_READ: AtomicU64 = AtomicU64::new(0);
pub(super) static SECTORS_WRITTEN: AtomicU64 = AtomicU64::new(0);
pub(super) static BYTES_TRANSFERRED: AtomicU64 = AtomicU64::new(0);
pub(super) static AHCI_FLUSHES: AtomicU64 = AtomicU64::new(0);
pub(super) static AHCI_RECOVERIES: AtomicU64 = AtomicU64::new(0);
pub(super) static AHCI_ABAR_VIRT: AtomicU64 = AtomicU64::new(0);
pub(super) static AHCI_PORT_VIRT: AtomicU64 = AtomicU64::new(0);
pub(super) static AHCI_PORT_IDX: AtomicU64 = AtomicU64::new(0);
pub(super) static AHCI_MSI_IRQS: AtomicU64 = AtomicU64::new(0);
pub(super) static AHCI_IRQ_EPOCH: AtomicU64 = AtomicU64::new(0);
pub(super) static AHCI_IRQ_WAKEUPS: AtomicU64 = AtomicU64::new(0);
pub(super) static AHCI_IO_BUSY: AtomicBool = AtomicBool::new(false);

/// Hardware snapshot of the PCIe SATA AHCI controller and its DMA counters.
#[derive(Debug, Clone, Copy)]
pub struct AhciHardwareSnapshot {
    pub present: bool,
    pub pci_bus: u8,
    pub pci_dev: u8,
    pub pci_fn: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub pci_cmd: u16,
    pub port_idx: u8,
    pub sectors_read: u64,
    pub sectors_written: u64,
    pub bytes_transferred: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct AhciPortSummary {
    pub port_idx: u8,
    pub total_sectors: u64,
    pub ssts: u32,
    pub sig: u32,
}

#[allow(dead_code)]
pub(super) struct AhciDriverState {
    pub pci_dev: PciDevice,
    pub pci_cmd: u16,
    pub bar5_phys: u64,
    pub abar_mmio: VirtAddr,
    pub s64a: bool,
    pub active_port: u8,
    pub port_mmio: VirtAddr,
    pub total_sectors: u64,
    pub discovered_ports: Vec<AhciPortSummary>,
    pub dma_structs_frame: VmFrame,
    pub bounce_buffer: DmaBuffer,
}

pub(super) static STALLED_DMA: SpinLock<Option<(VmFrame, DmaBuffer)>> = SpinLock::new(None);
pub(super) static AHCI_STATE: SpinLock<Option<AhciDriverState>> = SpinLock::new(None);

#[derive(Clone, Copy)]
pub(super) struct AhciIoHandles {
    pub port_mmio: VirtAddr,
    pub total_sectors: u64,
    pub structs_vaddr: VirtAddr,
    pub structs_paddr: u64,
    pub bounce_vaddr: VirtAddr,
    pub bounce_paddr: u64,
}

pub(super) fn acquire_io_handles() -> Result<AhciIoHandles, &'static str> {
    if !is_ahci_ready() { return Err("AHCI: puerto inactivo"); }
    let guard = AHCI_STATE.lock();
    let s = guard.as_ref().ok_or("Controlador SATA AHCI no disponible")?;
    Ok(AhciIoHandles {
        port_mmio: s.port_mmio,
        total_sectors: s.total_sectors,
        structs_vaddr: s.dma_structs_frame.vaddr(),
        structs_paddr: s.dma_structs_frame.paddr(),
        bounce_vaddr: s.bounce_buffer.vaddr(),
        bounce_paddr: s.bounce_buffer.paddr(),
    })
}

/// Returns `true` if the SATA AHCI controller is discovered, initialized, and ready for I/O.
pub fn is_ahci_ready() -> bool {
    AHCI_READY.load(Ordering::Acquire)
}

/// Returns total addressable 512-byte sectors reported by ATA `IDENTIFY DEVICE` on the primary port.
pub fn total_sectors() -> u64 {
    AHCI_STATE.lock().as_ref().map_or(0, |s| s.total_sectors)
}

/// Returns all ATA disks enumerated across implemented AHCI ports.
pub fn discovered_ports() -> Vec<AhciPortSummary> {
    AHCI_STATE
        .lock()
        .as_ref()
        .map_or_else(Vec::new, |s| s.discovered_ports.clone())
}

#[inline]
pub fn flush_count() -> u64 {
    AHCI_FLUSHES.load(Ordering::Relaxed)
}

#[inline]
pub fn recovery_count() -> u64 {
    AHCI_RECOVERIES.load(Ordering::Relaxed)
}

/// Returns an architectural snapshot of the SATA AHCI controller and its DMA transfer counters.
pub fn ahci_snapshot() -> AhciHardwareSnapshot {
    let guard = AHCI_STATE.lock();
    if let Some(ref st) = *guard {
        AhciHardwareSnapshot {
            present: true,
            pci_bus: st.pci_dev.bus,
            pci_dev: st.pci_dev.device,
            pci_fn: st.pci_dev.function,
            vendor_id: st.pci_dev.vendor_id,
            device_id: st.pci_dev.device_id,
            pci_cmd: st.pci_cmd,
            port_idx: st.active_port,
            sectors_read: SECTORS_READ.load(Ordering::Relaxed),
            sectors_written: SECTORS_WRITTEN.load(Ordering::Relaxed),
            bytes_transferred: BYTES_TRANSFERRED.load(Ordering::Relaxed),
        }
    } else {
        AhciHardwareSnapshot {
            present: false,
            pci_bus: 0,
            pci_dev: 0,
            pci_fn: 0,
            vendor_id: 0,
            device_id: 0,
            pci_cmd: 0,
            port_idx: 0,
            sectors_read: 0,
            sectors_written: 0,
            bytes_transferred: 0,
        }
    }
}

/// Reads `sector_count` 512-byte sectors starting at `lba` from the SATA disk into `dst`.
pub fn read_sectors(lba: u64, sector_count: usize, dst: &mut [u8]) -> Result<(), &'static str> {
    cmd::transfer_sectors_dma(lba, sector_count, Some(dst), None)
}

/// Writes `sector_count` 512-byte sectors from `src` to the SATA disk starting at `lba`.
pub fn write_sectors(lba: u64, sector_count: usize, src: &[u8]) -> Result<(), &'static str> {
    if !crate::boot::internal_rw() { return Err("EROFS"); }
    cmd::transfer_sectors_dma(lba, sector_count, None, Some(src))
}

/// Issues `ATA FLUSH CACHE EXT (0xEA)` on the active SATA AHCI disk.
pub fn flush() -> Result<(), &'static str> {
    if !crate::boot::internal_rw() { return Ok(()); }
    cmd::flush_cache_ext()
}
