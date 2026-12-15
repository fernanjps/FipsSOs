//! USB Mass Storage (Bulk-Only Transport + SCSI Transparent) over xHCI 3.0 (`ostd::bus::usb::msc`).
//!
//! Coexists with USB HID devices on the same xHCI controller and Event Ring:
//! - Detects `bInterfaceClass = 0x08`, `bInterfaceSubClass = 0x06`, `bInterfaceProtocol = 0x50`.
//! - Configures independent Bulk IN and Bulk OUT Transfer Rings.
//! - Implements CBW (31 B) -> DMA Data -> CSW (13 B) with `USBS`/tag validation, STALL recovery,
//!   and SCSI `INQUIRY`, `TEST UNIT READY`, `REQUEST SENSE`, `READ CAPACITY (10)`, `READ (10)`, `WRITE (10)`.

use alloc::string::String;
use core::sync::atomic::{fence, AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::mm::dma::{DmaBuffer, VmFrame};
use crate::mm::VirtAddr;
use crate::sync::SpinLock;
use super::xhci_enum::{port_status, XhciRingCtx};

mod bot;
mod cdb;
mod scsi;
pub use bot::{run_bot_self_test as bot_self_test, BotSelfTestReport};
use super::xhci_regs::*;

const CBW_SIGNATURE: u32 = 0x4342_5355; // "USBC"
const CSW_SIGNATURE: u32 = 0x5342_5355; // "USBS"
const MSC_DMA_BYTES: usize = 16 * 1024;
const MAX_SECTORS_PER_IO: usize = 16; // 8 KiB per SCSI READ(10)/WRITE(10)
const MSC_IO_TIMEOUT_MS: u64 = 1500;

static MSC_READY: AtomicBool = AtomicBool::new(false);
static MSC_TOTAL_SECTORS: AtomicU64 = AtomicU64::new(0);
static MSC_SECTOR_SIZE: AtomicU32 = AtomicU32::new(512);
static MSC_SECTORS_READ: AtomicU64 = AtomicU64::new(0);
static MSC_SECTORS_WRITTEN: AtomicU64 = AtomicU64::new(0);
static MSC_MOUNTED: AtomicBool = AtomicBool::new(false);

struct MscMeta {
    vendor: [u8; 8],
    product: [u8; 16],
    fs_kind: &'static str,
}

static MSC_META: SpinLock<MscMeta> = SpinLock::new(MscMeta {
    vendor: *b"        ",
    product: *b"                ",
    fs_kind: "unmounted",
});

#[derive(Debug, Clone)]
pub struct MscTelemetry {
    pub present: bool,
    pub mounted: bool,
    pub mount_point: &'static str,
    pub fs_kind: &'static str,
    pub vendor: String,
    pub product: String,
    pub sector_size: u32,
    pub total_sectors: u64,
    pub capacity_mib: u64,
    pub sectors_read: u64,
    pub sectors_written: u64,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct MscEndpoints {
    pub configuration: u8,
    pub interface: u8,
    pub bulk_in_dci: u8,
    pub bulk_in_addr: u8,
    pub bulk_in_mps: u16,
    pub bulk_out_dci: u8,
    pub bulk_out_addr: u8,
    pub bulk_out_mps: u16,
}

/// Parses a USB Configuration Descriptor for a Mass Storage Bulk-Only Transport SCSI interface
/// (`bInterfaceClass = 0x08`, `bInterfaceSubClass = 0x06`, `bInterfaceProtocol = 0x50`).
pub(super) fn parse_msc_endpoints(buf: &[u8]) -> Option<MscEndpoints> {
    if buf.len() < 9 || buf[0] < 9 || buf[1] != 2 || buf[5] == 0 {
        return None;
    }
    let cfg = buf[5];
    let mut i = 0usize;
    let mut active_iface: Option<u8> = None;
    let mut in_ep: Option<(u8, u8, u16)> = None;
    let mut out_ep: Option<(u8, u8, u16)> = None;

    while i + 2 <= buf.len() {
        let len = usize::from(buf[i]);
        if len < 2 || i + len > buf.len() {
            break;
        }
        match buf[i + 1] {
            4 => {
                if let (Some(interface), Some((in_dci, in_addr, in_mps)), Some((out_dci, out_addr, out_mps))) =
                    (active_iface, in_ep, out_ep)
                {
                    return Some(MscEndpoints {
                        configuration: cfg, interface,
                        bulk_in_dci: in_dci, bulk_in_addr: in_addr, bulk_in_mps: in_mps,
                        bulk_out_dci: out_dci, bulk_out_addr: out_addr, bulk_out_mps: out_mps,
                    });
                }
                active_iface = None;
                in_ep = None;
                out_ep = None;
                if len >= 9 && buf[i + 3] == 0 && buf[i + 5] == 0x08 && buf[i + 6] == 0x06 && buf[i + 7] == 0x50 {
                    active_iface = Some(buf[i + 2]);
                }
            }
            5 if len >= 7 && active_iface.is_some() => {
                let addr = buf[i + 2];
                let num = addr & 0x0f;
                let attrs = buf[i + 3] & 0x03;
                let mps = u16::from_le_bytes([buf[i + 4], buf[i + 5]]) & 0x7ff;
                if attrs == 2 && num != 0 && addr & 0x70 == 0 && matches!(mps, 8 | 16 | 32 | 64 | 512 | 1024) {
                    if (addr & 0x80) != 0 {
                        in_ep = Some((num * 2 + 1, addr, mps));
                    } else {
                        out_ep = Some((num * 2, addr, mps));
                    }
                }
            }
            _ => {}
        }
        i += len;
    }

    if let (Some(interface), Some((in_dci, in_addr, in_mps)), Some((out_dci, out_addr, out_mps))) =
        (active_iface, in_ep, out_ep)
    {
        return Some(MscEndpoints {
            configuration: cfg, interface,
            bulk_in_dci: in_dci, bulk_in_addr: in_addr, bulk_in_mps: in_mps,
            bulk_out_dci: out_dci, bulk_out_addr: out_addr, bulk_out_mps: out_mps,
        });
    }
    None
}

pub(super) struct MscDevice {
    pub slot_id: u8,
    pub port_num: u8,
    _output: VmFrame,
    _input: VmFrame,
    _ep0_frame: VmFrame,
    _bulk_frame: VmFrame,
    dma: DmaBuffer,
    ep0: ProducerRing,
    bulk_out: ProducerRing,
    bulk_in: ProducerRing,
    ep: MscEndpoints,
    next_tag: u32,
    pub total_sectors: u64,
    pub sector_size: u32,
    pub use_rw16: bool,
    pub retiring: bool,
    sync_pending: bool,
}

impl MscDevice {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        slot_id: u8,
        port_num: u8,
        output: VmFrame,
        input: VmFrame,
        ep0_frame: VmFrame,
        ep0: ProducerRing,
        bulk_frame: VmFrame,
        dma: DmaBuffer,
        ep: MscEndpoints,
    ) -> Self {
        let bulk_out = ProducerRing::new(bulk_frame.vaddr(), bulk_frame.paddr(), EP_RING_USABLE);
        let bulk_in = ProducerRing::new(bulk_frame.vaddr() + 0x400, bulk_frame.paddr() + 0x400, EP_RING_USABLE);
        Self {
            slot_id, port_num, _output: output, _input: input, _ep0_frame: ep0_frame,
            _bulk_frame: bulk_frame, dma, ep0, bulk_out, bulk_in, ep,
            next_tag: 1, total_sectors: 0, sector_size: 512, use_rw16: false,
            retiring: false, sync_pending: false,
        }
    }

    fn cbw_virt(&self) -> VirtAddr { self.dma.vaddr() }
    fn cbw_phys(&self) -> u64 { self.dma.paddr() }
    fn csw_virt(&self) -> VirtAddr { self.dma.vaddr() + 64 }
    fn csw_phys(&self) -> u64 { self.dma.paddr() + 64 }
    fn data_virt(&self) -> VirtAddr { self.dma.vaddr() + 0x1000 }
    fn data_phys(&self) -> u64 { self.dma.paddr() + 0x1000 }


}

pub(super) fn alloc_msc_dma(limit: u64) -> Result<(VmFrame, DmaBuffer), &'static str> {
    let bulk_frame = VmFrame::allocate_below(limit).map_err(|_| "sin pagina DMA para Bulk Rings MSC")?;
    let dma = DmaBuffer::allocate_below(MSC_DMA_BYTES, limit, 4).map_err(|_| "sin DmaBuffer para MSC")?;
    Ok((bulk_frame, dma))
}

fn trim_ascii(bytes: &[u8]) -> String {
    let mut s = String::new();
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            s.push(b as char);
        }
    }
    String::from(s.trim())
}

pub fn is_msc_ready() -> bool {
    MSC_READY.load(Ordering::Acquire)
}

pub(super) fn publish_online() {
    MSC_READY.store(true, Ordering::Release);
}

pub(super) fn set_offline() {
    if MSC_READY.swap(false, Ordering::AcqRel) {
        crate::storage::cache::discard_usb_cache();
    }
    MSC_MOUNTED.store(false, Ordering::Release);
}

pub fn total_sectors() -> u64 {
    if is_msc_ready() { MSC_TOTAL_SECTORS.load(Ordering::Acquire) } else { 0 }
}

pub(crate) fn synchronize_cache() -> Result<(), &'static str> {
    super::xhci::msc_synchronize_cache()
}

pub fn read_sectors(lba: u64, sector_count: usize, dst: &mut [u8]) -> Result<(), &'static str> {
    super::xhci::msc_read_sectors(lba, sector_count, dst)
}

pub fn write_sectors(lba: u64, sector_count: usize, src: &[u8]) -> Result<(), &'static str> {
    super::xhci::msc_write_sectors(lba, sector_count, src)
}

pub fn set_mount_info(mounted: bool, fs_kind: &'static str) {
    MSC_MOUNTED.store(mounted, Ordering::Release);
    MSC_META.lock().fs_kind = fs_kind;
}

pub fn snapshot() -> MscTelemetry {
    let present = MSC_READY.load(Ordering::Acquire);
    let total = total_sectors();
    let sec_sz = MSC_SECTOR_SIZE.load(Ordering::Acquire);
    let meta = MSC_META.lock();
    let mounted = present && MSC_MOUNTED.load(Ordering::Acquire);
    MscTelemetry {
        present,
        mounted,
        mount_point: if mounted { "/mnt/usb0" } else { "" },
        fs_kind: if mounted { meta.fs_kind } else { "unmounted" },
        vendor: trim_ascii(&meta.vendor),
        product: trim_ascii(&meta.product),
        sector_size: sec_sz,
        total_sectors: total,
        capacity_mib: (total.saturating_mul(sec_sz as u64)) / (1024 * 1024),
        sectors_read: MSC_SECTORS_READ.load(Ordering::Relaxed),
        sectors_written: MSC_SECTORS_WRITTEN.load(Ordering::Relaxed),
    }
}
