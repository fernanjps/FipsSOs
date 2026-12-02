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
use super::xhci_enum::XhciRingCtx;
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
                if let (Some(_), Some((in_dci, in_addr, in_mps)), Some((out_dci, out_addr, out_mps))) =
                    (active_iface, in_ep, out_ep)
                {
                    return Some(MscEndpoints {
                        configuration: cfg,
                        bulk_in_dci: in_dci, bulk_in_addr: in_addr, bulk_in_mps: in_mps,
                        bulk_out_dci: out_dci, bulk_out_addr: out_addr, bulk_out_mps: out_mps,
                    });
                }
                active_iface = None;
                in_ep = None;
                out_ep = None;
                if len >= 9 && buf[i + 5] == 0x08 && buf[i + 6] == 0x06 && buf[i + 7] == 0x50 {
                    active_iface = Some(buf[i + 2]);
                }
            }
            5 if len >= 7 && active_iface.is_some() => {
                let addr = buf[i + 2];
                let num = addr & 0x0f;
                let attrs = buf[i + 3] & 0x03;
                let mps = u16::from_le_bytes([buf[i + 4], buf[i + 5]]) & 0x7ff;
                if attrs == 2 && num != 0 && mps >= 64 {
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

    if let (Some(_), Some((in_dci, in_addr, in_mps)), Some((out_dci, out_addr, out_mps))) =
        (active_iface, in_ep, out_ep)
    {
        return Some(MscEndpoints {
            configuration: cfg,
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
            next_tag: 1, total_sectors: 0, sector_size: 512,
        }
    }

    fn cbw_virt(&self) -> VirtAddr { self.dma.vaddr() }
    fn cbw_phys(&self) -> u64 { self.dma.paddr() }
    fn csw_virt(&self) -> VirtAddr { self.dma.vaddr() + 64 }
    fn csw_phys(&self) -> u64 { self.dma.paddr() + 64 }
    fn data_virt(&self) -> VirtAddr { self.dma.vaddr() + 0x1000 }
    fn data_phys(&self) -> u64 { self.dma.paddr() + 0x1000 }

    unsafe fn wait_bulk_event<F: FnMut(&Event)>(
        &self,
        ctx: &mut XhciRingCtx,
        dci: u8,
        trb_phys: u64,
        on_other_event: &mut F,
    ) -> Result<Event, &'static str> {
        let deadline = crate::time::tsc_deadline_ms(MSC_IO_TIMEOUT_MS);
        while !crate::time::tsc_expired(deadline) {
            if let Some(ev) = ctx.events.pop() {
                ctx.events.acknowledge(ctx.ir0);
                if ev.kind() == TRB_TYPE_TRANSFER_EVENT && ev.slot() == self.slot_id && ev.endpoint() == dci {
                    if ev.parameter == trb_phys || !matches!(ev.code(), COMP_SUCCESS | COMP_SHORT_PACKET) {
                        return Ok(ev);
                    }
                } else {
                    on_other_event(&ev);
                }
            } else {
                core::hint::spin_loop();
            }
        }
        Err("xHCI MSC: timeout esperando Transfer Event Bulk")
    }

    unsafe fn clear_endpoint_stall<F: FnMut(&Event)>(
        &mut self,
        ctx: &mut XhciRingCtx,
        is_in: bool,
        on_other_event: &mut F,
    ) {
        let (dci, ep_addr) = if is_in {
            (self.ep.bulk_in_dci, self.ep.bulk_in_addr)
        } else {
            (self.ep.bulk_out_dci, self.ep.bulk_out_addr)
        };
        let reset_ctrl = (TRB_TYPE_RESET_ENDPOINT << 10) | (u32::from(dci) << 16) | (u32::from(self.slot_id) << 24);
        let trb = ctx.commands.push(0, 0, reset_ctrl);
        ring_doorbell(ctx.dbbase, 0, 0);
        let dl = crate::time::tsc_deadline_ms(XHCI_TX_TIMEOUT_MS);
        while !crate::time::tsc_expired(dl) {
            if let Some(ev) = ctx.events.pop() {
                ctx.events.acknowledge(ctx.ir0);
                if ev.kind() == TRB_TYPE_CMD_COMPLETION && ev.parameter == trb {
                    break;
                }
                on_other_event(&ev);
            }
        }

        // CLEAR_FEATURE(ENDPOINT_HALT): bmRequestType=0x02, bRequest=0x01, wValue=0, wIndex=ep_addr
        let setup = (u64::from(ep_addr) << 32) | 0x0000_0102;
        let s = self.ep0.stage(setup, 8, (TRB_TYPE_SETUP << 10) | (1 << 6));
        let st_trb = self.ep0.push(0, 0, (TRB_TYPE_STATUS << 10) | (1 << 16) | (1 << 5));
        s.publish();
        ring_doorbell(ctx.dbbase, self.slot_id, 1);
        let _ = self.wait_bulk_event(ctx, 1, st_trb, on_other_event);

        // Set TR Dequeue Pointer for the cleared bulk ring
        let deq = if is_in { self.bulk_in.dequeue_ptr() } else { self.bulk_out.dequeue_ptr() };
        let set_ctrl = (TRB_TYPE_SET_TR_DEQUEUE << 10) | (u32::from(dci) << 16) | (u32::from(self.slot_id) << 24);
        let trb2 = ctx.commands.push(deq, 0, set_ctrl);
        ring_doorbell(ctx.dbbase, 0, 0);
        let dl2 = crate::time::tsc_deadline_ms(XHCI_TX_TIMEOUT_MS);
        while !crate::time::tsc_expired(dl2) {
            if let Some(ev) = ctx.events.pop() {
                ctx.events.acknowledge(ctx.ir0);
                if ev.kind() == TRB_TYPE_CMD_COMPLETION && ev.parameter == trb2 {
                    break;
                }
                on_other_event(&ev);
            }
        }
    }

    unsafe fn bulk_transfer<F: FnMut(&Event)>(
        &mut self,
        ctx: &mut XhciRingCtx,
        is_in: bool,
        phys: u64,
        len: u32,
        on_other_event: &mut F,
    ) -> Result<(), &'static str> {
        let dci = if is_in { self.ep.bulk_in_dci } else { self.ep.bulk_out_dci };
        let flags = (TRB_TYPE_NORMAL << 10) | (1 << 5) | if is_in { 1 << 2 } else { 0 };
        let trb = if is_in {
            self.bulk_in.push(phys, len, flags)
        } else {
            self.bulk_out.push(phys, len, flags)
        };
        ring_doorbell(ctx.dbbase, self.slot_id, u32::from(dci));
        let ev = self.wait_bulk_event(ctx, dci, trb, on_other_event)?;
        match ev.code() {
            COMP_SUCCESS | COMP_SHORT_PACKET => Ok(()),
            COMP_STALL => {
                self.clear_endpoint_stall(ctx, is_in, on_other_event);
                Err("xHCI MSC: Bulk STALL recuperado")
            }
            _ => Err("xHCI MSC: error en transferencia Bulk"),
        }
    }

    /// Executes a full USB Mass Storage Bulk-Only Transport command (CBW -> Data -> CSW).
    unsafe fn bot_command<F: FnMut(&Event)>(
        &mut self,
        ctx: &mut XhciRingCtx,
        cdb: &[u8],
        data_in: bool,
        data_len: usize,
        write_src: Option<&[u8]>,
        read_dst: Option<&mut [u8]>,
        on_other_event: &mut F,
    ) -> Result<u8, &'static str> {
        if cdb.is_empty() || cdb.len() > 16 || data_len > MSC_DMA_BYTES - 0x1000 {
            return Err("xHCI MSC: parametro CBW invalido");
        }
        let tag = self.next_tag;
        self.next_tag = self.next_tag.wrapping_add(1).max(1);

        let mut cbw = [0u8; 31];
        cbw[0..4].copy_from_slice(&CBW_SIGNATURE.to_le_bytes());
        cbw[4..8].copy_from_slice(&tag.to_le_bytes());
        cbw[8..12].copy_from_slice(&(data_len as u32).to_le_bytes());
        cbw[12] = if data_in { 0x80 } else { 0x00 };
        cbw[13] = 0; // LUN 0
        cbw[14] = cdb.len() as u8;
        cbw[15..15 + cdb.len()].copy_from_slice(cdb);

        core::ptr::copy_nonoverlapping(cbw.as_ptr(), self.cbw_virt() as *mut u8, 31);
        if let Some(src) = write_src {
            core::ptr::copy_nonoverlapping(src.as_ptr(), self.data_virt() as *mut u8, data_len);
        } else if data_len > 0 {
            core::ptr::write_bytes(self.data_virt() as *mut u8, 0, data_len);
        }
        core::ptr::write_bytes(self.csw_virt() as *mut u8, 0, 16);
        fence(Ordering::SeqCst);

        // 1. CBW (31 bytes Bulk OUT)
        self.bulk_transfer(ctx, false, self.cbw_phys(), 31, on_other_event)?;

        // 2. Optional Data Phase
        let mut data_stalled = false;
        if data_len > 0 {
            if let Err(e) = self.bulk_transfer(ctx, data_in, self.data_phys(), data_len as u32, on_other_event) {
                if e.contains("STALL") {
                    data_stalled = true;
                } else {
                    return Err(e);
                }
            }
        }

        // 3. CSW (13 bytes Bulk IN)
        if let Err(e) = self.bulk_transfer(ctx, true, self.csw_phys(), 13, on_other_event) {
            if e.contains("STALL") {
                self.bulk_transfer(ctx, true, self.csw_phys(), 13, on_other_event)?;
            } else {
                return Err(e);
            }
        }

        fence(Ordering::Acquire);
        let mut csw = [0u8; 13];
        core::ptr::copy_nonoverlapping(self.csw_virt() as *const u8, csw.as_mut_ptr(), 13);
        let sig = u32::from_le_bytes([csw[0], csw[1], csw[2], csw[3]]);
        let csw_tag = u32::from_le_bytes([csw[4], csw[5], csw[6], csw[7]]);
        let status = csw[12];

        if sig != CSW_SIGNATURE || csw_tag != tag {
            return Err("xHCI MSC: firma CSW o tag invalido");
        }
        if status == 0 && !data_stalled {
            if let Some(dst) = read_dst {
                core::ptr::copy_nonoverlapping(self.data_virt() as *const u8, dst.as_mut_ptr(), data_len);
            }
        }
        Ok(status)
    }

    unsafe fn request_sense<F: FnMut(&Event)>(&mut self, ctx: &mut XhciRingCtx, on_other_event: &mut F) {
        let cdb = [0x03u8, 0, 0, 0, 18, 0];
        let mut sense = [0u8; 18];
        let _ = self.bot_command(ctx, &cdb, true, 18, None, Some(&mut sense), on_other_event);
    }

    /// Initializes the SCSI logical unit (`INQUIRY`, `TEST UNIT READY`, `READ CAPACITY (10)`).
    pub(super) unsafe fn init_scsi(&mut self, ctx: &mut XhciRingCtx) -> Result<(), &'static str> {
        let mut noop = |_: &Event| {};

        // 1. SCSI INQUIRY (36 bytes)
        let mut inq = [0u8; 36];
        let inq_cdb = [0x12u8, 0, 0, 0, 36, 0];
        let st = self.bot_command(ctx, &inq_cdb, true, 36, None, Some(&mut inq), &mut noop)?;
        if st != 0 {
            self.request_sense(ctx, &mut noop);
            return Err("xHCI MSC: SCSI INQUIRY fallo");
        }
        let mut vendor = [b' '; 8];
        let mut product = [b' '; 16];
        vendor.copy_from_slice(&inq[8..16]);
        product.copy_from_slice(&inq[16..32]);

        // 2. SCSI TEST UNIT READY (up to 4 attempts clearing initial Unit Attention)
        let tur_cdb = [0x00u8; 6];
        for _ in 0..4 {
            match self.bot_command(ctx, &tur_cdb, true, 0, None, None, &mut noop) {
                Ok(0) => break,
                Ok(_) => {
                    self.request_sense(ctx, &mut noop);
                    crate::time::tsc_delay_us(5_000);
                }
                Err(_) => {
                    self.request_sense(ctx, &mut noop);
                    crate::time::tsc_delay_us(5_000);
                }
            }
        }

        // 3. SCSI READ CAPACITY (10) (8 bytes)
        let cap_cdb = [0x25u8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut cap = [0u8; 8];
        let mut cap_ok = false;
        for _ in 0..3 {
            if let Ok(0) = self.bot_command(ctx, &cap_cdb, true, 8, None, Some(&mut cap), &mut noop) {
                cap_ok = true;
                break;
            }
            self.request_sense(ctx, &mut noop);
            crate::time::tsc_delay_us(5_000);
        }
        if !cap_ok {
            return Err("xHCI MSC: SCSI READ CAPACITY(10) fallo");
        }

        let last_lba = u32::from_be_bytes([cap[0], cap[1], cap[2], cap[3]]) as u64;
        let block_len = u32::from_be_bytes([cap[4], cap[5], cap[6], cap[7]]);
        if block_len != 512 || last_lba == 0 {
            return Err("xHCI MSC: geometria SCSI no soportada (se requiere 512B/sector)");
        }
        self.sector_size = block_len;
        self.total_sectors = last_lba + 1;

        {
            let mut meta = MSC_META.lock();
            meta.vendor = vendor;
            meta.product = product;
        }
        MSC_SECTOR_SIZE.store(block_len, Ordering::Release);
        MSC_TOTAL_SECTORS.store(self.total_sectors, Ordering::Release);
        MSC_READY.store(true, Ordering::Release);

        let mib = (self.total_sectors.saturating_mul(block_len as u64)) / (1024 * 1024);
        let v_str = trim_ascii(&vendor);
        let p_str = trim_ascii(&product);
        crate::early_println!(
            "[ostd::bus::xhci::msc] Puerto {} -> Slot {} enumerado: {} {} ({} sectores x {} B = {} MiB) -> /dev/usb0",
            self.port_num, self.slot_id, v_str, p_str, self.total_sectors, block_len, mib
        );
        crate::fb_println!(
            "[USB-MSC] {} {} ({} MiB) detectado en xHCI -> /dev/usb0",
            v_str, p_str, mib
        );
        Ok(())
    }

    pub(super) unsafe fn read_sectors_inner<F: FnMut(&Event)>(
        &mut self,
        ctx: &mut XhciRingCtx,
        lba: u64,
        sector_count: usize,
        dst: &mut [u8],
        on_other_event: &mut F,
    ) -> Result<(), &'static str> {
        if sector_count == 0 {
            return Ok(());
        }
        if lba.checked_add(sector_count as u64).is_none_or(|e| e > self.total_sectors) {
            return Err("xHCI MSC: LBA fuera de rango");
        }
        let mut done = 0usize;
        while done < sector_count {
            let chunk = (sector_count - done).min(MAX_SECTORS_PER_IO);
            let cur_lba = (lba + done as u64) as u32;
            let bytes = chunk * 512;
            let mut cdb = [0u8; 10];
            cdb[0] = 0x28; // READ (10)
            cdb[2..6].copy_from_slice(&cur_lba.to_be_bytes());
            cdb[7..9].copy_from_slice(&(chunk as u16).to_be_bytes());
            let off = done * 512;
            let st = self.bot_command(ctx, &cdb, true, bytes, None, Some(&mut dst[off..off + bytes]), on_other_event)?;
            if st != 0 {
                self.request_sense(ctx, on_other_event);
                return Err("xHCI MSC: SCSI READ(10) fallo");
            }
            done += chunk;
        }
        MSC_SECTORS_READ.fetch_add(sector_count as u64, Ordering::Relaxed);
        Ok(())
    }

    pub(super) unsafe fn write_sectors_inner<F: FnMut(&Event)>(
        &mut self,
        ctx: &mut XhciRingCtx,
        lba: u64,
        sector_count: usize,
        src: &[u8],
        on_other_event: &mut F,
    ) -> Result<(), &'static str> {
        if sector_count == 0 {
            return Ok(());
        }
        if lba.checked_add(sector_count as u64).is_none_or(|e| e > self.total_sectors) {
            return Err("xHCI MSC: LBA fuera de rango");
        }
        let mut done = 0usize;
        while done < sector_count {
            let chunk = (sector_count - done).min(MAX_SECTORS_PER_IO);
            let cur_lba = (lba + done as u64) as u32;
            let bytes = chunk * 512;
            let mut cdb = [0u8; 10];
            cdb[0] = 0x2A; // WRITE (10)
            cdb[2..6].copy_from_slice(&cur_lba.to_be_bytes());
            cdb[7..9].copy_from_slice(&(chunk as u16).to_be_bytes());
            let off = done * 512;
            let st = self.bot_command(ctx, &cdb, false, bytes, Some(&src[off..off + bytes]), None, on_other_event)?;
            if st != 0 {
                self.request_sense(ctx, on_other_event);
                return Err("xHCI MSC: SCSI WRITE(10) fallo");
            }
            done += chunk;
        }
        MSC_SECTORS_WRITTEN.fetch_add(sector_count as u64, Ordering::Relaxed);
        Ok(())
    }
}

pub(super) fn alloc_msc_dma(limit: u64) -> Result<(VmFrame, DmaBuffer), &'static str> {
    let bulk_frame = VmFrame::allocate_below(limit).map_err(|_| "sin pagina DMA para Bulk Rings MSC")?;
    let dma = DmaBuffer::allocate_below(MSC_DMA_BYTES, limit, 1).map_err(|_| "sin DmaBuffer para MSC")?;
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

pub fn total_sectors() -> u64 {
    MSC_TOTAL_SECTORS.load(Ordering::Acquire)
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
    let total = MSC_TOTAL_SECTORS.load(Ordering::Acquire);
    let sec_sz = MSC_SECTOR_SIZE.load(Ordering::Acquire);
    let meta = MSC_META.lock();
    MscTelemetry {
        present,
        mounted: MSC_MOUNTED.load(Ordering::Acquire),
        mount_point: if MSC_MOUNTED.load(Ordering::Acquire) { "/mnt/usb0" } else { "" },
        fs_kind: meta.fs_kind,
        vendor: trim_ascii(&meta.vendor),
        product: trim_ascii(&meta.product),
        sector_size: sec_sz,
        total_sectors: total,
        capacity_mib: (total.saturating_mul(sec_sz as u64)) / (1024 * 1024),
        sectors_read: MSC_SECTORS_READ.load(Ordering::Relaxed),
        sectors_written: MSC_SECTORS_WRITTEN.load(Ordering::Relaxed),
    }
}
