//! PCIe NVMe Submission/Completion Queue Ring & Doorbell Engine (`ostd::storage::nvme_queue`).

use core::sync::atomic::{fence, AtomicU64, Ordering};

use crate::mm::dma::VmFrame;
use crate::mm::VirtAddr;

pub(crate) const NVME_CMD_TIMEOUT_MS: u64 = 4_000;

static NVME_IRQ_EPOCH: AtomicU64 = AtomicU64::new(0);
static NVME_IRQ_WAKEUPS: AtomicU64 = AtomicU64::new(0);
static NVME_STALE_CQES: AtomicU64 = AtomicU64::new(0);

#[inline]
pub(crate) fn bump_irq_epoch() {
    NVME_IRQ_EPOCH.fetch_add(1, Ordering::Release);
}

#[inline]
pub(crate) fn irq_wakeup_count() -> u64 {
    NVME_IRQ_WAKEUPS.load(Ordering::Relaxed)
}

#[inline]
#[allow(dead_code)]
pub(crate) fn stale_cqe_count() -> u64 {
    NVME_STALE_CQES.load(Ordering::Relaxed)
}

pub(crate) struct NvmeQueue {
    pub qid: u16,
    pub depth: u16,
    pub sq_frame: VmFrame,
    pub cq_frame: VmFrame,
    pub sq_tail: u16,
    pub cq_head: u16,
    pub cq_phase: u8,
}

impl NvmeQueue {
    pub(crate) fn new(qid: u16, depth: u16) -> Option<Self> {
        let clamped_depth = depth.clamp(2, 64);
        let sq_frame = VmFrame::allocate().ok()?;
        let cq_frame = VmFrame::allocate().ok()?;
        let mut q = Self {
            qid,
            depth: clamped_depth,
            sq_frame,
            cq_frame,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: 1,
        };
        q.reset_rings();
        Some(q)
    }

    pub(crate) fn reset_rings(&mut self) {
        // SAFETY: Frames are valid 4 KiB DMA regions owned exclusively by NvmeQueue.
        unsafe {
            core::ptr::write_bytes(self.sq_frame.vaddr() as *mut u8, 0, 4096);
            core::ptr::write_bytes(self.cq_frame.vaddr() as *mut u8, 0, 4096);
        }
        self.sq_tail = 0;
        self.cq_head = 0;
        self.cq_phase = 1;
    }

    #[inline]
    pub(crate) fn as_cursors(&self) -> NvmeQueueCursors {
        NvmeQueueCursors {
            qid: self.qid,
            depth: self.depth,
            sq_vaddr: self.sq_frame.vaddr(),
            cq_vaddr: self.cq_frame.vaddr(),
            sq_tail: self.sq_tail,
            cq_head: self.cq_head,
            cq_phase: self.cq_phase,
        }
    }

    #[inline]
    pub(crate) fn sync_cursors(&mut self, c: &NvmeQueueCursors) {
        self.sq_tail = c.sq_tail;
        self.cq_head = c.cq_head;
        self.cq_phase = c.cq_phase;
    }
}

#[derive(Clone, Copy)]
pub(crate) struct NvmeQueueCursors {
    pub qid: u16,
    pub depth: u16,
    pub sq_vaddr: VirtAddr,
    pub cq_vaddr: VirtAddr,
    pub sq_tail: u16,
    pub cq_head: u16,
    pub cq_phase: u8,
}

#[inline]
pub(crate) unsafe fn mmio_read32(base: VirtAddr, offset: usize) -> u32 {
    core::ptr::read_volatile((base + offset as u64) as *const u32)
}

#[inline]
pub(crate) unsafe fn mmio_write32(base: VirtAddr, offset: usize, val: u32) {
    core::ptr::write_volatile((base + offset as u64) as *mut u32, val);
}

#[inline]
pub(crate) unsafe fn mmio_write64(base: VirtAddr, offset: usize, val: u64) {
    core::ptr::write_volatile((base + offset as u64) as *mut u32, val as u32);
    core::ptr::write_volatile((base + offset as u64 + 4) as *mut u32, (val >> 32) as u32);
}

#[inline]
unsafe fn write_doorbell(base: VirtAddr, dstrd: u8, qid: u16, is_cq: bool, val: u16) {
    let idx = (2usize * (qid as usize)) + if is_cq { 1 } else { 0 };
    let offset = 0x1000usize + idx * (4usize << dstrd);
    mmio_write32(base, offset, val as u32);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NvmeCmdError {
    Timeout,
    Status(u16),
}

impl NvmeCmdError {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "Timeout esperando CQE de NVMe",
            Self::Status(_) => "Error de estado en CQE de NVMe",
        }
    }
}

/// Submits a 64-byte NVMe Submission Queue Entry using raw queue cursors and waits for its
/// matching CQE (`(dw3 & 0xFFFF) as u16 == cid`), discarding stale CQEs from prior timeouts.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn submit_cmd_raw(
    mmio_base: VirtAddr,
    dstrd: u8,
    q: &mut NvmeQueueCursors,
    cid: u16,
    opcode: u8,
    nsid: u32,
    prp1: u64,
    prp2: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    timeout_ms: u64,
) -> Result<u32, NvmeCmdError> {
    let mut sqe = [0u32; 16];
    sqe[0] = (opcode as u32) | ((cid as u32) << 16);
    sqe[1] = nsid;
    sqe[6] = prp1 as u32;
    sqe[7] = (prp1 >> 32) as u32;
    sqe[8] = prp2 as u32;
    sqe[9] = (prp2 >> 32) as u32;
    sqe[10] = cdw10;
    sqe[11] = cdw11;
    sqe[12] = cdw12;

    let sq_entry_ptr = (q.sq_vaddr + (q.sq_tail as u64) * 64) as *mut u32;
    for (idx, word) in sqe.iter().enumerate() {
        core::ptr::write_volatile(sq_entry_ptr.add(idx), *word);
    }

    let prev_epoch = NVME_IRQ_EPOCH.load(Ordering::Acquire);
    fence(Ordering::SeqCst);
    q.sq_tail = (q.sq_tail + 1) % q.depth;
    write_doorbell(mmio_base, dstrd, q.qid, false, q.sq_tail);

    let deadline = crate::time::tsc_deadline_ms(timeout_ms.max(500));
    let mut wait_epoch = prev_epoch;
    let mut drained = 0u16;

    loop {
        let cq_entry_ptr = (q.cq_vaddr + (q.cq_head as u64) * 16) as *const u32;
        let expected_phase = q.cq_phase;
        let (done, woke_by_irq) = super::block::wait_irq_epoch(&NVME_IRQ_EPOCH, wait_epoch, deadline, || {
            fence(Ordering::Acquire);
            let word3 = core::ptr::read_volatile(cq_entry_ptr.add(3));
            ((word3 >> 16) & 1) as u8 == expected_phase
        });
        if woke_by_irq && q.qid != 0 {
            NVME_IRQ_WAKEUPS.fetch_add(1, Ordering::Relaxed);
        }
        if !done {
            return Err(NvmeCmdError::Timeout);
        }

        fence(Ordering::Acquire);
        let dw0 = core::ptr::read_volatile(cq_entry_ptr);
        let dw3 = core::ptr::read_volatile(cq_entry_ptr.add(3));

        q.cq_head += 1;
        if q.cq_head >= q.depth {
            q.cq_head = 0;
            q.cq_phase ^= 1;
        }
        write_doorbell(mmio_base, dstrd, q.qid, true, q.cq_head);

        let cqe_cid = (dw3 & 0xFFFF) as u16;
        if cqe_cid != cid {
            NVME_STALE_CQES.fetch_add(1, Ordering::Relaxed);
            drained = drained.saturating_add(1);
            if drained > q.depth || crate::time::tsc_expired(deadline) {
                return Err(NvmeCmdError::Timeout);
            }
            wait_epoch = NVME_IRQ_EPOCH.load(Ordering::Acquire);
            continue;
        }

        let status = ((dw3 >> 17) & 0x7FFF) as u16;
        if status != 0 {
            return Err(NvmeCmdError::Status(status));
        }
        return Ok(dw0);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn submit_cmd(
    mmio_base: VirtAddr,
    dstrd: u8,
    queue: &mut NvmeQueue,
    cid: u16,
    opcode: u8,
    nsid: u32,
    prp1: u64,
    prp2: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    timeout_ms: u64,
) -> Result<u32, &'static str> {
    let mut cur = queue.as_cursors();
    let res = submit_cmd_raw(
        mmio_base,
        dstrd,
        &mut cur,
        cid,
        opcode,
        nsid,
        prp1,
        prp2,
        cdw10,
        cdw11,
        cdw12,
        timeout_ms,
    );
    queue.sync_cursors(&cur);
    res.map_err(NvmeCmdError::as_str)
}

pub(crate) const ADMIN_OPC_DELETE_IOSQ: u8 = 0x00;
pub(crate) const ADMIN_OPC_CREATE_IOSQ: u8 = 0x01;
pub(crate) const ADMIN_OPC_DELETE_IOCQ: u8 = 0x04;
pub(crate) const ADMIN_OPC_CREATE_IOCQ: u8 = 0x05;
pub(crate) const ADMIN_OPC_IDENTIFY: u8 = 0x06;

#[inline]
pub(crate) fn next_command_id(cid: &mut u16) -> u16 {
    let cur = *cid;
    *cid = cid.wrapping_add(1).max(1);
    cur
}

pub(crate) unsafe fn create_io_queues(
    mmio_base: VirtAddr,
    dstrd: u8,
    admin_q: &mut NvmeQueue,
    io_q: &NvmeQueue,
    irq_on: bool,
    cid: &mut u16,
    timeout_ms: u64,
) -> bool {
    let cq_cdw10 = (((io_q.depth - 1) as u32) << 16) | 1u32;
    let cq_cdw11 = if irq_on { 0x0000_0003u32 } else { 0x0000_0001u32 };
    let sq_cdw10 = (((io_q.depth - 1) as u32) << 16) | 1u32;
    let sq_cdw11 = (1u32 << 16) | 0x0000_0001u32;

    let c1 = next_command_id(cid);
    if submit_cmd(mmio_base, dstrd, admin_q, c1, ADMIN_OPC_CREATE_IOCQ, 0, io_q.cq_frame.paddr(), 0, cq_cdw10, cq_cdw11, 0, timeout_ms).is_err() {
        return false;
    }
    let c2 = next_command_id(cid);
    submit_cmd(mmio_base, dstrd, admin_q, c2, ADMIN_OPC_CREATE_IOSQ, 0, io_q.sq_frame.paddr(), 0, sq_cdw10, sq_cdw11, 0, timeout_ms).is_ok()
}

/// Discovers MDTS (`CNS=0x01`), active namespace ID (`CNS=0x02`, fallback `NSID=1`),
/// and native LBA format (`lbads` / `nsze`) via `Identify Namespace` (`CNS=0x00`).
pub(crate) unsafe fn identify_controller_and_ns(
    mmio_base: VirtAddr,
    dstrd: u8,
    admin_q: &mut NvmeQueue,
    bounce: &crate::mm::dma::DmaBuffer,
    bounce_bytes: usize,
    cid: &mut u16,
    timeout_ms: u64,
) -> (u32, u8, u64, usize) {
    let mut max_xfer = bounce_bytes;
    let _ = bounce.write_bytes(0, &[0u8; 256]);
    let c_ctrl = next_command_id(cid);
    if submit_cmd(mmio_base, dstrd, admin_q, c_ctrl, ADMIN_OPC_IDENTIFY, 0, bounce.paddr(), 0, 0x01, 0, 0, timeout_ms).is_ok() {
        let mut ctrl = [0u8; 80];
        if bounce.read_bytes(0, &mut ctrl).is_ok() {
            let mdts = ctrl[77];
            if mdts != 0 {
                let hw_max = crate::mm::PAGE_SIZE.checked_shl((mdts as u32).min(16)).unwrap_or(bounce_bytes);
                max_xfer = max_xfer.min(hw_max).max(crate::mm::PAGE_SIZE);
            }
        }
    }

    let mut active_nsid = 1u32;
    let _ = bounce.write_bytes(0, &[0u8; 64]);
    let c_list = next_command_id(cid);
    if submit_cmd(mmio_base, dstrd, admin_q, c_list, ADMIN_OPC_IDENTIFY, 0, bounce.paddr(), 0, 0x02, 0, 0, timeout_ms).is_ok() {
        let mut ns_list = [0u8; 64];
        if bounce.read_bytes(0, &mut ns_list).is_ok() {
            for chunk in ns_list.chunks_exact(4) {
                let id = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                if id != 0 {
                    active_nsid = id;
                    break;
                }
            }
        }
    }

    let mut lba_shift = 9u8;
    let mut total_sectors = 0u64;
    let _ = bounce.write_bytes(0, &[0u8; 256]);
    let c_ns = next_command_id(cid);
    if submit_cmd(mmio_base, dstrd, admin_q, c_ns, ADMIN_OPC_IDENTIFY, active_nsid, bounce.paddr(), 0, 0x00, 0, 0, timeout_ms).is_ok() {
        let mut id_buf = [0u8; 256];
        if bounce.read_bytes(0, &mut id_buf).is_ok() {
            let nsze = u64::from_le_bytes([
                id_buf[0], id_buf[1], id_buf[2], id_buf[3],
                id_buf[4], id_buf[5], id_buf[6], id_buf[7],
            ]);
            let flbas = (id_buf[26] & 0x0F) as usize;
            // NVMe Identify Namespace LBA Format Table: 16 entries of 4 bytes each at offset 128..192.
            let lbads = id_buf[128 + flbas * 4 + 2];
            if (9..=13).contains(&lbads) {
                lba_shift = lbads;
            }
            let mult = 1u64 << (lba_shift - 9);
            total_sectors = nsze.saturating_mul(mult);
        }
    }
    let native_bytes = 1usize << lba_shift;
    (active_nsid, lba_shift, total_sectors, max_xfer.max(native_bytes).min(bounce_bytes))
}
