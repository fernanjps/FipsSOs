//! PCIe NVMe Submission/Completion Queue Ring & Doorbell Engine (`ostd::storage::nvme_queue`).

use core::sync::atomic::{fence, AtomicU64, Ordering};

use crate::mm::dma::VmFrame;
use crate::mm::VirtAddr;

pub(crate) const NVME_CMD_TIMEOUT_MS: u64 = 4_000;

static NVME_IRQ_EPOCH: AtomicU64 = AtomicU64::new(0);
static NVME_IRQ_WAKEUPS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub(crate) fn bump_irq_epoch() {
    NVME_IRQ_EPOCH.fetch_add(1, Ordering::Release);
}

#[inline]
pub(crate) fn irq_wakeup_count() -> u64 {
    NVME_IRQ_WAKEUPS.load(Ordering::Relaxed)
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
        let sq_frame = VmFrame::allocate().ok()?;
        let cq_frame = VmFrame::allocate().ok()?;
        // SAFETY: Frames are valid 4 KiB DMA regions owned exclusively by NvmeQueue.
        unsafe {
            core::ptr::write_bytes(sq_frame.vaddr() as *mut u8, 0, 4096);
            core::ptr::write_bytes(cq_frame.vaddr() as *mut u8, 0, 4096);
        }
        Some(Self {
            qid,
            depth,
            sq_frame,
            cq_frame,
            sq_tail: 0,
            cq_head: 0,
            cq_phase: 1,
        })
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

/// Submits a 64-byte NVMe Submission Queue Entry using raw queue cursors and waits for its CQE
/// via MSI IRQ wakeup (without holding `NVME_STATE.lock()`).
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn submit_cmd_raw(
    mmio_base: VirtAddr,
    dstrd: u8,
    q: &mut NvmeQueueCursors,
    cid: u16,
    opcode: u8,
    nsid: u32,
    prp1: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
) -> Result<u32, &'static str> {
    let mut sqe = [0u32; 16];
    sqe[0] = (opcode as u32) | ((cid as u32) << 16);
    sqe[1] = nsid;
    sqe[6] = prp1 as u32;
    sqe[7] = (prp1 >> 32) as u32;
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

    let cq_entry_ptr = (q.cq_vaddr + (q.cq_head as u64) * 16) as *const u32;
    let deadline = crate::time::tsc_deadline_ms(NVME_CMD_TIMEOUT_MS);
    let expected_phase = q.cq_phase;
    let (done, woke_by_irq) = super::block::wait_irq_epoch(&NVME_IRQ_EPOCH, prev_epoch, deadline, || {
        fence(Ordering::Acquire);
        let word3 = core::ptr::read_volatile(cq_entry_ptr.add(3));
        ((word3 >> 16) & 1) as u8 == expected_phase
    });
    if woke_by_irq && q.qid != 0 {
        NVME_IRQ_WAKEUPS.fetch_add(1, Ordering::Relaxed);
    }
    if !done {
        return Err("Timeout esperando CQE de NVMe");
    }
    let dw0 = core::ptr::read_volatile(cq_entry_ptr);
    let dw3 = core::ptr::read_volatile(cq_entry_ptr.add(3));

    q.cq_head += 1;
    if q.cq_head >= q.depth {
        q.cq_head = 0;
        q.cq_phase ^= 1;
    }
    write_doorbell(mmio_base, dstrd, q.qid, true, q.cq_head);

    if ((dw3 >> 17) & 0x7FFF) != 0 {
        return Err("Error de estado en CQE de NVMe");
    }
    Ok(dw0)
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
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
) -> Result<u32, &'static str> {
    let mut cur = queue.as_cursors();
    let res = submit_cmd_raw(mmio_base, dstrd, &mut cur, cid, opcode, nsid, prp1, cdw10, cdw11, cdw12);
    queue.sync_cursors(&cur);
    res
}
