//! Zero-Syscall Lock-Free Shared Memory Ring Buffers (`ostd::ipc`).
//!
//! Provides high-throughput, zero-copy inter-process and kernel communication
//! via Submission Queue (SQ) and Completion Queue (CQ) structures mapped in
//! shared Virtual Memory Objects (VMOs).

use alloc::sync::Arc;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use crate::mm::{DmaBuffer, PhysAddr};
use crate::sync::SpinLock;

/// Magic identifier for Zero-Syscall VMO I/O Rings (`'VMOR'`).
pub const VMO_RING_MAGIC: u32 = 0x564D_4F52;
/// Protocol version for Zero-Syscall VMO I/O Rings.
pub const VMO_RING_VERSION: u32 = 1;
/// Queue capacity (depth) of the ring buffers (32 entries).
pub const VMO_RING_QUEUE_DEPTH: usize = 32;

/// OpCodes for Submission Queue Entries (SQEs).
pub const VMO_RING_OP_NOP: u32 = 0;
pub const VMO_RING_OP_ECHO: u32 = 1;
pub const VMO_RING_OP_3D_TRANSFORM: u32 = 2;
pub const VMO_RING_OP_NET_POLL: u32 = 3;
pub const VMO_RING_OP_MEM_CRC: u32 = 4;

const RING_DATA_OFFSET: usize = 2048;
const SQ_ENTRIES_OFFSET: usize = 64;
const CQ_ENTRIES_OFFSET: usize = SQ_ENTRIES_OFFSET + VMO_RING_QUEUE_DEPTH * size_of::<VmoSqEntry>();
const HDR_SQ_HEAD_OFF: usize = 16;
const HDR_SQ_TAIL_OFF: usize = 20;
const HDR_CQ_TAIL_OFF: usize = 28;

/// Submission Queue Entry (SQE) produced by Ring 3 userland, consumed by Ring 0 kernel.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmoSqEntry {
    pub opcode: u32,
    pub flags: u32,
    pub user_data: u64,
    pub buffer_offset: u64,
    pub len: u32,
    pub reserved: u32,
}

/// Completion Queue Entry (CQE) produced by Ring 0 kernel, consumed by Ring 3 userland.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmoCqEntry {
    pub user_data: u64,
    pub result: i32,
    pub flags: u32,
}

const _: () = assert!(CQ_ENTRIES_OFFSET + VMO_RING_QUEUE_DEPTH * size_of::<VmoCqEntry>() <= RING_DATA_OFFSET);

static REGISTERED_RINGS: SpinLock<[Option<Arc<DmaBuffer>>; 4]> =
    SpinLock::new([const { None }; 4]);
static POLL_ACTIVE: AtomicBool = AtomicBool::new(false);

struct PollGuard;

impl Drop for PollGuard {
    fn drop(&mut self) {
        POLL_ACTIVE.store(false, Ordering::Release);
    }
}

/// Registers an owning shared VMO ring `Arc<DmaBuffer>` (minimum 2048 bytes).
pub fn register_shared_ring(buf: Arc<DmaBuffer>) -> bool {
    if buf.size_bytes() < RING_DATA_OFFSET {
        return false;
    }
    let phys = buf.paddr();
    let mut rings = REGISTERED_RINGS.lock();
    for slot in rings.iter_mut() {
        if slot.as_ref().is_some_and(|existing| existing.paddr() == phys) {
            *slot = Some(buf);
            return true;
        }
    }
    for slot in rings.iter_mut() {
        if slot.is_none() {
            *slot = Some(buf);
            return true;
        }
    }
    false
}

/// Unregisters a previously registered shared VMO ring by its base physical address.
pub fn unregister_shared_ring(phys: PhysAddr) -> bool {
    let mut rings = REGISTERED_RINGS.lock();
    let mut removed = false;
    for slot in rings.iter_mut() {
        if slot.as_ref().is_some_and(|existing| existing.paddr() == phys) {
            *slot = None;
            removed = true;
        }
    }
    removed
}

#[inline]
fn checked_data_range(ring_len: usize, buf_offset: u64, byte_len: usize) -> Option<usize> {
    let off = usize::try_from(buf_offset).ok()?;
    let start = RING_DATA_OFFSET.checked_add(off)?;
    let end = start.checked_add(byte_len)?;
    (end <= ring_len).then_some(start)
}

/// Software IEEE-754 single-precision multiply by `1.05` using integer arithmetic (no FPU/SSE in Ring 0).
fn f32_mul_1_05(bits: u32) -> u32 {
    let sign = bits & 0x8000_0000;
    let exp = ((bits >> 23) & 0xFF) as i32;
    let frac = bits & 0x007F_FFFF;
    if exp == 0xFF {
        return if frac != 0 { bits | 0x0040_0000 } else { bits };
    }
    if exp == 0 && frac == 0 {
        return bits;
    }
    // Subnormals share exponent 1 with the smallest normal, without its
    // hidden bit. Round the exact product once in units of the output ULP.
    let mut out_exp = exp.max(1);
    let sig = u64::from(if exp == 0 { frac } else { frac | (1 << 23) });
    let prod = sig * 0x0086_6666u64;
    let shift = if prod >= (1u64 << 47) {
        out_exp += 1;
        24u32
    } else {
        23u32
    };
    let rem = prod & ((1u64 << shift) - 1);
    let half = 1u64 << (shift - 1);
    let mut mant = prod >> shift;
    if rem > half || (rem == half && (mant & 1) != 0) {
        mant += 1;
        if mant >= (1u64 << 24) {
            mant >>= 1;
            out_exp += 1;
        }
    }
    if out_exp >= 0xFF {
        return sign | 0x7F80_0000;
    }
    if mant < (1 << 23) {
        return sign | mant as u32;
    }
    sign | ((out_exp as u32) << 23) | ((mant as u32) & 0x007F_FFFF)
}

/// Polls and processes up to `VMO_RING_QUEUE_DEPTH` pending SQ entries per registered ring.
///
/// Drops `REGISTERED_RINGS` before processing entries or inspecting `net::snapshot()`.
pub fn poll_active_rings() -> usize {
    if POLL_ACTIVE
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return 0;
    }
    let _guard = PollGuard;

    let snapshot: [Option<Arc<DmaBuffer>>; 4] = {
        let rings = REGISTERED_RINGS.lock();
        [
            rings[0].clone(),
            rings[1].clone(),
            rings[2].clone(),
            rings[3].clone(),
        ]
    };

    let mut total_processed = 0usize;
    for ring in snapshot.iter().flatten() {
        let ring_len = ring.size_bytes();
        if ring_len < RING_DATA_OFFSET {
            continue;
        }
        let base_ptr = ring.vaddr() as *mut u8;
        // SAFETY: `ring` is an owned, page-aligned `Arc<DmaBuffer>` of `ring_len` bytes in HHDM.
        // Shared counters use `AtomicU32::from_ptr`; unaligned payload uses atomic bytes, descriptors are copied
        // without forming `&T` or `&[u8]` references over Ring 3-mutable memory.
        unsafe {
            let magic = core::ptr::read_volatile(base_ptr as *const u32);
            if magic != VMO_RING_MAGIC {
                continue;
            }

            let sq_head_atom = AtomicU32::from_ptr(base_ptr.add(HDR_SQ_HEAD_OFF) as *mut u32);
            let sq_tail_atom = AtomicU32::from_ptr(base_ptr.add(HDR_SQ_TAIL_OFF) as *mut u32);
            let cq_tail_atom = AtomicU32::from_ptr(base_ptr.add(HDR_CQ_TAIL_OFF) as *mut u32);

            let sq_tail = sq_tail_atom.load(Ordering::Acquire);
            let mut sq_head = sq_head_atom.load(Ordering::Relaxed);
            if sq_head == sq_tail {
                continue;
            }

            let sq_entries = base_ptr.add(SQ_ENTRIES_OFFSET) as *const VmoSqEntry;
            let cq_entries = base_ptr.add(CQ_ENTRIES_OFFSET) as *mut VmoCqEntry;

            let mut ring_processed = 0usize;
            while sq_head != sq_tail && ring_processed < VMO_RING_QUEUE_DEPTH {
                let sq_idx = (sq_head as usize) % VMO_RING_QUEUE_DEPTH;
                let sqe = core::ptr::read_volatile(sq_entries.add(sq_idx));

                let result = match sqe.opcode {
                    VMO_RING_OP_NOP => 0,
                    VMO_RING_OP_ECHO => sqe.len as i32,
                    VMO_RING_OP_3D_TRANSFORM if (12..=3072).contains(&sqe.len) && sqe.len % 12 == 0 => {
                        let req_bytes = sqe.len as usize;
                        let count = req_bytes / 12;
                        if let Some(start) = checked_data_range(ring_len, sqe.buffer_offset, req_bytes) {
                            let vertex_ptr = base_ptr.add(start);
                            for v in 0..count {
                                for c in 0..3 {
                                    let p = vertex_ptr.add((v * 3 + c) * 4);
                                    let bytes = core::array::from_fn(|i| {
                                        AtomicU8::from_ptr(p.add(i)).load(Ordering::Relaxed)
                                    });
                                    let result = f32_mul_1_05(u32::from_le_bytes(bytes));
                                    for (i, byte) in result.to_le_bytes().iter().enumerate() {
                                        AtomicU8::from_ptr(p.add(i)).store(*byte, Ordering::Relaxed);
                                    }
                                }
                            }
                            sqe.len as i32
                        } else {
                            -22 // -EINVAL
                        }
                    }
                    VMO_RING_OP_NET_POLL => {
                        if crate::net::snapshot().link_up { 1 } else { 0 }
                    }
                    VMO_RING_OP_MEM_CRC if sqe.len <= 4096 => {
                        let slice_len = sqe.len as usize;
                        if let Some(start) = checked_data_range(ring_len, sqe.buffer_offset, slice_len) {
                            let src = base_ptr.add(start);
                            let mut crc = 0u32;
                            for i in 0..slice_len {
                                let b = AtomicU8::from_ptr(src.add(i)).load(Ordering::Relaxed);
                                crc = crc.wrapping_mul(31).wrapping_add(b as u32);
                            }
                            (crc & 0x7FFF_FFFF) as i32
                        } else {
                            -22 // -EINVAL
                        }
                    }
                    VMO_RING_OP_MEM_CRC | VMO_RING_OP_3D_TRANSFORM => -22,
                    _ => -38, // -ENOSYS
                };

                let cq_tail = cq_tail_atom.load(Ordering::Relaxed);
                let cq_idx = (cq_tail as usize) % VMO_RING_QUEUE_DEPTH;
                core::ptr::write_volatile(
                    cq_entries.add(cq_idx),
                    VmoCqEntry {
                        user_data: sqe.user_data,
                        result,
                        flags: 0,
                    },
                );
                cq_tail_atom.store(cq_tail.wrapping_add(1), Ordering::Release);

                sq_head = sq_head.wrapping_add(1);
                sq_head_atom.store(sq_head, Ordering::Release);
                ring_processed += 1;
                total_processed += 1;
            }
        }
    }

    total_processed
}
