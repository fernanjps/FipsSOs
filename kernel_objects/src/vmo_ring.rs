#![forbid(unsafe_code)]

//! Zero-Syscall VMO I/O Ring header, SQE, and CQE layout definitions (`kernel_objects::vmo_ring`).

/// Magic identifier for Zero-Syscall VMO I/O Rings (`'VMOR'`).
pub const VMO_RING_MAGIC: u32 = 0x564D_4F52;
/// Protocol version for Zero-Syscall VMO I/O Rings.
pub const VMO_RING_VERSION: u32 = 1;
/// Queue capacity (depth) of the ring buffers (32 entries).
pub const VMO_RING_QUEUE_DEPTH: usize = 32;

/// Operation codes for Zero-Syscall Submission Queue Entries (SQEs).
pub const VMO_RING_OP_NOP: u32 = 0;
pub const VMO_RING_OP_ECHO: u32 = 1;
pub const VMO_RING_OP_3D_TRANSFORM: u32 = 2;
pub const VMO_RING_OP_NET_POLL: u32 = 3;
pub const VMO_RING_OP_MEM_CRC: u32 = 4;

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

/// Fixed header layout residing at byte 0 of the Shared Ring VMO.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmoRingHeader {
    pub magic: u32,
    pub version: u32,
    pub queue_depth: u32,
    pub flags: u32,
    pub sq_head: u32,
    pub sq_tail: u32,
    pub cq_head: u32,
    pub cq_tail: u32,
    pub sq_dropped: u32,
    pub cq_overflow: u32,
    pub reserved: [u32; 6],
}

impl VmoRingHeader {
    /// Creates a default initialized ring header.
    pub const fn new() -> Self {
        Self {
            magic: VMO_RING_MAGIC,
            version: VMO_RING_VERSION,
            queue_depth: VMO_RING_QUEUE_DEPTH as u32,
            flags: 0,
            sq_head: 0,
            sq_tail: 0,
            cq_head: 0,
            cq_tail: 0,
            sq_dropped: 0,
            cq_overflow: 0,
            reserved: [0; 6],
        }
    }

    /// Serializes header into bytes.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut buf = [0u8; 64];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..8].copy_from_slice(&self.version.to_le_bytes());
        buf[8..12].copy_from_slice(&self.queue_depth.to_le_bytes());
        buf[12..16].copy_from_slice(&self.flags.to_le_bytes());
        buf[16..20].copy_from_slice(&self.sq_head.to_le_bytes());
        buf[20..24].copy_from_slice(&self.sq_tail.to_le_bytes());
        buf[24..28].copy_from_slice(&self.cq_head.to_le_bytes());
        buf[28..32].copy_from_slice(&self.cq_tail.to_le_bytes());
        buf[32..36].copy_from_slice(&self.sq_dropped.to_le_bytes());
        buf[36..40].copy_from_slice(&self.cq_overflow.to_le_bytes());
        buf
    }
}
