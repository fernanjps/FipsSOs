#![forbid(unsafe_code)]
#![no_std]

//! Zircon-style capability-based kernel objects for FipSOs.
//! Strictly forbids `unsafe_code`; all hardware and memory abstractions go through `ostd`.

extern crate alloc;

pub mod capability;
pub mod channel;
pub mod executor;
pub mod handle;
pub mod object;
pub mod process;
pub mod service;
pub mod thread;
pub mod vmo;
mod vmo_paged;
mod vmo_paged_policy;
mod vmo_quota;
mod vmo_ring;

pub use capability::{
    CapabilityFlags, CAP_ALL, CAP_FS_READ, CAP_FS_RO, CAP_FS_RW, CAP_FS_WRITE, CAP_GUI, CAP_NET,
    CAP_RAW_FB, CAP_SPAWN, CAP_SYS_BOOT, CAP_VALID_MASK, SANDBOX_AUTO_REAP, SANDBOX_RESTRICT_FAT0,
};

pub use channel::{
    global_channel_bytes_in_flight, Channel, ChannelError, ChannelReadFuture,
    ChannelTransferError, MessagePacket, MAX_CHANNEL_MSG_BYTES, MAX_CHANNEL_MSG_HANDLES,
    MAX_CHANNEL_QUEUE_DEPTH, MAX_GLOBAL_CHANNEL_BYTES,
};
pub use executor::{yield_now, Executor, Task, TaskId, YieldNow, MAX_POLLS_PER_RUN};
pub use handle::{
    HandleEntry, HandleError, HandleId, HandleTable, Rights, TransferredHandle,
    MAX_HANDLES_PER_PROCESS, MAX_VFS_HANDLES,
};
pub use object::{KernelObject, Koid, ObjectType};
pub use process::{Process, ProcessState, SchedulerRegistry};
pub use service::{
    ServiceError, ServiceListener, MAX_REGISTERED_SERVICES, MAX_SERVICE_BACKLOG,
    MAX_SERVICE_NAME_LEN,
};
pub use thread::{Thread, ThreadState};
pub use vmo::{
    max_paged_vmo_bytes, Vmo, VmoCqEntry, VmoError, VmoRingHeader, VmoSqEntry, VmoUsage,
    MAX_PAGED_VMO_BYTES, MIN_PAGED_VMO_BYTES, VMO_RING_MAGIC, VMO_RING_OP_3D_TRANSFORM,
    VMO_RING_OP_ECHO, VMO_RING_OP_MEM_CRC, VMO_RING_OP_NET_POLL, VMO_RING_OP_NOP,
    VMO_RING_QUEUE_DEPTH, VMO_RING_VERSION,
};
pub use vmo_paged_policy::kernel_frame_reserve;
