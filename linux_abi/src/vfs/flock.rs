#![forbid(unsafe_code)]

//! Advisory locks follow the open file description through dup and fork.

use alloc::{collections::BTreeMap, string::String};
use ostd::arch::syscall::SyscallAction;
use ostd::sync::SpinLock;

use super::fd_table::{ProcessFdTable, VfsDeviceNode, PROCESS_FD_MAP};

const LOCK_SH: u64 = 1;
const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
const LOCK_UN: u64 = 8;
const MAX_FLOCKS: usize = 64;

#[derive(PartialEq, Eq)]
enum FileKey {
    Ext2(u32),
    Vmo(u32),
    Path(String),
}

impl FileKey {
    fn from_node(node: &VfsDeviceNode) -> Self {
        if let Some(inode) = &node.ext2_inode {
            Self::Ext2(inode.number())
        } else if node.handle != kernel_objects::HandleId::null() {
            Self::Vmo(node.handle.raw())
        } else {
            Self::Path(node.path.clone())
        }
    }
}

struct FlockEntry {
    file: FileKey,
    description: usize,
    exclusive: bool,
}

static FLOCKS: SpinLock<[Option<FlockEntry>; MAX_FLOCKS]> =
    SpinLock::new([const { None }; MAX_FLOCKS]);

/// Called under PROCESS_FD_MAP so a new lock cannot race the final close.
pub(crate) fn prune_closed_locks(tables: &BTreeMap<u64, ProcessFdTable>) -> bool {
    let mut locks = FLOCKS.lock();
    let mut released = false;
    for slot in locks.iter_mut() {
        let Some(entry) = slot else { continue; };
        let held = tables.values().filter(|table| !table.exited).any(|table| {
            table.descriptors.values().any(|node| node.description_id() == entry.description)
        });
        if !held {
            *slot = None;
            released = true;
        }
    }
    released
}

fn apply(node: &VfsDeviceNode, op: u64) -> (Result<(), i64>, bool) {
    let description = node.description_id();
    let file = FileKey::from_node(node);
    let exclusive = op == LOCK_EX;
    let mut locks = FLOCKS.lock();
    let mut released = false;
    if let Some(slot) = locks.iter_mut().find(|slot| {
        slot.as_ref().is_some_and(|entry| entry.description == description)
    }) {
        if op != LOCK_UN && slot.as_ref().is_some_and(|entry| entry.exclusive == exclusive) {
            return (Ok(()), false);
        }
        // Drop the previous mode before checking for conflicts. Two shared holders can
        // both request an upgrade without keeping each other blocked indefinitely.
        *slot = None;
        released = true;
    }
    if op == LOCK_UN {
        return (Ok(()), released);
    }
    if locks.iter().flatten().any(|entry| entry.file == file && (entry.exclusive || exclusive)) {
        return (Err(-11), released);
    }
    let Some(slot) = locks.iter_mut().find(|slot| slot.is_none()) else {
        return (Err(-37), released);
    };
    *slot = Some(FlockEntry { file, description, exclusive });
    (Ok(()), released)
}

pub fn sys_flock(fd: u64, operation: u64) -> SyscallAction {
    let op = operation & !LOCK_NB;
    if !matches!(op, LOCK_SH | LOCK_EX | LOCK_UN) {
        return SyscallAction::Continue((-22i64) as u64);
    }
    let owner = ostd::scheduler::slot_fd_owner(ostd::scheduler::active_slot());
    let epoch = ostd::scheduler::io_wake_epoch();
    let (result, released) = {
        let map = PROCESS_FD_MAP.lock();
        let Some(node) = map.get(&owner).filter(|table| !table.exited)
            .and_then(|table| table.descriptors.get(&fd))
        else {
            return SyscallAction::Continue((-9i64) as u64);
        };
        apply(node, op)
    };
    if released {
        ostd::scheduler::wake_io_waiters();
    }
    match result {
        Ok(()) => SyscallAction::Continue(0),
        Err(-11) if operation & LOCK_NB == 0 => {
            if ostd::scheduler::has_pending_caught_signal() {
                SyscallAction::Continue((-4i64) as u64)
            } else {
                SyscallAction::Sleep(ostd::scheduler::Sleep::retry_io(
                    ostd::arch::idt::timer_ticks().saturating_add(2),
                    epoch,
                ))
            }
        }
        Err(e) => SyscallAction::Continue(e as u64),
    }
}
