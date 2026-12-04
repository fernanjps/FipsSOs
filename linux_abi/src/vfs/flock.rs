#![forbid(unsafe_code)]

//! Bounded SMP-Safe POSIX Advisory File Locks (`flock`, syscall 73).
//! Supports `LOCK_SH` (1), `LOCK_EX` (2), `LOCK_UN` (8), and `LOCK_NB` (4),
//! with automatic lock release on `close()`, `execve(O_CLOEXEC)`, and process exit.

use alloc::string::String;
use ostd::sync::SpinLock;

use crate::syscall::GLOBAL_VFS;
use crate::vfs::fd_table::get_process_node;

pub const LOCK_SH: u64 = 1;
pub const LOCK_EX: u64 = 2;
pub const LOCK_NB: u64 = 4;
pub const LOCK_UN: u64 = 8;

const MAX_FLOCKS: usize = 64;

struct FlockEntry {
    active: bool,
    path: String,
    owner_slot: u64,
    fd: u64,
    exclusive: bool,
}

impl FlockEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            path: String::new(),
            owner_slot: 0,
            fd: 0,
            exclusive: false,
        }
    }
}

struct FlockTable {
    entries: [FlockEntry; MAX_FLOCKS],
}

impl FlockTable {
    const fn new() -> Self {
        Self {
            entries: [const { FlockEntry::empty() }; MAX_FLOCKS],
        }
    }
}

static FLOCKS: SpinLock<FlockTable> = SpinLock::new(FlockTable::new());

/// Releases any `flock` held by `(owner_slot, fd)` when a descriptor is closed.
pub fn release_fd_lock(owner_slot: u64, fd: u64) {
    let mut tbl = FLOCKS.lock();
    let mut freed = false;
    for e in &mut tbl.entries {
        if e.active && e.owner_slot == owner_slot && e.fd == fd {
            *e = FlockEntry::empty();
            freed = true;
        }
    }
    drop(tbl);
    if freed {
        ostd::scheduler::wake_io_waiters();
    }
}

/// Releases all `flock` entries held by `owner_slot` upon process exit.
pub fn release_owner_locks(owner_slot: u64) {
    let mut tbl = FLOCKS.lock();
    let mut freed = false;
    for e in &mut tbl.entries {
        if e.active && e.owner_slot == owner_slot {
            *e = FlockEntry::empty();
            freed = true;
        }
    }
    drop(tbl);
    if freed {
        ostd::scheduler::wake_io_waiters();
    }
}

fn try_apply_lock(path: &str, owner_slot: u64, fd: u64, op: u64) -> Result<(), i64> {
    let mut tbl = FLOCKS.lock();

    if op == LOCK_UN {
        let mut freed = false;
        for e in &mut tbl.entries {
            if e.active && e.owner_slot == owner_slot && e.fd == fd {
                *e = FlockEntry::empty();
                freed = true;
            }
        }
        drop(tbl);
        if freed {
            ostd::scheduler::wake_io_waiters();
        }
        return Ok(());
    }

    let want_ex = op == LOCK_EX;
    for e in &tbl.entries {
        if !e.active || e.path != path {
            continue;
        }
        if e.owner_slot == owner_slot && e.fd == fd {
            continue; // same descriptor: upgrade/downgrade allowed
        }
        if want_ex || e.exclusive {
            return Err(-11); // -EWOULDBLOCK / -EAGAIN
        }
    }

    // Update existing entry for `(owner_slot, fd)` if present
    for e in &mut tbl.entries {
        if e.active && e.owner_slot == owner_slot && e.fd == fd {
            e.exclusive = want_ex;
            return Ok(());
        }
    }

    // Allocate a free slot
    let Some(slot) = tbl.entries.iter_mut().find(|e| !e.active) else {
        return Err(-37); // -ENOLCK
    };
    *slot = FlockEntry {
        active: true,
        path: String::from(path),
        owner_slot,
        fd,
        exclusive: want_ex,
    };
    Ok(())
}

/// Linux `sys_flock` (syscall 73): SMP-safe advisory file locking (`LOCK_SH`/`LOCK_EX`/`LOCK_UN`/`LOCK_NB`).
pub fn sys_flock(fd: u64, operation: u64) -> ostd::arch::syscall::SyscallAction {
    use ostd::arch::syscall::SyscallAction;
    if (operation & !(LOCK_SH | LOCK_EX | LOCK_NB | LOCK_UN)) != 0 {
        return SyscallAction::Continue((-22i64) as u64); // -EINVAL
    }
    let op = operation & !LOCK_NB;
    if !matches!(op, LOCK_SH | LOCK_EX | LOCK_UN) {
        return SyscallAction::Continue((-22i64) as u64); // -EINVAL
    }
    let nonblock = (operation & LOCK_NB) != 0;

    let raw_slot = ostd::scheduler::active_slot();
    let owner_slot = ostd::scheduler::slot_fd_owner(raw_slot);
    let Some(node) = get_process_node(raw_slot, fd).or_else(|| GLOBAL_VFS.lock().get_node(fd).cloned()) else {
        return SyscallAction::Continue((-9i64) as u64); // -EBADF
    };

    let epoch = ostd::scheduler::io_wake_epoch();
    match try_apply_lock(&node.path, owner_slot, fd, op) {
        Ok(()) => SyscallAction::Continue(0),
        Err(-11) if !nonblock => {
            if ostd::scheduler::has_pending_caught_signal() {
                SyscallAction::Continue((-4i64) as u64) // -EINTR
            } else {
                SyscallAction::Sleep(ostd::scheduler::Sleep::retry_io(
                    ostd::time::tsc_deadline_ms(10),
                    epoch,
                ))
            }
        }
        Err(e) => SyscallAction::Continue(e as u64),
    }
}
