#![forbid(unsafe_code)]

//! Advisory BSD `flock(2)` locks (per open file description) and POSIX `fcntl(F_GETLK/F_SETLK/F_SETLKW)`
//! record locks (per process and byte range) (`L12-03`).

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use ostd::arch::syscall::{read_user_bytes, write_user_bytes, SyscallAction};
use ostd::sync::SpinLock;

use super::fd_table::{ProcessFdTable, VfsDeviceNode, PROCESS_FD_MAP};

const LOCK_SH: u64 = 1;
const LOCK_EX: u64 = 2;
const LOCK_NB: u64 = 4;
const LOCK_UN: u64 = 8;
const MAX_FLOCKS: usize = 64;
const MAX_POSIX_LOCKS: usize = 256;

const F_GETLK: u64 = 5;
const F_SETLK: u64 = 6;
const F_SETLKW: u64 = 7;

const F_RDLCK: i16 = 0;
const F_WRLCK: i16 = 1;
const F_UNLCK: i16 = 2;

const SEEK_SET: i16 = 0;
const SEEK_CUR: i16 = 1;
const SEEK_END: i16 = 2;

#[derive(Clone, PartialEq, Eq)]
enum FileKey {
    Ext2(u32),
    Fat32(u32, u32),
    Fat32Zero(u32, String),
    Vmo(u32),
    Path(String),
}

impl FileKey {
    /// Derives a persistent lock identity without performing disk I/O (safe under `PROCESS_FD_MAP`).
    fn from_node(node: &VfsDeviceNode) -> Self {
        if let Some(inode) = &node.ext2_inode {
            Self::Ext2(inode.number())
        } else if let Some(vol_idx) = node.fat32_vol {
            let clus = node
                .fat32_cluster
                .as_ref()
                .map_or(0, |c| c.load(core::sync::atomic::Ordering::Acquire));
            if clus >= 2 {
                Self::Fat32(vol_idx, clus)
            } else {
                Self::Fat32Zero(vol_idx, node.path.to_ascii_uppercase())
            }
        } else if node.handle != kernel_objects::HandleId::null() {
            Self::Vmo(node.handle.raw())
        } else {
            Self::Path(node.path.clone())
        }
    }
}

/// Serialize both first allocation and truncate-to-zero with flock, fcntl and close.
pub(crate) fn rekey_fat32(vol_idx: u32, path: &str, old: u32, new_cluster: u32) {
    if old == new_cluster { return; }
    let key = |cluster| if cluster >= 2 {
        FileKey::Fat32(vol_idx, cluster)
    } else {
        FileKey::Fat32Zero(vol_idx, path.to_ascii_uppercase())
    };
    let (old_key, new_key) = (key(old), key(new_cluster));
    let generation = super::page_cache::fat_path_generation(path);
    let tables = PROCESS_FD_MAP.lock();
    let mut locks = FLOCKS.lock();
    let mut plocks = POSIX_LOCKS.lock();
    for table in tables.values() {
        for node in table.values() {
            if node.fat32_vol == Some(vol_idx) && node.path.eq_ignore_ascii_case(path) {
                if let Some(ref c) = node.fat32_cluster {
                    if generation.is_some_and(|g| node.matches_fat_generation(g)) {
                        c.store(new_cluster, core::sync::atomic::Ordering::Release);
                    }
                }
            }
        }
    }
    {
        for entry in locks.iter_mut().flatten() {
            if entry.file == old_key {
                entry.file = new_key.clone();
            }
        }
    }
    {
        for entry in plocks.iter_mut() {
            if entry.file == old_key {
                entry.file = new_key.clone();
            }
        }
    }
}

struct FlockEntry {
    file: FileKey,
    description: usize,
    exclusive: bool,
}

#[derive(Clone)]
struct PosixLockEntry {
    file: FileKey,
    owner_slot: u64,
    owner_pid: u64,
    start: u64,
    end: u64, // inclusive; u64::MAX means to EOF
    exclusive: bool,
}

static FLOCKS: SpinLock<[Option<FlockEntry>; MAX_FLOCKS]> =
    SpinLock::new([const { None }; MAX_FLOCKS]);
static POSIX_LOCKS: SpinLock<Vec<PosixLockEntry>> = SpinLock::new(Vec::new());

/// Releases POSIX record locks held by `owner_slot` on the file referred to by `node` upon `close()`.
pub(crate) fn release_posix_locks_for_node(owner_slot: u64, node: &VfsDeviceNode) -> bool {
    let key = FileKey::from_node(node);
    let mut locks = POSIX_LOCKS.lock();
    let before = locks.len();
    locks.retain(|entry| !(entry.owner_slot == owner_slot && entry.file == key));
    locks.len() != before
}

/// Called under `PROCESS_FD_MAP` so a new lock cannot race the final close or process exit.
pub(crate) fn prune_closed_locks(tables: &BTreeMap<u64, ProcessFdTable>) -> bool {
    let mut released = false;
    {
        let mut locks = FLOCKS.lock();
        for slot in locks.iter_mut() {
            let Some(entry) = slot else { continue };
            let held = tables.values().filter(|table| !table.exited).any(|table| {
                table
                    .values()
                    .any(|node| node.description_id() == entry.description)
            });
            if !held {
                *slot = None;
                released = true;
            }
        }
    }
    {
        let mut plocks = POSIX_LOCKS.lock();
        let before = plocks.len();
        plocks.retain(|entry| {
            tables
                .get(&entry.owner_slot)
                .filter(|t| !t.exited)
                .is_some_and(|t| t.values().any(|n| FileKey::from_node(n) == entry.file))
        });
        if plocks.len() != before {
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
        slot.as_ref()
            .is_some_and(|entry| entry.description == description)
    }) {
        if op != LOCK_UN
            && slot
                .as_ref()
                .is_some_and(|entry| entry.exclusive == exclusive)
        {
            return (Ok(()), false);
        }
        *slot = None;
        released = true;
    }
    if op == LOCK_UN {
        return (Ok(()), released);
    }
    if locks
        .iter()
        .flatten()
        .any(|entry| entry.file == file && (entry.exclusive || exclusive))
    {
        return (Err(-11), released);
    }
    let Some(slot) = locks.iter_mut().find(|slot| slot.is_none()) else {
        return (Err(-37), released);
    };
    *slot = Some(FlockEntry {
        file,
        description,
        exclusive,
    });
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
        let Some(node) = map
            .get(&owner)
            .filter(|table| !table.exited)
            .and_then(|table| table.get(fd))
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

#[inline]
fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start <= b_end && b_start <= a_end
}

fn resolve_flock_range(node: &VfsDeviceNode, whence: i16, l_start: i64, l_len: i64) -> Result<(u64, u64), i64> {
    let base: i64 = match whence {
        SEEK_SET => 0,
        SEEK_CUR => node.position() as i64,
        SEEK_END => {
            let sz = if let Some(inode) = &node.ext2_inode {
                inode.stat().map(|s| s.size as usize).unwrap_or(node.file_size)
            } else if node.fat32_vol.is_some() {
                crate::fat32::stat_path(&node.path).map(|(_, s)| s).unwrap_or(node.file_size)
            } else {
                node.file_size
            };
            sz as i64
        }
        _ => return Err(-22), // -EINVAL
    };
    let anchor = base.checked_add(l_start).ok_or(-75i64)?; // -EOVERFLOW
    if l_len == 0 {
        if anchor < 0 {
            return Err(-22);
        }
        Ok((anchor as u64, u64::MAX))
    } else if l_len > 0 {
        if anchor < 0 {
            return Err(-22);
        }
        let end = anchor.checked_add(l_len - 1).ok_or(-75i64)?;
        Ok((anchor as u64, end as u64))
    } else {
        let start = anchor.checked_add(l_len).ok_or(-22i64)?;
        if start < 0 || anchor <= 0 {
            return Err(-22);
        }
        Ok((start as u64, (anchor - 1) as u64))
    }
}

fn subtract_owner_range(
    locks: &mut Vec<PosixLockEntry>,
    file: &FileKey,
    owner_pid: u64,
    start: u64,
    end: u64,
) -> bool {
    let mut changed = false;
    let mut next = Vec::with_capacity(locks.len() + 2);
    for entry in locks.drain(..) {
        if entry.owner_pid != owner_pid || entry.file != *file || !ranges_overlap(entry.start, entry.end, start, end) {
            next.push(entry);
            continue;
        }
        changed = true;
        if entry.start < start {
            next.push(PosixLockEntry {
                file: entry.file.clone(),
                owner_slot: entry.owner_slot,
                owner_pid: entry.owner_pid,
                start: entry.start,
                end: start - 1,
                exclusive: entry.exclusive,
            });
        }
        if entry.end > end && end < u64::MAX {
            next.push(PosixLockEntry {
                file: entry.file,
                owner_slot: entry.owner_slot,
                owner_pid: entry.owner_pid,
                start: end + 1,
                end: entry.end,
                exclusive: entry.exclusive,
            });
        }
    }
    *locks = next;
    changed
}

/// Linux `fcntl(fd, F_GETLK | F_SETLK | F_SETLKW, struct flock*)` (`L12-03`).
pub fn sys_fcntl_lock(fd: u64, cmd: u64, flock_ptr: u64) -> SyscallAction {
    if !matches!(cmd, F_GETLK | F_SETLK | F_SETLKW) {
        return SyscallAction::Continue((-22i64) as u64);
    }
    if flock_ptr == 0 {
        return SyscallAction::Continue((-14i64) as u64);
    }
    let mut raw = [0u8; 32];
    if read_user_bytes(flock_ptr, &mut raw).is_err() {
        return SyscallAction::Continue((-14i64) as u64);
    }
    let l_type = i16::from_le_bytes([raw[0], raw[1]]);
    let l_whence = i16::from_le_bytes([raw[2], raw[3]]);
    let l_start = i64::from_le_bytes(raw[8..16].try_into().unwrap());
    let l_len = i64::from_le_bytes(raw[16..24].try_into().unwrap());

    if !matches!(l_type, F_RDLCK | F_WRLCK | F_UNLCK) {
        return SyscallAction::Continue((-22i64) as u64);
    }
    if cmd == F_GETLK && l_type == F_UNLCK {
        return SyscallAction::Continue((-22i64) as u64);
    }

    let owner_slot = ostd::scheduler::slot_fd_owner(ostd::scheduler::active_slot());
    let owner_pid = ostd::scheduler::active_pid();
    let epoch = ostd::scheduler::io_wake_epoch();

    let node = {
        let map = PROCESS_FD_MAP.lock();
        let Some(node) = map
            .get(&owner_slot)
            .filter(|table| !table.exited)
            .and_then(|table| table.get(fd))
        else {
            return SyscallAction::Continue((-9i64) as u64);
        };
        node.clone()
    };
    let range = match resolve_flock_range(&node, l_whence, l_start, l_len) {
        Ok(r) => r,
        Err(e) => return SyscallAction::Continue(e as u64),
    };
    let (start, end, access) = (
        range.0,
        range.1,
        node.status_flags() & 3,
    );

    if cmd != F_GETLK {
        if l_type == F_RDLCK && access == 1 {
            return SyscallAction::Continue((-9i64) as u64); // -EBADF (O_WRONLY)
        }
        if l_type == F_WRLCK && access == 0 {
            return SyscallAction::Continue((-9i64) as u64); // -EBADF (O_RDONLY)
        }
    }

    if cmd == F_GETLK {
        let want_excl = l_type == F_WRLCK;
        let conflict = {
            let locks = POSIX_LOCKS.lock();
            let file = FileKey::from_node(&node);
            locks
                .iter()
                .find(|e| {
                    e.file == file
                        && e.owner_pid != owner_pid
                        && ranges_overlap(e.start, e.end, start, end)
                        && (e.exclusive || want_excl)
                })
                .cloned()
        };
        if let Some(c) = conflict {
            let c_type = if c.exclusive { F_WRLCK } else { F_RDLCK };
            let c_len = if c.end == u64::MAX {
                0i64
            } else {
                (c.end - c.start + 1) as i64
            };
            raw[0..2].copy_from_slice(&c_type.to_le_bytes());
            raw[2..4].copy_from_slice(&SEEK_SET.to_le_bytes());
            raw[8..16].copy_from_slice(&(c.start as i64).to_le_bytes());
            raw[16..24].copy_from_slice(&c_len.to_le_bytes());
            raw[24..28].copy_from_slice(&(c.owner_pid as i32).to_le_bytes());
        } else {
            raw[0..2].copy_from_slice(&F_UNLCK.to_le_bytes());
        }
        return if write_user_bytes(flock_ptr, &raw).is_err() {
            SyscallAction::Continue((-14i64) as u64)
        } else {
            SyscallAction::Continue(0)
        };
    }

    let (result, released) = {
        let mut locks = POSIX_LOCKS.lock();
        let file = FileKey::from_node(&node);
        if l_type == F_UNLCK {
            let changed = subtract_owner_range(&mut locks, &file, owner_pid, start, end);
            (Ok(()), changed)
        } else {
            let want_excl = l_type == F_WRLCK;
            let has_conflict = locks.iter().any(|e| {
                e.file == file
                    && e.owner_pid != owner_pid
                    && ranges_overlap(e.start, e.end, start, end)
                    && (e.exclusive || want_excl)
            });
            if has_conflict {
                (Err(-11i64), false) // -EAGAIN
            } else {
                let changed = subtract_owner_range(&mut locks, &file, owner_pid, start, end);
                if locks.len() >= MAX_POSIX_LOCKS {
                    (Err(-37i64), changed) // -ENOLCK
                } else {
                    locks.push(PosixLockEntry {
                        file,
                        owner_slot,
                        owner_pid,
                        start,
                        end,
                        exclusive: want_excl,
                    });
                    (Ok(()), changed)
                }
            }
        }
    };

    if released {
        ostd::scheduler::wake_io_waiters();
    }
    match result {
        Ok(()) => SyscallAction::Continue(0),
        Err(-11) if cmd == F_SETLKW => {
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
