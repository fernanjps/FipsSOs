//! POSIX process groups and session membership.

use super::{ProcessSlotDescriptor, TaskSlotState, MAX_PROCESSES, SCHEDULER_LOCK};
use crate::scheduler;

pub fn get_active_pgid() -> u64 {
    let idx = scheduler::active_slot() as usize;
    if idx >= MAX_PROCESSES {
        return 0;
    }
    let table = SCHEDULER_LOCK.lock();
    let e = &table[idx];
    if e.state != TaskSlotState::Free {
        if e.pgid != 0 { e.pgid } else { e.pid.max(1) }
    } else {
        0
    }
}

pub fn get_active_sid() -> u64 {
    let idx = scheduler::active_slot() as usize;
    if idx >= MAX_PROCESSES {
        return 0;
    }
    let table = SCHEDULER_LOCK.lock();
    let e = &table[idx];
    if e.state != TaskSlotState::Free {
        if e.sid != 0 { e.sid } else { e.pid.max(1) }
    } else {
        0
    }
}

/// POSIX `setsid()`: creates a new session and process group led by the caller.
pub fn create_new_session() -> Result<u64, i64> {
    let slot = scheduler::active_slot();
    let cur_pid = scheduler::active_pid().max(1);
    let mut table = SCHEDULER_LOCK.lock();
    let is_pgrp_leader = table.iter().any(|e| {
        !e.is_thread
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
            && (if e.pgid == 0 { e.pid } else { e.pgid }) == cur_pid
    });
    if is_pgrp_leader {
        return Err(-1); // -EPERM
    }
    for e in table.iter_mut() {
        if (e.slot == slot || e.pid == cur_pid) && e.state != TaskSlotState::Free {
            e.sid = cur_pid;
            e.pgid = cur_pid;
        }
    }
    Ok(cur_pid)
}

/// POSIX `setpgid(pid, pgid)`.
pub fn set_process_pgid(pid: u64, pgid: u64) -> Result<(), i64> {
    let cur_pid = scheduler::active_pid().max(1);
    let target_pid = if pid == 0 { cur_pid } else { pid };
    let target_pgid = if pgid == 0 { target_pid } else { pgid };
    let mut table = SCHEDULER_LOCK.lock();
    let live = |e: &&ProcessSlotDescriptor| {
        !e.is_thread
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
    };
    let caller = table.iter().filter(live).find(|e| e.pid == cur_pid).ok_or(-3i64)?;
    let target = table.iter().filter(live).find(|e| e.pid == target_pid).ok_or(-3i64)?;
    if target.pid != cur_pid && target.ppid != cur_pid { return Err(-3); }
    if target.pid != cur_pid && target.execed { return Err(-13); }
    if target.sid != caller.sid || target.sid == target.pid { return Err(-1); }
    if target_pgid != target_pid
        && !table.iter().filter(live).any(|e| e.sid == target.sid && e.pgid == target_pgid)
    {
        return Err(-1);
    }
    let mut found = false;
    for e in table.iter_mut() {
        if e.pid == target_pid
            && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited | TaskSlotState::Zombie)
        {
            e.pgid = target_pgid;
            found = true;
        }
    }
    if found { Ok(()) } else { Err(-3) }
}

/// POSIX `getpgid(pid)`.
pub fn get_process_pgid(pid: u64) -> Result<u64, i64> {
    if pid == 0 {
        return Ok(get_active_pgid());
    }
    let table = SCHEDULER_LOCK.lock();
    table
        .iter()
        .find(|e| e.pid == pid && !e.is_thread && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited))
        .map(|e| if e.pgid != 0 { e.pgid } else { e.pid })
        .ok_or(-3)
}

/// POSIX `getsid(pid)`.
pub fn get_process_sid(pid: u64) -> Result<u64, i64> {
    if pid == 0 {
        return Ok(get_active_sid());
    }
    let table = SCHEDULER_LOCK.lock();
    table
        .iter()
        .find(|e| e.pid == pid && !e.is_thread && !matches!(e.state, TaskSlotState::Free | TaskSlotState::Exited))
        .map(|e| if e.sid != 0 { e.sid } else { e.pid })
        .ok_or(-3)
}
