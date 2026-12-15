#![forbid(unsafe_code)]

//! Container Lifecycle, Strict Lock-Ordered Reconciliation & Cooperative Force Removal
//! (`L12-29`, `L12-30`, `L12-32`).
//!
//! Lock hierarchy invariant: `PROCESS_FD_MAP` and `SCHEDULER` are NEVER acquired while
//! holding `CONTAINERS.lock()`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::container::{
    live_container_usage, ContainerRegistry, ContainerSlot, CONTAINERS, CTR_STATUS_CREATED,
    CTR_STATUS_EXITED, CTR_STATUS_RUNNING, CTR_STATUS_STOPPED,
};
use crate::container_cgroup;
use crate::vfs::collect_container_slots;

#[derive(Clone)]
pub struct ContainerSummary {
    pub id: u32,
    pub short_id: String,
    pub name: String,
    pub image: String,
    pub status: u32,
    pub init_pid: u64,
    pub pid_count: u32,
    pub last_exit_code: i32,
    pub cmd: String,
    pub log_path: String,
    pub created_tick: u64,
    pub finished_tick: u64,
}

impl ContainerSummary {
    pub const fn status_str(&self) -> &'static str {
        match self.status {
            CTR_STATUS_RUNNING => "RUNNING",
            CTR_STATUS_EXITED => "EXITED",
            CTR_STATUS_STOPPED => "STOPPED",
            _ => "CREATED",
        }
    }
}

pub fn make_short_id(cid: u32) -> String {
    let mixed = 0x8700_0000u32.wrapping_add(cid.wrapping_mul(0x009E_3779));
    format!("{:08x}", mixed)
}

pub(crate) fn find_target(reg: &ContainerRegistry, id: u32, key: &str) -> Option<usize> {
    let active = reg
        .slots
        .iter()
        .enumerate()
        .filter(|(_, c)| c.active && !c.pending_remove);
    if id != 0 {
        if let Some((idx, _)) = active.clone().find(|(_, c)| c.id == id) {
            return Some(idx);
        }
    }
    if let Some((idx, _)) = active
        .clone()
        .find(|(_, c)| c.name == key || c.short_id == key)
    {
        return Some(idx);
    }
    if key.len() < 4 {
        return None;
    }
    let mut prefixes = active.filter(|(_, c)| c.short_id.starts_with(key));
    let (idx, _) = prefixes.next()?;
    prefixes.next().is_none().then_some(idx)
}

/// Called under the VM operations lock before assigning a container namespace.
pub(crate) fn check_attach_resources(slot: u64, allow_fb: bool) -> Result<(), i64> {
    if ostd::scheduler::exec_resources_shared(slot, ostd::mm::active_vm_space_token()) {
        return Err(-16); // A peer could retain its host namespace while sharing this address space.
    }
    if (!allow_fb || crate::syscall::sandbox::check_cap(kernel_objects::CAP_RAW_FB).is_err())
        && ostd::mm::vm_space::active_user_has_mmio()
    {
        return Err(-13);
    }
    Ok(())
}

/// Drains deferred container exit events outside ISR/spinlock contexts (`L12-29`).
pub fn drain_deferred_container_exits() {
    if ostd::sync::current_cpu_irq_depth() != 0 || ostd::sync::current_cpu_spinlock_depth() != 0 {
        return;
    }
    let Some(_vm) = crate::vfs::page_cache::try_lock_vm_operations() else {
        ostd::scheduler::reap::set_deferred_reap_pending(true);
        return;
    };
    while let Some((cid, exit_code)) = container_cgroup::pop_deferred_exit() {
        reconcile_container_exit(cid, exit_code);
    }
}

fn reconcile_container_exit(cid: u32, exit_code: i32) {
    // Strictly outside CONTAINERS.lock(): inspect live process slots and CR3 page counts.
    let remaining_slots = collect_container_slots(cid);
    if remaining_slots.is_empty() {
        crate::vfs::links::unmount_runtime(cid);
    }
    let (total_used, peak, pids) =
        container_cgroup::reconcile_usage(cid, || live_container_usage(cid));
    let mut reg = CONTAINERS.lock();
    if let Some(c) = reg.slots.iter_mut().find(|c| c.active && c.id == cid) {
        c.peak_pages = c.peak_pages.max(peak);
        c.pid_count = pids;
        c.used_pages = total_used;
        if remaining_slots.is_empty() {
            c.status = if c.stopping {
                CTR_STATUS_STOPPED
            } else {
                CTR_STATUS_EXITED
            };
            c.last_exit_code = exit_code;
            c.used_pages = 0;
            c.finished_tick = ostd::arch::x86_64::idt::timer_ticks();
            container_cgroup::release_cgroup_slot_by_cid(cid);
            if c.pending_remove {
                *c = ContainerSlot::empty();
            }
        }
    }
}

/// Reaps dead/orphan container processes and reconciles registry state without nested locks.
pub fn refresh_all_containers() {
    crate::syscall::fs::reclaim_dead_process_fds();
    drain_deferred_container_exits();
    let Some(_vm) = crate::vfs::page_cache::try_lock_vm_operations() else { return; };
    let active_ids: Vec<u32> = {
        let reg = CONTAINERS.lock();
        reg.slots
            .iter()
            .filter(|c| c.active && c.status == CTR_STATUS_RUNNING)
            .map(|c| c.id)
            .collect()
    };
    for cid in active_ids {
        // Compute live usage strictly OUTSIDE CONTAINERS.lock() (L12-29 lock order).
        let remaining_slots = collect_container_slots(cid);
        if remaining_slots.is_empty() {
            crate::vfs::links::unmount_runtime(cid);
        }
        let (total_used, peak, pids) =
            container_cgroup::reconcile_usage(cid, || live_container_usage(cid));
        let mut reg = CONTAINERS.lock();
        if let Some(c) = reg
            .slots
            .iter_mut()
            .find(|s| s.active && s.id == cid && s.status == CTR_STATUS_RUNNING)
        {
            c.peak_pages = c.peak_pages.max(peak);
            c.pid_count = pids;
            c.used_pages = total_used;
            if remaining_slots.is_empty() {
                c.status = if c.stopping {
                    CTR_STATUS_STOPPED
                } else {
                    CTR_STATUS_EXITED
                };
                c.used_pages = 0;
                c.finished_tick = ostd::arch::x86_64::idt::timer_ticks();
                container_cgroup::release_cgroup_slot_by_cid(cid);
                if c.pending_remove {
                    *c = ContainerSlot::empty();
                }
            }
        }
    }
}

/// Returns `(total_containers, running_containers)` for `/sys/fipsos/hwmon` and `/api/status`.
pub fn container_counts() -> (usize, usize) {
    let reg = CONTAINERS.lock();
    let mut total = 0usize;
    let mut running = 0usize;
    for c in &reg.slots {
        if c.active && !c.pending_remove {
            total += 1;
            if c.status == CTR_STATUS_RUNNING {
                running += 1;
            }
        }
    }
    (total, running)
}

/// Returns a snapshot of all visible active/stopped containers for the Web Panel API.
pub fn snapshot_containers() -> Vec<ContainerSummary> {
    refresh_all_containers();
    let reg = CONTAINERS.lock();
    reg.slots
        .iter()
        .filter(|c| c.active && !c.pending_remove)
        .map(|c| ContainerSummary {
            id: c.id,
            short_id: c.short_id.clone(),
            name: c.name.clone(),
            image: c.image.clone(),
            status: c.status,
            init_pid: c.init_pid,
            pid_count: c.pid_count,
            last_exit_code: c.last_exit_code,
            cmd: c.cmd.clone(),
            log_path: c.log_path.clone(),
            created_tick: c.created_tick,
            finished_tick: c.finished_tick,
        })
        .collect()
}

/// Signals member processes using a stable container ID and individual PIDs (no nested locks).
pub fn signal_container(id: u32, key: &str, sig: u8) -> Result<bool, i64> {
    refresh_all_containers();
    let cid = {
        let mut reg = CONTAINERS.lock();
        let idx = find_target(&reg, id, key).ok_or(-2i64)?;
        let c = &mut reg.slots[idx];
        if c.status == CTR_STATUS_CREATED {
            c.status = CTR_STATUS_STOPPED;
            c.finished_tick = ostd::arch::x86_64::idt::timer_ticks();
            container_cgroup::release_cgroup_slot_by_cid(c.id);
        }
        if c.status != CTR_STATUS_RUNNING {
            return Ok(false);
        }
        c.stopping = true;
        if sig == 9 {
            c.kill_pending = true;
        }
        c.id
    };
    // Collect slots and PIDs strictly OUTSIDE CONTAINERS.lock() (L12-29).
    let slots = collect_container_slots(cid);
    let pids: Vec<_> = ostd::scheduler::occupied_slots_snapshot()
        .into_iter()
        .filter(|info| slots.contains(&info.slot))
        .map(|info| info.pid)
        .collect();
    for pid in pids {
        let _ = ostd::scheduler::send_signal(pid, sig as usize);
    }
    refresh_all_containers();
    let reg = CONTAINERS.lock();
    Ok(reg
        .slots
        .iter()
        .any(|c| c.active && !c.pending_remove && c.id == cid && c.status == CTR_STATUS_RUNNING))
}

/// Removes a container. With `force == true`, sends `SIGKILL`, waits briefly for cooperative reap,
/// and if still draining marks `pending_remove` so `docker rm -f` never fails with spurious `-EBUSY` (`L12-32`).
pub fn remove_container(id: u32, key: &str, force: bool) -> Result<String, i64> {
    let cid = {
        let reg = CONTAINERS.lock();
        reg.slots[find_target(&reg, id, key).ok_or(-2i64)?].id
    };
    if force {
        let _ = signal_container(cid, "", 9);
        let deadline = ostd::time::tsc_deadline_ms(250);
        while !ostd::time::tsc_expired(deadline) {
            ostd::scheduler::reap::drain_deferred_work();
            refresh_all_containers();
            if collect_container_slots(cid).is_empty() {
                break;
            }
            for _ in 0..512 {
                core::hint::spin_loop();
            }
        }
    }
    refresh_all_containers();
    // Query live slots strictly OUTSIDE CONTAINERS.lock().
    let _vm = crate::vfs::page_cache::lock_vm_operations();
    let live_slots = collect_container_slots(cid);
    let mut reg = CONTAINERS.lock();
    let Some(idx) = reg.slots.iter().position(|c| c.active && c.id == cid) else {
        return Ok(String::new());
    };
    let c = &mut reg.slots[idx];
    let still_running = c.status == CTR_STATUS_RUNNING || !live_slots.is_empty();
    if still_running {
        if !force {
            return Err(-16); // -EBUSY
        }
        // Mark pending_remove so the container disappears immediately and reclaims on exit.
        c.pending_remove = true;
        c.stopping = true;
        c.kill_pending = true;
        return Ok(core::mem::take(&mut c.log_path));
    }
    container_cgroup::release_cgroup_slot_by_cid(cid);
    let log_path = core::mem::take(&mut c.log_path);
    *c = ContainerSlot::empty();
    Ok(log_path)
}

pub fn lookup_log_path(id: u32, key: &str) -> Result<(u32, String), i64> {
    let reg = CONTAINERS.lock();
    let c = &reg.slots[find_target(&reg, id, key).ok_or(-2i64)?];
    Ok((c.id, c.log_path.clone()))
}
