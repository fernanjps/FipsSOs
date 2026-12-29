#![forbid(unsafe_code)]

//! Kernel Container Subsystem (`linux_abi::container`).
//! Mount (`sys_chroot`), UTS (`sys_sethostname`), PID tracking & Atomic Memory Cgroup enforcement.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use ostd::arch::syscall::read_user_bytes;
use ostd::sync::SpinLock;

use crate::container_cgroup;
use crate::syscall::GLOBAL_VFS;
use crate::vfs::{
    collect_container_slots, get_process_container_id, get_process_root, normalize_path,
    set_process_hostname,
};

pub use crate::container_ctl::{dispatch_container_ioctl, seed_container_images};

pub const SYS_CHROOT: u64 = 161;
pub const SYS_SETHOSTNAME: u64 = 170;
pub const MAX_CONTAINERS: usize = 64;
pub const MAX_CTR_BINDS: usize = 4;

pub const CTR_STATUS_CREATED: u32 = 0;
pub const CTR_STATUS_RUNNING: u32 = 1;
pub const CTR_STATUS_EXITED: u32 = 2;
pub const CTR_STATUS_STOPPED: u32 = 3;

#[derive(Clone)]
pub(crate) struct BindMount {
    pub host_path: String,
    pub container_path: String,
}

#[derive(Clone)]
pub(crate) struct ContainerSlot {
    pub active: bool,
    pub id: u32,
    pub status: u32,
    pub pid_count: u32,
    pub last_exit_code: i32,
    pub init_pid: u64,
    pub pgid: u64,
    pub created_tick: u64,
    pub finished_tick: u64,
    pub stopping: bool,
    pub kill_pending: bool,
    pub pending_remove: bool,
    pub detached: bool,
    pub allow_fb_devices: bool,
    pub allow_wayland: bool,
    pub mem_limit_pages: u64,
    pub used_pages: u64,
    pub peak_pages: u64,
    pub short_id: String,
    pub name: String,
    pub image: String,
    pub root_path: String,
    pub hostname: String,
    pub cmd: String,
    pub log_path: String,
    pub env_blob: String,
    pub binds: Vec<BindMount>,
}

impl ContainerSlot {
    pub(crate) const fn empty() -> Self {
        Self {
            active: false,
            id: 0,
            status: CTR_STATUS_CREATED,
            pid_count: 0,
            last_exit_code: 0,
            init_pid: 0,
            pgid: 0,
            created_tick: 0,
            finished_tick: 0,
            stopping: false,
            kill_pending: false,
            pending_remove: false,
            detached: false,
            allow_fb_devices: false,
            allow_wayland: false,
            mem_limit_pages: 0,
            used_pages: 0,
            peak_pages: 0,
            short_id: String::new(),
            name: String::new(),
            image: String::new(),
            root_path: String::new(),
            hostname: String::new(),
            cmd: String::new(),
            log_path: String::new(),
            env_blob: String::new(),
            binds: Vec::new(),
        }
    }
}

pub(crate) struct ContainerRegistry {
    pub slots: [ContainerSlot; MAX_CONTAINERS],
    pub next_id: u32,
}

impl ContainerRegistry {
    const fn new() -> Self {
        Self {
            slots: [const { ContainerSlot::empty() }; MAX_CONTAINERS],
            next_id: 1,
        }
    }
}

pub(crate) static CONTAINERS: SpinLock<ContainerRegistry> = SpinLock::new(ContainerRegistry::new());

pub(crate) fn inside_root(root: &str, path: &str) -> bool {
    root == "/"
        || path == root
        || path
            .strip_prefix(root)
            .is_some_and(|tail| tail.starts_with('/'))
}

/// Converts a physical kernel VFS `cwd` into a virtual path relative to `root_dir`.
pub fn virtual_cwd(root_dir: &str, cwd_phys: &str) -> String {
    if root_dir.is_empty() || root_dir == "/" {
        return normalize_path(cwd_phys);
    }
    let cid = get_process_container_id(ostd::scheduler::active_slot());
    if let Some(guest) = crate::vfs::links::runtime_guest_path(cid, cwd_phys) {
        return String::from(guest);
    }
    if cwd_phys == "/dev/input" && crate::container_runtime::container_allows_fb(cid, root_dir) {
        return String::from(cwd_phys);
    }
    let binds = crate::container_runtime::container_binds(cid, root_dir);
    if let Some(virt) = crate::container_runtime::reverse_map_container_bind(&binds, cwd_phys) {
        return virt;
    }
    if let Some(rest) = cwd_phys
        .strip_prefix(root_dir)
        .filter(|_| inside_root(root_dir, cwd_phys))
    {
        if rest.is_empty() {
            String::from("/")
        } else {
            normalize_path(rest)
        }
    } else {
        String::from("/")
    }
}

fn join_confined(root_dir: &str, virt: &str) -> String {
    if root_dir.is_empty() || root_dir == "/" {
        String::from(virt)
    } else if virt == "/" {
        String::from(root_dir)
    } else {
        format!("{}{}", root_dir, virt)
    }
}

/// Resolves and strictly confines `user_path` inside `root_dir` (`..` cannot escape).
pub fn resolve_for_process(root_dir: &str, cwd_phys: &str, user_path: &str) -> String {
    let p = user_path.trim();
    let virt = if p.starts_with('/') {
        normalize_path(p)
    } else {
        let vcwd = virtual_cwd(root_dir, cwd_phys);
        let full = if vcwd == "/" {
            format!("/{}", p)
        } else {
            format!("{}/{}", vcwd, p)
        };
        normalize_path(&full)
    };
    join_confined(root_dir, &virt)
}

/// Resolves a `dirfd`-relative path while enforcing the active process's `root_dir` jail.
pub fn resolve_dirfd_confined(base_phys: &str, raw_path: &str) -> String {
    let root_dir = get_process_root(ostd::scheduler::active_slot());
    let p = raw_path.trim();
    let vbase = virtual_cwd(&root_dir, base_phys);
    let full = if vbase == "/" {
        format!("/{}", p)
    } else {
        format!("{}/{}", vbase, p)
    };
    join_confined(&root_dir, &normalize_path(&full))
}

fn container_spaces(cid: u32) -> (Vec<ostd::mm::VmSpaceToken>, u32) {
    let slots = collect_container_slots(cid);
    let cr3s = ostd::scheduler::snapshot_slot_vm_spaces();
    let mut tokens = Vec::new();
    let mut pids = 0;
    for s in slots {
        if let Some(&token) = cr3s.get(s as usize).filter(|t| t.phys_addr() != 0) {
            if !tokens.contains(&token) { tokens.push(token); }
            pids += 1;
        }
    }
    (tokens, pids)
}

pub(crate) fn live_container_usage(cid: u32) -> (u64, u32) {
    let (tokens, pids) = container_spaces(cid);
    let pages = ostd::mm::vm_space::count_unique_user_pages(&tokens) as u64;
    (pages, pids)
}

pub(crate) fn has_memory_limit_current() -> bool {
    let cid = container_cgroup::get_slot_container_id_fast(ostd::scheduler::active_slot());
    cid != 0 && container_cgroup::has_memory_limit(cid)
}

/// Only discount frames already owned by *this* group. RefreshVmOnDrop
/// reconciles the reservation with the committed PTEs, including MAP_FIXED.
pub(crate) fn reserve_file_pages(pages: usize, hits: &mut [u64]) -> Result<(), i64> {
    let cid = container_cgroup::get_slot_container_id_fast(ostd::scheduler::active_slot());
    // Unlimited groups measure resident frames directly, without admission reservations.
    if cid == 0 || !container_cgroup::has_memory_limit(cid) { return Ok(()); }
    let resident = if hits.is_empty() { 0 } else {
        hits.sort_unstable();
        ostd::mm::vm_space::resident_candidates(&container_spaces(cid).0, hits)
    };
    check_and_reserve_cgroup_pages(pages - resident)
}

/// Atomically enforces Memory Cgroup quota without TOCTOU (`brk`, `mmap`, `file_mmap`, `VMO_MAP`, `fork`).
pub fn check_and_reserve_cgroup_pages(add_pages: usize) -> Result<(), i64> {
    if add_pages == 0 {
        return Ok(());
    }
    let cid = container_cgroup::get_slot_container_id_fast(ostd::scheduler::active_slot());
    // Avoid accumulating estimated mmap/fork reservations between samples.
    if cid == 0 || !container_cgroup::has_memory_limit(cid) {
        return Ok(());
    }
    match container_cgroup::charge_vm_pages_for(cid, add_pages) {
        Ok(total) => {
            if let Some(mut reg) = CONTAINERS.try_lock() {
                if let Some(c) = reg.slots.iter_mut().find(|c| c.active && c.id == cid) {
                    c.used_pages = total;
                    c.peak_pages = c.peak_pages.max(total);
                }
            }
            Ok(())
        }
        Err(e) => {
            ostd::early_println!(
                "[cgroup::mem] Container #{} OOM bloqueado: +{} paginas (-ENOMEM)",
                cid,
                add_pages
            );
            Err(e)
        }
    }
}

/// Atomically charges non-CR3 container memory (`VMO_CREATE` and RAM/tmpfs `/tmp` growth, `L12-29`).
pub fn charge_extra_cgroup_pages(add_pages: usize) -> Result<(), i64> {
    if add_pages == 0 {
        return Ok(());
    }
    let cid = container_cgroup::get_slot_container_id_fast(ostd::scheduler::active_slot());
    if cid == 0 {
        return Ok(());
    }
    match container_cgroup::charge_extra_pages_for(cid, add_pages) {
        Ok(total) => {
            if let Some(mut reg) = CONTAINERS.try_lock() {
                if let Some(c) = reg.slots.iter_mut().find(|c| c.active && c.id == cid) {
                    c.used_pages = total;
                    c.peak_pages = c.peak_pages.max(total);
                }
            }
            Ok(())
        }
        Err(e) => {
            ostd::early_println!(
                "[cgroup::mem] Container #{} OOM (VMO/RAMFS) bloqueado: +{} paginas (-ENOMEM)",
                cid,
                add_pages
            );
            Err(e)
        }
    }
}

/// Transfer a successful reservation to the backing object until shrink or last close.
pub fn record_vmo_charge(vmo: &kernel_objects::Vmo, first: usize) {
    let cid = container_cgroup::get_slot_container_id_fast(ostd::scheduler::active_slot());
    vmo.record_charge(cid, first, container_cgroup::uncharge_extra_pages_for);
}

/// Releases previously charged non-CR3 container memory (RAM file shrink/unlink or rollback).
pub fn uncharge_extra_cgroup_pages(pages: usize) {
    let cid = container_cgroup::get_slot_container_id_fast(ostd::scheduler::active_slot());
    if cid != 0 && pages > 0 {
        container_cgroup::uncharge_extra_pages_for(cid, pages);
    }
}

/// Refreshes live container memory usage and process count after execve/munmap (strict lock order).
pub fn refresh_current_container_pages() {
    let cid = container_cgroup::get_slot_container_id_fast(ostd::scheduler::active_slot());
    if cid == 0 || !container_cgroup::vm_refresh_due(cid) {
        return;
    }
    let now = ostd::arch::x86_64::idt::timer_ticks();
    if !container_cgroup::try_claim_unbounded_refresh(cid, now, 100) {
        return;
    }
    let (total_used, peak, pids) = container_cgroup::reconcile_usage(cid, || live_container_usage(cid));
    let mut reg = CONTAINERS.lock();
    if let Some(c) = reg.slots.iter_mut().find(|c| c.active && c.id == cid) {
        c.used_pages = total_used;
        c.peak_pages = c.peak_pages.max(peak);
        if c.status == CTR_STATUS_RUNNING {
            c.pid_count = pids.max(1);
        }
    }
}

pub fn on_process_fork(cid: u32, child_pid: u64) {
    if cid == 0 {
        return;
    }
    let pending_signal = {
        let mut reg = CONTAINERS.lock();
        reg.slots
            .iter_mut()
            .find(|c| c.active && c.id == cid)
            .and_then(|c| {
                c.pid_count = c.pid_count.saturating_add(1);
                c.stopping.then_some(if c.kill_pending { 9 } else { 15 })
            })
    };
    if let Some(signal) = pending_signal {
        let _ = ostd::scheduler::send_signal(child_pid, signal);
    }
}

/// Records container process termination safely from any context (defers out of ISR/spinlocks, `L12-29`).
pub fn on_process_exit(cid: u32, exit_code: i32) {
    if cid == 0 {
        return;
    }
    container_cgroup::enqueue_deferred_exit(cid, exit_code);
    if ostd::sync::current_cpu_irq_depth() == 0 && ostd::sync::current_cpu_spinlock_depth() == 0 {
        crate::container_lifecycle::drain_deferred_container_exits();
    }
}

/// Linux `sys_chroot` (161): allowed for host admins or confined user-namespace processes with `CAP_SYS_CHROOT`.
pub fn sys_chroot(path_addr: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    let host_ok = crate::syscall::sandbox::check_host_admin(
        kernel_objects::CAP_SPAWN | kernel_objects::CAP_FS_WRITE,
    )
    .is_ok();
    let userns_ok = crate::seccomp::ns::in_user_namespace(slot)
        && crate::seccomp::ns::has_linux_cap(slot, crate::seccomp::ns::CAP_SYS_CHROOT)
        && crate::syscall::sandbox::check_cap(kernel_objects::CAP_FS_READ).is_ok();
    if !host_ok && !userns_ok {
        return -1; // -EPERM
    }
    let raw = match crate::syscall::fs_dir::read_user_cstr_path(path_addr) {
        Ok(p) if !p.is_empty() => p,
        Ok(_) => return -2,
        Err(e) => return e,
    };
    let root = get_process_root(slot);
    let cwd = crate::vfs::get_process_cwd(slot);
    let target = match crate::vfs::links::resolve_path_follow(&root, &cwd, &raw, true) {
        Ok(path) => path,
        Err(errno) => return errno,
    };
    let is_dir = GLOBAL_VFS.lock().is_directory(&target) || crate::vfs::procfs_pid::is_proc_dir(&target);
    if !is_dir {
        return -2; // -ENOENT
    }
    if let Err(e) = crate::vfs::proc_meta::confine_root(slot, &root, &target) { return e; }
    let pid = ostd::scheduler::active_pid();
    ostd::early_println!(
        "[container] sys_chroot(PID={}, slot={}) -> root=\"{}\"",
        pid,
        slot,
        target
    );
    0
}

/// Linux `sys_sethostname` (170): sets per-process UTS namespace hostname inherited across fork/exec.
pub fn sys_sethostname(name_addr: u64, len: usize) -> i64 {
    let slot = ostd::scheduler::active_slot();
    if !crate::seccomp::ns::has_linux_cap(slot, 21 /* CAP_SYS_ADMIN */) {
        crate::security_audit::record(crate::security_audit::Category::Isolation, "SETHOSTNAME", -1);
        return -1; // -EPERM
    }
    if len == 0 || len > 63 || name_addr == 0 {
        return -22; // -EINVAL
    }
    let mut buf = [0u8; 64];
    if read_user_bytes(name_addr, &mut buf[..len]).is_err() {
        return -14; // -EFAULT
    }
    let s = match core::str::from_utf8(&buf[..len]) {
        Ok(v) => v.trim_end_matches('\0').trim(),
        Err(_) => return -22,
    };
    if s.is_empty() {
        return -22;
    }
    set_process_hostname(slot, String::from(s));
    let cid = get_process_container_id(slot);
    if cid != 0 && !crate::seccomp::ns::in_user_namespace(slot) {
        let mut reg = CONTAINERS.lock();
        if let Some(c) = reg.slots.iter_mut().find(|c| c.active && c.id == cid) {
            c.hostname = String::from(s);
        }
    }
    0
}

/// Declared after the VM guard, so failed mappings and early returns reconcile
/// their CAS reservations before another mapping operation can start.
pub(crate) struct RefreshVmOnDrop;

impl Drop for RefreshVmOnDrop {
    fn drop(&mut self) {
        refresh_current_container_pages();
    }
}
