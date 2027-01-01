#![forbid(unsafe_code)]

//! Dynamic `/proc/<pid|self>/{comm,statm,oom_score_adj}` and `/proc/<pid|self>/task/<tid>/*`
//! support for `pthread_setname_np`, GLib, NSPR, and Gecko/Firefox.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI16, Ordering};

use super::dir::DirEntryInfo;
use super::fd_table::{get_process_container_id, get_process_program_name};
use super::procfs_pid::{
    build_pid_stat, build_pid_status, parse_pid_segment, resolve_visible_pid, same_process,
    virtual_proc_path,
};

static SLOT_OOM_SCORE_ADJ: [AtomicI16; ostd::scheduler::MAX_PROCESS_SLOTS] =
    [const { AtomicI16::new(0) }; ostd::scheduler::MAX_PROCESS_SLOTS];

/// Resets `oom_score_adj` for a recycled or freshly created slot.
pub fn reset_slot_oom_score_adj(slot: u64) {
    let idx = slot as usize;
    if idx < SLOT_OOM_SCORE_ADJ.len() {
        SLOT_OOM_SCORE_ADJ[idx].store(0, Ordering::Release);
    }
}

pub fn get_slot_oom_score_adj(slot: u64) -> i16 {
    let idx = slot as usize;
    if idx < SLOT_OOM_SCORE_ADJ.len() {
        SLOT_OOM_SCORE_ADJ[idx].load(Ordering::Acquire)
    } else {
        0
    }
}

pub fn set_slot_oom_score_adj(slot: u64, val: i16) {
    let idx = slot as usize;
    if idx < SLOT_OOM_SCORE_ADJ.len() {
        SLOT_OOM_SCORE_ADJ[idx].store(val, Ordering::Release);
    }
}

fn slot_comm_string(target_slot: u64, fallback_name: &str) -> String {
    let (raw, len) = ostd::scheduler::slot_name_bytes(target_slot);
    let base = if len > 0 {
        core::str::from_utf8(&raw[..len]).unwrap_or(fallback_name)
    } else {
        fallback_name
    };
    let leaf = base.rsplit('/').next().unwrap_or(base);
    let clean = if leaf.is_empty() { "fipsos" } else { leaf };
    let trunc = &clean.as_bytes()[..clean.len().min(15)];
    let s = core::str::from_utf8(trunc).unwrap_or("fipsos");
    format!("{}\n", s)
}

pub(super) fn build_pid_comm(target_slot: u64, name: &str) -> Vec<u8> {
    slot_comm_string(target_slot, name).into_bytes()
}

pub(super) fn build_pid_statm(target_slot: u64) -> Vec<u8> {
    let cr3s = ostd::scheduler::snapshot_slot_vm_spaces();
    let pages = cr3s
        .get(target_slot as usize)
        .filter(|t| t.phys_addr() != 0)
        .map_or(0, |t| ostd::mm::count_user_pages(*t));
    format!("{} {} 0 1 0 {} 0\n", pages, pages, pages).into_bytes()
}

pub(super) fn build_pid_oom_score_adj(target_slot: u64) -> Vec<u8> {
    format!("{}\n", get_slot_oom_score_adj(target_slot)).into_bytes()
}

/// Resolves a thread `<tid>` belonging to process `pid` (matching container isolation).
fn resolve_visible_task(
    pid_seg: &str,
    tid_seg: &str,
) -> Option<(u64, u64, u64, u64, String)> {
    let (proc_slot, pid, ppid, _) = resolve_visible_pid(pid_seg)?;
    let target_tid = parse_pid_segment(tid_seg)?;
    let caller_cid = get_process_container_id(ostd::scheduler::active_slot());
    let slots = ostd::scheduler::occupied_slots_snapshot();
    for info in slots {
        if info.pid != pid {
            continue;
        }
        let effective_tid = if info.tid != 0 { info.tid } else { info.pid };
        if effective_tid != target_tid {
            continue;
        }
        if caller_cid != 0 && get_process_container_id(info.slot) != caller_cid {
            return None;
        }
        let name = if info.name_str().is_empty() {
            get_process_program_name(info.slot)
        } else {
            String::from(info.name_str())
        };
        if !same_process(pid_seg, proc_slot, pid) {
            return None;
        }
        return Some((info.slot, pid, effective_tid, ppid, name));
    }
    None
}

/// Lists threads belonging to `pid` for `/proc/<pid|self>/task`.
pub(super) fn list_task_tids(pid: u64) -> Vec<u64> {
    let caller_cid = get_process_container_id(ostd::scheduler::active_slot());
    let mut tids = Vec::new();
    for info in ostd::scheduler::occupied_slots_snapshot() {
        if info.pid != pid {
            continue;
        }
        if caller_cid != 0 && get_process_container_id(info.slot) != caller_cid {
            continue;
        }
        let tid = if info.tid != 0 { info.tid } else { info.pid };
        if !tids.contains(&tid) {
            tids.push(tid);
        }
    }
    if tids.is_empty() {
        tids.push(pid);
    }
    tids
}

/// Reads bytes for `/proc/<pid|self>/task/<tid>/{comm,stat,status,statm,oom_score_adj}`.
pub(super) fn dynamic_task_bytes(
    pid_seg: &str,
    tid_seg: &str,
    leaf: &str,
) -> Result<Option<Vec<u8>>, i64> {
    if pid_seg != "self" && parse_pid_segment(pid_seg).is_none() {
        return Ok(None);
    }
    let Some((t_slot, pid, tid, ppid, name)) = resolve_visible_task(pid_seg, tid_seg) else {
        return Err(-2); // -ENOENT
    };
    let bytes = match leaf {
        "comm" => build_pid_comm(t_slot, &name),
        "status" => build_pid_status(t_slot, tid, ppid, &name, Some(pid)).into_bytes(),
        "stat" => build_pid_stat(t_slot, tid, ppid, &name, Some(pid)).into_bytes(),
        "statm" => build_pid_statm(t_slot),
        "oom_score_adj" => build_pid_oom_score_adj(t_slot),
        _ => return Err(-2),
    };
    Ok(Some(bytes))
}

/// Returns `true` if `vproc` is `/proc/<pid|self>/task` or `/proc/<pid|self>/task/<tid>`.
pub(super) fn is_task_proc_dir(vproc: &str) -> bool {
    let Some(tail) = vproc.strip_prefix("/proc/") else {
        return false;
    };
    let mut parts = tail.split('/');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(pid_seg), Some("task"), None, None) => {
            (pid_seg == "self" || parse_pid_segment(pid_seg).is_some())
                && resolve_visible_pid(pid_seg).is_some()
        }
        (Some(pid_seg), Some("task"), Some(tid_seg), None) => {
            (pid_seg == "self" || parse_pid_segment(pid_seg).is_some())
                && resolve_visible_task(pid_seg, tid_seg).is_some()
        }
        _ => false,
    }
}

/// Lists entries for `/proc/<pid|self>/task` and `/proc/<pid|self>/task/<tid>`.
pub(super) fn list_task_proc_dir(vproc: &str) -> Option<Vec<DirEntryInfo>> {
    let tail = vproc.strip_prefix("/proc/")?;
    let mut parts = tail.split('/');
    let mut out = Vec::new();
    let push_dir = |out: &mut Vec<DirEntryInfo>, name: &str, ino: u64| {
        out.push(DirEntryInfo {
            name: String::from(name),
            ino,
            is_dir: true,
            is_chr: false,
            is_lnk: false,
            is_sock: false,
            size: 4096,
        });
    };
    let push_file = |out: &mut Vec<DirEntryInfo>, name: &str, ino: u64| {
        out.push(DirEntryInfo {
            name: String::from(name),
            ino,
            is_dir: false,
            is_chr: false,
            is_lnk: false,
            is_sock: false,
            size: 0,
        });
    };
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(pid_seg), Some("task"), None, None) => {
            let (_, pid, _, _) = resolve_visible_pid(pid_seg)?;
            let base = 20_000 + pid * 32;
            push_dir(&mut out, ".", base);
            push_dir(&mut out, "..", 10_000 + pid * 16);
            for tid in list_task_tids(pid) {
                push_dir(&mut out, &format!("{}", tid), 200_000 + tid * 16);
            }
            Some(out)
        }
        (Some(pid_seg), Some("task"), Some(tid_seg), None) => {
            let (_, pid, tid, _, _) = resolve_visible_task(pid_seg, tid_seg)?;
            let base = 200_000 + tid * 16;
            push_dir(&mut out, ".", base);
            push_dir(&mut out, "..", 20_000 + pid * 32);
            push_file(&mut out, "comm", base + 1);
            push_file(&mut out, "stat", base + 2);
            push_file(&mut out, "status", base + 3);
            push_file(&mut out, "statm", base + 4);
            push_file(&mut out, "oom_score_adj", base + 5);
            Some(out)
        }
        _ => None,
    }
}

#[derive(Clone, Copy)]
enum WritableProcKind {
    Comm,
    OomScoreAdj,
    UidMap(u64),
    GidMap(u64),
    Setgroups(u64),
}

fn resolve_writable_proc(phys_path: &str) -> Option<(u64, WritableProcKind)> {
    let vproc = virtual_proc_path(phys_path)?;
    let tail = vproc.strip_prefix("/proc/")?;
    let mut parts = tail.split('/');
    match (parts.next(), parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(pid_seg), Some("comm"), None, None, None) => {
            let (slot, _, _, _) = resolve_visible_pid(pid_seg)?;
            Some((slot, WritableProcKind::Comm))
        }
        (Some(pid_seg), Some("oom_score_adj"), None, None, None) => {
            let (slot, _, _, _) = resolve_visible_pid(pid_seg)?;
            Some((slot, WritableProcKind::OomScoreAdj))
        }
        (Some(pid_seg), Some("uid_map"), None, None, None) => {
            let (slot, pid, _, _) = resolve_visible_pid(pid_seg)?;
            Some((slot, WritableProcKind::UidMap(pid)))
        }
        (Some(pid_seg), Some("gid_map"), None, None, None) => {
            let (slot, pid, _, _) = resolve_visible_pid(pid_seg)?;
            Some((slot, WritableProcKind::GidMap(pid)))
        }
        (Some(pid_seg), Some("setgroups"), None, None, None) => {
            let (slot, pid, _, _) = resolve_visible_pid(pid_seg)?;
            Some((slot, WritableProcKind::Setgroups(pid)))
        }
        (Some(pid_seg), Some("task"), Some(tid_seg), Some("comm"), None) => {
            let (slot, _, _, _, _) = resolve_visible_task(pid_seg, tid_seg)?;
            Some((slot, WritableProcKind::Comm))
        }
        (Some(pid_seg), Some("task"), Some(tid_seg), Some("oom_score_adj"), None) => {
            let (slot, _, _, _, _) = resolve_visible_task(pid_seg, tid_seg)?;
            Some((slot, WritableProcKind::OomScoreAdj))
        }
        _ => None,
    }
}

/// Returns `true` if `phys_path` refers to a writable dynamic `/proc` leaf (`comm` or `oom_score_adj`).
pub fn is_writable_proc_file(phys_path: &str) -> bool {
    resolve_writable_proc(phys_path).is_some()
}

/// Map initialization requires one complete record starting at offset zero.
pub fn try_write_proc_file(phys_path: &str, offset: usize, data: &[u8]) -> Option<Result<usize, i64>> {
    let (target_slot, kind) = resolve_writable_proc(phys_path)?;
    if offset != 0 && matches!(kind, WritableProcKind::UidMap(_) | WritableProcKind::GidMap(_)
        | WritableProcKind::Setgroups(_)) {
        return Some(Err(-22));
    }
    match kind {
        WritableProcKind::Comm => {
            let end = data
                .iter()
                .position(|&b| b == 0 || b == b'\n' || b == b'\r')
                .unwrap_or(data.len())
                .min(15);
            let Ok(name) = core::str::from_utf8(&data[..end]) else {
                return Some(Err(-22));
            };
            if !ostd::scheduler::set_thread_comm(target_slot, ostd::scheduler::active_pid(), name) {
                return Some(Err(-1));
            }
            Some(Ok(data.len()))
        }
        WritableProcKind::OomScoreAdj => {
            let Ok(text) = core::str::from_utf8(data) else {
                return Some(Err(-22));
            };
            let trimmed = text.trim();
            let Ok(val) = trimmed.parse::<i32>() else {
                return Some(Err(-22)); // -EINVAL
            };
            if !(-1000..=1000).contains(&val) {
                return Some(Err(-22)); // -EINVAL
            }
            set_slot_oom_score_adj(target_slot, val as i16);
            Some(Ok(data.len()))
        }
        WritableProcKind::UidMap(pid) => Some(crate::seccomp::ns::write_id_map((target_slot, pid), false, data)),
        WritableProcKind::GidMap(pid) => Some(crate::seccomp::ns::write_id_map((target_slot, pid), true, data)),
        WritableProcKind::Setgroups(pid) => Some(crate::seccomp::ns::write_setgroups((target_slot, pid), data)),
    }
}
