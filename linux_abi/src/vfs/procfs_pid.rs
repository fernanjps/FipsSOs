#![forbid(unsafe_code)]

//! Dynamic Per-Process `/proc/self/*` and `/proc/<pid>/*` Synthesis with Container Isolation (`L12-20`, `L12-30`).
//!
//! Works identically on host `/proc/...` and inside RAM/`ext2` container chroots (`<root>/proc/...`),
//! filtering visible PIDs strictly by `container_id`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use super::dir::DirEntryInfo;
use super::fd_table::{
    get_process_cmdline, get_process_container_id, get_process_node, get_process_program_name,
    get_process_root, list_process_fds,
};

/// Maps a host or container-confined physical path to its virtual `/proc...` path if applicable.
pub fn virtual_proc_path(phys_path: &str) -> Option<String> {
    if phys_path == "/proc" || phys_path.starts_with("/proc/") {
        return Some(String::from(phys_path));
    }
    let root = get_process_root(ostd::scheduler::active_slot());
    super::paths::proc_path(phys_path, &root).map(String::from)
}

pub(super) fn parse_pid_segment(seg: &str) -> Option<u64> {
    if seg.is_empty()
        || !seg.bytes().all(|b| b.is_ascii_digit())
        || (seg.len() > 1 && seg.starts_with('0'))
    {
        return None;
    }
    seg.parse::<u64>().ok().filter(|&p| p > 0)
}

/// Resolves `"self"` or numeric `<pid>` enforcing container isolation (`caller_cid == 0 || target_cid == caller_cid`).
pub(super) fn resolve_visible_pid(seg: &str) -> Option<(u64, u64, u64, String)> {
    let caller_slot = ostd::scheduler::active_slot();
    let caller_cid = get_process_container_id(caller_slot);
    let visible_parent = |pid: u64| {
        if caller_cid == 0 || ostd::scheduler::occupied_slots_snapshot().iter()
            .any(|s| s.pid == pid && get_process_container_id(s.slot) == caller_cid)
        { pid } else { 0 }
    };
    if seg == "self" {
        let pid = ostd::scheduler::active_pid();
        let slots = ostd::scheduler::occupied_slots_snapshot();
        let ppid = slots.iter().find(|s| s.slot == caller_slot).map_or(0, |s| s.ppid);
        let name = slots
            .iter()
            .find(|s| s.slot == caller_slot)
            .map(|s| String::from(s.name_str()))
            .unwrap_or_else(|| get_process_program_name(caller_slot));
        return Some((caller_slot, pid, visible_parent(ppid), name));
    }
    let target_pid = parse_pid_segment(seg)?;
    let slots = ostd::scheduler::occupied_slots_snapshot();
    let info = slots.into_iter().find(|s| s.pid == target_pid)?;
    let target_cid = get_process_container_id(info.slot);
    if caller_cid != 0 && target_cid != caller_cid {
        return None;
    }
    let name = if info.name_str().is_empty() {
        get_process_program_name(info.slot)
    } else {
        String::from(info.name_str())
    };
    Some((info.slot, info.pid, visible_parent(info.ppid), name))
}

fn confine_display_path(raw: &str, root: &str) -> String {
    if !root.is_empty() && root != "/" {
        if let Some(rel) = raw.strip_prefix(root).filter(|p| p.is_empty() || p.starts_with('/')) {
            return String::from(if rel.is_empty() { "/" } else { rel });
        }
        let cid = get_process_container_id(ostd::scheduler::active_slot());
        let binds = crate::container_runtime::container_binds(cid, root);
        if let Some(guest) = crate::container_runtime::reverse_map_container_bind(&binds, raw) {
            return guest;
        }
        if !raw.starts_with("/dev/") && raw != "/run" && !raw.starts_with("/run/") {
            return String::from("/");
        }
    }
    String::from(raw)
}

fn format_fd_target(target_slot: u64, fd: u64) -> Option<String> {
    let node = get_process_node(target_slot, fd)?;
    let caller_root = get_process_root(ostd::scheduler::active_slot());
    if let Some(ref mfd) = node.memfd {
        return Some(format!("/memfd:{} (deleted)", mfd.name));
    }
    if node.pipe.is_some() {
        return Some(format!("pipe:[{}]", node.open_desc_id()));
    }
    if let Some((_, ino)) = socket_info(&node) {
        return Some(format!("socket:[{ino}]"));
    }
    if node.eventfd.is_some() {
        return Some(String::from("anon_inode:[eventfd]"));
    }
    if node.timerfd.is_some() {
        return Some(String::from("anon_inode:[timerfd]"));
    }
    if node.signalfd.is_some() {
        return Some(String::from("anon_inode:[signalfd]"));
    }
    if node.inotify.is_some() {
        return Some(String::from("anon_inode:inotify"));
    }
    if node.epoll_id.is_some() {
        return Some(String::from("anon_inode:[eventpoll]"));
    }
    if let Some(ep) = node.pty {
        return Some(if ep.is_master {
            String::from("/dev/ptmx")
        } else {
            format!("/dev/pts/{}", ep.id)
        });
    }
    if matches!(node.path.as_str(), "stdin" | "stdout" | "stderr") {
        return Some(String::from("/dev/tty"));
    }
    Some(confine_display_path(&node.path, &caller_root))
}

fn format_exe_target(target_slot: u64) -> String {
    let prog = get_process_program_name(target_slot);
    let root = get_process_root(ostd::scheduler::active_slot());
    if !root.is_empty() && root != "/" {
        if let Some(rel) = prog.strip_prefix(root.as_str()) {
            if rel.is_empty() {
                String::from("/")
            } else {
                String::from(rel)
            }
        } else {
            String::from("/exe")
        }
    } else if prog.is_empty() {
        String::from("/bin/busybox")
    } else {
        prog
    }
}

pub fn socket_info(node: &super::VfsDeviceNode) -> Option<(u32, u64)> {
    if let Some(id) = node.unix_sock_id {
        return Some((super::unix_sock::socket_mode(id), 0x5000_0000_0000_0000 | id));
    }
    node.socket_id.map(|id| (0o140777, 0x6000_0000_0000_0000 | id))
}

pub(crate) fn proc_fd(path: &str) -> Option<super::VfsDeviceNode> {
    let virt = virtual_proc_path(path)?;
    let (pid, fd) = virt.strip_prefix("/proc/")?.split_once("/fd/")?;
    let (slot, _, _, _) = resolve_visible_pid(pid)?;
    get_process_node(slot, fd.parse().ok()?)
}

/// Reopen the actual anonymous file, never its printable "(deleted)" link target.
pub fn proc_memfd(path: &str) -> Option<alloc::sync::Arc<super::memfd::MemFd>> {
    proc_fd(path)?.memfd
}

/// Resolves `readlink` on `/proc/self/exe`, `/proc/<pid>/exe`, `/proc/self/fd/<N>`, or `/proc/<pid>/fd/<N>`.
/// Returns `Some(Ok(target))`, `Some(Err(errno))`, or `None` if not a dynamic procfs symlink.
pub fn try_readlink_proc(phys_path: &str) -> Option<Result<String, i64>> {
    let vproc = virtual_proc_path(phys_path)?;
    let tail = vproc.strip_prefix("/proc/")?;
    let mut parts = tail.split('/');
    let pid_seg = parts.next()?;
    let leaf = parts.next()?;
    if pid_seg != "self" && parse_pid_segment(pid_seg).is_none() {
        return None;
    }
    let Some((target_slot, pid, _, _)) = resolve_visible_pid(pid_seg) else {
        return Some(Err(-2)); // -ENOENT
    };
    let result = match (leaf, parts.next(), parts.next()) {
        ("exe", None, None) => Some(Ok(format_exe_target(target_slot))),
        ("fd", Some(fd_str), None) => {
            let Ok(fd_num) = fd_str.parse::<u64>() else {
                return Some(Err(-2));
            };
            match format_fd_target(target_slot, fd_num) {
                Some(t) => Some(Ok(t)),
                None => Some(Err(-2)),
            }
        }
        ("ns", Some(kind), None) => match crate::seccomp::ns::readlink_ns(target_slot, kind) {
            Some(t) => Some(Ok(t)),
            None => Some(Err(-2)),
        },
        _ => None,
    };
    if same_process(pid_seg, target_slot, pid) { result } else { Some(Err(-2)) }
}

// Recheck after reading mutable slot data so a recycled scheduler slot cannot
// expose the replacement process between pathname lookup and publication.
pub(super) fn same_process(seg: &str, slot: u64, pid: u64) -> bool {
    seg == "self" || resolve_visible_pid(seg).is_some_and(|(s, p, _, _)| s == slot && p == pid)
}

fn slot_state_labels(target_slot: u64) -> (&'static str, char) {
    use ostd::scheduler::TaskSlotState;
    match ostd::scheduler::occupied_slots_snapshot()
        .into_iter()
        .find(|s| s.slot == target_slot)
        .map(|s| s.state)
    {
        Some(TaskSlotState::Blocked) => ("S (sleeping)", 'S'),
        Some(TaskSlotState::Zombie) => ("Z (zombie)", 'Z'),
        Some(TaskSlotState::Exited | TaskSlotState::Free) => ("X (dead)", 'X'),
        _ => ("R (running)", 'R'),
    }
}

pub(super) fn build_pid_status(target_slot: u64, pid: u64, ppid: u64, name: &str) -> String {
    let comm = name.rsplit('/').next().unwrap_or(name);
    let comm = if comm.is_empty() { "fipsos" } else { comm };
    let (state_str, _) = slot_state_labels(target_slot);
    let cr3s = ostd::scheduler::snapshot_slot_vm_spaces();
    let rss_pages = cr3s
        .get(target_slot as usize)
        .filter(|t| t.phys_addr() != 0)
        .map_or(0, |t| ostd::mm::count_user_pages(*t));
    let fd_count = list_process_fds(target_slot).len();
    let cid = get_process_container_id(target_slot);
    let uid = crate::seccomp::ns::mapped_uid(target_slot);
    let gid = crate::seccomp::ns::mapped_gid(target_slot);
    let (nnp, sc_mode, sc_filters) = crate::seccomp::status_fields(target_slot);
    let (cap_inh, cap_prm, cap_eff, cap_bnd, cap_amb) = crate::seccomp::ns::cap_status_words(target_slot);
    let mut out = String::new();
    let _ = writeln!(out, "Name:\t{}", comm);
    let _ = writeln!(out, "State:\t{}", state_str);
    let _ = writeln!(out, "Tgid:\t{}", pid);
    let _ = writeln!(out, "Pid:\t{}", pid);
    let _ = writeln!(out, "PPid:\t{}", ppid);
    let _ = writeln!(out, "Uid:\t{}\t{}\t{}\t{}", uid, uid, uid, uid);
    let _ = writeln!(out, "Gid:\t{}\t{}\t{}\t{}", gid, gid, gid, gid);
    let _ = writeln!(out, "FDSize:\t{}", fd_count.max(16));
    let _ = writeln!(out, "VmSize:\t{} kB", rss_pages * 4);
    let _ = writeln!(out, "VmRSS:\t{} kB", rss_pages * 4);
    let _ = writeln!(out, "Threads:\t1");
    let _ = writeln!(out, "CapInh:\t{:016x}", cap_inh);
    let _ = writeln!(out, "CapPrm:\t{:016x}", cap_prm);
    let _ = writeln!(out, "CapEff:\t{:016x}", cap_eff);
    let _ = writeln!(out, "CapBnd:\t{:016x}", cap_bnd);
    let _ = writeln!(out, "CapAmb:\t{:016x}", cap_amb);
    let _ = writeln!(out, "NoNewPrivs:\t{}", nnp);
    let _ = writeln!(out, "Seccomp:\t{}", sc_mode);
    let _ = writeln!(out, "Seccomp_filters:\t{}", sc_filters);
    let _ = writeln!(out, "ContainerId:\t{}", cid);
    out
}

pub(super) fn build_pid_stat(target_slot: u64, pid: u64, ppid: u64, name: &str) -> String {
    let comm = name.rsplit('/').next().unwrap_or(name);
    let comm = if comm.is_empty() { "fipsos" } else { comm };
    let (_, state_ch) = slot_state_labels(target_slot);
    let cr3s = ostd::scheduler::snapshot_slot_vm_spaces();
    let rss_pages = cr3s
        .get(target_slot as usize)
        .filter(|t| t.phys_addr() != 0)
        .map_or(0, |t| ostd::mm::count_user_pages(*t));
    let vsize = rss_pages * 4096;
    format!(
        "{} ({}) {} {} {} {} 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 0 {} {} 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
        pid, comm, state_ch, ppid, pid, pid, vsize, rss_pages
    )
}

fn build_pid_maps(target_slot: u64) -> String {
    let cr3s = ostd::scheduler::snapshot_slot_vm_spaces();
    let Some(&token) = cr3s.get(target_slot as usize).filter(|t| t.phys_addr() != 0) else {
        return String::new();
    };
    let ranges = ostd::mm::snapshot_user_vma_ranges(token);
    let mut out = String::new();
    for (start, end, r, w, x) in ranges {
        let rc = if r { 'r' } else { '-' };
        let wc = if w { 'w' } else { '-' };
        let xc = if x { 'x' } else { '-' };
        let label = if start >= ostd::mm::USER_STACK_MIN_VADDR && end <= ostd::mm::USER_STACK_TOP_VADDR {
            "          [stack]"
        } else if start >= ostd::mm::USER_HEAP_BASE_VADDR && start < ostd::mm::USER_MMAP_BASE_VADDR {
            "          [heap]"
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "{:08x}-{:08x} {}{}{}p 00000000 00:00 0{}",
            start, end, rc, wc, xc, label
        );
    }
    out
}

/// Generates raw bytes for any dynamic `/proc/*`, `/proc/self/*`, or `/proc/<pid>/*` file
/// (both on host and inside `ext2`/RAM containers).
pub fn dynamic_proc_bytes(phys_path: &str) -> Result<Option<Vec<u8>>, i64> {
    let Some(vproc) = virtual_proc_path(phys_path) else {
        return Ok(None);
    };
    if let Some(tail) = vproc.strip_prefix("/proc/") {
        let mut parts = tail.split('/');
        match (parts.next(), parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(pid_seg), Some(leaf), None, None, None) => {
                if pid_seg == "self" || parse_pid_segment(pid_seg).is_some() {
                    let Some((target_slot, pid, ppid, name)) = resolve_visible_pid(pid_seg) else {
                        return Err(-2); // -ENOENT (hidden or dead PID)
                    };
                    let result = match leaf {
                        "cmdline" => Ok(Some(get_process_cmdline(target_slot))),
                        "comm" => Ok(Some(super::procfs_task::build_pid_comm(target_slot, &name))),
                        "status" => Ok(Some(build_pid_status(target_slot, pid, ppid, &name).into_bytes())),
                        "stat" => Ok(Some(build_pid_stat(target_slot, pid, ppid, &name).into_bytes())),
                        "statm" => Ok(Some(super::procfs_task::build_pid_statm(target_slot))),
                        "oom_score_adj" => Ok(Some(super::procfs_task::build_pid_oom_score_adj(target_slot))),
                        "maps" => Ok(Some(build_pid_maps(target_slot).into_bytes())),
                        "mounts" => Ok(Some(super::procfs_extra::build_mounts_text().into_bytes())),
                        "uid_map" => Ok(Some(crate::seccomp::ns::read_id_map(target_slot, false))),
                        "gid_map" => Ok(Some(crate::seccomp::ns::read_id_map(target_slot, true))),
                        "setgroups" => Ok(Some(crate::seccomp::ns::read_setgroups(target_slot))),
                        _ => Err(-2),
                    };
                    return if same_process(pid_seg, target_slot, pid) { result } else { Err(-2) };
                }
            }
            (Some(pid_seg), Some("task"), Some(tid_seg), Some(leaf), None) => {
                return super::procfs_task::dynamic_task_bytes(pid_seg, tid_seg, leaf);
            }
            _ => {}
        }
    }
    // Global `/proc/*` accessed either on host or inside an `ext2`/RAM container.
    if let Some(text) = super::procfs_extra::dynamic_sysfs_text(&vproc)? {
        return Ok(Some(text.into_bytes()));
    }
    Ok(None)
}

/// Returns `true` if `phys_path` is a dynamic `/proc` directory (`/proc`, `/proc/self`, `/proc/<pid>`, `/proc/.../fd`).
pub fn is_proc_dir(phys_path: &str) -> bool {
    let Some(vproc) = virtual_proc_path(phys_path) else {
        return false;
    };
    if vproc == "/proc"
        || vproc == "/proc/fipsos"
        || vproc == "/proc/net"
        || vproc == "/proc/sys"
        || vproc == "/proc/sys/kernel"
        || vproc == "/proc/sys/user"
        || super::procfs_task::is_task_proc_dir(&vproc)
    {
        return true;
    }
    let Some(tail) = vproc.strip_prefix("/proc/") else {
        return false;
    };
    let mut parts = tail.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(pid_seg), None, None)
        | (Some(pid_seg), Some("fd"), None)
        | (Some(pid_seg), Some("fdinfo"), None)
        | (Some(pid_seg), Some("ns"), None) => {
            (pid_seg == "self" || parse_pid_segment(pid_seg).is_some())
                && resolve_visible_pid(pid_seg).is_some()
        }
        _ => false,
    }
}

/// Lists directory entries for `/proc`, `/proc/<pid|self>`, `/proc/<pid|self>/fd`, or `/proc/net`.
pub fn list_proc_directory(phys_path: &str) -> Option<Vec<DirEntryInfo>> {
    let vproc = virtual_proc_path(phys_path)?;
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
    let push_lnk = |out: &mut Vec<DirEntryInfo>, name: &str, ino: u64| {
        out.push(DirEntryInfo {
            name: String::from(name),
            ino,
            is_dir: false,
            is_chr: false,
            is_lnk: true,
            is_sock: false,
            size: 0,
        });
    };

    if vproc == "/proc/fipsos" {
        push_dir(&mut out, ".", 124);
        push_dir(&mut out, "..", 1);
        push_file(&mut out, "security", 125);
        push_file(&mut out, "audio", 126);
        return Some(out);
    }
    if vproc == "/proc" {
        push_dir(&mut out, ".", 1);
        push_dir(&mut out, "..", 2);
        for (i, name) in [
            "meminfo", "cpuinfo", "stat", "mounts", "uptime", "version", "interrupts",
            "partitions", "dmesg", "perf",
        ]
        .iter()
        .enumerate()
        {
            push_file(&mut out, name, 100 + i as u64);
        }
        push_dir(&mut out, "net", 120);
        push_dir(&mut out, "fipsos", 124);
        push_dir(&mut out, "self", 121);
        let caller_cid = get_process_container_id(ostd::scheduler::active_slot());
        let mut seen_pids: Vec<u64> = Vec::new();
        for s in ostd::scheduler::occupied_slots_snapshot() {
            if s.pid == 0 || seen_pids.contains(&s.pid) {
                continue;
            }
            if caller_cid != 0 && get_process_container_id(s.slot) != caller_cid {
                continue;
            }
            seen_pids.push(s.pid);
            push_dir(&mut out, &format!("{}", s.pid), 1000 + s.pid);
        }
        return Some(out);
    }
    if vproc == "/proc/net" {
        push_dir(&mut out, ".", 120);
        push_dir(&mut out, "..", 1);
        push_file(&mut out, "dev", 122);
        push_file(&mut out, "arp", 123);
        return Some(out);
    }
    if let Some(task_entries) = super::procfs_task::list_task_proc_dir(&vproc) {
        return Some(task_entries);
    }
    let tail = vproc.strip_prefix("/proc/")?;
    let mut parts = tail.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(pid_seg), None, None) => {
            let (_, pid, _, _) = resolve_visible_pid(pid_seg)?;
            let base = 10_000 + pid * 16;
            push_dir(&mut out, ".", base);
            push_dir(&mut out, "..", 1);
            push_dir(&mut out, "fd", base + 1);
            push_dir(&mut out, "fdinfo", base + 12);
            push_dir(&mut out, "ns", base + 16);
            push_dir(&mut out, "task", base + 8);
            push_lnk(&mut out, "exe", base + 2);
            push_file(&mut out, "cmdline", base + 3);
            push_file(&mut out, "status", base + 4);
            push_file(&mut out, "stat", base + 5);
            push_file(&mut out, "maps", base + 6);
            push_file(&mut out, "mounts", base + 7);
            push_file(&mut out, "comm", base + 9);
            push_file(&mut out, "statm", base + 10);
            push_file(&mut out, "oom_score_adj", base + 11);
            push_file(&mut out, "uid_map", base + 13);
            push_file(&mut out, "gid_map", base + 14);
            push_file(&mut out, "setgroups", base + 15);
            Some(out)
        }
        (Some(pid_seg), Some("fdinfo"), None) => {
            let (target_slot, pid, _, _) = resolve_visible_pid(pid_seg)?;
            let base = 10_000 + pid * 16;
            push_dir(&mut out, ".", base + 12);
            push_dir(&mut out, "..", base);
            same_process(pid_seg, target_slot, pid).then_some(out)
        }
        (Some(pid_seg), Some("fd"), None) => {
            let (target_slot, pid, _, _) = resolve_visible_pid(pid_seg)?;
            let base = 10_000 + pid * 16;
            push_dir(&mut out, ".", base + 1);
            push_dir(&mut out, "..", base);
            for fd in list_process_fds(target_slot) {
                push_lnk(&mut out, &format!("{}", fd), 100_000 + pid * 1024 + fd);
            }
            same_process(pid_seg, target_slot, pid).then_some(out)
        }
        (Some(pid_seg), Some("ns"), None) => {
            let (target_slot, pid, _, _) = resolve_visible_pid(pid_seg)?;
            let base = 10_000 + pid * 16;
            push_dir(&mut out, ".", base + 16);
            push_dir(&mut out, "..", base);
            for (i, name) in ["user", "mnt", "uts", "ipc", "pid", "pid_for_children", "net"]
                .iter()
                .enumerate()
            {
                push_lnk(&mut out, name, 300_000 + pid * 16 + i as u64);
            }
            same_process(pid_seg, target_slot, pid).then_some(out)
        }
        _ => None,
    }
}

/// Resolves `stat`/`lstat` metadata `(mode, size, ino, nlink)` for any virtual `/proc/*` path.
pub fn query_proc_stat(phys_path: &str, follow_final: bool) -> Option<Result<(u32, i64, u64, u64), i64>> {
    let vproc = virtual_proc_path(phys_path)?;
    if is_proc_dir(&vproc) {
        return Some(Ok((0o040555, 0, super::links::path_inode(&vproc), 2)));
    }
    if let Some(res) = try_readlink_proc(&vproc) {
        return Some(match res {
            Ok(target) => {
                if !follow_final {
                    Ok((0o120777, target.len() as i64, super::links::path_inode(&vproc), 1))
                } else {
                    Ok((0o100444, 0, super::links::path_inode(&vproc), 1))
                }
            }
            Err(e) => Err(e),
        });
    }
    match dynamic_proc_bytes(&vproc) {
        Ok(Some(bytes)) => {
            let mode = if super::procfs_task::is_writable_proc_file(&vproc) { 0o100644 } else { 0o100444 };
            Some(Ok((mode, bytes.len() as i64, super::links::path_inode(&vproc), 1)))
        }
        Ok(None) => Some(Err(-2)),
        Err(e) => Some(Err(e)),
    }
}
