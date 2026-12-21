#![forbid(unsafe_code)]

//! Linux Namespaces (`unshare(272)`, `clone(CLONE_NEW*)`), `/proc/<pid|self>/{uid_map,gid_map,setgroups}`,
//! and POSIX Capabilities (`capget(125)` / `capset(126)`) for Firefox `SandboxLaunch`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use ostd::arch::syscall::{read_user_bytes, write_user_bytes};
use ostd::sync::SpinLock;

const MAX_SLOTS: usize = ostd::scheduler::MAX_PROCESS_SLOTS;

pub const SYS_CAPGET: u64 = 125;
pub const SYS_CAPSET: u64 = 126;
pub const SYS_UNSHARE: u64 = 272;

pub const CLONE_FS: u64 = 0x0000_0200;
pub const CLONE_FILES: u64 = 0x0000_0400;
pub const CLONE_NEWNS: u64 = 0x0002_0000;
pub const CLONE_SYSVSEM: u64 = 0x0004_0000;
pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;
pub const CLONE_NEWUTS: u64 = 0x0400_0000;
pub const CLONE_NEWIPC: u64 = 0x0800_0000;
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
pub const CLONE_NEWPID: u64 = 0x2000_0000;
pub const CLONE_NEWNET: u64 = 0x4000_0000;

/// Supported Linux namespace flags accepted by `sys_clone` and `sys_unshare`.
pub const CLONE_SUPPORTED_NS_MASK: u64 = CLONE_NEWNS
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET
    | CLONE_NEWCGROUP;

/// All 41 Linux capabilities (`CAP_CHOWN (0)` ..= `CAP_CHECKPOINT_RESTORE (40)`).
pub const ALL_LINUX_CAPS: u64 = (1u64 << 41) - 1;
pub const CAP_SYS_CHROOT: u32 = 18;

const LINUX_CAPABILITY_VERSION_1: u32 = 0x1998_0330;
const LINUX_CAPABILITY_VERSION_2: u32 = 0x2007_1026;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

const MAX_ID_EXTENTS: usize = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdExtent {
    pub inside: u32,
    pub outside: u32,
    pub count: u32,
}

#[derive(Clone, Copy, Debug)]
struct IdMap {
    written: bool,
    len: usize,
    extents: [IdExtent; MAX_ID_EXTENTS],
}

impl IdMap {
    const fn empty() -> Self {
        Self {
            written: false,
            len: 0,
            extents: [IdExtent { inside: 0, outside: 0, count: 0 }; MAX_ID_EXTENTS],
        }
    }

    fn format(&self, is_initial_ns: bool) -> String {
        if !self.written {
            if is_initial_ns {
                return String::from("         0          0 4294967295\n");
            }
            return String::new();
        }
        let mut out = String::new();
        for e in &self.extents[..self.len] {
            out.push_str(&format!("{:10} {:10} {:10}\n", e.inside, e.outside, e.count));
        }
        out
    }

    fn map_outside_to_inside(&self, outside: u32) -> Option<u32> {
        if !self.written {
            return None;
        }
        for e in &self.extents[..self.len] {
            if outside >= e.outside && (outside - e.outside) < e.count {
                return Some(e.inside + (outside - e.outside));
            }
        }
        None
    }
}

#[derive(Clone, Copy)]
struct SlotNs {
    user_ns_id: u64,
    net_ns_id: u64,
    ipc_ns_id: u64,
    mnt_ns_id: u64,
    uts_ns_id: u64,
    pid_ns_id: u64,
    children_pid_ns_id: u64,
    uid_map: IdMap,
    gid_map: IdMap,
    setgroups_denied: bool,
    cap_effective: u64,
    cap_permitted: u64,
    cap_inheritable: u64,
    cap_bounding: u64,
    cap_ambient: u64,
    keepcaps: bool,
}

impl SlotNs {
    const fn initial() -> Self {
        Self {
            user_ns_id: 0,
            net_ns_id: 0,
            ipc_ns_id: 0,
            mnt_ns_id: 0,
            uts_ns_id: 0,
            pid_ns_id: 0,
            children_pid_ns_id: 0,
            uid_map: IdMap::empty(),
            gid_map: IdMap::empty(),
            setgroups_denied: false,
            cap_effective: ALL_LINUX_CAPS,
            cap_permitted: ALL_LINUX_CAPS,
            cap_inheritable: 0,
            cap_bounding: ALL_LINUX_CAPS,
            cap_ambient: 0,
            keepcaps: false,
        }
    }
}

static NEXT_NS_ID: AtomicU64 = AtomicU64::new(1);
static NS_UNSHARE_COUNT: AtomicU64 = AtomicU64::new(0);
static NS_CLONE_COUNT: AtomicU64 = AtomicU64::new(0);
static NS_TABLE: SpinLock<[SlotNs; MAX_SLOTS]> = SpinLock::new([const { SlotNs::initial() }; MAX_SLOTS]);

pub fn ns_counts() -> (u64, u64) {
    (NS_UNSHARE_COUNT.load(Ordering::Relaxed), NS_CLONE_COUNT.load(Ordering::Relaxed))
}

#[inline]
fn slot_idx(slot: u64) -> usize {
    (slot as usize).min(MAX_SLOTS - 1)
}

#[inline]
fn alloc_ns_id() -> u64 {
    NEXT_NS_ID.fetch_add(1, Ordering::Relaxed)
}

fn apply_ns_flags(ns: &mut SlotNs, flags: u64, is_clone: bool) {
    if (flags & CLONE_NEWUSER) != 0 {
        ns.user_ns_id = alloc_ns_id();
        ns.uid_map = IdMap::empty();
        ns.gid_map = IdMap::empty();
        ns.setgroups_denied = false;
        ns.cap_effective = ALL_LINUX_CAPS;
        ns.cap_permitted = ALL_LINUX_CAPS;
        ns.cap_bounding = ALL_LINUX_CAPS;
        ns.cap_inheritable = 0;
        ns.cap_ambient = 0;
    }
    if (flags & CLONE_NEWNET) != 0 {
        ns.net_ns_id = alloc_ns_id();
    }
    if (flags & CLONE_NEWIPC) != 0 {
        ns.ipc_ns_id = alloc_ns_id();
    }
    if (flags & CLONE_NEWNS) != 0 {
        ns.mnt_ns_id = alloc_ns_id();
    }
    if (flags & CLONE_NEWUTS) != 0 {
        ns.uts_ns_id = alloc_ns_id();
    }
    if (flags & CLONE_NEWPID) != 0 {
        let id = alloc_ns_id();
        if is_clone {
            ns.pid_ns_id = id;
            ns.children_pid_ns_id = id;
        } else {
            ns.children_pid_ns_id = id;
        }
    }
}

/// Linux `sys_unshare` (syscall 272): disassociates execution context namespaces for the calling task.
pub fn sys_unshare(flags: u64) -> i64 {
    const ALLOWED: u64 = CLONE_FS | CLONE_FILES | CLONE_SYSVSEM | CLONE_SUPPORTED_NS_MASK;
    if (flags & !ALLOWED) != 0 {
        return -22; // -EINVAL
    }
    if flags == 0 {
        return 0;
    }
    let pid = ostd::scheduler::active_pid();
    if (flags & CLONE_NEWUSER) != 0 && ostd::scheduler::process_thread_count(pid) > 1 {
        return -22; // -EINVAL: Linux forbids unshare(CLONE_NEWUSER) in multithreaded processes
    }
    let slot = ostd::scheduler::active_slot();
    let idx = slot_idx(slot);
    let mut tbl = NS_TABLE.lock();
    apply_ns_flags(&mut tbl[idx], flags, false);
    drop(tbl);
    if (flags & CLONE_SUPPORTED_NS_MASK) != 0 {
        let n = NS_UNSHARE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        if n <= 16 {
            ostd::early_println!("[seccomp::ns] unshare pid={} flags={:#x}", pid, flags);
        }
    }
    0
}

pub fn on_fork_slot(parent_slot: u64, child_slot: u64, clone_flags: u64) {
    let pi = slot_idx(parent_slot);
    let ci = slot_idx(child_slot);
    let mut tbl = NS_TABLE.lock();
    let mut child = tbl[pi];
    if child.children_pid_ns_id != child.pid_ns_id {
        child.pid_ns_id = child.children_pid_ns_id;
    }
    apply_ns_flags(&mut child, clone_flags, true);
    tbl[ci] = child;
    drop(tbl);
    if (clone_flags & CLONE_SUPPORTED_NS_MASK) != 0 {
        let n = NS_CLONE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        if n <= 16 {
            ostd::early_println!(
                "[seccomp::ns] clone_ns child_slot={} flags={:#x}",
                child_slot,
                clone_flags & CLONE_SUPPORTED_NS_MASK
            );
        }
    }
}

pub fn on_exec_slot(from_slot: u64, to_slot: u64) {
    if from_slot != to_slot {
        let mut tbl = NS_TABLE.lock();
        tbl[slot_idx(to_slot)] = tbl[slot_idx(from_slot)];
    }
}

pub fn on_exit_slot(slot: u64) {
    NS_TABLE.lock()[slot_idx(slot)] = SlotNs::initial();
}

/// Returns `true` if `slot` has entered a user namespace (`CLONE_NEWUSER`).
pub fn in_user_namespace(slot: u64) -> bool {
    NS_TABLE.lock()[slot_idx(slot)].user_ns_id != 0
}

/// Returns `true` if `slot` is in an isolated network namespace (`CLONE_NEWNET`).
pub fn in_isolated_net_ns(slot: u64) -> bool {
    NS_TABLE.lock()[slot_idx(slot)].net_ns_id != 0
}

/// Returns `true` if `slot` holds effective Linux capability `cap` (`0..=40`).
pub fn has_linux_cap(slot: u64, cap: u32) -> bool {
    if cap > 40 {
        return false;
    }
    (NS_TABLE.lock()[slot_idx(slot)].cap_effective & (1u64 << cap)) != 0
}

/// Returns the caller's effective UID inside its user namespace (`0` when identity/unmapped).
pub fn mapped_uid(slot: u64) -> u64 {
    let ns = NS_TABLE.lock()[slot_idx(slot)];
    if ns.user_ns_id == 0 {
        0
    } else {
        u64::from(ns.uid_map.map_outside_to_inside(0).unwrap_or(65534))
    }
}

/// Returns the caller's effective GID inside its user namespace (`0` when identity/unmapped).
pub fn mapped_gid(slot: u64) -> u64 {
    let ns = NS_TABLE.lock()[slot_idx(slot)];
    if ns.user_ns_id == 0 {
        0
    } else {
        u64::from(ns.gid_map.map_outside_to_inside(0).unwrap_or(65534))
    }
}

/// Returns `(cap_inh, cap_prm, cap_eff, cap_bnd, cap_amb)` for `/proc/<pid|self>/status`.
pub fn cap_status_words(slot: u64) -> (u64, u64, u64, u64, u64) {
    let ns = NS_TABLE.lock()[slot_idx(slot)];
    (ns.cap_inheritable, ns.cap_permitted, ns.cap_effective, ns.cap_bounding, ns.cap_ambient)
}

/// Formats `/proc/<pid|self>/ns/<kind>` symlink target (e.g. `user:[4026531837]`).
pub fn readlink_ns(slot: u64, kind: &str) -> Option<String> {
    let ns = NS_TABLE.lock()[slot_idx(slot)];
    let (base, id) = match kind {
        "user" => (4_026_531_837u64, ns.user_ns_id),
        "mnt" => (4_026_531_840u64, ns.mnt_ns_id),
        "uts" => (4_026_531_838u64, ns.uts_ns_id),
        "ipc" => (4_026_531_839u64, ns.ipc_ns_id),
        "pid" => (4_026_531_836u64, ns.pid_ns_id),
        "pid_for_children" => (4_026_531_836u64, ns.children_pid_ns_id),
        "net" => (4_026_531_992u64, ns.net_ns_id),
        _ => return None,
    };
    Some(format!("{}:[{}]", kind, base.saturating_add(id.saturating_mul(16))))
}

pub fn prctl_get_keepcaps(slot: u64) -> i64 {
    i64::from(NS_TABLE.lock()[slot_idx(slot)].keepcaps)
}

pub fn prctl_set_keepcaps(slot: u64, val: u64) -> i64 {
    if val > 1 {
        return -22;
    }
    NS_TABLE.lock()[slot_idx(slot)].keepcaps = val == 1;
    0
}

/// Formats `/proc/<pid|self>/uid_map`, `gid_map`, or `setgroups`.
pub fn read_id_map(slot: u64, is_gid: bool) -> Vec<u8> {
    let ns = NS_TABLE.lock()[slot_idx(slot)];
    let is_init = ns.user_ns_id == 0;
    let map = if is_gid { &ns.gid_map } else { &ns.uid_map };
    map.format(is_init).into_bytes()
}

pub fn read_setgroups(slot: u64) -> Vec<u8> {
    let denied = NS_TABLE.lock()[slot_idx(slot)].setgroups_denied;
    if denied {
        Vec::from(&b"deny\n"[..])
    } else {
        Vec::from(&b"allow\n"[..])
    }
}

fn parse_id_map_text(text: &str) -> Result<IdMap, i64> {
    let mut map = IdMap::empty();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if map.len >= MAX_ID_EXTENTS {
            return Err(-22); // -EINVAL
        }
        let mut parts = line.split_ascii_whitespace();
        let (Some(a), Some(b), Some(c), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(-22);
        };
        let inside = a.parse::<u32>().map_err(|_| -22i64)?;
        let outside = b.parse::<u32>().map_err(|_| -22i64)?;
        let count = c.parse::<u32>().map_err(|_| -22i64)?;
        if count == 0 || inside.checked_add(count).is_none() || outside.checked_add(count).is_none()
        {
            return Err(-22);
        }
        map.extents[map.len] = IdExtent { inside, outside, count };
        map.len += 1;
    }
    if map.len == 0 {
        return Err(-22);
    }
    map.written = true;
    Ok(map)
}

/// Handles `write(2)` to `/proc/<pid|self>/uid_map` or `gid_map`.
pub fn write_id_map(target_slot: u64, is_gid: bool, data: &[u8]) -> Result<usize, i64> {
    let text = core::str::from_utf8(data).map_err(|_| -22i64)?;
    let parsed = parse_id_map_text(text)?;
    let mut tbl = NS_TABLE.lock();
    let ns = &mut tbl[slot_idx(target_slot)];
    if ns.user_ns_id == 0 {
        return Err(-1); // -EPERM: initial namespace map is immutable
    }
    let dst = if is_gid { &mut ns.gid_map } else { &mut ns.uid_map };
    if dst.written {
        return Err(-1); // -EPERM: uid_map/gid_map may only be written once per userns
    }
    *dst = parsed;
    Ok(data.len())
}

/// Handles `write(2)` to `/proc/<pid|self>/setgroups`.
pub fn write_setgroups(target_slot: u64, data: &[u8]) -> Result<usize, i64> {
    let text = core::str::from_utf8(data).map_err(|_| -22i64)?.trim();
    let mut tbl = NS_TABLE.lock();
    let ns = &mut tbl[slot_idx(target_slot)];
    match text {
        "deny" => {
            if ns.gid_map.written {
                return Err(-1); // -EPERM
            }
            ns.setgroups_denied = true;
            Ok(data.len())
        }
        "allow" => {
            if ns.setgroups_denied {
                return Err(-1); // -EPERM
            }
            Ok(data.len())
        }
        _ => Err(-22), // -EINVAL
    }
}

fn read_cap_header(hdrp: u64) -> Result<(u32, i32), i64> {
    if hdrp == 0 {
        return Err(-14); // -EFAULT
    }
    let mut raw = [0u8; 8];
    if read_user_bytes(hdrp, &mut raw).is_err() {
        return Err(-14);
    }
    let version = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let pid = i32::from_le_bytes(raw[4..8].try_into().unwrap());
    Ok((version, pid))
}

/// Linux `sys_capget` (syscall 125).
pub fn sys_capget(hdrp: u64, datap: u64) -> i64 {
    let (version, pid) = match read_cap_header(hdrp) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let words = match version {
        LINUX_CAPABILITY_VERSION_1 => 1usize,
        LINUX_CAPABILITY_VERSION_2 | LINUX_CAPABILITY_VERSION_3 => 2usize,
        _ => {
            let _ = write_user_bytes(hdrp, &LINUX_CAPABILITY_VERSION_3.to_le_bytes());
            return if datap == 0 { 0 } else { -22 };
        }
    };
    if datap == 0 {
        return 0;
    }
    if pid < 0 {
        return -22;
    }
    let active_slot = ostd::scheduler::active_slot();
    let active_pid = ostd::scheduler::active_pid();
    let target_slot = if pid == 0 || (pid as u64) == active_pid {
        active_slot
    } else {
        let Some(info) = ostd::scheduler::occupied_slots_snapshot()
            .into_iter()
            .find(|s| s.pid == pid as u64)
        else {
            return -3; // -ESRCH
        };
        info.slot
    };
    let ns = NS_TABLE.lock()[slot_idx(target_slot)];
    let mut out = [0u8; 24];
    out[0..4].copy_from_slice(&(ns.cap_effective as u32).to_le_bytes());
    out[4..8].copy_from_slice(&(ns.cap_permitted as u32).to_le_bytes());
    out[8..12].copy_from_slice(&(ns.cap_inheritable as u32).to_le_bytes());
    if words == 2 {
        out[12..16].copy_from_slice(&((ns.cap_effective >> 32) as u32).to_le_bytes());
        out[16..20].copy_from_slice(&((ns.cap_permitted >> 32) as u32).to_le_bytes());
        out[20..24].copy_from_slice(&((ns.cap_inheritable >> 32) as u32).to_le_bytes());
    }
    if write_user_bytes(datap, &out[..words * 12]).is_err() {
        return -14;
    }
    0
}

/// Linux `sys_capset` (syscall 126).
pub fn sys_capset(hdrp: u64, datap: u64) -> i64 {
    let (version, pid) = match read_cap_header(hdrp) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let words = match version {
        LINUX_CAPABILITY_VERSION_1 => 1usize,
        LINUX_CAPABILITY_VERSION_2 | LINUX_CAPABILITY_VERSION_3 => 2usize,
        _ => {
            let _ = write_user_bytes(hdrp, &LINUX_CAPABILITY_VERSION_3.to_le_bytes());
            return -22;
        }
    };
    if datap == 0 {
        return -14;
    }
    let active_pid = ostd::scheduler::active_pid();
    let (_, active_tid) = ostd::scheduler::active_pid_and_tid();
    if pid != 0 && (pid as u64) != active_pid && (pid as u64) != active_tid {
        return -1; // -EPERM
    }
    let mut raw = [0u8; 24];
    if read_user_bytes(datap, &mut raw[..words * 12]).is_err() {
        return -14;
    }
    let eff_lo = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    let prm_lo = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    let inh_lo = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let (eff_hi, prm_hi, inh_hi) = if words == 2 {
        (
            u32::from_le_bytes(raw[12..16].try_into().unwrap()),
            u32::from_le_bytes(raw[16..20].try_into().unwrap()),
            u32::from_le_bytes(raw[20..24].try_into().unwrap()),
        )
    } else {
        (0, 0, 0)
    };
    let new_eff = (u64::from(eff_lo) | (u64::from(eff_hi) << 32)) & ALL_LINUX_CAPS;
    let new_prm = (u64::from(prm_lo) | (u64::from(prm_hi) << 32)) & ALL_LINUX_CAPS;
    let new_inh = (u64::from(inh_lo) | (u64::from(inh_hi) << 32)) & ALL_LINUX_CAPS;

    let slot = ostd::scheduler::active_slot();
    let mut tbl = NS_TABLE.lock();
    let ns = &mut tbl[slot_idx(slot)];
    if (new_eff & !new_prm) != 0 || (new_prm & !ns.cap_permitted) != 0 {
        return -1; // -EPERM
    }
    ns.cap_effective = new_eff;
    ns.cap_permitted = new_prm;
    ns.cap_inheritable = new_inh;
    ns.cap_ambient &= new_prm & new_inh;
    0
}
