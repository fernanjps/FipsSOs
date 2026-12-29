#![forbid(unsafe_code)]

//! Linux `seccomp-bpf` (`SYS_SECCOMP = 317`, `prctl(PR_SET_SECCOMP/PR_SET_NO_NEW_PRIVS)`),
//! `TSYNC`, immutable filter-chain inheritance, and `SECCOMP_RET_TRAP` synchronous `SIGSYS` broker.

pub mod bpf;
pub(crate) mod policy;
use crate::security_audit::{record, Category::Seccomp};
pub mod ns;
mod id_map;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use ostd::arch::syscall::{read_user_bytes, SyscallAction, TrapFrame};
use ostd::sync::SpinLock;

use bpf::{
    evaluate_chain, is_ancestor, SeccompData, SeccompFilter, SockFilter,
    AUDIT_ARCH_X86_64, BPF_MAXINSNS, SECCOMP_RET_ACTION_FULL, SECCOMP_RET_ALLOW, SECCOMP_RET_DATA,
    SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG,
    SECCOMP_RET_TRAP, SECCOMP_RET_TRACE,
};

const MAX_SLOTS: usize = ostd::scheduler::MAX_PROCESS_SLOTS;

pub const SECCOMP_MODE_DISABLED: u8 = 0;
pub const SECCOMP_MODE_STRICT: u8 = 1;
pub const SECCOMP_MODE_FILTER: u8 = 2;

pub const SECCOMP_SET_MODE_STRICT: u64 = 0;
pub const SECCOMP_SET_MODE_FILTER: u64 = 1;
pub const SECCOMP_GET_ACTION_AVAIL: u64 = 2;

pub const SECCOMP_FILTER_FLAG_TSYNC: u64 = 1 << 0;
pub const SECCOMP_FILTER_FLAG_LOG: u64 = 1 << 1;
pub const SECCOMP_FILTER_FLAG_SPEC_ALLOW: u64 = 1 << 2;
pub const SECCOMP_FILTER_FLAG_TSYNC_ESRCH: u64 = 1 << 4;

const SUPPORTED_FILTER_FLAGS: u64 = SECCOMP_FILTER_FLAG_TSYNC
    | SECCOMP_FILTER_FLAG_LOG
    | SECCOMP_FILTER_FLAG_SPEC_ALLOW
    | SECCOMP_FILTER_FLAG_TSYNC_ESRCH;

use policy::CAP_SYS_ADMIN;

struct SlotSeccomp {
    mode: u8,
    no_new_privs: bool,
    filter: Option<Arc<SeccompFilter>>,
}

impl SlotSeccomp {
    const fn empty() -> Self {
        Self { mode: SECCOMP_MODE_DISABLED, no_new_privs: false, filter: None }
    }
}

/// Lock-free fast-path mirror of each slot's seccomp mode (`0 = disabled`, `1 = strict`, `2 = filter`).
static SLOT_SECCOMP_MODE: [AtomicU8; MAX_SLOTS] =
    [const { AtomicU8::new(SECCOMP_MODE_DISABLED) }; MAX_SLOTS];

static SECCOMP_TABLE: SpinLock<[SlotSeccomp; MAX_SLOTS]> =
    SpinLock::new([const { SlotSeccomp::empty() }; MAX_SLOTS]);

static SECCOMP_INSTALLS: AtomicU64 = AtomicU64::new(0);
static SECCOMP_TSYNC_INSTALLS: AtomicU64 = AtomicU64::new(0);
static SECCOMP_TRAPS: AtomicU64 = AtomicU64::new(0);
static SLOT_EPOCH: AtomicU64 = AtomicU64::new(0);
static SECCOMP_ERRNOS: AtomicU64 = AtomicU64::new(0);
static SECCOMP_KILLS: AtomicU64 = AtomicU64::new(0);
static SECCOMP_REJECTS: AtomicU64 = AtomicU64::new(0);

fn rejected_filter(errno: i64) -> i64 {
    SECCOMP_REJECTS.fetch_add(1, Ordering::Relaxed);
    record(Seccomp, "VERIFY", errno);
    errno
}

/// Returns `(installs, tsync_installs, traps, errnos, kills, verifier_rejects)` telemetry counters.
pub fn telemetry_counts() -> (u64, u64, u64, u64, u64, u64) {
    (
        SECCOMP_INSTALLS.load(Ordering::Relaxed),
        SECCOMP_TSYNC_INSTALLS.load(Ordering::Relaxed),
        SECCOMP_TRAPS.load(Ordering::Relaxed),
        SECCOMP_ERRNOS.load(Ordering::Relaxed),
        SECCOMP_KILLS.load(Ordering::Relaxed),
        SECCOMP_REJECTS.load(Ordering::Relaxed),
    )
}

#[inline]
fn slot_idx(slot: u64) -> usize {
    (slot as usize).min(MAX_SLOTS - 1)
}

/// Fast-path syscall entry hook invoked before Linux syscall dispatch.
/// Returns `Some(SyscallAction)` if seccomp intercepted, altered, trapped, or killed the syscall.
#[inline]
pub fn check_syscall(frame: &TrapFrame) -> Option<SyscallAction> {
    let slot = ostd::scheduler::active_slot();
    let idx = slot_idx(slot);
    let mode = SLOT_SECCOMP_MODE[idx].load(Ordering::Acquire);
    if mode == SECCOMP_MODE_DISABLED {
        return None;
    }
    check_syscall_slow(slot, idx, mode, frame)
}

fn check_syscall_slow(slot: u64, idx: usize, mode: u8, frame: &TrapFrame) -> Option<SyscallAction> {
    if mode == SECCOMP_MODE_STRICT {
        // Strict mode allows only read(0), write(1), rt_sigreturn(15), exit(60).
        if matches!(frame.rax, 0 | 1 | 15 | 60) {
            return None;
        }
        SECCOMP_KILLS.fetch_add(1, Ordering::Relaxed);
        record(Seccomp, "KILL_STRICT", i64::from(policy::syscall_nr(frame.rax)));
        ostd::audit::emit_slot_crash_once(
            slot,
            ostd::scheduler::try_active_pid().unwrap_or(0),
            9,
            i64::from(policy::syscall_nr(frame.rax)),
            "SECCOMP_STRICT",
        );
        ostd::scheduler::force_fatal_signal(slot, 9); // SIGKILL
        return Some(SyscallAction::Continue(0));
    }

    let filter = {
        let tbl = SECCOMP_TABLE.lock();
        tbl[idx].filter.clone()
    }?;

    let nr = policy::syscall_nr(frame.rax);
    let data = SeccompData {
        nr,
        arch: AUDIT_ARCH_X86_64,
        instruction_pointer: frame.user_rip,
        args: [frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9],
    };

    let raw = evaluate_chain(&filter, &data);
    match raw & SECCOMP_RET_ACTION_FULL {
        SECCOMP_RET_ALLOW | SECCOMP_RET_LOG => None,
        SECCOMP_RET_TRACE => {
            // No ptrace broker is registered. Linux reports ENOSYS.
            record(Seccomp, "TRACE", i64::from(data.nr));
            Some(SyscallAction::Continue((-38i64) as u64))
        }
        SECCOMP_RET_ERRNO => {
            record(Seccomp, "ERRNO", i64::from(data.nr));
            SECCOMP_ERRNOS.fetch_add(1, Ordering::Relaxed);
            let err = i64::from(raw & SECCOMP_RET_DATA);
            let ret = if err == 0 { 0 } else { -(err.min(4095)) };
            Some(SyscallAction::Continue(ret as u64))
        }
        SECCOMP_RET_TRAP => {
            record(Seccomp, "TRAP", i64::from(data.nr));
            SECCOMP_TRAPS.fetch_add(1, Ordering::Relaxed);
            let si_errno = (raw & SECCOMP_RET_DATA) as i32;
            match ostd::arch::sigframe::deliver_sync_sigsys(
                frame,
                si_errno,
                data.nr,
                AUDIT_ARCH_X86_64,
            ) {
                Some(ctx) => Some(SyscallAction::RestoreContext(ctx)),
                None => {
                    ostd::audit::emit_slot_crash_once(
                        slot,
                        ostd::scheduler::try_active_pid().unwrap_or(0),
                        31,
                        i64::from(data.nr),
                        "SECCOMP_TRAP_FATAL",
                    );
                    ostd::early_println!(
                        "[seccomp] SIGSYS fatal pid={} nr={} data={}",
                        ostd::scheduler::active_pid(),
                        data.nr,
                        si_errno
                    );
                    Some(SyscallAction::Continue(0))
                }
            }
        }
        SECCOMP_RET_KILL_THREAD => {
            record(Seccomp, "KILL_THREAD", i64::from(data.nr));
            ostd::audit::emit_slot_crash_once(
                slot,
                ostd::scheduler::try_active_pid().unwrap_or(0),
                31,
                i64::from(data.nr),
                "SECCOMP_KILL",
            );
            let k = SECCOMP_KILLS.fetch_add(1, Ordering::Relaxed) + 1;
            if k <= 16 {
                ostd::early_println!(
                    "[seccomp] KILL_THREAD #{} pid={} nr={} raw=0x{:x}",
                    k,
                    ostd::scheduler::active_pid(),
                    data.nr,
                    raw
                );
            }
            ostd::scheduler::force_fatal_signal(slot, 31); // SIGSYS
            Some(SyscallAction::Continue(0))
        }
        SECCOMP_RET_KILL_PROCESS | _ => {
            record(Seccomp, "KILL_PROCESS", i64::from(data.nr));
            ostd::audit::emit_slot_crash_once(
                slot,
                ostd::scheduler::try_active_pid().unwrap_or(0),
                31,
                i64::from(data.nr),
                "SECCOMP_KILL",
            );
            let k = SECCOMP_KILLS.fetch_add(1, Ordering::Relaxed) + 1;
            if k <= 16 {
                ostd::early_println!(
                    "[seccomp] KILL_PROCESS #{} pid={} nr={} raw=0x{:x}",
                    k,
                    ostd::scheduler::active_pid(),
                    data.nr,
                    raw
                );
            }
            ostd::scheduler::terminate_thread_group_peers(
                ostd::scheduler::active_pid(),
                slot,
                31,
            );
            ostd::scheduler::force_fatal_signal(slot, 31); // SIGSYS
            Some(SyscallAction::Continue(0))
        }
    }
}

fn read_user_fprog(uargs: u64) -> Result<Vec<SockFilter>, i64> {
    if uargs == 0 {
        return Err(-14); // -EFAULT (required by Gecko HasSeccompBPF / HasSeccompTSync probes)
    }
    let mut fprog = [0u8; 16];
    if read_user_bytes(uargs, &mut fprog).is_err() {
        return Err(-14); // -EFAULT
    }
    let len = usize::from(u16::from_le_bytes([fprog[0], fprog[1]]));
    let filter_ptr = u64::from_le_bytes(fprog[8..16].try_into().unwrap());
    if len == 0 || len > BPF_MAXINSNS {
        return Err(rejected_filter(-22)); // -EINVAL
    }
    if filter_ptr == 0 {
        return Err(-14); // -EFAULT
    }

    let mut insns = Vec::with_capacity(len);
    let mut chunk = [0u8; 512]; // 64 sock_filter instructions per chunk
    let mut done = 0usize;
    while done < len {
        let take = (len - done).min(64);
        let bytes = take * 8;
        let addr = filter_ptr.checked_add((done * 8) as u64).ok_or(-14i64)?;
        if read_user_bytes(addr, &mut chunk[..bytes]).is_err() {
            return Err(-14); // -EFAULT
        }
        for i in 0..take {
            let off = i * 8;
            let raw: [u8; 8] = chunk[off..off + 8].try_into().unwrap();
            insns.push(SockFilter::from_le_bytes(raw));
        }
        done += take;
    }
    Ok(insns)
}

fn set_mode_strict(slot: u64, flags: u64, uargs: u64) -> i64 {
    if flags != 0 || uargs != 0 {
        return -22; // -EINVAL
    }
    let idx = slot_idx(slot);
    let mut tbl = SECCOMP_TABLE.lock();
    if tbl[idx].mode == SECCOMP_MODE_FILTER {
        return -22; // -EINVAL
    }
    tbl[idx].mode = SECCOMP_MODE_STRICT;
    SLOT_SECCOMP_MODE[idx].store(SECCOMP_MODE_STRICT, Ordering::Release);
    0
}

fn set_mode_filter(slot: u64, flags: u64, uargs: u64) -> i64 {
    if (flags & !SUPPORTED_FILTER_FLAGS) != 0 {
        return -22; // -EINVAL
    }
    if (flags & SECCOMP_FILTER_FLAG_TSYNC_ESRCH) != 0 && (flags & SECCOMP_FILTER_FLAG_TSYNC) == 0 {
        return -22; // -EINVAL
    }

    // Preserve -EFAULT for Gecko's NULL probe. No user access under the table lock.
    let insns = match read_user_fprog(uargs) {
        Ok(v) => v,
        Err(e) => return e,
    };

    let tsync = (flags & SECCOMP_FILTER_FLAG_TSYNC) != 0;
    let tsync_esrch = (flags & SECCOMP_FILTER_FLAG_TSYNC_ESRCH) != 0;
    let idx = slot_idx(slot);
    let has_sys_admin = ns::has_linux_cap(slot, CAP_SYS_ADMIN);
    if !has_sys_admin && !SECCOMP_TABLE.lock()[idx].no_new_privs {
        return -13;
    }
    let program = match bpf::VerifiedProgram::verify(insns) {
        Ok(p) => p,
        Err(e) => {
            return rejected_filter(e.to_errno());
        }
    };
    // Do not nest scheduler and seccomp locks. A concurrent clone either
    // inherits after publication, or changes SLOT_EPOCH and forces a rescan.
    // Exit and slot migration use the same protocol to exclude recycled TIDs.
    let (siblings, mut tbl) = if tsync {
        let pid = ostd::scheduler::active_pid();
        match policy::stable_snapshot(
            &SLOT_EPOCH,
            || ostd::scheduler::process_thread_slots(pid),
            || SECCOMP_TABLE.lock(),
        ) {
            Ok(result) => result,
            Err(e) => return e,
        }
    } else {
        (Vec::new(), SECCOMP_TABLE.lock())
    };

    if tbl[idx].mode == SECCOMP_MODE_STRICT {
        return -22; // -EINVAL
    }

    let prev = tbl[idx].filter.clone();
    let new_filter = match program.attach(prev.clone()) {
        Ok(f) => f,
        Err(e) => {
            drop(tbl);
            return rejected_filter(e.to_errno());
        }
    };

    if tsync {
        for &(s, tid) in &siblings {
            if s == slot {
                continue;
            }
            let si = slot_idx(s);
            if tbl[si].mode == SECCOMP_MODE_STRICT || !is_ancestor(&tbl[si].filter, &prev) {
                return if tsync_esrch { -3 } else { tid as i64 };
            }
        }
        let caller_nnp = tbl[idx].no_new_privs;
        tbl[idx].mode = SECCOMP_MODE_FILTER;
        tbl[idx].filter = Some(Arc::clone(&new_filter));
        SLOT_SECCOMP_MODE[idx].store(SECCOMP_MODE_FILTER, Ordering::Release);
        for &(s, _) in &siblings {
            if s == slot {
                continue;
            }
            let si = slot_idx(s);
            tbl[si].mode = SECCOMP_MODE_FILTER;
            tbl[si].filter = Some(Arc::clone(&new_filter));
            if caller_nnp {
                tbl[si].no_new_privs = true;
            }
            SLOT_SECCOMP_MODE[si].store(SECCOMP_MODE_FILTER, Ordering::Release);
        }
    } else {
        tbl[idx].mode = SECCOMP_MODE_FILTER;
        tbl[idx].filter = Some(new_filter);
        SLOT_SECCOMP_MODE[idx].store(SECCOMP_MODE_FILTER, Ordering::Release);
    }
    let insn_count = tbl[idx].filter.as_ref().map_or(0, |f| f.instruction_count());
    let depth = tbl[idx].filter.as_ref().map_or(0, |f| f.depth);
    drop(tbl);
    SECCOMP_INSTALLS.fetch_add(1, Ordering::Relaxed);
    if tsync {
        SECCOMP_TSYNC_INSTALLS.fetch_add(1, Ordering::Relaxed);
    }
    ostd::early_println!(
        "[seccomp] filter installed pid={} slot={} insns={} depth={} tsync={} threads={}",
        ostd::scheduler::active_pid(),
        slot,
        insn_count,
        depth,
        tsync,
        siblings.len().max(1)
    );
    0
}

fn get_action_avail(flags: u64, uargs: u64) -> i64 {
    if flags != 0 {
        return -22; // -EINVAL
    }
    if uargs == 0 {
        return -14; // -EFAULT
    }
    let mut raw = [0u8; 4];
    if read_user_bytes(uargs, &mut raw).is_err() {
        return -14; // -EFAULT
    }
    let action = u32::from_le_bytes(raw);
    match action {
        SECCOMP_RET_KILL_PROCESS
        | SECCOMP_RET_KILL_THREAD
        | SECCOMP_RET_TRAP
        | SECCOMP_RET_TRACE
        | SECCOMP_RET_ERRNO
        | SECCOMP_RET_LOG
        | SECCOMP_RET_ALLOW => 0,
        _ => -95, // -EOPNOTSUPP
    }
}

/// Linux `sys_seccomp` (syscall 317).
pub fn sys_seccomp(op: u64, flags: u64, uargs: u64) -> i64 {
    let slot = ostd::scheduler::active_slot();
    match op {
        SECCOMP_SET_MODE_STRICT => set_mode_strict(slot, flags, uargs),
        SECCOMP_SET_MODE_FILTER => set_mode_filter(slot, flags, uargs),
        SECCOMP_GET_ACTION_AVAIL => get_action_avail(flags, uargs),
        _ => -22, // -EINVAL
    }
}

/// `prctl(PR_GET_SECCOMP)`.
pub fn prctl_get_seccomp() -> i64 {
    let idx = slot_idx(ostd::scheduler::active_slot());
    i64::from(SLOT_SECCOMP_MODE[idx].load(Ordering::Acquire))
}

/// `prctl(PR_SET_SECCOMP, mode, filter_ptr)`.
pub fn prctl_set_seccomp(mode: u64, filter_ptr: u64) -> i64 {
    match mode {
        1 => {
            if filter_ptr != 0 {
                -22
            } else {
                sys_seccomp(SECCOMP_SET_MODE_STRICT, 0, 0)
            }
        }
        2 => sys_seccomp(SECCOMP_SET_MODE_FILTER, 0, filter_ptr),
        _ => -22,
    }
}

/// `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`.
pub fn prctl_set_no_new_privs() -> i64 {
    let idx = slot_idx(ostd::scheduler::active_slot());
    SECCOMP_TABLE.lock()[idx].no_new_privs = true;
    0
}

/// `prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)`.
pub fn prctl_get_no_new_privs() -> i64 {
    let idx = slot_idx(ostd::scheduler::active_slot());
    i64::from(SECCOMP_TABLE.lock()[idx].no_new_privs)
}

/// Returns `(no_new_privs, seccomp_mode, filter_count)` for `/proc/<pid|self>/status`.
pub fn status_fields(slot: u64) -> (u8, u8, usize) {
    let idx = slot_idx(slot);
    let tbl = SECCOMP_TABLE.lock();
    let s = &tbl[idx];
    let count = s.filter.as_ref().map_or(0, |f| f.depth);
    (u8::from(s.no_new_privs), s.mode, count)
}

/// Inherits seccomp filters, `no_new_privs`, and namespace state on `fork`/`vfork`/`clone`/`spawn`.
pub fn on_fork_slot(parent_slot: u64, child_slot: u64, clone_flags: u64, child_pid: u64) {
    let pi = slot_idx(parent_slot);
    let ci = slot_idx(child_slot);
    {
        let mut tbl = SECCOMP_TABLE.lock();
        SLOT_EPOCH.fetch_add(1, Ordering::Release);
        let mode = tbl[pi].mode;
        let nnp = tbl[pi].no_new_privs;
        let filt = tbl[pi].filter.clone();
        tbl[ci].mode = mode;
        tbl[ci].no_new_privs = nnp;
        tbl[ci].filter = filt;
        SLOT_SECCOMP_MODE[ci].store(mode, Ordering::Release);
    }
    ns::on_fork_slot(parent_slot, child_slot, clone_flags, child_pid);
}

/// Preserves seccomp filters and `no_new_privs` across `execve` (when slot changes in foreground exec).
pub fn on_exec_slot(from_slot: u64, to_slot: u64) {
    if from_slot != to_slot {
        let fi = slot_idx(from_slot);
        let ti = slot_idx(to_slot);
        let mut tbl = SECCOMP_TABLE.lock();
        SLOT_EPOCH.fetch_add(1, Ordering::Release);
        let mode = tbl[fi].mode;
        let nnp = tbl[fi].no_new_privs;
        let filt = tbl[fi].filter.clone();
        tbl[ti].mode = mode;
        tbl[ti].no_new_privs = nnp;
        tbl[ti].filter = filt;
        SLOT_SECCOMP_MODE[ti].store(mode, Ordering::Release);
    }
    ns::on_exec_slot(from_slot, to_slot);
}

/// Releases filter `Arc` references and namespace state when a process/thread slot exits.
pub fn on_exit_slot(slot: u64) {
    let idx = slot_idx(slot);
    {
        let mut tbl = SECCOMP_TABLE.lock();
        SLOT_EPOCH.fetch_add(1, Ordering::Release);
        let old = core::mem::replace(&mut tbl[idx], SlotSeccomp::empty());
        SLOT_SECCOMP_MODE[idx].store(SECCOMP_MODE_DISABLED, Ordering::Release);
        drop(tbl);
        drop(old);
    }
    ns::on_exit_slot(slot);
}
