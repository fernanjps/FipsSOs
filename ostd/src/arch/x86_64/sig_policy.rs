//! Pure Ring 3 signal delivery and `rt_sigreturn` security validators.
use super::user_address::is_canonical_user_addr;

pub fn user_flags(raw: u64) -> u64 {
    // Only arithmetic flags, DF and ID survive. Force IF and the fixed bit.
    (raw & 0x0020_0cd5) | 0x202
}

pub fn signal_return(rip: u64, rsp: u64, flags: u64, low: u64) -> Option<(u64, u64, u64)> {
    if [rip, rsp].iter().all(|&p| p >= low && is_canonical_user_addr(p)) {
        Some((0x23, 0x1b, user_flags(flags)))
    } else {
        None
    }
}

/// Only architectural Ring 3 fault/trap vectors may be delivered synchronously to a user handler.
/// Never attempt user signal delivery for `#DF(8)`, `NMI(2)`, `#TS(10)`, or `#MC(18)`.
pub fn is_sync_deliverable_vector(vector: u64) -> bool {
    matches!(vector, 0 | 1 | 3 | 4 | 5 | 6 | 7 | 11 | 12 | 13 | 14 | 16 | 17 | 19)
}

/// Prevents unbounded stack-exhaustion recursion when an `SA_NODEFER` fault handler faults on entry.
pub fn should_break_sync_recursion(rip: u64, handler: u64, flags: u64, sa_nodefer: u64) -> bool {
    (flags & sa_nodefer) != 0 && rip == handler
}

/// Maps x86_64 exception vector + error code to POSIX `siginfo_t.si_code`.
pub fn sync_fault_si_code(vector: u64, error_code: u64, in_user_region: bool) -> i32 {
    match vector {
        14 => {
            if (error_code & 1) != 0 || in_user_region {
                2 // SEGV_ACCERR
            } else {
                1 // SEGV_MAPERR
            }
        }
        6 => 1,    // ILL_ILLOPC
        0 => 1,    // FPE_INTDIV
        3 => 1,    // TRAP_BRKPT
        1 => 2,    // TRAP_TRACE
        _ => 0x80, // SI_KERNEL
    }
}

/// Computes `(sig_rsp, frame_addr)` for a 64-byte aligned `LinuxRtSigFrame` plus 8-byte `pretcode`,
/// rejecting non-canonical, overflowing, underflowing, or altstack-overflowing user stacks.
pub fn compute_sigframe_addrs(
    orig_rsp: u64,
    use_alt: bool,
    alt_sp: u64,
    alt_size: u64,
    on_alt: bool,
    frame_size: usize,
    low_base: u64,
) -> Option<(u64, u64)> {
    let stack_top = if use_alt {
        alt_sp.checked_add(alt_size)?
    } else {
        orig_rsp.checked_sub(128)? // Skip 128-byte SysV AMD64 Red Zone
    };
    if !is_canonical_user_addr(orig_rsp) || !is_canonical_user_addr(stack_top) {
        return None;
    }
    let frame_addr = stack_top.checked_sub(frame_size as u64)? & !0x3Fu64;
    let sig_rsp = frame_addr.checked_sub(8)?;
    if (use_alt || on_alt) && sig_rsp < alt_sp {
        return None;
    }
    let frame_end = frame_addr.checked_add(frame_size as u64)?;
    if sig_rsp < low_base || !is_canonical_user_addr(frame_end) {
        return None;
    }
    Some((sig_rsp, frame_addr))
}
