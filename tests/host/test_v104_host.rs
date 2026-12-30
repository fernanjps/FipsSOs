#![forbid(unsafe_code)]
//! FipSOs v10.4.1 Host Tests: Verified cBPF seccomp verifier/interpreter, filter chains,
//! TSYNC ancestry, and ordered wait4/SIGCHLD zombie publication state machine.

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

#[path = "../../linux_abi/src/seccomp/bpf.rs"]
mod bpf;

use bpf::*;

fn base_data(nr: i32) -> SeccompData {
    SeccompData {
        nr,
        arch: AUDIT_ARCH_X86_64,
        instruction_pointer: 0x0000_7F12_3456_789A,
        args: [
            0x0000_0001_0000_002A,
            0xDEAD_BEEF_CAFE_BABE,
            3,
            4,
            5,
            0x1122_3344_5566_7788,
        ],
    }
}

#[test]
fn verifier_rejects_empty_oversized_and_missing_ret() {
    assert_eq!(verify_filter(&[]), Err(BpfError::EmptyProgram));
    assert_eq!(BpfError::EmptyProgram.to_errno(), -22);
    assert_eq!(BpfError::ChainLimitExceeded.to_errno(), -12);
    let raw = [0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x7F];
    let decoded = SockFilter::from_le_bytes(raw);
    assert_eq!(decoded, SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW));
    assert_eq!(decoded.k & SECCOMP_RET_ACTION, SECCOMP_RET_ALLOW);
    assert_eq!(decoded.k & SECCOMP_RET_DATA, 0);
    assert_eq!(SECCOMP_RET_TRACE & SECCOMP_RET_ACTION, SECCOMP_RET_TRACE);

    let mut too_big = vec![SockFilter::new(BPF_LD | BPF_IMM, 0, 0, 1); BPF_MAXINSNS + 1];
    too_big[BPF_MAXINSNS] = SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    assert_eq!(verify_filter(&too_big), Err(BpfError::TooManyInstructions));

    let exact_max = {
        let mut v = vec![SockFilter::new(BPF_LD | BPF_IMM, 0, 0, 1); BPF_MAXINSNS];
        v[BPF_MAXINSNS - 1] = SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
        v
    };
    assert_eq!(verify_filter(&exact_max), Ok(()));

    let no_ret = [
        SockFilter::new(BPF_LD | BPF_W | BPF_ABS, 0, 0, 0),
        SockFilter::new(BPF_ALU | BPF_ADD | BPF_K, 0, 0, 1),
    ];
    assert_eq!(verify_filter(&no_ret), Err(BpfError::MissingReturn));

    // Cumulative chain instruction budget (> MAX_INSNS_PER_PATH = 32768).
    let mut head: Option<Arc<SeccompFilter>> = None;
    for _ in 0..7 {
        head = Some(SeccompFilter::new(exact_max.clone(), head).unwrap());
    }
    assert_eq!(
        SeccompFilter::new(exact_max, head).unwrap_err(),
        BpfError::ChainLimitExceeded
    );
}

#[test]
fn verifier_rejects_backwards_and_oob_jumps() {
    // Backwards jump via u32 wraparound (-1 = 0xFFFF_FFFF).
    let back_ja = [
        SockFilter::new(BPF_LD | BPF_IMM, 0, 0, 0),
        SockFilter::new(BPF_JMP | BPF_JA, 0, 0, u32::MAX),
        SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(verify_filter(&back_ja), Err(BpfError::InvalidJump));

    // Out-of-bounds JA jumping past end.
    let oob_ja = [
        SockFilter::new(BPF_JMP | BPF_JA, 0, 0, 2),
        SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(verify_filter(&oob_ja), Err(BpfError::InvalidJump));

    // Conditional jump with jt out of bounds.
    let oob_jt = [
        SockFilter::new(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 0),
        SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(verify_filter(&oob_jt), Err(BpfError::InvalidJump));

    // Conditional jump with jf out of bounds.
    let oob_jf = [
        SockFilter::new(BPF_JMP | BPF_JGT | BPF_K, 0, 1, 0),
        SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(verify_filter(&oob_jf), Err(BpfError::InvalidJump));
}

#[test]
fn verifier_rejects_oob_data_unaligned_scratch_divzero_and_bad_opcodes() {
    let oob_data = [
        SockFilter::new(BPF_LD | BPF_W | BPF_ABS, 0, 0, 64),
        SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(verify_filter(&oob_data), Err(BpfError::OutOfBoundsData));

    let unaligned = [
        SockFilter::new(BPF_LD | BPF_W | BPF_ABS, 0, 0, 2),
        SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(verify_filter(&unaligned), Err(BpfError::UnalignedData));

    for code in [BPF_LD | BPF_MEM, BPF_LDX | BPF_MEM, BPF_ST, BPF_STX] {
        let oob_scratch = [
            SockFilter::new(code, 0, 0, BPF_MEMWORDS as u32),
            SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
        ];
        assert_eq!(verify_filter(&oob_scratch), Err(BpfError::OutOfBoundsScratch));
    }

    for op in [BPF_ALU | BPF_DIV | BPF_K, BPF_ALU | BPF_MOD | BPF_K] {
        let div0 = [
            SockFilter::new(op, 0, 0, 0),
            SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
        ];
        assert_eq!(verify_filter(&div0), Err(BpfError::DivisionByZero));
    }

    for op in [BPF_ALU | BPF_LSH | BPF_K, BPF_ALU | BPF_RSH | BPF_K] {
        let bad_shift = [
            SockFilter::new(op, 0, 0, 32),
            SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
        ];
        assert_eq!(verify_filter(&bad_shift), Err(BpfError::InvalidShift));
    }

    for bad in [
        BPF_LD | BPF_H | BPF_ABS,
        BPF_LD | BPF_B | BPF_ABS,
        BPF_LD | BPF_W | BPF_IND,
        BPF_LDX | BPF_B | BPF_MSH,
        0xFFFF,
    ] {
        let prog = [
            SockFilter::new(bad, 0, 0, 0),
            SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
        ];
        assert_eq!(verify_filter(&prog), Err(BpfError::InvalidOpcode));
    }
}

#[test]
fn interpreter_evaluates_full_cbpf_isa_and_actions() {
    // Check arch == AUDIT_ARCH_X86_64, test args[1] high/low words + scratch + ALU + MISC + JMP.
    let prog = vec![
        SockFilter::new(BPF_LD | BPF_W | BPF_ABS, 0, 0, 4), // arch
        SockFilter::new(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, AUDIT_ARCH_X86_64),
        SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_PROCESS),
        // Load instruction_pointer low word (offset 8) -> verify non-zero via JSET.
        SockFilter::new(BPF_LD | BPF_W | BPF_ABS, 0, 0, 8),
        SockFilter::new(BPF_JMP | BPF_JSET | BPF_K, 0, 1, 0x0000_000A),
        SockFilter::new(BPF_JMP | BPF_JA, 0, 0, 1),
        SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_KILL_THREAD),
        // Exercise scratch M[3], LDX/STX, TAX/TXA, ALU ops, and RET|A.
        SockFilter::new(BPF_LD | BPF_W | BPF_ABS, 0, 0, 16), // args[0] lo = 42
        SockFilter::new(BPF_ST, 0, 0, 3),
        SockFilter::new(BPF_LDX | BPF_W | BPF_LEN, 0, 0, 0), // X = 64
        SockFilter::new(BPF_STX, 0, 0, 4),
        SockFilter::new(BPF_LD | BPF_MEM, 0, 0, 3),          // A = 42
        SockFilter::new(BPF_ALU | BPF_ADD | BPF_X, 0, 0, 0), // A = 106
        SockFilter::new(BPF_ALU | BPF_SUB | BPF_K, 0, 0, 6), // A = 100
        SockFilter::new(BPF_ALU | BPF_DIV | BPF_K, 0, 0, 10),// A = 10
        SockFilter::new(BPF_ALU | BPF_MUL | BPF_K, 0, 0, 4), // A = 40
        SockFilter::new(BPF_ALU | BPF_OR | BPF_K, 0, 0, 2),  // A = 42
        SockFilter::new(BPF_MISC | BPF_TAX, 0, 0, 0),        // X = 42
        SockFilter::new(BPF_LD | BPF_IMM, 0, 0, 0),
        SockFilter::new(BPF_MISC | BPF_TXA, 0, 0, 0),        // A = 42
        SockFilter::new(BPF_ALU | BPF_OR | BPF_K, 0, 0, SECCOMP_RET_TRAP),
        SockFilter::new(BPF_RET | BPF_A, 0, 0, 0),
    ];
    let f = SeccompFilter::new(prog, None).unwrap();
    assert_eq!(f.evaluate_one(&base_data(2)), SECCOMP_RET_TRAP | 42);

    // Runtime division by zero with X == 0 fails closed without panicking.
    let div_x_zero = SeccompFilter::new(
        vec![
            SockFilter::new(BPF_LD | BPF_IMM, 0, 0, 100),
            SockFilter::new(BPF_LDX | BPF_IMM, 0, 0, 0),
            SockFilter::new(BPF_ALU | BPF_DIV | BPF_X, 0, 0, 0),
            SockFilter::new(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW),
        ],
        None,
    )
    .unwrap();
    assert_eq!(div_x_zero.evaluate_one(&base_data(0)), SECCOMP_RET_KILL_THREAD);
}

#[test]
fn filter_chain_precedence_inheritance_and_tsync_ancestry() {
    let make_ret = |ret: u32, prev: Option<Arc<SeccompFilter>>| {
        SeccompFilter::new(vec![SockFilter::new(BPF_RET | BPF_K, 0, 0, ret)], prev).unwrap()
    };
    let d = base_data(39);

    // Base filter: ALLOW -> stacked ERRNO(1) -> stacked LOG -> ERRNO(1) must win over LOG & ALLOW.
    let f1 = make_ret(SECCOMP_RET_ALLOW, None);
    let trace = make_ret(SECCOMP_RET_TRACE | 7, Some(Arc::clone(&f1)));
    assert_eq!(evaluate_chain(&trace, &d), SECCOMP_RET_TRACE | 7);
    let denied = make_ret(SECCOMP_RET_ERRNO | 1, Some(trace));
    assert_eq!(evaluate_chain(&denied, &d), SECCOMP_RET_ERRNO | 1);
    let f2 = make_ret(SECCOMP_RET_ERRNO | 1, Some(Arc::clone(&f1)));
    let f3 = make_ret(SECCOMP_RET_LOG, Some(Arc::clone(&f2)));
    assert_eq!(evaluate_chain(&f3, &d), SECCOMP_RET_ERRNO | 1);

    // Ties on same action: newest filter's errno wins (13 over older 1).
    let f4 = make_ret(SECCOMP_RET_ERRNO | 13, Some(Arc::clone(&f3)));
    assert_eq!(evaluate_chain(&f4, &d), SECCOMP_RET_ERRNO | 13);

    // Precedence order: KILL_PROCESS < KILL_THREAD < TRAP < ERRNO < LOG < ALLOW.
    let f_trap = make_ret(SECCOMP_RET_TRAP | 7, Some(Arc::clone(&f4)));
    assert_eq!(evaluate_chain(&f_trap, &d), SECCOMP_RET_TRAP | 7);

    let f_kill_t = make_ret(SECCOMP_RET_KILL_THREAD, Some(Arc::clone(&f_trap)));
    assert_eq!(evaluate_chain(&f_kill_t, &d), SECCOMP_RET_KILL_THREAD);

    let f_kill_p = make_ret(SECCOMP_RET_KILL_PROCESS, Some(Arc::clone(&f_kill_t)));
    assert_eq!(evaluate_chain(&f_kill_p, &d), SECCOMP_RET_KILL_PROCESS);

    // Even if KILL_PROCESS is older than KILL_THREAD, KILL_PROCESS wins.
    let f_kt_over_kp = make_ret(SECCOMP_RET_KILL_THREAD, Some(Arc::clone(&f_kill_p)));
    assert_eq!(evaluate_chain(&f_kt_over_kp, &d), SECCOMP_RET_KILL_PROCESS);

    // Unknown action canonicalizes fail-closed to KILL_PROCESS.
    let f_unknown = make_ret(0x1234_0000, Some(Arc::clone(&f1)));
    assert_eq!(evaluate_chain(&f_unknown, &d), SECCOMP_RET_KILL_PROCESS);

    // TSYNC ancestry: None or ancestor matches, divergent sibling branch rejected.
    let sibling_diverged = make_ret(SECCOMP_RET_ALLOW, Some(Arc::clone(&f1)));
    assert!(is_ancestor(&None, &Some(Arc::clone(&f3))));
    assert!(is_ancestor(&Some(Arc::clone(&f1)), &Some(Arc::clone(&f3))));
    assert!(is_ancestor(&Some(Arc::clone(&f3)), &Some(Arc::clone(&f3))));
    assert!(!is_ancestor(&Some(sibling_diverged), &Some(Arc::clone(&f3))));
}

/// Deterministic model of FipSOs's ordered zombie publication + SIGCHLD delivery + waitpid(WNOHANG).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SlotState {
    Running,
    Zombie,
    Free,
}

struct ChildGroup {
    pid: u64,
    leader: SlotState,
    live_workers: usize,
    exit_status: i32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Disposition {
    Caught,
    Ignored,
    CaughtNoWait,
}

struct WaitModel {
    disposition: Disposition,
    sigchld_delivered: usize,
    children: Vec<ChildGroup>,
}

impl WaitModel {
    fn new(disposition: Disposition) -> Self {
        Self { disposition, sigchld_delivered: 0, children: Vec::new() }
    }

    fn spawn(&mut self, pid: u64, workers: usize) {
        self.children.push(ChildGroup {
            pid,
            leader: SlotState::Running,
            live_workers: workers,
            exit_status: 0,
        });
    }

    fn leader_exit(&mut self, pid: u64, status: i32) {
        let c = self.children.iter_mut().find(|c| c.pid == pid).unwrap();
        if c.leader != SlotState::Running { return; }
        c.exit_status = status;
        c.leader = SlotState::Zombie;
        self.publish(pid);
    }

    fn worker_exit(&mut self, pid: u64) {
        let c = self.children.iter_mut().find(|c| c.pid == pid).unwrap();
        c.live_workers -= 1;
        self.publish(pid);
    }

    fn publish(&mut self, pid: u64) {
        let c = self.children.iter_mut().find(|c| c.pid == pid).unwrap();
        if c.live_workers == 0 && c.leader == SlotState::Zombie {
            if self.disposition != Disposition::Ignored {
                self.sigchld_delivered += 1;
            }
            if self.disposition != Disposition::Caught {
                c.leader = SlotState::Free;
            }
        }
    }

    fn waitpid_wnohang(&mut self, pid: u64) -> Result<Option<(u64, i32)>, i32> {
        let Some(c) = self.children.iter_mut().find(|c| c.pid == pid && c.leader != SlotState::Free) else {
            return Err(-10); // -ECHILD
        };
        if c.leader == SlotState::Zombie && c.live_workers == 0 {
            c.leader = SlotState::Free;
            Ok(Some((c.pid, c.exit_status)))
        } else {
            Ok(None)
        }
    }
}

#[test]
fn wait4_sigchld_never_returns_premature_echild() {
    // 1. Multi-threaded child exits leader first, then last worker -> SIGCHLD only after worker exits.
    let mut m = WaitModel::new(Disposition::Caught);
    m.spawn(2050, 2);
    m.leader_exit(2050, 42 << 8);
    assert_eq!(m.sigchld_delivered, 0, "must not fire SIGCHLD while worker threads live");
    assert_eq!(m.waitpid_wnohang(2050), Ok(None));

    m.worker_exit(2050);
    assert_eq!(m.sigchld_delivered, 0);
    assert_eq!(m.waitpid_wnohang(2050), Ok(None));

    m.worker_exit(2050);
    m.leader_exit(2050, 13);
    assert_eq!(m.sigchld_delivered, 1, "SIGCHLD must fire once all workers finish");
    assert_eq!(m.waitpid_wnohang(2050), Ok(Some((2050, 42 << 8))));
    assert_eq!(m.waitpid_wnohang(2050), Err(-10), "only after reaping does ECHILD return");

    // 2. Explicit SIG_IGN or SA_NOCLDWAIT auto-reaps cleanly.
    for (action, signals) in [(Disposition::Ignored, 0), (Disposition::CaughtNoWait, 1)] {
        let mut auto = WaitModel::new(action);
        auto.spawn(2060, 1);
        auto.leader_exit(2060, 0);
        assert_eq!(auto.waitpid_wnohang(2060), Ok(None));
        auto.worker_exit(2060);
        assert_eq!(auto.sigchld_delivered, signals);
        assert_eq!(auto.waitpid_wnohang(2060), Err(-10));
    }
}

#[path = "../../ostd/src/arch/x86_64/user_address.rs"]
mod user_address;
#[allow(dead_code)]
#[path = "../../ostd/src/arch/x86_64/sig_policy.rs"]
mod sig_policy;
#[path = "../../linux_abi/src/seccomp/id_map.rs"]
mod id_map;

#[test]
fn signal_return_user_bounds_and_forced_iret_state() {
    let low = 0x400000;
    for ptr in [0, low - 1, 1 << 47, 0xffff_ffff_8000_0000, u64::MAX] {
        assert_eq!(sig_policy::signal_return(ptr, low, 0, low), None);
        assert_eq!(sig_policy::signal_return(low, ptr, 0, low), None);
    }
    for raw in [0, 0x3000 | 0x4000 | 0x20000, u64::MAX, u64::MAX & !0x200] {
        let (cs, ss, flags) = sig_policy::signal_return(low, (1 << 47) - 1, raw, low).unwrap();
        assert_eq!((cs, ss), (0x23, 0x1b));
        assert_ne!(cs, 0x08);
        assert_eq!(flags & 0x202, 0x202);
        assert_eq!(flags & !0x0020_0ed7, 0);
    }
}

#[test]
fn maps_reject_overlaps_truncation_and_reserved_ids() {
    for bad in [
        "", "0 0 0", "0 0 1\n\n", "0 0 +1", "0 1 1\0", "0 1 1 extra",
        "0 4294967295 1", "4294967294 0 2", "0 0 4\n3 4 2", "0 0 4\n4 3 2",
        "0 0 1\n1 1 1\n2 2 1\n3 3 1\n4 4 1\n5 5 1", "0 0 1\r\n",
    ] {
        assert_eq!(id_map::parse_id_map_text(bad).unwrap_err(), -22);
    }
    let map = id_map::parse_id_map_text("0 10 2\n2 12 2\n").unwrap();
    assert_eq!(map.map_outside_to_inside(13), Some(3));
    assert_eq!(map.map_outside_to_inside(14), None);
    assert_eq!(map.format(false).lines().count(), 2);
    assert!(id_map::valid_capset(7, 3, 1, 3, 2));
    for (eff, prm, inh) in [(4, 3, 0), (0, 7, 0), (0, 1, 2), (0, 1 << 63, 0)] {
        assert!(!id_map::valid_capset(7, 3, eff, prm, inh));
    }
    assert!(!id_map::valid_capset(0, 7, 0, 1, 0));
}

#[test]
fn verified_paths_zero_divisors_and_scratch_intersections() {
    let ret = SockFilter::new(BPF_RET, 0, 0, SECCOMP_RET_ALLOW);
    for op in [BPF_DIV, BPF_MOD] {
        let filter = SeccompFilter::new(vec![
            SockFilter::new(BPF_LD | BPF_ABS, 0, 0, 0),
            SockFilter::new(BPF_MISC | BPF_TAX, 0, 0, 0),
            SockFilter::new(BPF_ALU | op | BPF_X, 0, 0, 0),
            ret,
        ], None).unwrap();
        assert_eq!(filter.instruction_count(), 4);
        assert_eq!(evaluate_chain(&filter, &base_data(0)), SECCOMP_RET_KILL_THREAD);
        assert_eq!(evaluate_chain(&filter, &base_data(1)), SECCOMP_RET_ALLOW);
    }
    for (jt, jf) in [(255, 0), (0, 255)] {
        let branch = SockFilter::new(BPF_JMP | BPF_JEQ, jt, jf, 0);
        assert_eq!(verify_filter(&[branch, ret]), Err(BpfError::InvalidJump));
    }
    let mut diamond = [
        SockFilter::new(BPF_JMP | BPF_JEQ, 1, 0, 0),
        SockFilter::new(BPF_ST, 0, 0, 15),
        SockFilter::new(BPF_LDX | BPF_MEM, 0, 0, 15),
        ret,
    ];
    assert_eq!(verify_filter(&diamond), Err(BpfError::UninitializedScratch));
    diamond[0] = SockFilter::new(BPF_STX, 0, 0, 15);
    assert_eq!(verify_filter(&diamond), Ok(()));
}

#[test]
fn maximum_chain_drops_iteratively_without_weakening_ancestor() {
    let ret = SockFilter::new(BPF_RET, 0, 0, SECCOMP_RET_ALLOW);
    let denied = SockFilter::new(BPF_RET, 0, 0, SECCOMP_RET_ERRNO | 13);
    let mut head = SeccompFilter::new(vec![denied], None).unwrap();
    for _ in 1..(MAX_INSNS_PER_PATH + 4) / 5 {
        head = SeccompFilter::new(vec![ret], Some(head)).unwrap();
    }
    assert_eq!(evaluate_chain(&head, &base_data(1)), SECCOMP_RET_ERRNO | 13);
    assert_eq!(SeccompFilter::new(vec![ret], Some(head)).unwrap_err(), BpfError::ChainLimitExceeded);
}

#[test]
fn chain_accepts_exact_linux_budget_and_rejects_one_more() {
    let allow = SockFilter::new(BPF_RET, 0, 0, SECCOMP_RET_ALLOW);
    let mut prev = None;
    for _ in 0..7 {
        prev = Some(SeccompFilter::new(vec![allow; 4096], prev).unwrap());
    }
    let remaining = MAX_INSNS_PER_PATH - 7 * (4096 + 4);
    let tail = SeccompFilter::new(vec![allow; remaining], prev.clone()).unwrap();
    assert_eq!(tail.depth, 8);
    assert_eq!(SeccompFilter::new(vec![allow; remaining + 1], prev).unwrap_err(),
               BpfError::ChainLimitExceeded);
}
