#![forbid(unsafe_code)]

//! Pure Safe Rust Classic BPF (cBPF) Verifier and Interpreter for Linux `seccomp-bpf`.
//!
//! Zero kernel dependencies (`core` + `alloc` only) so both `linux_abi` and host tests
//! execute the exact same verifier, evaluator, and multi-filter chain precedence logic.

use alloc::sync::Arc;
use alloc::vec::Vec;

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const BPF_MAXINSNS: usize = 4096;
pub const MAX_INSNS_PER_PATH: usize = 32_768;
pub const BPF_MEMWORDS: usize = 16;
pub const SECCOMP_DATA_LEN: u32 = 64;

// Instruction classes (bits 0..=2).
pub const BPF_LD: u16 = 0x00;
pub const BPF_LDX: u16 = 0x01;
pub const BPF_ST: u16 = 0x02;
pub const BPF_STX: u16 = 0x03;
pub const BPF_ALU: u16 = 0x04;
pub const BPF_JMP: u16 = 0x05;
pub const BPF_RET: u16 = 0x06;
pub const BPF_MISC: u16 = 0x07;

// Size modifiers (bits 3..=4).
pub const BPF_W: u16 = 0x00;
pub const BPF_H: u16 = 0x08;
pub const BPF_B: u16 = 0x10;

// Addressing modes (bits 5..=7).
pub const BPF_IMM: u16 = 0x00;
pub const BPF_ABS: u16 = 0x20;
pub const BPF_IND: u16 = 0x40;
pub const BPF_MEM: u16 = 0x60;
pub const BPF_LEN: u16 = 0x80;
pub const BPF_MSH: u16 = 0xA0;

// ALU operations (bits 4..=7).
pub const BPF_ADD: u16 = 0x00;
pub const BPF_SUB: u16 = 0x10;
pub const BPF_MUL: u16 = 0x20;
pub const BPF_DIV: u16 = 0x30;
pub const BPF_OR: u16 = 0x40;
pub const BPF_AND: u16 = 0x50;
pub const BPF_LSH: u16 = 0x60;
pub const BPF_RSH: u16 = 0x70;
pub const BPF_NEG: u16 = 0x80;
pub const BPF_MOD: u16 = 0x90;
pub const BPF_XOR: u16 = 0xA0;

// Jump operations (bits 4..=7).
pub const BPF_JA: u16 = 0x00;
pub const BPF_JEQ: u16 = 0x10;
pub const BPF_JGT: u16 = 0x20;
pub const BPF_JGE: u16 = 0x30;
pub const BPF_JSET: u16 = 0x40;

// Source / return operand (bits 3..=4).
pub const BPF_K: u16 = 0x00;
pub const BPF_X: u16 = 0x08;
pub const BPF_A: u16 = 0x10;

// Misc operations (bits 3..=7).
pub const BPF_TAX: u16 = 0x00;
pub const BPF_TXA: u16 = 0x80;

// Linux `SECCOMP_RET_*` return masks and actions (`uapi/linux/seccomp.h`).
pub const SECCOMP_RET_ACTION_FULL: u32 = 0xFFFF_0000;
pub const SECCOMP_RET_ACTION: u32 = 0x7FFF_0000;
pub const SECCOMP_RET_DATA: u32 = 0x0000_FFFF;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7FF0_0000;
pub const SECCOMP_RET_LOG: u32 = 0x7FFC_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

/// Linux `struct sock_filter` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    pub const fn new(code: u16, jt: u8, jf: u8, k: u32) -> Self {
        Self { code, jt, jf, k }
    }

    pub fn from_le_bytes(raw: [u8; 8]) -> Self {
        Self {
            code: u16::from_le_bytes([raw[0], raw[1]]),
            jt: raw[2],
            jf: raw[3],
            k: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        }
    }
}

/// Linux `struct seccomp_data` (64 bytes, x86_64 little-endian).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

const _: () = assert!(core::mem::size_of::<SockFilter>() == 8);
const _: () = assert!(core::mem::size_of::<SeccompData>() == 64);

impl SeccompData {
    /// Reads an aligned 32-bit word at byte offset `offset` (`0..64`, multiple of 4).
    #[inline]
    pub fn read_word(&self, offset: u32) -> u32 {
        match offset {
            0 => self.nr as u32,
            4 => self.arch,
            8 => self.instruction_pointer as u32,
            12 => (self.instruction_pointer >> 32) as u32,
            16..=60 if (offset & 3) == 0 => {
                let rel = (offset - 16) as usize;
                let arg = self.args[rel / 8];
                if (rel & 4) == 0 {
                    arg as u32
                } else {
                    (arg >> 32) as u32
                }
            }
            _ => 0,
        }
    }
}

/// Static verification error codes mapped to Linux `errno` (`-EINVAL` or `-ENOMEM`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpfError {
    EmptyProgram,
    TooManyInstructions,
    ChainLimitExceeded,
    MissingReturn,
    InvalidOpcode,
    OutOfBoundsData,
    UnalignedData,
    OutOfBoundsScratch,
    UninitializedScratch,
    DivisionByZero,
    InvalidShift,
    InvalidJump,
}

impl BpfError {
    pub const fn to_errno(self) -> i64 {
        match self {
            Self::ChainLimitExceeded => -12, // -ENOMEM (Linux seccomp_attach_filter)
            _ => -22,                        // -EINVAL
        }
    }
}

/// Statically verifies a cBPF `seccomp` program for bounded termination and memory safety.
pub fn verify_filter(insns: &[SockFilter]) -> Result<(), BpfError> {
    let len = insns.len();
    if len == 0 {
        return Err(BpfError::EmptyProgram);
    }
    if len > BPF_MAXINSNS {
        return Err(BpfError::TooManyInstructions);
    }

    let last = insns[len - 1].code;
    if last != (BPF_RET | BPF_K) && last != (BPF_RET | BPF_A) {
        return Err(BpfError::MissingReturn);
    }

    // Forward-only CFG: an M[] slot must be initialized on every incoming edge.
    // Unreachable paths contribute the identity mask to intersections.
    let mut incoming = alloc::vec![u16::MAX; len];
    let mut initialized = 0u16;
    for (pc, insn) in insns.iter().enumerate() {
        initialized &= incoming[pc];
        let target = |delta: u32| {
            pc.checked_add(1)
                .and_then(|next| next.checked_add(delta as usize))
                .filter(|&dest| dest < len)
                .ok_or(BpfError::InvalidJump)
        };
        let k = insn.k;
        match insn.code {
            c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                if k >= SECCOMP_DATA_LEN {
                    return Err(BpfError::OutOfBoundsData);
                }
                if (k & 3) != 0 {
                    return Err(BpfError::UnalignedData);
                }
            }
            c if c == (BPF_LD | BPF_W | BPF_LEN) || c == (BPF_LDX | BPF_W | BPF_LEN) => {}
            c if c == (BPF_LD | BPF_IMM) || c == (BPF_LDX | BPF_IMM) => {}
            c if c == (BPF_LD | BPF_MEM)
                || c == (BPF_LDX | BPF_MEM)
                || c == BPF_ST
                || c == BPF_STX =>
            {
                if (k as usize) >= BPF_MEMWORDS {
                    return Err(BpfError::OutOfBoundsScratch);
                }
                let bit = 1u16 << k;
                if matches!(c, BPF_ST | BPF_STX) {
                    initialized |= bit;
                } else if initialized & bit == 0 {
                    return Err(BpfError::UninitializedScratch);
                }
            }
            c if c == (BPF_ALU | BPF_ADD | BPF_K)
                || c == (BPF_ALU | BPF_ADD | BPF_X)
                || c == (BPF_ALU | BPF_SUB | BPF_K)
                || c == (BPF_ALU | BPF_SUB | BPF_X)
                || c == (BPF_ALU | BPF_MUL | BPF_K)
                || c == (BPF_ALU | BPF_MUL | BPF_X)
                || c == (BPF_ALU | BPF_OR | BPF_K)
                || c == (BPF_ALU | BPF_OR | BPF_X)
                || c == (BPF_ALU | BPF_AND | BPF_K)
                || c == (BPF_ALU | BPF_AND | BPF_X)
                || c == (BPF_ALU | BPF_XOR | BPF_K)
                || c == (BPF_ALU | BPF_XOR | BPF_X)
                || c == (BPF_ALU | BPF_NEG) => {}
            c if c == (BPF_ALU | BPF_DIV | BPF_K) || c == (BPF_ALU | BPF_MOD | BPF_K) => {
                if k == 0 {
                    return Err(BpfError::DivisionByZero);
                }
            }
            c if c == (BPF_ALU | BPF_DIV | BPF_X) || c == (BPF_ALU | BPF_MOD | BPF_X) => {}
            c if c == (BPF_ALU | BPF_LSH | BPF_K) || c == (BPF_ALU | BPF_RSH | BPF_K) => {
                if k >= 32 {
                    return Err(BpfError::InvalidShift);
                }
            }
            c if c == (BPF_ALU | BPF_LSH | BPF_X) || c == (BPF_ALU | BPF_RSH | BPF_X) => {}
            c if c == (BPF_JMP | BPF_JA) => {
                // Reject wraparound/backwards jumps and out-of-range targets.
                incoming[target(k)?] &= initialized;
                initialized = u16::MAX;
            }
            c if c == (BPF_JMP | BPF_JEQ | BPF_K)
                || c == (BPF_JMP | BPF_JEQ | BPF_X)
                || c == (BPF_JMP | BPF_JGT | BPF_K)
                || c == (BPF_JMP | BPF_JGT | BPF_X)
                || c == (BPF_JMP | BPF_JGE | BPF_K)
                || c == (BPF_JMP | BPF_JGE | BPF_X)
                || c == (BPF_JMP | BPF_JSET | BPF_K)
                || c == (BPF_JMP | BPF_JSET | BPF_X) =>
            {
                incoming[target(u32::from(insn.jt))?] &= initialized;
                incoming[target(u32::from(insn.jf))?] &= initialized;
                initialized = u16::MAX;
            }
            c if c == (BPF_RET | BPF_K) || c == (BPF_RET | BPF_A) => initialized = u16::MAX,
            c if c == (BPF_MISC | BPF_TAX)
                || c == (BPF_MISC | BPF_TXA) => {}
            _ => return Err(BpfError::InvalidOpcode),
        }
    }

    Ok(())
}

/// Immutable, reference-counted node in a process/thread's stacked seccomp-bpf filter chain.
#[derive(Debug)]
pub struct SeccompFilter {
    insns: Vec<SockFilter>,
    prev: Option<Arc<SeccompFilter>>,
    total_insns: usize,
    pub depth: usize,
}

// Thousands of tiny filters fit within the budget. Release unique tails
// iteratively even when two CPUs concurrently release the last references.
impl Drop for SeccompFilter {
    fn drop(&mut self) {
        let mut next = self.prev.take();
        while let Some(mut node) = next.and_then(Arc::into_inner) {
            next = node.prev.take();
        }
    }
}

/// Verification can allocate and walk 4096 instructions. Do this before
/// serializing TSYNC. Only this module can construct a verified program.
pub(super) struct VerifiedProgram(Vec<SockFilter>);

impl VerifiedProgram {
    pub(super) fn verify(insns: Vec<SockFilter>) -> Result<Self, BpfError> {
        verify_filter(&insns)?;
        Ok(Self(insns))
    }

    pub(super) fn attach(self, prev: Option<Arc<SeccompFilter>>) -> Result<Arc<SeccompFilter>, BpfError> {
        // Linux charges four instructions per *previous* program in the path.
        let prev_total = prev.as_ref().map_or(0, |p| p.total_insns + 4);
        let total_insns = prev_total + self.0.len();
        if total_insns > MAX_INSNS_PER_PATH {
            return Err(BpfError::ChainLimitExceeded);
        }
        let depth = prev.as_ref().map_or(1, |p| p.depth + 1);
        Ok(Arc::new(SeccompFilter { insns: self.0, prev, total_insns, depth }))
    }
}

impl SeccompFilter {
    pub fn instruction_count(&self) -> usize {
        self.insns.len()
    }

    pub fn new(
        insns: Vec<SockFilter>,
        prev: Option<Arc<SeccompFilter>>,
    ) -> Result<Arc<Self>, BpfError> {
        VerifiedProgram::verify(insns)?.attach(prev)
    }

    /// Evaluates this single verified cBPF filter against `data`.
    pub fn evaluate_one(&self, data: &SeccompData) -> u32 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut mem = [0u32; BPF_MEMWORDS];
        let mut pc: usize = 0;
        let len = self.insns.len();

        while pc < len {
            let insn = self.insns[pc];
            let k = insn.k;
            match insn.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => a = data.read_word(k),
                c if c == (BPF_LD | BPF_W | BPF_LEN) => a = SECCOMP_DATA_LEN,
                c if c == (BPF_LD | BPF_IMM) => a = k,
                c if c == (BPF_LD | BPF_MEM) => a = mem[k as usize],
                c if c == (BPF_LDX | BPF_W | BPF_LEN) => x = SECCOMP_DATA_LEN,
                c if c == (BPF_LDX | BPF_IMM) => x = k,
                c if c == (BPF_LDX | BPF_MEM) => x = mem[k as usize],
                BPF_ST => mem[k as usize] = a,
                BPF_STX => mem[k as usize] = x,
                c if c == (BPF_ALU | BPF_ADD | BPF_K) => a = a.wrapping_add(k),
                c if c == (BPF_ALU | BPF_ADD | BPF_X) => a = a.wrapping_add(x),
                c if c == (BPF_ALU | BPF_SUB | BPF_K) => a = a.wrapping_sub(k),
                c if c == (BPF_ALU | BPF_SUB | BPF_X) => a = a.wrapping_sub(x),
                c if c == (BPF_ALU | BPF_MUL | BPF_K) => a = a.wrapping_mul(k),
                c if c == (BPF_ALU | BPF_MUL | BPF_X) => a = a.wrapping_mul(x),
                c if c == (BPF_ALU | BPF_DIV | BPF_K) => a = a.wrapping_div(k),
                c if c == (BPF_ALU | BPF_DIV | BPF_X) => {
                    if x == 0 {
                        return SECCOMP_RET_KILL_THREAD;
                    }
                    a = a.wrapping_div(x);
                }
                c if c == (BPF_ALU | BPF_MOD | BPF_K) => a = a.wrapping_rem(k),
                c if c == (BPF_ALU | BPF_MOD | BPF_X) => {
                    if x == 0 {
                        return SECCOMP_RET_KILL_THREAD;
                    }
                    a = a.wrapping_rem(x);
                }
                c if c == (BPF_ALU | BPF_OR | BPF_K) => a |= k,
                c if c == (BPF_ALU | BPF_OR | BPF_X) => a |= x,
                c if c == (BPF_ALU | BPF_AND | BPF_K) => a &= k,
                c if c == (BPF_ALU | BPF_AND | BPF_X) => a &= x,
                c if c == (BPF_ALU | BPF_XOR | BPF_K) => a ^= k,
                c if c == (BPF_ALU | BPF_XOR | BPF_X) => a ^= x,
                c if c == (BPF_ALU | BPF_LSH | BPF_K) => a = a.wrapping_shl(k),
                c if c == (BPF_ALU | BPF_LSH | BPF_X) => a = if x >= 32 { 0 } else { a << x },
                c if c == (BPF_ALU | BPF_RSH | BPF_K) => a = a.wrapping_shr(k),
                c if c == (BPF_ALU | BPF_RSH | BPF_X) => a = if x >= 32 { 0 } else { a >> x },
                c if c == (BPF_ALU | BPF_NEG) => a = a.wrapping_neg(),
                c if c == (BPF_JMP | BPF_JA) => {
                    pc += 1 + (k as usize);
                    continue;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    pc += 1 + usize::from(if a == k { insn.jt } else { insn.jf });
                    continue;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_X) => {
                    pc += 1 + usize::from(if a == x { insn.jt } else { insn.jf });
                    continue;
                }
                c if c == (BPF_JMP | BPF_JGT | BPF_K) => {
                    pc += 1 + usize::from(if a > k { insn.jt } else { insn.jf });
                    continue;
                }
                c if c == (BPF_JMP | BPF_JGT | BPF_X) => {
                    pc += 1 + usize::from(if a > x { insn.jt } else { insn.jf });
                    continue;
                }
                c if c == (BPF_JMP | BPF_JGE | BPF_K) => {
                    pc += 1 + usize::from(if a >= k { insn.jt } else { insn.jf });
                    continue;
                }
                c if c == (BPF_JMP | BPF_JGE | BPF_X) => {
                    pc += 1 + usize::from(if a >= x { insn.jt } else { insn.jf });
                    continue;
                }
                c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                    pc += 1 + usize::from(if (a & k) != 0 { insn.jt } else { insn.jf });
                    continue;
                }
                c if c == (BPF_JMP | BPF_JSET | BPF_X) => {
                    pc += 1 + usize::from(if (a & x) != 0 { insn.jt } else { insn.jf });
                    continue;
                }
                c if c == (BPF_RET | BPF_K) => return k,
                c if c == (BPF_RET | BPF_A) => return a,
                c if c == (BPF_MISC | BPF_TAX) => x = a,
                c if c == (BPF_MISC | BPF_TXA) => a = x,
                _ => return SECCOMP_RET_KILL_PROCESS,
            }
            pc += 1;
        }
        SECCOMP_RET_KILL_PROCESS
    }
}

/// Maps unknown BPF return actions fail-closed to `SECCOMP_RET_KILL_PROCESS`.
#[inline]
pub const fn canonicalize_action(raw: u32) -> u32 {
    match raw & SECCOMP_RET_ACTION_FULL {
        SECCOMP_RET_KILL_PROCESS
        | SECCOMP_RET_KILL_THREAD
        | SECCOMP_RET_TRAP
        | SECCOMP_RET_ERRNO
        | SECCOMP_RET_TRACE
        | SECCOMP_RET_LOG
        | SECCOMP_RET_ALLOW => raw,
        _ => SECCOMP_RET_KILL_PROCESS,
    }
}

/// Evaluates an entire filter chain from newest to oldest, returning the most restrictive action.
/// Ties are won by the most recently installed filter (matching Linux `seccomp_run_filters`).
pub fn evaluate_chain(head: &SeccompFilter, data: &SeccompData) -> u32 {
    let mut best = SECCOMP_RET_ALLOW;
    let mut best_rank = (best & SECCOMP_RET_ACTION_FULL) as i32;
    let mut cursor: Option<&SeccompFilter> = Some(head);

    while let Some(node) = cursor {
        let cur = canonicalize_action(node.evaluate_one(data));
        let rank = (cur & SECCOMP_RET_ACTION_FULL) as i32;
        if rank < best_rank {
            best = cur;
            best_rank = rank;
        }
        cursor = node.prev.as_deref();
    }
    best
}

/// Returns `true` iff `ancestor` is `None` or points (`Arc::ptr_eq`) to a node in `descendant`'s chain.
pub fn is_ancestor(
    ancestor: &Option<Arc<SeccompFilter>>,
    descendant: &Option<Arc<SeccompFilter>>,
) -> bool {
    let Some(target) = ancestor.as_ref() else {
        return true;
    };
    let mut cursor = descendant.as_ref();
    while let Some(node) = cursor {
        if Arc::ptr_eq(target, node) {
            return true;
        }
        cursor = node.prev.as_ref();
    }
    false
}
