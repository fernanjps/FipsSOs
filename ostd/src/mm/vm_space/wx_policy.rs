#![forbid(unsafe_code)]
//! Pure x86_64 leaf PTE permission transition logic enforcing strict W^X (`RW <-> RX <-> PROT_NONE`),
//! unified capability ceiling bits (`PTE_CAP_RO`, `PTE_CAP_NX`), and two-phase SMP W^X planning
//! (`ostd::mm::vm_space::wx_policy`).

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_COW: u64 = 1 << 9;
/// Capability-enforced No-Execute ceiling (hardware available bit 11, shared with `shared_map`).
pub const PTE_CAP_NX: u64 = 1 << 11;
/// Capability-enforced Read-Only ceiling (hardware available bit 52, shared with `shared_map`).
pub const PTE_CAP_RO: u64 = 1 << 52;
/// `PROT_NONE` marker (hardware available bit 54; paired with `PTE_PRESENT = 0`).
pub const PTE_PROT_NONE: u64 = 1 << 54;
pub const PTE_NX_BIT: u64 = 1 << 63;

/// Planned hardware PTE transition for a single 4 KiB leaf in `sys_mprotect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MprotectPlan {
    pub next_leaf: u64,
    pub intermediate_leaf: u64,
    pub changed: bool,
    pub was_present: bool,
    pub needs_two_phase: bool,
    pub is_downgrade: bool,
}

/// Computes the next 4 KiB leaf PTE for an `mprotect` transition while enforcing strict W^X,
/// capability ceiling bits (`PTE_CAP_RO`, `PTE_CAP_NX`), and preserving frame/dirty/cache bits.
pub fn compute_mprotect_leaf(
    entry: u64,
    readable: bool,
    writable: bool,
    executable: bool,
) -> Result<u64, &'static str> {
    if writable && executable {
        return Err("Violacion W^X en compute_mprotect_leaf");
    }
    if (entry & (PTE_PRESENT | PTE_PROT_NONE)) == 0 {
        return Err("PTE hoja no mapeada al aplicar protect_user_segment");
    }
    if (executable && (entry & PTE_CAP_NX) != 0) || (writable && (entry & PTE_CAP_RO) != 0) {
        return Err("Permisos exceden el mapeo de capacidad");
    }
    Ok(validated_leaf(entry, readable, writable, executable))
}

/// Only after complete preflight under the page lock. Hardware can still set A/D.
pub(super) fn validated_leaf(entry: u64, readable: bool, writable: bool, executable: bool) -> u64 {
    let is_prot_none = !readable && !writable && !executable;
    let (set_bits, clear_bits) = if is_prot_none {
        (
            PTE_USER | PTE_PROT_NONE | PTE_NX_BIT,
            PTE_PRESENT | PTE_WRITABLE | PTE_COW,
        )
    } else {
        (
            PTE_PRESENT
                | PTE_USER
                | if writable { PTE_WRITABLE } else { 0 }
                | if executable { 0 } else { PTE_NX_BIT },
            PTE_PROT_NONE
                | PTE_WRITABLE
                | PTE_NX_BIT
                | PTE_COW, // Explicit mprotect revokes the implicit CoW write grant.
        )
    };
    (entry & !clear_bits) | set_bits
}

/// Plans an `mprotect` transition for a leaf PTE, identifying no-op calls, non-present upgrades,
/// and cross-polarity `RW <-> RX` flips that require a `RO + NX` SMP barrier phase.
pub fn plan_mprotect_leaf(
    entry: u64,
    readable: bool,
    writable: bool,
    executable: bool,
) -> Result<MprotectPlan, &'static str> {
    let next_leaf = compute_mprotect_leaf(entry, readable, writable, executable)?;
    let was_present = (entry & PTE_PRESENT) != 0;
    let was_writable = was_present && (entry & PTE_WRITABLE) != 0;
    let was_executable = was_present && (entry & PTE_NX_BIT) == 0;
    let rw_to_rx = was_writable && executable;
    let rx_to_rw = was_executable && writable;
    let needs_two_phase = rw_to_rx || rx_to_rw;
    let is_downgrade = was_present
        && (!readable || (was_writable && !writable) || (was_executable && !executable));
    let intermediate_leaf = if needs_two_phase {
        // Safe intermediate state: PRESENT | USER | RO | NX (neither writable nor executable).
        compute_mprotect_leaf(entry, true, false, false)?
    } else {
        next_leaf
    };
    Ok(MprotectPlan {
        next_leaf,
        intermediate_leaf,
        changed: next_leaf != entry,
        was_present,
        needs_two_phase,
        is_downgrade,
    })
}

/// Phase one never grants access, even in a mixed range with PROT_NONE pages.
pub(super) fn barrier_leaf(old: u64) -> u64 {
    if old & PTE_PRESENT == 0 { old } else { (old | PTE_NX_BIT) & !(PTE_WRITABLE | PTE_COW) }
}

/// Ignore only hardware accessed/dirty changes. A replacement mapping is never ours to restore.
pub(super) fn restored_leaf(old: u64, current: u64) -> Option<u64> {
    const AD: u64 = (1 << 5) | (1 << 6);
    ((barrier_leaf(old) ^ current) & !AD == 0).then_some(old | (current & AD))
}

pub(super) fn can_commit(old: &[u64], acked: bool, load: impl Fn(usize) -> Option<u64>) -> bool {
    acked && old.iter().enumerate().all(|(i, &entry)| {
        load(i).is_some_and(|actual| restored_leaf(entry, actual).is_some())
    })
}
