#![forbid(unsafe_code)]
//! Pure x86_64 leaf PTE permission transition logic enforcing W^X (`RW <-> RX <-> PROT_NONE`)
//! for `sys_mprotect` (`ostd::mm::vm_space::wx_policy`).

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_COW: u64 = 1 << 9;
pub const PTE_PROT_NONE: u64 = 1 << 54;
pub const PTE_CAP_RO: u64 = 1 << 56;
pub const PTE_CAP_NX: u64 = 1 << 57;
pub const PTE_NX_BIT: u64 = 1 << 63;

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
        return Err("Proteccion denegada por capacidad de mapeo");
    }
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
    Ok((entry & !clear_bits) | set_bits)
}
