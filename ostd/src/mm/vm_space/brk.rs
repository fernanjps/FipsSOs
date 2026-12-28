//! Dynamic User Heap (`sys_brk`) Manager (`ostd::mm::vm_space::brk`).

use super::super::{VirtAddr, PAGE_SIZE};
use super::{
    map_user_segment, unmap_user_pages_checked, with_active_vm_space, USER_HEAP_BASE_VADDR,
    USER_HEAP_MAX_VADDR, USER_SPACE_MAX_VADDR,
};
use crate::sync::IoMutex;

static BRK_LOCK: IoMutex<()> = IoMutex::new(());

#[inline]
fn brk_upper_limit(brk_base: VirtAddr) -> VirtAddr {
    if brk_base <= USER_HEAP_BASE_VADDR {
        USER_HEAP_MAX_VADDR
    } else {
        brk_base
            .saturating_add(USER_HEAP_MAX_VADDR - USER_HEAP_BASE_VADDR)
            .min(USER_SPACE_MAX_VADDR)
    }
}

/// Resets the logical `sys_brk` program break of the active `CR3` `ProcessVmSpace` back to
/// `USER_HEAP_BASE_VADDR` (`0x0200_0000`) when launching a fresh process image.
pub fn reset_user_brk() {
    set_user_brk_base(USER_HEAP_BASE_VADDR);
}

/// Configures the dynamic `brk` base after loading an ELF binary so large PIE images (>2 MiB)
/// never collide with a static heap base (`L12-04`).
pub fn set_user_brk_base(min_base: VirtAddr) {
    let aligned = (min_base.saturating_add((PAGE_SIZE as u64) - 1)) & !((PAGE_SIZE as u64) - 1);
    let base = aligned.max(USER_HEAP_BASE_VADDR).min(USER_SPACE_MAX_VADDR - PAGE_SIZE as u64);
    let _brk = BRK_LOCK.lock();
    with_active_vm_space(|space| {
        space.brk_base = base;
        space.current_brk = base;
        space.mapped_brk_end = base;
    });
}

/// Implements the Linux `sys_brk` (`12`) dynamic User Heap manager in the active `CR3`
/// `ProcessVmSpace` starting at `space.brk_base`:
/// - Serialized across threads via `BRK_LOCK` to prevent `mapped_brk_end` TOCTOU races.
/// - Maps required 4 KiB pages on expansion (`R+W+NX`) and unmaps released tail pages on shrink.
pub fn expand_user_brk(new_addr: VirtAddr) -> VirtAddr {
    let _brk = BRK_LOCK.lock();
    let (brk_base, current, mapped_end) = with_active_vm_space(|space| {
        (space.brk_base, space.current_brk, space.mapped_brk_end)
    });
    let brk_max = brk_upper_limit(brk_base);
    if new_addr == 0 {
        return current;
    }
    if !(brk_base..=brk_max).contains(&new_addr) {
        return current;
    }

    let required_end = (new_addr + (PAGE_SIZE as u64) - 1) & !((PAGE_SIZE as u64) - 1);
    if required_end > mapped_end {
        let delta_bytes = (required_end - mapped_end) as usize;
        if super::has_user_mapping_overlap(mapped_end, delta_bytes)
            || map_user_segment(mapped_end, delta_bytes, true, false).is_err()
        {
            return current;
        }
        let total_mapped = (required_end - brk_base) as usize;
        with_active_vm_space(|space| {
            space.mapped_brk_end = required_end;
            space.upsert_region_typed(
                brk_base,
                total_mapped,
                true,
                true,
                false,
                super::VmaKind::BrkHeap,
                0,
                0,
            );
            space.current_brk = new_addr;
        });
    } else if required_end < mapped_end {
        let shrink_bytes = (mapped_end - required_end) as usize;
        if unmap_user_pages_checked(required_end, shrink_bytes).is_err() {
            return current;
        }
        with_active_vm_space(|space| {
            space.mapped_brk_end = required_end;
            if required_end > brk_base {
                let total_mapped = (required_end - brk_base) as usize;
                space.upsert_region_typed(
                    brk_base,
                    total_mapped,
                    true,
                    true,
                    false,
                    super::VmaKind::BrkHeap,
                    0,
                    0,
                );
            }
            space.current_brk = new_addr;
        });
    } else {
        with_active_vm_space(|space| {
            space.current_brk = new_addr;
        });
    }

    new_addr
}

/// Returns how many additional 4 KiB pages `expand_user_brk(new_addr)` will map.
pub fn brk_additional_pages(new_addr: VirtAddr) -> usize {
    if new_addr == 0 {
        return 0;
    }
    let _brk = BRK_LOCK.lock();
    let (brk_base, mapped_end) =
        with_active_vm_space(|space| (space.brk_base, space.mapped_brk_end));
    let brk_max = brk_upper_limit(brk_base);
    if !(brk_base..=brk_max).contains(&new_addr) {
        return 0;
    }
    if new_addr > mapped_end {
        let required_end = (new_addr + (PAGE_SIZE as u64) - 1) & !((PAGE_SIZE as u64) - 1);
        ((required_end - mapped_end) as usize) / PAGE_SIZE
    } else {
        0
    }
}
