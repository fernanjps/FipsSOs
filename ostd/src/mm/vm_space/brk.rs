//! Dynamic User Heap (`sys_brk`) Manager (`ostd::mm::vm_space::brk`).

use super::super::{VirtAddr, PAGE_SIZE};
use super::{
    map_user_segment, unmap_user_pages_checked, with_active_vm_space, USER_HEAP_BASE_VADDR,
    USER_HEAP_MAX_VADDR,
};
use crate::sync::IoMutex;

static BRK_LOCK: IoMutex<()> = IoMutex::new(());

/// Resets the logical `sys_brk` program break of the active `CR3` `ProcessVmSpace` back to
/// `USER_HEAP_BASE_VADDR` (`0x0200_0000`) when launching a fresh process image.
pub fn reset_user_brk() {
    let _brk = BRK_LOCK.lock();
    with_active_vm_space(|space| {
        space.current_brk = USER_HEAP_BASE_VADDR;
        space.mapped_brk_end = USER_HEAP_BASE_VADDR;
    });
}

/// Implements the Linux `sys_brk` (`12`) dynamic User Heap manager in the active `CR3`
/// `ProcessVmSpace` starting at `USER_HEAP_BASE_VADDR` (`0x0000_0000_0200_0000`):
/// - Serialized across threads via `BRK_LOCK` to prevent `mapped_brk_end` TOCTOU races.
/// - Maps required 4 KiB pages on expansion (`R+W+NX`) and unmaps released tail pages on shrink.
pub fn expand_user_brk(new_addr: VirtAddr) -> VirtAddr {
    let _brk = BRK_LOCK.lock();
    let (current, mapped_end) =
        with_active_vm_space(|space| (space.current_brk, space.mapped_brk_end));
    if new_addr == 0 {
        return current;
    }
    if !(USER_HEAP_BASE_VADDR..=USER_HEAP_MAX_VADDR).contains(&new_addr) {
        return current;
    }

    let required_end = (new_addr + (PAGE_SIZE as u64) - 1) & !((PAGE_SIZE as u64) - 1);
    if required_end > mapped_end {
        let delta_bytes = (required_end - mapped_end) as usize;
        if map_user_segment(mapped_end, delta_bytes, true, false).is_err() {
            return current;
        }
        let total_mapped = (required_end - USER_HEAP_BASE_VADDR) as usize;
        with_active_vm_space(|space| {
            space.mapped_brk_end = required_end;
            space.upsert_region(USER_HEAP_BASE_VADDR, total_mapped, true, true, false);
            space.current_brk = new_addr;
        });
    } else if required_end < mapped_end {
        let shrink_bytes = (mapped_end - required_end) as usize;
        if unmap_user_pages_checked(required_end, shrink_bytes).is_err() {
            return current;
        }
        with_active_vm_space(|space| {
            space.mapped_brk_end = required_end;
            if required_end > USER_HEAP_BASE_VADDR {
                let total_mapped = (required_end - USER_HEAP_BASE_VADDR) as usize;
                space.upsert_region(USER_HEAP_BASE_VADDR, total_mapped, true, true, false);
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
    if new_addr == 0 || !(USER_HEAP_BASE_VADDR..=USER_HEAP_MAX_VADDR).contains(&new_addr) {
        return 0;
    }
    let _brk = BRK_LOCK.lock();
    let mapped_end = with_active_vm_space(|space| space.mapped_brk_end);
    if new_addr > mapped_end {
        let required_end = (new_addr + (PAGE_SIZE as u64) - 1) & !((PAGE_SIZE as u64) - 1);
        ((required_end - mapped_end) as usize) / PAGE_SIZE
    } else {
        0
    }
}
