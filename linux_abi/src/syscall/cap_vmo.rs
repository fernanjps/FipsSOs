#![forbid(unsafe_code)]

//! Capability VMO commands (`SYS_FIPS_CAP = 501`): paged VMO creation, Zero-Copy map/unmap,
//! info query, and `VMO_MAPPINGS` synchronization with `page_cache::lock_vm_operations()`,
//! `sys_munmap`, `execve`, and container memory cgroups (`L12-08`, `L12-29`).

use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_objects::{max_paged_vmo_bytes, HandleId, HandleTable, KernelObject, Rights, Vmo, VmoUsage};
use ostd::arch::syscall::write_user_bytes;
use ostd::mm::{
    unmap_user_pages_checked,
    vm_space::{map_cap_dma, map_cap_frames},
    VmSpaceToken, PAGE_SIZE,
};
use ostd::sync::SpinLock;

use super::cap_sys::{map_handle_err, PROCESS_CAP_TABLES};

const PROT_WRITE: u64 = 0x2;
const PROT_EXEC: u64 = 0x4;

#[derive(Clone, Copy)]
struct VmoMappingEntry {
    owner_slot: u64,
    cr3: VmSpaceToken,
    vaddr: u64,
    len: usize,
}

static VMO_MAPPINGS: SpinLock<Vec<VmoMappingEntry>> = SpinLock::new(Vec::new());

/// Purges all `VMO_MAPPINGS` tracking entries for an exiting or `execve`-replacing process slot.
pub fn purge_owner_vmo_mappings(owner_slot: u64) {
    let mut maps = VMO_MAPPINGS.lock();
    maps.retain(|m| m.owner_slot != owner_slot);
}

/// Synchronizes `VMO_MAPPINGS` when user space calls `sys_munmap` or `MAP_FIXED` over a mapped VMO range.
pub fn on_munmap_range(cr3: VmSpaceToken, addr: u64, len: usize) {
    let Some(aligned_len) = len.checked_next_multiple_of(PAGE_SIZE) else {
        return;
    };
    let Some(unmap_end) = addr.checked_add(aligned_len as u64) else {
        return;
    };
    let mut maps = VMO_MAPPINGS.lock();
    maps.retain(|m| {
        if m.cr3 != cr3 {
            return true;
        }
        let m_end = m.vaddr.saturating_add(m.len as u64);
        // Keep only non-overlapping entries.
        m_end <= addr || m.vaddr >= unmap_end
    });
}

pub(super) fn cmd_create_paged_vmo(owner: u64, size_bytes: usize, rights_raw: u64) -> i64 {
    if size_bytes == 0 || size_bytes > max_paged_vmo_bytes() {
        return -22; // -EINVAL
    }
    let aligned = size_bytes.div_ceil(PAGE_SIZE) * PAGE_SIZE;
    let pages = aligned / PAGE_SIZE;
    if let Err(e) = crate::container::charge_extra_cgroup_pages(pages) {
        return e;
    }
    let vmo = match Vmo::new_paged_frames(aligned, VmoUsage::ProcessMemory) {
        Ok(v) => v,
        Err(_) => {
            crate::container::uncharge_extra_cgroup_pages(pages);
            return -12; // -ENOMEM
        }
    };
    let rights = Rights::from_bits_truncate(rights_raw as u32);
    let mut map = PROCESS_CAP_TABLES.lock();
    let tbl = map.entry(owner).or_insert_with(HandleTable::new);
    match tbl.try_insert(vmo as Arc<dyn KernelObject>, rights) {
        Ok(hid) => hid.raw() as i64,
        Err(e) => {
            drop(map);
            crate::container::uncharge_extra_cgroup_pages(pages);
            map_handle_err(e)
        }
    }
}

pub(super) fn cmd_map_vmo(owner: u64, vmo_raw: u64, prot: u64, offset: usize, len: usize) -> i64 {
    if len == 0 || (offset % PAGE_SIZE) != 0 {
        return -22; // -EINVAL
    }
    let writable = (prot & PROT_WRITE) != 0;
    let executable = (prot & PROT_EXEC) != 0;
    if executable || prot & !3 != 0 {
        return -13; // -EACCES (strict W^X)
    }
    let req_rights = if writable {
        Rights::MAP | Rights::READ | Rights::WRITE
    } else {
        Rights::MAP | Rights::READ
    };
    // Clone Arc<dyn KernelObject> under PROCESS_CAP_TABLES and release lock before VM operations.
    let obj = {
        let mut map = PROCESS_CAP_TABLES.lock();
        let tbl = map.entry(owner).or_insert_with(HandleTable::new);
        let entry = match tbl.get(HandleId::from_raw(vmo_raw as u32), req_rights) {
            Ok(e) => e,
            Err(e) => return map_handle_err(e),
        };
        if let Err(e) = entry.as_vmo() {
            return map_handle_err(e);
        }
        Arc::clone(entry.object())
    };
    let Some(vmo) = obj.as_vmo() else {
        return -22;
    };
    let Some(aligned_len) = len.checked_next_multiple_of(PAGE_SIZE) else {
        return -22;
    };
    let Some(end) = offset.checked_add(aligned_len) else {
        return -22;
    };
    if end > vmo.size_bytes() {
        return -22; // -EINVAL
    }

    let _vm = crate::vfs::page_cache::lock_vm_operations();
    if let Err(e) = crate::container::check_and_reserve_cgroup_pages(aligned_len / PAGE_SIZE) {
        return e;
    }
    let mapped_res = if let Some(frames) = vmo.paged_frames() {
        let start_pg = offset / PAGE_SIZE;
        let end_pg = start_pg + (aligned_len / PAGE_SIZE);
        map_cap_frames(&frames[start_pg..end_pg], writable)
    } else if let Some(dma) = vmo.try_dma_buffer() {
        map_cap_dma(dma, offset, aligned_len, writable)
    } else {
        return -19; // -ENODEV
    };
    let Ok(vaddr) = mapped_res else {
        return -12; // -ENOMEM
    };

    let cr3 = ostd::mm::active_vm_space_token();
    let mut maps = VMO_MAPPINGS.lock();
    if maps.try_reserve(1).is_err() {
        drop(maps);
        let _ = unmap_user_pages_checked(vaddr, aligned_len);
        return -12;
    }
    maps.push(VmoMappingEntry {
        owner_slot: owner,
        cr3,
        vaddr,
        len: aligned_len,
    });
    drop(maps);
    crate::container::refresh_current_container_pages();
    vaddr as i64
}

pub(super) fn cmd_unmap_vmo(owner: u64, vaddr: u64, len: usize) -> i64 {
    if len == 0 || (vaddr & 0xFFF) != 0 {
        return -22; // -EINVAL
    }
    let Some(aligned_len) = len.checked_next_multiple_of(PAGE_SIZE) else {
        return -22;
    };
    let _vm = crate::vfs::page_cache::lock_vm_operations();
    let cr3 = ostd::mm::active_vm_space_token();
    let found = {
        let mut maps = VMO_MAPPINGS.lock();
        if let Some(pos) = maps.iter().position(|m| {
            m.owner_slot == owner && m.cr3 == cr3 && m.vaddr == vaddr && m.len == aligned_len
        }) {
            maps.remove(pos);
            true
        } else {
            false
        }
    };
    if !found {
        return -22; // -EINVAL
    }
    let res = match unmap_user_pages_checked(vaddr, aligned_len) {
        Ok(true) => 0,
        Ok(false) => -5, // hardware invalidation timed out; frames were quarantined
        Err(_) => -22,
    };
    crate::container::refresh_current_container_pages();
    res
}

pub(super) fn cmd_vmo_info(owner: u64, vmo_raw: u64, out_size_ptr: u64) -> i64 {
    if out_size_ptr == 0 {
        return -14; // -EFAULT
    }
    let sz = {
        let mut map = PROCESS_CAP_TABLES.lock();
        let tbl = map.entry(owner).or_insert_with(HandleTable::new);
        let entry = match tbl.get(HandleId::from_raw(vmo_raw as u32), Rights::READ | Rights::MAP) {
            Ok(e) => e,
            Err(e) => return map_handle_err(e),
        };
        let vmo = match entry.as_vmo() {
            Ok(v) => v,
            Err(e) => return map_handle_err(e),
        };
        vmo.size_bytes() as u64
    };
    if write_user_bytes(out_size_ptr, &sz.to_le_bytes()).is_err() {
        return -14; // -EFAULT
    }
    0
}
