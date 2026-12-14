#![forbid(unsafe_code)]

use alloc::{collections::BTreeSet, vec::Vec};
use ostd::mm::{check_and_clear_pte_dirty_in_cr3, VmSpaceToken};

use super::{Ordering, PageCacheKey, SharedMapping, PAGE_CACHE, PAGE_SIZE, PC_WRITEBACKS};

pub(super) fn matching_probes(
    mappings: &[SharedMapping],
    cr3: Option<VmSpaceToken>,
    start: u64,
    end: u64,
) -> Vec<(VmSpaceToken, u64, PageCacheKey)> {
    let mut probes = Vec::new();
    for m in mappings {
        if cr3.is_some_and(|token| token != m.cr3) {
            continue;
        }
        let first = start.saturating_sub(m.vaddr) as usize / PAGE_SIZE;
        let last = if end == 0 {
            m.len
        } else {
            m.len.min(end.saturating_sub(m.vaddr) as usize)
        };
        for i in first..last.div_ceil(PAGE_SIZE) {
            probes.push((
                m.cr3,
                m.vaddr + (i * PAGE_SIZE) as u64,
                PageCacheKey {
                    dev_id: m.dev_id,
                    inode_id: m.inode_id,
                    generation: m.generation,
                    page_index: m.base_page_idx + i as u64,
                },
            ));
        }
    }
    probes
}

fn harvest_dirty(probes: Vec<(VmSpaceToken, u64, PageCacheKey)>) {
    for (cr3, va, key) in probes {
        if check_and_clear_pte_dirty_in_cr3(cr3, va) {
            if let Some(entry) = PAGE_CACHE.lock().entries.get_mut(&key) {
                entry.dirty = true;
            }
        }
    }
}

/// Flushes dirty cached pages serialized per-inode via `lock_io_coherence` against `write_ext2_node`
/// so delayed writebacks can never overwrite newer `sys_write` data (`L12-17`).
pub(super) fn flush_keys(filter: Option<&BTreeSet<PageCacheKey>>) -> Result<u64, i64> {
    if ostd::sync::current_cpu_irq_depth() != 0 {
        return Err(-11);
    }
    let dirty_keys: Vec<_> = PAGE_CACHE
        .lock()
        .entries
        .iter()
        .filter(|(key, entry)| entry.dirty && filter.is_none_or(|keys| keys.contains(key)))
        .map(|(&key, _)| key)
        .collect();
    let mut written = 0;
    let mut error = None;
    for key in dirty_keys {
        let _coherence = super::lock_io_coherence(key.dev_id, key.inode_id);
        let mut page = [0; PAGE_SIZE];
        let backing = {
            let mut state = PAGE_CACHE.lock();
            // A PTE can become dirty again after unlink, rename or truncate.
            // Old mappings remain readable but must never write into a reused path.
            if key.dev_id != super::DEV_EXT2
                && state.fat_generation(key.dev_id, key.inode_id) != key.generation
            {
                if let Some(entry) = state.entries.get_mut(&key) {
                    entry.dirty = false;
                }
                continue;
            }
            let Some(entry) = state.entries.get_mut(&key) else {
                continue;
            };
            if !entry.dirty {
                continue;
            }
            entry.frame.read_bytes(0, &mut page).map_err(|_| -5i64)?;
            entry.dirty = false;
            (entry.backing.clone(), entry.frame.clone())
        };
        if let Err(e) = backing
            .0
            .write_page(key.page_index as usize * PAGE_SIZE, &page)
        {
            if let Some(entry) = PAGE_CACHE.lock().entries.get_mut(&key) {
                entry.dirty = true;
            }
            error.get_or_insert(e);
        } else {
            written += 1;
            PC_WRITEBACKS.fetch_add(1, Ordering::Relaxed);
        }
    }
    error.map_or(Ok(written), Err)
}

pub fn sync_range(
    cr3: VmSpaceToken,
    addr: u64,
    len: usize,
    sync_device: bool,
) -> Result<u64, i64> {
    let _vm = super::lock_vm_operations();
    sync_range_locked(cr3, addr, len, sync_device)
}

pub(super) fn sync_range_locked(
    cr3: VmSpaceToken,
    addr: u64,
    len: usize,
    sync_device: bool,
) -> Result<u64, i64> {
    let (keys, probes) = {
        let state = PAGE_CACHE.lock();
        let end = if len == 0 { 0 } else { addr + len as u64 };
        let keys: BTreeSet<_> = matching_probes(&state.mappings, Some(cr3), addr, end)
            .into_iter()
            .map(|(_, _, key)| key)
            .collect();
        let mut probes = matching_probes(&state.mappings, None, 0, 0);
        probes.retain(|(_, _, key)| keys.contains(key));
        (keys, probes)
    };
    harvest_dirty(probes);
    let count = flush_keys(Some(&keys))?;
    if sync_device {
        ostd::storage::flush_all_caches().map_err(|_| -5i64)?;
    }
    Ok(count)
}

pub fn sync_all_dirty() -> Result<(), i64> {
    let _vm = super::lock_vm_operations();
    let probes = matching_probes(&PAGE_CACHE.lock().mappings, None, 0, 0);
    harvest_dirty(probes);
    flush_keys(None)?;
    super::reclaim_orphans();
    Ok(())
}
