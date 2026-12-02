#![forbid(unsafe_code)]

//! Page Cache Unificada de 4 KiB Compartida con `mmap(MAP_SHARED)` y `msync` (`linux_abi::vfs::page_cache`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use ostd::mm::{
    check_and_clear_pte_dirty_in_cr3, frame_refcount, map_shared_frames_to_user,
    unmap_user_pages_checked, VmFrame, VmSpaceToken, PAGE_SIZE,
};
use ostd::sync::SpinLock;

pub const DEV_EXT2: u32 = 1;
pub const DEV_FAT0: u32 = 2;
pub const DEV_NVME0: u32 = 3;

static PC_HITS: AtomicU64 = AtomicU64::new(0);
static PC_MISSES: AtomicU64 = AtomicU64::new(0);
static PC_WRITEBACKS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct PageCacheKey {
    pub dev_id: u32,
    pub inode_id: u64,
    pub page_index: u64,
}

#[derive(Clone)]
pub struct PageCacheEntry {
    frame: Arc<VmFrame>,
    pub dirty: bool,
    pub quarantined: bool,
    pub file_path: String,
    pub file_size: usize,
}

#[derive(Clone)]
struct SharedMapping {
    cr3: VmSpaceToken,
    vaddr: u64,
    len: usize,
    dev_id: u32,
    inode_id: u64,
    base_page_idx: u64,
}

struct PageCacheState {
    entries: BTreeMap<PageCacheKey, PageCacheEntry>,
    mappings: Vec<SharedMapping>,
}

impl PageCacheState {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            mappings: Vec::new(),
        }
    }
}

static PAGE_CACHE: SpinLock<PageCacheState> = SpinLock::new(PageCacheState::new());

#[derive(Debug, Clone, Copy, Default)]
pub struct PageCacheStats {
    pub pages: usize,
    pub hits: u64,
    pub misses: u64,
    pub dirty: usize,
    pub writebacks: u64,
}

fn fnv1a_path_ino(path: &str) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    for &b in path.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01B3u64);
    }
    h.max(1)
}

/// Identifies `(dev_id, inode_id, file_size)` for Page Cache-eligible regular files (`ext2` & `FAT32`).
pub fn resolve_cache_identity(file_path: &str) -> Option<(u32, u64, usize)> {
    if crate::ext2::split_ext2_path(file_path).is_some() {
        let st = crate::ext2::stat_path(file_path).ok()?;
        if (st.mode & crate::ext2::superblock::EXT2_S_IFMT) == crate::ext2::superblock::EXT2_S_IFDIR {
            return None;
        }
        return Some((DEV_EXT2, st.ino as u64, st.size as usize));
    }
    if crate::fat32::is_fat32_path(file_path) {
        let (is_dir, sz) = crate::fat32::stat_path(file_path)?;
        if is_dir {
            return None;
        }
        let dev_id = if file_path.starts_with("/mnt/nvme0") { DEV_NVME0 } else if file_path.starts_with("/mnt/usb0") { 4 } else { DEV_FAT0 };
        return Some((dev_id, fnv1a_path_ino(file_path), sz));
    }
    None
}

fn read_backing_page(dev_id: u32, file_path: &str, page_idx: u64) -> Result<([u8; PAGE_SIZE], usize), i64> {
    let mut page = [0u8; PAGE_SIZE];
    let offset = (page_idx as usize).saturating_mul(PAGE_SIZE);
    if dev_id == DEV_EXT2 {
        let st = crate::ext2::stat_path(file_path)?;
        let _ = crate::ext2::read_file(file_path, offset, &mut page)?;
        return Ok((page, st.size as usize));
    }
    let data = crate::fat32::read_file(file_path).map_err(|_| -2i64)?;
    let fsize = data.len();
    if offset < fsize {
        let take = (fsize - offset).min(PAGE_SIZE);
        page[..take].copy_from_slice(&data[offset..offset + take]);
    }
    Ok((page, fsize))
}

fn write_backing_page(
    dev_id: u32,
    inode_id: u64,
    file_path: &str,
    page_idx: u64,
    page: &[u8; PAGE_SIZE],
    file_size: usize,
) -> Result<(), i64> {
    let offset = (page_idx as usize).saturating_mul(PAGE_SIZE);
    let write_len = if file_size > offset {
        (file_size - offset).min(PAGE_SIZE)
    } else {
        0
    };
    if write_len == 0 {
        return Ok(());
    }
    if dev_id == DEV_EXT2 {
        crate::ext2::write_inode_data_by_ino(inode_id as u32, offset, &page[..write_len])?;
        return Ok(());
    }
    let mut existing = crate::fat32::read_file(file_path).unwrap_or_default();
    let req_end = offset.saturating_add(write_len);
    if existing.len() < req_end {
        existing.resize(req_end, 0);
    }
    existing[offset..req_end].copy_from_slice(&page[..write_len]);
    crate::fat32::write_file(file_path, &existing).map_err(|_| -5i64)
}

/// Fetches or populates a 4 KiB physical frame inside Page Cache for `(dev_id, inode_id, page_idx)`.
fn get_or_load_page(
    dev_id: u32,
    inode_id: u64,
    page_idx: u64,
    file_path: &str,
    min_size: usize,
) -> Result<Arc<VmFrame>, i64> {
    let key = PageCacheKey {
        dev_id,
        inode_id,
        page_index: page_idx,
    };
    {
        let mut st = PAGE_CACHE.lock();
        if let Some(entry) = st.entries.get_mut(&key) {
            if min_size > entry.file_size {
                entry.file_size = min_size;
            }
            PC_HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(Arc::clone(&entry.frame));
        }
    }

    let (page_bytes, disk_size) = read_backing_page(dev_id, file_path, page_idx)?;
    let frame = Arc::new(VmFrame::allocate().map_err(|_| -12i64)?);
    frame.write_bytes(0, &page_bytes).map_err(|_| -5i64)?;

    let mut st = PAGE_CACHE.lock();
    if let Some(existing) = st.entries.get_mut(&key) {
        if min_size > existing.file_size {
            existing.file_size = min_size;
        }
        PC_HITS.fetch_add(1, Ordering::Relaxed);
        return Ok(Arc::clone(&existing.frame));
    }
    PC_MISSES.fetch_add(1, Ordering::Relaxed);
    st.entries.insert(
        key,
        PageCacheEntry {
            frame: Arc::clone(&frame),
            dirty: false,
            quarantined: false,
            file_path: String::from(file_path),
            file_size: disk_size.max(min_size),
        },
    );
    Ok(frame)
}

/// Maps `MAP_SHARED` file pages directly into active Ring 3 CR3 via Page Cache physical frames.
pub fn map_file_shared(
    target_vaddr: u64,
    len: usize,
    writable: bool,
    executable: bool,
    file_path: &str,
    offset: usize,
) -> Result<u64, i64> {
    if len == 0 || (offset % PAGE_SIZE) != 0 {
        return Err(-22);
    }
    let (dev_id, inode_id, disk_sz) = resolve_cache_identity(file_path).ok_or(-19i64)?;
    let base_page_idx = (offset / PAGE_SIZE) as u64;
    let num_pages = len.div_ceil(PAGE_SIZE);

    let mut frames = Vec::with_capacity(num_pages);
    for i in 0..num_pages {
        frames.push(get_or_load_page(
            dev_id,
            inode_id,
            base_page_idx + i as u64,
            file_path,
            disk_sz,
        )?);
    }

    let mapped_vaddr = map_shared_frames_to_user(target_vaddr, &frames, writable, executable)
        .map_err(|_| -12i64)?;
    let aligned_len = num_pages * PAGE_SIZE;
    let cr3 = ostd::mm::active_vm_space_token();

    {
        let mut st = PAGE_CACHE.lock();
        if target_vaddr != 0 {
            trim_mappings_for_range(
                &mut st.mappings,
                cr3,
                mapped_vaddr,
                mapped_vaddr.saturating_add(aligned_len as u64),
            );
        }
        st.mappings.push(SharedMapping {
            cr3,
            vaddr: mapped_vaddr,
            len: aligned_len,
            dev_id,
            inode_id,
            base_page_idx,
        });
    }

    Ok(mapped_vaddr)
}

fn trim_mappings_for_range(mappings: &mut Vec<SharedMapping>, cr3: VmSpaceToken, start: u64, end: u64) {
    if start >= end {
        return;
    }
    let mut updated = Vec::with_capacity(mappings.len());
    for m in mappings.drain(..) {
        let m_end = m.vaddr.saturating_add(m.len as u64);
        if m.cr3 != cr3 || m_end <= start || m.vaddr >= end {
            updated.push(m);
            continue;
        }
        if m.vaddr < start {
            updated.push(SharedMapping {
                len: (start - m.vaddr) as usize,
                ..m
            });
        }
        if m_end > end {
            let skip_pages = (end - m.vaddr) / (PAGE_SIZE as u64);
            updated.push(SharedMapping {
                vaddr: end,
                len: (m_end - end) as usize,
                base_page_idx: m.base_page_idx + skip_pages,
                ..m
            });
        }
    }
    *mappings = updated;
}

/// Duplicates parent's `SharedMapping` metadata into `child_cr3` after `clone_user_vm_space`.
pub fn clone_shared_mappings_for_fork(parent_cr3: VmSpaceToken, child_cr3: VmSpaceToken) {
    let mut st = PAGE_CACHE.lock();
    let mut cloned = Vec::new();
    for m in &st.mappings {
        if m.cr3 == parent_cr3 {
            let mut c = m.clone();
            c.cr3 = child_cr3;
            cloned.push(c);
        }
    }
    st.mappings.extend(cloned);
}

fn any_mapping_covers(mappings: &[SharedMapping], key: PageCacheKey) -> bool {
    for m in mappings {
        if m.dev_id == key.dev_id && m.inode_id == key.inode_id {
            let pages = (m.len / PAGE_SIZE) as u64;
            if key.page_index >= m.base_page_idx && key.page_index < m.base_page_idx + pages {
                return true;
            }
        }
    }
    false
}

fn reclaim_unreferenced_clean_locked(st: &mut PageCacheState) {
    st.mappings.retain(|m| ostd::scheduler::is_vm_space_referenced(m.cr3));
    let mut to_remove = Vec::new();
    for (&key, entry) in &st.entries {
        if !entry.quarantined
            && !entry.dirty
            && !any_mapping_covers(&st.mappings, key)
            && Arc::strong_count(&entry.frame) == 1
            && frame_refcount(entry.frame.paddr()) <= 1
        {
            to_remove.push(key);
        }
    }
    for key in to_remove {
        st.entries.remove(&key);
    }
}

pub fn reclaim_orphans() {
    let mut st = PAGE_CACHE.lock();
    reclaim_unreferenced_clean_locked(&mut st);
}

fn matching_probes(
    mappings: &[SharedMapping],
    filter_cr3: Option<VmSpaceToken>,
    start: u64,
    end: u64,
) -> Vec<(VmSpaceToken, u64, PageCacheKey)> {
    let mut out = Vec::new();
    for m in mappings {
        if filter_cr3.is_some_and(|c| c != m.cr3)
            || (end != 0 && (m.vaddr >= end || m.vaddr + m.len as u64 <= start))
        {
            continue;
        }
        for i in 0..(m.len / PAGE_SIZE) {
            let va = m.vaddr + ((i * PAGE_SIZE) as u64);
            if end == 0 || (va >= start && va < end) {
                let key = PageCacheKey {
                    dev_id: m.dev_id,
                    inode_id: m.inode_id,
                    page_index: m.base_page_idx + i as u64,
                };
                out.push((m.cr3, va, key));
            }
        }
    }
    out
}

/// Inspects `PTE_DIRTY` across matching live `SharedMapping` entries without holding `PAGE_CACHE` during TLB shootdowns.
fn harvest_pte_dirty(filter_cr3: Option<VmSpaceToken>, start: u64, end: u64, include_peers: bool) {
    let probes: Vec<(VmSpaceToken, u64, PageCacheKey)> = {
        let mut st = PAGE_CACHE.lock();
        st.mappings.retain(|m| ostd::scheduler::is_vm_space_referenced(m.cr3));
        let base = matching_probes(&st.mappings, filter_cr3, start, end);
        if include_peers && !base.is_empty() {
            let mut target_keys = Vec::new();
            for &(_, _, k) in &base {
                if !target_keys.contains(&k) {
                    target_keys.push(k);
                }
            }
            matching_probes(&st.mappings, None, 0, 0)
                .into_iter()
                .filter(|(_, _, k)| target_keys.contains(k))
                .collect()
        } else {
            base
        }
    };
    if probes.is_empty() {
        return;
    }
    let mut dirty_keys = Vec::new();
    for (m_cr3, va, key) in probes {
        if check_and_clear_pte_dirty_in_cr3(m_cr3, va) && !dirty_keys.contains(&key) {
            dirty_keys.push(key);
        }
    }
    if !dirty_keys.is_empty() {
        let mut st = PAGE_CACHE.lock();
        for k in dirty_keys {
            if let Some(entry) = st.entries.get_mut(&k) {
                entry.dirty = true;
            }
        }
    }
}

/// Flushes dirty Page Cache pages for `cr3` (within `[addr, addr+len)` if `len > 0`) to disk.
pub fn sync_range(cr3: VmSpaceToken, addr: u64, len: usize, ms_sync: bool) -> Result<u64, i64> {
    let end = if len == 0 { 0 } else { addr.saturating_add(len as u64) };
    harvest_pte_dirty(Some(cr3), addr, end, true);
    let to_write: Vec<(PageCacheKey, u32, String, [u8; PAGE_SIZE], usize)> = {
        let mut st = PAGE_CACHE.lock();
        let mappings = st.mappings.clone();
        let mut flush_list = Vec::new();
        for (&key, entry) in st.entries.iter_mut() {
            if !entry.dirty {
                continue;
            }
            let covered = end == 0
                || mappings.iter().any(|m| {
                    m.cr3 == cr3
                        && m.dev_id == key.dev_id
                        && m.inode_id == key.inode_id
                        && key.page_index >= m.base_page_idx
                        && key.page_index < m.base_page_idx + ((m.len / PAGE_SIZE) as u64)
                        && m.vaddr < end
                        && m.vaddr + (m.len as u64) > addr
                });
            if covered {
                let mut buf = [0u8; PAGE_SIZE];
                if entry.frame.read_bytes(0, &mut buf).is_ok() {
                    entry.dirty = false;
                    flush_list.push((key, key.dev_id, entry.file_path.clone(), buf, entry.file_size));
                }
            }
        }
        flush_list
    };

    let count = to_write.len() as u64;
    for (key, dev_id, path, buf, fsize) in to_write {
        write_backing_page(dev_id, key.inode_id, &path, key.page_index, &buf, fsize)?;
        PC_WRITEBACKS.fetch_add(1, Ordering::Relaxed);
    }
    if ms_sync {
        let _ = ostd::storage::flush_all_caches();
    }
    Ok(count)
}

/// Flushes all dirty Page Cache entries across all live mappings and backing storage.
pub fn sync_all_dirty() -> Result<(), i64> {
    harvest_pte_dirty(None, 0, 0, false);
    let items: Vec<(PageCacheKey, u32, String, [u8; PAGE_SIZE], usize)> = {
        let mut st = PAGE_CACHE.lock();
        let mut out = Vec::new();
        for (&key, entry) in st.entries.iter_mut() {
            if entry.dirty {
                let mut buf = [0u8; PAGE_SIZE];
                if entry.frame.read_bytes(0, &mut buf).is_ok() {
                    entry.dirty = false;
                    out.push((key, key.dev_id, entry.file_path.clone(), buf, entry.file_size));
                }
            }
        }
        out
    };
    for (key, dev_id, path, buf, fsize) in items {
        write_backing_page(dev_id, key.inode_id, &path, key.page_index, &buf, fsize)?;
        PC_WRITEBACKS.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

/// Unmaps a `MAP_SHARED` range in `cr3`, drops refcounts via `unmap_user_pages`, and frees clean unreferenced pages.
pub fn unmap_shared_range(cr3: VmSpaceToken, addr: u64, len: usize) -> bool {
    let aligned_start = addr & !((PAGE_SIZE as u64) - 1);
    let aligned_end = addr.saturating_add(len as u64).div_ceil(PAGE_SIZE as u64) * (PAGE_SIZE as u64);

    let has_shared = {
        let st = PAGE_CACHE.lock();
        st.mappings
            .iter()
            .any(|m| m.cr3 == cr3 && m.vaddr < aligned_end && m.vaddr + (m.len as u64) > aligned_start)
    };
    if !has_shared {
        return false;
    }

    let _ = sync_range(cr3, aligned_start, (aligned_end - aligned_start) as usize, false);
    let Ok(shootdown_acked) = unmap_user_pages_checked(addr, len) else {
        return true;
    };
    {
        let mut st = PAGE_CACHE.lock();
        if !shootdown_acked {
            let unmapped_keys: Vec<PageCacheKey> = st
                .mappings
                .iter()
                .filter(|m| m.cr3 == cr3 && m.vaddr < aligned_end && m.vaddr + (m.len as u64) > aligned_start)
                .flat_map(|m| {
                    (0..(m.len / PAGE_SIZE)).filter_map(move |i| {
                        let va = m.vaddr + ((i * PAGE_SIZE) as u64);
                        (va >= aligned_start && va < aligned_end).then_some(PageCacheKey {
                            dev_id: m.dev_id,
                            inode_id: m.inode_id,
                            page_index: m.base_page_idx + i as u64,
                        })
                    })
                })
                .collect();
            for k in unmapped_keys {
                if let Some(entry) = st.entries.get_mut(&k) {
                    entry.quarantined = true;
                }
            }
        }
        trim_mappings_for_range(&mut st.mappings, cr3, aligned_start, aligned_end);
        reclaim_unreferenced_clean_locked(&mut st);
    }
    true
}

/// Detaches `SharedMapping` metadata on process exit while preserving `dirty` bits captured before CR3 destruction.
pub fn cleanup_process_mappings(cr3: VmSpaceToken) {
    harvest_pte_dirty(Some(cr3), 0, 0, false);
    let mut st = PAGE_CACHE.lock();
    st.mappings.retain(|m| m.cr3 != cr3);
    reclaim_unreferenced_clean_locked(&mut st);
}

/// Applies live resident Page Cache frame contents over `dst` read from `[offset .. offset + dst.len()]`.
pub fn overlay_read(file_path: &str, offset: usize, dst: &mut [u8]) {
    let Some((dev_id, inode_id, _)) = resolve_cache_identity(file_path) else {
        return;
    };
    let st = PAGE_CACHE.lock();
    let mut done = 0usize;
    while done < dst.len() {
        let pos = offset + done;
        let page_idx = (pos / PAGE_SIZE) as u64;
        let in_page = pos % PAGE_SIZE;
        let take = (dst.len() - done).min(PAGE_SIZE - in_page);
        let key = PageCacheKey {
            dev_id,
            inode_id,
            page_index: page_idx,
        };
        if let Some(entry) = st.entries.get(&key) {
            if entry.frame.read_bytes(in_page, &mut dst[done..done + take]).is_ok() {
                PC_HITS.fetch_add(1, Ordering::Relaxed);
            }
        }
        done += take;
    }
    let _ = st;
}

/// Propagates `write()` / `pwrite()` mutations into any resident Page Cache frames for live `MAP_SHARED` coherence.
pub fn overlay_write(file_path: &str, offset: usize, src: &[u8]) {
    let Some((dev_id, inode_id, _)) = resolve_cache_identity(file_path) else {
        return;
    };
    let mut st = PAGE_CACHE.lock();
    let mut done = 0usize;
    while done < src.len() {
        let pos = offset + done;
        let page_idx = (pos / PAGE_SIZE) as u64;
        let in_page = pos % PAGE_SIZE;
        let put = (src.len() - done).min(PAGE_SIZE - in_page);
        let key = PageCacheKey {
            dev_id,
            inode_id,
            page_index: page_idx,
        };
        if let Some(entry) = st.entries.get_mut(&key) {
            if entry.frame.write_bytes(in_page, &src[done..done + put]).is_ok() {
                entry.dirty = true;
                let end = offset + done + put;
                if end > entry.file_size {
                    entry.file_size = end;
                }
            }
        }
        done += put;
    }
}

pub fn stats() -> PageCacheStats {
    let st = PAGE_CACHE.lock();
    let dirty = st.entries.values().filter(|e| e.dirty).count();
    PageCacheStats {
        pages: st.entries.len(),
        hits: PC_HITS.load(Ordering::Relaxed),
        misses: PC_MISSES.load(Ordering::Relaxed),
        dirty,
        writebacks: PC_WRITEBACKS.load(Ordering::Relaxed),
    }
}
