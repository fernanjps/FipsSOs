#![forbid(unsafe_code)]

//! Page Cache Unificada de 4 KiB Compartida con `mmap(MAP_SHARED)` y `msync` (`linux_abi::vfs::page_cache`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use ostd::mm::{
    map_shared_frames_to_user, unmap_user_pages_with_dirty, VmFrame, VmSpaceToken, PAGE_SIZE,
};
use ostd::sync::{IoMutex, SpinLock, SpinLockGuard};

use super::VfsDeviceNode;

pub const DEV_EXT2: u32 = 1;
pub const DEV_FAT0: u32 = 2;
pub const DEV_NVME0: u32 = 3;

static PC_HITS: AtomicU64 = AtomicU64::new(0);
static PC_MISSES: AtomicU64 = AtomicU64::new(0);
static PC_WRITEBACKS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PageCacheKey {
    pub dev_id: u32,
    pub inode_id: u64,
    pub generation: u64,
    pub page_index: u64,
}

#[derive(Clone)]
struct PageCacheEntry {
    frame: Arc<VmFrame>,
    pub dirty: bool,
    pub quarantined: bool,
    backing: BackingFile,
}

#[derive(Clone)]
struct SharedMapping {
    cr3: VmSpaceToken,
    vaddr: u64,
    len: usize,
    dev_id: u32,
    inode_id: u64,
    generation: u64,
    base_page_idx: u64,
}

struct PageCacheState {
    entries: BTreeMap<PageCacheKey, PageCacheEntry>,
    mappings: Vec<SharedMapping>,
    fat_generations: BTreeMap<(u32, u64), u64>,
}

impl PageCacheState {
    const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            mappings: Vec::new(),
            fat_generations: BTreeMap::new(),
        }
    }

    fn fat_generation(&self, dev_id: u32, inode_id: u64) -> u64 {
        self.fat_generations
            .get(&(dev_id, inode_id))
            .copied()
            .unwrap_or(0)
    }
}

static PAGE_CACHE: IoMutex<PageCacheState> = IoMutex::new(PageCacheState::new());
// A rename changes two path identities. Use one FAT lock so opposite renames
// cannot take two shards in opposite orders. No filesystem I/O under PAGE_CACHE.
static FAT_IO: IoMutex<()> = IoMutex::new(());
pub(crate) fn lock_fat_io() -> SpinLockGuard<'static, (), false> {
    FAT_IO.lock()
}

static VM_OPERATIONS: IoMutex<()> = IoMutex::new(());

/// Sharded per-inode I/O coherence locks serializing `writeback::flush_keys` against
/// `ext2_io::write_ext2_node` / `read_ext2_node` / `truncate_ext2_inode` (`L12-17`).
static IO_COHERENCE_LOCKS: [IoMutex<()>; 16] = [const { IoMutex::new(()) }; 16];

static DEFERRED_PC_CLEANUP: SpinLock<Vec<VmSpaceToken>> = SpinLock::new(Vec::new());
static DEFERRED_PC_PENDING: AtomicBool = AtomicBool::new(false);

/// Acquires the coherence lock for `(dev_id, inode_id)` (lock order: `GLOBAL_VFS`/`VM_OPERATIONS`
/// -> `IO_COHERENCE_LOCKS` -> `PAGE_CACHE`/`EXT2_FS`).
pub fn lock_io_coherence(dev_id: u32, inode_id: u64) -> SpinLockGuard<'static, (), false> {
    if dev_id != DEV_EXT2 {
        return lock_fat_io();
    }
    let bucket = ((dev_id as u64).wrapping_mul(31) ^ inode_id) as usize % IO_COHERENCE_LOCKS.len();
    IO_COHERENCE_LOCKS[bucket].lock()
}

pub(crate) fn try_lock_vm_operations() -> Option<SpinLockGuard<'static, (), false>> {
    VM_OPERATIONS.try_lock()
}

/// Serializes PTE and file-mapping metadata changes across syscalls and process teardown.
/// Regular-file `MAP_PRIVATE` disk reads run outside this lock, so critical sections stay brief.
pub(crate) fn lock_vm_operations() -> SpinLockGuard<'static, (), false> {
    loop {
        if let Some(guard) = VM_OPERATIONS.try_lock() {
            return guard;
        }
        ostd::mm::vm_space::service_pending_tlb_shootdown();
        core::hint::spin_loop();
    }
}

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
        h ^= b.to_ascii_lowercase() as u64;
        h = h.wrapping_mul(0x0100_0000_01B3u64);
    }
    h.max(1)
}

pub(super) fn fat_raw_identity(path: &str) -> Option<(u32, u64)> {
    if !crate::fat32::is_fat32_path(path) {
        return None;
    }
    let dev = if path.starts_with("/mnt/nvme0") {
        DEV_NVME0
    } else if path.starts_with("/mnt/usb0") {
        4
    } else {
        DEV_FAT0
    };
    Some((dev, fnv1a_path_ino(path)))
}

/// Truncate keeps the file identity and dirty prefix of existing shared mappings.
pub(super) fn resize_fat(path: &str, preserved: usize) {
    let Some((dev, ino)) = fat_raw_identity(path) else { return; };
    invalidate_private(dev, ino);
    let state = PAGE_CACHE.lock();
    let generation = state.fat_generation(dev, ino);
    let zeros = [0; PAGE_SIZE];
    for (key, entry) in &state.entries {
        if key.dev_id == dev && key.inode_id == ino && key.generation == generation {
            let keep = preserved.saturating_sub(key.page_index as usize * PAGE_SIZE);
            if keep < PAGE_SIZE {
                let _ = entry.frame.write_bytes(keep, &zeros[..PAGE_SIZE - keep]);
            }
        }
    }
}

/// Invalidates cached FAT32 pages for `path` and bumps its generation counter on `unlink`/`rename`
/// so newly created files at the same path never inherit stale cached pages (`L12-17`).
pub fn invalidate_fat_path(path: &str) {
    if ostd::sync::current_cpu_irq_depth() != 0 {
        return;
    }
    let Some((dev_id, inode_id)) = fat_raw_identity(path) else {
        return;
    };
    let mut st = PAGE_CACHE.lock();
    invalidate_private(dev_id, inode_id);
    let old_gen = st.fat_generation(dev_id, inode_id);
    st.fat_generations
        .insert((dev_id, inode_id), old_gen.saturating_add(1));
    let PageCacheState { entries, mappings, .. } = &mut *st;
    let mut to_remove = Vec::new();
    for (&key, entry) in entries.iter_mut() {
        if key.dev_id == dev_id && key.inode_id == inode_id && key.generation <= old_gen {
            entry.dirty = false;
            if !any_mapping_covers(mappings, key) && Arc::strong_count(&entry.frame) == 1 {
                to_remove.push(key);
            }
        }
    }
    for key in to_remove {
        entries.remove(&key);
    }
}

pub(super) fn fat_path_generation(path: &str) -> Option<u64> {
    let (dev, ino) = fat_raw_identity(path)?;
    Some(PAGE_CACHE.lock().fat_generation(dev, ino))
}

#[derive(Clone)]
enum BackingFile {
    Ext2(Arc<crate::ext2::OpenInode>),
    Fat(String),
}

impl BackingFile {
    fn read_page(&self, offset: usize, page: &mut [u8; PAGE_SIZE]) -> Result<(), i64> {
        match self {
            Self::Ext2(inode) => {
                inode.read(offset, page)?;
            }
            Self::Fat(path) => {
                let _ = crate::fat32::read_range(path, offset, page).map_err(|_| -2i64)?;
            }
        }
        Ok(())
    }

    fn write_page(&self, offset: usize, page: &[u8; PAGE_SIZE]) -> Result<(), i64> {
        match self {
            Self::Ext2(inode) => {
                inode.write(offset, page, true)?;
            }
            Self::Fat(path) => {
                crate::fat32::write_mapped_range(path, offset, page).map_err(|_| -5i64)?;
            }
        }
        Ok(())
    }
}

fn get_or_load_page(key: PageCacheKey, backing: &BackingFile) -> Result<Arc<VmFrame>, i64> {
    // Serialize the miss, disk read and insertion with direct I/O and writeback.
    let _io = lock_io_coherence(key.dev_id, key.inode_id);
    if key.dev_id != DEV_EXT2 && PAGE_CACHE.lock().fat_generation(key.dev_id, key.inode_id) != key.generation {
        return Err(-116); // ESTALE
    }
    if let Some(entry) = PAGE_CACHE.lock().entries.get(&key) {
        PC_HITS.fetch_add(1, Ordering::Relaxed);
        return Ok(Arc::clone(&entry.frame));
    }

    // A writable shared alias can change without another syscall.
    invalidate_private(key.dev_id, key.inode_id);
    let mut bytes = [0; PAGE_SIZE];
    backing.read_page(key.page_index as usize * PAGE_SIZE, &mut bytes)?;
    let frame = Arc::new(VmFrame::allocate().map_err(|_| -12i64)?);
    frame.write_bytes(0, &bytes).map_err(|_| -5i64)?;

    let mut state = PAGE_CACHE.lock();
    let entry = state.entries.entry(key).or_insert_with(|| {
        PC_MISSES.fetch_add(1, Ordering::Relaxed);
        PageCacheEntry {
            frame,
            dirty: false,
            quarantined: false,
            backing: backing.clone(),
        }
    });
    Ok(Arc::clone(&entry.frame))
}

/// Maps `MAP_SHARED` file pages directly into active Ring 3 CR3 via Page Cache physical frames.
pub fn map_file_shared(
    target_vaddr: u64,
    len: usize,
    writable: bool,
    executable: bool,
    may_write: bool,
    node: &VfsDeviceNode,
    offset: usize,
) -> Option<Result<u64, i64>> {
    let ((dev_id, inode_id, generation), backing) = if let Some(inode) = &node.ext2_inode {
        (
            (DEV_EXT2, u64::from(inode.number()), 0u64),
            BackingFile::Ext2(Arc::clone(inode)),
        )
    } else {
        let (dev, ino) = fat_raw_identity(&node.path)?;
        let gen = PAGE_CACHE.lock().fat_generation(dev, ino);
        if !node.matches_fat_generation(gen) {
            return Some(Err(-116));
        }
        ((dev, ino, gen), BackingFile::Fat(node.path.clone()))
    };
    let result = (|| {
        let base_page_idx = (offset / PAGE_SIZE) as u64;
        let num_pages = len.div_ceil(PAGE_SIZE);
        crate::container::check_and_reserve_cgroup_pages(num_pages)?;
        if num_pages > ostd::mm::memory_stats().total_usable_frames {
            return Err(-12);
        }
        let mut frames = Vec::new();
        frames.try_reserve_exact(num_pages).map_err(|_| -12i64)?;
        for i in 0..num_pages {
            frames.push(get_or_load_page(
                PageCacheKey {
                    dev_id,
                    inode_id,
                    generation,
                    page_index: base_page_idx + i as u64,
                },
                &backing,
            )?);
        }

        let cr3 = ostd::mm::active_vm_space_token();
        if target_vaddr != 0 {
            unmap_shared_range(cr3, target_vaddr, len)?;
        }
        let mapped_vaddr =
            map_shared_frames_to_user(target_vaddr, &frames, writable, executable, may_write)
                .map_err(|_| -12i64)?;
        crate::syscall::cap_ipc::on_munmap_range(cr3, mapped_vaddr, len);
        PAGE_CACHE.lock().mappings.push(SharedMapping {
            cr3,
            vaddr: mapped_vaddr,
            len: num_pages * PAGE_SIZE,
            dev_id,
            inode_id,
            generation,
            base_page_idx,
        });
        Ok(mapped_vaddr)
    })();
    if result.is_err() {
        reclaim_orphans();
    }
    Some(result)
}

fn trim_mappings_for_range(
    mappings: &mut Vec<SharedMapping>,
    cr3: VmSpaceToken,
    start: u64,
    end: u64,
) {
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

/// Clones the page tables and shared file ranges while the caller holds the VM operations lock.
pub(crate) fn clone_vm_for_fork_locked(
    parent_cr3: VmSpaceToken,
) -> Result<VmSpaceToken, &'static str> {
    let child_cr3 = ostd::mm::clone_user_vm_space(parent_cr3)?;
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
    drop(st);
    super::memfd::on_fork_vm(parent_cr3, child_cr3);
    Ok(child_cr3)
}

fn any_mapping_covers(mappings: &[SharedMapping], key: PageCacheKey) -> bool {
    for m in mappings {
        if m.dev_id == key.dev_id && m.inode_id == key.inode_id && m.generation == key.generation {
            let pages = (m.len / PAGE_SIZE) as u64;
            if key.page_index >= m.base_page_idx && key.page_index < m.base_page_idx + pages {
                return true;
            }
        }
    }
    false
}

/// Purges clean unmapped entries—including previously `quarantined` entries—once their last
/// mapping drops (`Arc::strong_count == 1`), keeping `UsedFr delta = +0 frames` (`L12-17`).
fn reclaim_unreferenced_clean_locked(st: &mut PageCacheState) {
    let mut to_remove = Vec::new();
    for (&key, entry) in &st.entries {
        if !entry.dirty
            && !any_mapping_covers(&st.mappings, key)
            && Arc::strong_count(&entry.frame) == 1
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

mod private;
mod private_range;
pub(crate) use private::{
    PrivateMapStats, clear_private_device, invalidate_private, map_file_private,
    map_file_private_locked, reclaim_private,
};

mod writeback;
pub use writeback::{sync_all_dirty, sync_range};

/// Fixed anonymous moves cannot discard dirty file mappings without writeback.
pub(crate) fn overlaps_shared_file(cr3: VmSpaceToken, addr: u64, len: usize) -> bool {
    let end = addr + len as u64;
    PAGE_CACHE.lock().mappings.iter().any(|m| {
        m.cr3 == cr3 && addr < m.vaddr + m.len as u64 && m.vaddr < end
    })
}

/// Unmaps shared and ordinary PTEs in the range, harvesting dirty bits as the leaves are removed.
pub fn unmap_shared_range(cr3: VmSpaceToken, addr: u64, len: usize) -> Result<bool, i64> {
    let end = addr + (len.div_ceil(PAGE_SIZE) * PAGE_SIZE) as u64;
    let probes = writeback::matching_probes(&PAGE_CACHE.lock().mappings, Some(cr3), addr, end);
    if probes.is_empty() {
        return Ok(false);
    }
    let (acked, dirty) = unmap_user_pages_with_dirty(addr, len).map_err(|_| -22i64)?;
    crate::syscall::cap_ipc::on_munmap_range(cr3, addr, len);
    super::memfd::on_munmap_range(cr3, addr, len);
    let keys = probes.iter().map(|&(_, _, key)| key).collect();
    {
        let mut st = PAGE_CACHE.lock();
        for (_, va, key) in probes {
            if let Some(entry) = st.entries.get_mut(&key) {
                entry.dirty |= dirty.binary_search(&va).is_ok();
                entry.quarantined |= !acked;
            }
        }
        trim_mappings_for_range(&mut st.mappings, cr3, addr, end);
    }
    let result = writeback::flush_keys(Some(&keys));
    reclaim_orphans();
    result.map(|_| true)
}

fn cleanup_process_mappings_sync(cr3: VmSpaceToken) {
    let _vm = lock_vm_operations();
    let _ = writeback::sync_range_locked(cr3, 0, 0, false);
    PAGE_CACHE.lock().mappings.retain(|m| m.cr3 != cr3);
    super::memfd::on_destroy_vm(cr3);
    reclaim_orphans();
}

/// Harvests dirty shared pages and releases mapping metadata on process exit, deferring safely
/// if ever invoked from ISR or spinlock context (`L12-17`).
pub fn cleanup_process_mappings(cr3: VmSpaceToken) {
    if ostd::sync::current_cpu_irq_depth() != 0 || ostd::sync::current_cpu_spinlock_depth() != 0 {
        let mut q = DEFERRED_PC_CLEANUP.lock();
        if !q.contains(&cr3) {
            q.push(cr3);
        }
        DEFERRED_PC_PENDING.store(true, Ordering::Release);
        ostd::scheduler::reap::set_deferred_reap_pending(true);
        return;
    }
    cleanup_process_mappings_sync(cr3);
    drain_deferred_cleanups();
}

/// Drains any deferred exit `page_cache` cleanups outside ISR/spinlock context.
pub fn drain_deferred_cleanups() {
    if !DEFERRED_PC_PENDING.swap(false, Ordering::AcqRel) {
        return;
    }
    if ostd::sync::current_cpu_irq_depth() != 0 || ostd::sync::current_cpu_spinlock_depth() != 0 {
        DEFERRED_PC_PENDING.store(true, Ordering::Release);
        return;
    }
    let pending = {
        let mut q = DEFERRED_PC_CLEANUP.lock();
        core::mem::take(&mut *q)
    };
    for cr3 in pending {
        cleanup_process_mappings_sync(cr3);
    }
}

mod overlay;
pub use overlay::{overlay_read, overlay_read_ext2, overlay_write, overlay_write_ext2, resize_ext2};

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
