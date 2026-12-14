//! Unified 512-byte Sector LRU + Writeback Block Cache (`ostd::storage::cache`).
//!
//! Uses a preallocated fixed-capacity slot array and open-addressing hash index (zero
//! dynamic allocations under `SpinLock` with `IF=0`), isolates per-device flush errors,
//! and coordinates `CACHE_IO` across hardware flushes and USB hot-unplug invalidation.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use super::block::BlockDeviceId;
use crate::sync::{IoMutex, SpinLock, SpinLockGuard};

pub mod flush;
mod io;
pub mod store;

pub(crate) use flush::discard_usb_cache;
pub use flush::{flush_all, flush_device, invalidate_device};
pub use io::{read_cached_sectors_batch, write_cached_sectors_batch};

pub const BLOCK_CACHE_SLOTS: usize = 4096; // 2 MiB max resident block cache
pub(super) const HASH_BUCKETS: usize = 8192; // Power-of-two, load factor <= 0.5
pub(super) const EMPTY_BUCKET: u16 = u16::MAX;
pub(super) const FLUSH_BATCH_LEN: usize = 32;
pub(super) const WRITE_BATCH_LEN: usize = 16;

#[derive(Debug, Clone, Copy, Default)]
pub struct BlockCacheStats {
    pub capacity_slots: u64,
    pub used_slots: u64,
    pub dirty_slots: u64,
    pub hits: u64,
    pub misses: u64,
    pub dirty_writes: u64,
    pub writebacks: u64,
    pub evictions: u64,
}

pub(super) static CACHE_HITS: AtomicU64 = AtomicU64::new(0);
pub(super) static CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
pub(super) static CACHE_DIRTY_WRITES: AtomicU64 = AtomicU64::new(0);
pub(super) static CACHE_WRITEBACKS: AtomicU64 = AtomicU64::new(0);
pub(super) static CACHE_EVICTIONS: AtomicU64 = AtomicU64::new(0);
pub(super) static CACHE_USED_SLOTS: AtomicU64 = AtomicU64::new(0);
pub(super) static CACHE_DIRTY_SLOTS: AtomicU64 = AtomicU64::new(0);

static CACHE_INITIALIZED: AtomicBool = AtomicBool::new(false);
pub(super) static USB_DISCARD_PENDING: AtomicBool = AtomicBool::new(false);
// Stores `cpu_index + 1` while `CACHE_IO` is held (`0` when unlocked).
pub(super) static CACHE_IO_OWNER: AtomicU8 = AtomicU8::new(0);

static BLOCK_CACHE: SpinLock<store::BlockCache> = SpinLock::new(store::BlockCache::new());
static CACHE_IO: IoMutex<()> = IoMutex::new(());

#[inline]
pub(super) const fn dev_key(dev: BlockDeviceId) -> u8 {
    match dev {
        BlockDeviceId::Sata0 => 0,
        BlockDeviceId::Nvme0n1 => 1,
        BlockDeviceId::Usb0 => 2,
    }
}

#[inline]
pub(super) fn current_cpu_tag() -> u8 {
    (crate::arch::current_cpu_index().min(crate::scheduler::MAX_CPUS - 1) as u8) + 1
}

/// Preallocates the fixed block cache storage and hash table outside `BLOCK_CACHE.lock()` (`IF=1`).
pub fn init() {
    ensure_initialized();
}

pub(super) fn ensure_initialized() {
    if CACHE_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let slots = store::allocate_empty_slots();
    let buckets = store::allocate_empty_buckets();
    let mut cache = BLOCK_CACHE.lock();
    if !cache.is_initialized() {
        cache.install_storage(slots, buckets);
    }
    CACHE_INITIALIZED.store(true, Ordering::Release);
}

/// Task-context gate serializing hardware refills, evictions, write-throughs, flushes,
/// and USB unplug cache discards without allowing lock-order inversions.
pub(super) struct CacheIoGuard<'a> {
    _guard: SpinLockGuard<'a, (), false>,
}

impl<'a> CacheIoGuard<'a> {
    pub(super) fn lock() -> Self {
        ensure_initialized();
        let guard = CACHE_IO.lock();
        CACHE_IO_OWNER.store(current_cpu_tag(), Ordering::Release);
        let this = Self { _guard: guard };
        this.drain_pending_usb_discard();
        this
    }

    pub(super) fn try_lock() -> Option<Self> {
        let guard = CACHE_IO.try_lock()?;
        CACHE_IO_OWNER.store(current_cpu_tag(), Ordering::Release);
        let this = Self { _guard: guard };
        this.drain_pending_usb_discard();
        Some(this)
    }

    #[inline]
    fn drain_pending_usb_discard(&self) {
        if USB_DISCARD_PENDING.swap(false, Ordering::AcqRel) {
            flush::discard_cached_device_locked(BlockDeviceId::Usb0);
        }
    }
}

impl Drop for CacheIoGuard<'_> {
    fn drop(&mut self) {
        self.drain_pending_usb_discard();
        CACHE_IO_OWNER.store(0, Ordering::Release);
    }
}

/// Returns a lock-free snapshot of global block cache statistics.
pub fn stats() -> BlockCacheStats {
    BlockCacheStats {
        capacity_slots: BLOCK_CACHE_SLOTS as u64,
        used_slots: CACHE_USED_SLOTS.load(Ordering::Relaxed),
        dirty_slots: CACHE_DIRTY_SLOTS.load(Ordering::Relaxed),
        hits: CACHE_HITS.load(Ordering::Relaxed),
        misses: CACHE_MISSES.load(Ordering::Relaxed),
        dirty_writes: CACHE_DIRTY_WRITES.load(Ordering::Relaxed),
        writebacks: CACHE_WRITEBACKS.load(Ordering::Relaxed),
        evictions: CACHE_EVICTIONS.load(Ordering::Relaxed),
    }
}
