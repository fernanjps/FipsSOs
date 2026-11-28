//! Unified 512-byte Sector LRU + Writeback Block Cache (`ostd::storage::cache`).
//!
//! Caches sectors for both `BlockDeviceId::Sata0` and `BlockDeviceId::Nvme0n1`
//! while strictly releasing `BLOCK_CACHE` before hardware DMA transfers so
//! interrupt-driven MSI (`0x42`/`0x43`) waits execute with zero spinlocks held.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::block::{raw_read_device_sectors, raw_write_device_sectors, BlockDeviceId, BLOCK_SECTOR_SIZE};
use crate::sync::SpinLock;

pub const BLOCK_CACHE_SLOTS: usize = 1024; // 512 KiB max resident block cache
const FLUSH_BATCH_LEN: usize = 16;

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

static CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
static CACHE_DIRTY_WRITES: AtomicU64 = AtomicU64::new(0);
static CACHE_WRITEBACKS: AtomicU64 = AtomicU64::new(0);
static CACHE_EVICTIONS: AtomicU64 = AtomicU64::new(0);
static CACHE_USED_SLOTS: AtomicU64 = AtomicU64::new(0);
static CACHE_DIRTY_SLOTS: AtomicU64 = AtomicU64::new(0);

#[inline]
const fn dev_key(dev: BlockDeviceId) -> u8 {
    match dev {
        BlockDeviceId::Sata0 => 0,
        BlockDeviceId::Nvme0n1 => 1,
    }
}

#[derive(Clone)]
struct CacheSlot {
    valid: bool,
    dirty: bool,
    dev: BlockDeviceId,
    lba: u64,
    last_used: u64,
    data: [u8; BLOCK_SECTOR_SIZE],
}

impl CacheSlot {
    fn new(dev: BlockDeviceId, lba: u64, last_used: u64, dirty: bool, data: &[u8; BLOCK_SECTOR_SIZE]) -> Self {
        Self {
            valid: true,
            dirty,
            dev,
            lba,
            last_used,
            data: *data,
        }
    }
}

struct BlockCache {
    slots: Vec<CacheSlot>,
    index: BTreeMap<(u8, u64), usize>,
    clock: u64,
    dirty_count: usize,
}

impl BlockCache {
    const fn new() -> Self {
        Self {
            slots: Vec::new(),
            index: BTreeMap::new(),
            clock: 0,
            dirty_count: 0,
        }
    }

    #[inline]
    fn next_tick(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn sync_counters(&self) {
        CACHE_USED_SLOTS.store(self.index.len() as u64, Ordering::Relaxed);
        CACHE_DIRTY_SLOTS.store(self.dirty_count as u64, Ordering::Relaxed);
    }

    fn find_lru_victim(&self) -> Option<usize> {
        let mut best_idx = None;
        let mut best_tick = u64::MAX;
        for (i, s) in self.slots.iter().enumerate() {
            if !s.valid {
                return Some(i);
            }
            if s.last_used < best_tick {
                best_tick = s.last_used;
                best_idx = Some(i);
            }
        }
        best_idx
    }

    fn find_clean_slot_or_dirty_victim(&mut self) -> Result<usize, (usize, BlockDeviceId, u64, [u8; BLOCK_SECTOR_SIZE])> {
        if self.slots.len() < BLOCK_CACHE_SLOTS {
            let idx = self.slots.len();
            self.slots.push(CacheSlot::new(BlockDeviceId::Sata0, 0, 0, false, &[0u8; BLOCK_SECTOR_SIZE]));
            self.slots[idx].valid = false;
            return Ok(idx);
        }
        if let Some((i, s)) = self.slots.iter().enumerate().find(|(_, s)| !s.valid) {
            let _ = s;
            return Ok(i);
        }
        let victim_idx = self.find_lru_victim().unwrap_or(0);
        if self.slots[victim_idx].dirty {
            let (vdev, vlba, vdata) = {
                let s = &mut self.slots[victim_idx];
                s.dirty = false;
                (s.dev, s.lba, s.data)
            };
            self.dirty_count = self.dirty_count.saturating_sub(1);
            self.sync_counters();
            return Err((victim_idx, vdev, vlba, vdata));
        }
        Ok(victim_idx)
    }

    fn claim_slot_clean(&mut self, dev: BlockDeviceId, lba: u64, data: &[u8; BLOCK_SECTOR_SIZE], dirty: bool) -> Result<(), (BlockDeviceId, u64, [u8; BLOCK_SECTOR_SIZE])> {
        let key = (dev_key(dev), lba);
        if let Some(&idx) = self.index.get(&key) {
            let tick = self.next_tick();
            let slot = &mut self.slots[idx];
            slot.data.copy_from_slice(data);
            slot.last_used = tick;
            if dirty && !slot.dirty {
                slot.dirty = true;
                self.dirty_count += 1;
            } else if !dirty && slot.dirty {
                slot.dirty = false;
                self.dirty_count = self.dirty_count.saturating_sub(1);
            }
            self.sync_counters();
            return Ok(());
        }

        match self.find_clean_slot_or_dirty_victim() {
            Ok(idx) => {
                if self.slots[idx].valid {
                    let old_key = (dev_key(self.slots[idx].dev), self.slots[idx].lba);
                    self.index.remove(&old_key);
                    CACHE_EVICTIONS.fetch_add(1, Ordering::Relaxed);
                }
                let tick = self.next_tick();
                self.slots[idx] = CacheSlot::new(dev, lba, tick, dirty, data);
                self.index.insert(key, idx);
                if dirty {
                    self.dirty_count += 1;
                }
                self.sync_counters();
                Ok(())
            }
            Err((_vidx, vdev, vlba, vdata)) => Err((vdev, vlba, vdata)),
        }
    }
}

static BLOCK_CACHE: SpinLock<BlockCache> = SpinLock::new(BlockCache::new());

fn restore_dirty_slot(dev: BlockDeviceId, lba: u64) {
    let mut cache = BLOCK_CACHE.lock();
    if let Some(&idx) = cache.index.get(&(dev_key(dev), lba)) {
        if cache.slots[idx].valid && !cache.slots[idx].dirty {
            cache.slots[idx].dirty = true;
            cache.dirty_count += 1;
            cache.sync_counters();
        }
    }
}

fn ensure_slot_and_insert(dev: BlockDeviceId, lba: u64, data: &[u8; BLOCK_SECTOR_SIZE], dirty: bool) -> Result<(), &'static str> {
    for _ in 0..8 {
        let pending_wb = {
            let mut cache = BLOCK_CACHE.lock();
            match cache.claim_slot_clean(dev, lba, data, dirty) {
                Ok(()) => return Ok(()),
                Err(victim) => victim,
            }
        };
        let (vdev, vlba, vdata) = pending_wb;
        if let Err(e) = raw_write_device_sectors(vdev, vlba, 1, &vdata) {
            restore_dirty_slot(vdev, vlba);
            return Err(e);
        }
        CACHE_WRITEBACKS.fetch_add(1, Ordering::Relaxed);
    }
    Err("Contencion al desalojar cache de bloques LRU")
}

/// Reads a single 512-byte sector from `(dev, lba)` using the unified LRU block cache.
pub fn read_cached_sector(
    dev: BlockDeviceId,
    lba: u64,
    dst: &mut [u8; BLOCK_SECTOR_SIZE],
) -> Result<(), &'static str> {
    {
        let mut cache = BLOCK_CACHE.lock();
        if let Some(&idx) = cache.index.get(&(dev_key(dev), lba)) {
            let tick = cache.next_tick();
            cache.slots[idx].last_used = tick;
            dst.copy_from_slice(&cache.slots[idx].data);
            CACHE_HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    }

    CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
    raw_read_device_sectors(dev, lba, 1, dst)?;

    // Preserve any concurrent write that populated `(dev, lba)` while DMA ran unlocked.
    let concurrent = {
        let mut cache = BLOCK_CACHE.lock();
        if let Some(&idx) = cache.index.get(&(dev_key(dev), lba)) {
            let tick = cache.next_tick();
            cache.slots[idx].last_used = tick;
            dst.copy_from_slice(&cache.slots[idx].data);
            true
        } else {
            false
        }
    };
    if !concurrent {
        ensure_slot_and_insert(dev, lba, dst, false)?;
    }
    Ok(())
}

/// Writes a single 512-byte sector to `(dev, lba)` in either write-through or writeback mode.
pub fn write_cached_sector(
    dev: BlockDeviceId,
    lba: u64,
    src: &[u8; BLOCK_SECTOR_SIZE],
    write_through: bool,
) -> Result<(), &'static str> {
    if write_through {
        raw_write_device_sectors(dev, lba, 1, src)?;
        ensure_slot_and_insert(dev, lba, src, false)
    } else {
        ensure_slot_and_insert(dev, lba, src, true)?;
        CACHE_DIRTY_WRITES.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn flush_filter(target: Option<BlockDeviceId>) -> Result<usize, &'static str> {
    let mut flushed_total = 0usize;
    let mut batch: Vec<(BlockDeviceId, u64, [u8; BLOCK_SECTOR_SIZE])> = Vec::new();
    loop {
        batch.clear();
        {
            let mut cache = BLOCK_CACHE.lock();
            for s in cache.slots.iter() {
                if s.valid && s.dirty && target.map_or(true, |t| t == s.dev) {
                    batch.push((s.dev, s.lba, s.data));
                    if batch.len() >= FLUSH_BATCH_LEN {
                        break;
                    }
                }
            }
            if batch.is_empty() {
                return Ok(flushed_total);
            }
            batch.sort_by_key(|&(d, lba, _)| (dev_key(d), lba));
            for &(d, lba, _) in &batch {
                if let Some(&idx) = cache.index.get(&(dev_key(d), lba)) {
                    if cache.slots[idx].dirty {
                        cache.slots[idx].dirty = false;
                        cache.dirty_count = cache.dirty_count.saturating_sub(1);
                    }
                }
            }
            cache.sync_counters();
        }

        let mut idx = 0usize;
        while idx < batch.len() {
            let (d, start_lba, _) = batch[idx];
            let mut run = 1usize;
            while idx + run < batch.len()
                && run < 8
                && batch[idx + run].0 == d
                && batch[idx + run].1 == start_lba + (run as u64)
            {
                run += 1;
            }
            let res = if run == 1 {
                raw_write_device_sectors(d, start_lba, 1, &batch[idx].2)
            } else {
                let mut contig = [0u8; 8 * BLOCK_SECTOR_SIZE];
                for j in 0..run {
                    contig[j * BLOCK_SECTOR_SIZE..(j + 1) * BLOCK_SECTOR_SIZE]
                        .copy_from_slice(&batch[idx + j].2);
                }
                raw_write_device_sectors(d, start_lba, run, &contig[..run * BLOCK_SECTOR_SIZE])
            };
            if let Err(e) = res {
                for &(rd, rlba, _) in &batch[idx..] {
                    restore_dirty_slot(rd, rlba);
                }
                return Err(e);
            }
            CACHE_WRITEBACKS.fetch_add(run as u64, Ordering::Relaxed);
            flushed_total += run;
            idx += run;
        }
    }
}

/// Flushes all dirty writeback sectors belonging to `dev` to hardware storage.
pub fn flush_device(dev: BlockDeviceId) -> Result<usize, &'static str> {
    flush_filter(Some(dev))
}

/// Flushes all dirty writeback sectors across every block device to hardware storage.
pub fn flush_all() -> Result<usize, &'static str> {
    flush_filter(None)
}

/// Flushes dirty sectors for `dev` and invalidates its resident cache entries.
pub fn invalidate_device(dev: BlockDeviceId) {
    let _ = flush_device(dev);
    let mut cache = BLOCK_CACHE.lock();
    let dkey = dev_key(dev);
    let mut cleared_dirty = 0usize;
    for s in cache.slots.iter_mut() {
        if s.valid && s.dev == dev {
            if s.dirty {
                s.dirty = false;
                cleared_dirty += 1;
            }
            s.valid = false;
        }
    }
    cache.dirty_count = cache.dirty_count.saturating_sub(cleared_dirty);
    cache.index.retain(|&(k, _), _| k != dkey);
    cache.sync_counters();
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
