//! Unified 512-byte Sector LRU + Writeback Block Cache (`ostd::storage::cache`).
//!
//! Caches sectors for both `BlockDeviceId::Sata0` and `BlockDeviceId::Nvme0n1`
//! while strictly releasing `BLOCK_CACHE` before hardware DMA transfers so
//! interrupt-driven MSI (`0x42`/`0x43`) waits execute with zero spinlocks held.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::block::{check_sector_io, raw_read_device_sectors, raw_write_device_sectors, BlockDeviceId, BLOCK_SECTOR_SIZE};
use crate::sync::SpinLock;

pub const BLOCK_CACHE_SLOTS: usize = 4096; // 2 MiB max resident block cache
const FLUSH_BATCH_LEN: usize = 32;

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
        BlockDeviceId::Usb0 => 2,
    }
}

#[derive(Clone)]
struct CacheSlot {
    valid: bool,
    dirty: bool,
    referenced: bool,
    flushing: bool,
    gen: u64,
    dev: BlockDeviceId,
    lba: u64,
    data: [u8; BLOCK_SECTOR_SIZE],
}

impl CacheSlot {
    fn new(dev: BlockDeviceId, lba: u64, dirty: bool, gen: u64, data: &[u8; BLOCK_SECTOR_SIZE]) -> Self {
        Self {
            valid: true,
            dirty,
            referenced: true,
            flushing: false,
            gen,
            dev,
            lba,
            data: *data,
        }
    }
}

enum ClaimErr {
    Busy,
    AlreadyPresent([u8; BLOCK_SECTOR_SIZE]),
    NeedFlush(BlockDeviceId, u64, [u8; BLOCK_SECTOR_SIZE], u64),
}

struct BlockCache {
    slots: Vec<CacheSlot>,
    index: BTreeMap<(u8, u64), usize>,
    clock_hand: usize,
    dirty_count: usize,
    write_gen: u64,
}

impl BlockCache {
    const fn new() -> Self {
        Self {
            slots: Vec::new(),
            index: BTreeMap::new(),
            clock_hand: 0,
            dirty_count: 0,
            write_gen: 0,
        }
    }

    #[inline]
    fn next_gen(&mut self) -> u64 {
        self.write_gen = self.write_gen.wrapping_add(1);
        self.write_gen
    }

    fn sync_counters(&self) {
        CACHE_USED_SLOTS.store(self.index.len() as u64, Ordering::Relaxed);
        CACHE_DIRTY_SLOTS.store(self.dirty_count as u64, Ordering::Relaxed);
    }

    fn find_clock_victim(&mut self) -> Option<usize> {
        let n = self.slots.len();
        if n == 0 {
            return None;
        }
        let mut first_dirty: Option<usize> = None;
        for _ in 0..(n * 2) {
            let idx = self.clock_hand % n;
            self.clock_hand = (idx + 1) % n;
            let s = &mut self.slots[idx];
            if !s.valid {
                return Some(idx);
            }
            if s.flushing {
                continue;
            }
            if s.referenced {
                s.referenced = false;
                continue;
            }
            if !s.dirty {
                return Some(idx);
            }
            if first_dirty.is_none() {
                first_dirty = Some(idx);
            }
        }
        first_dirty
    }

    fn find_clean_slot_or_dirty_victim(&mut self) -> Result<usize, ClaimErr> {
        if self.slots.len() < BLOCK_CACHE_SLOTS {
            let idx = self.slots.len();
            self.slots.push(CacheSlot::new(BlockDeviceId::Sata0, 0, false, 0, &[0u8; BLOCK_SECTOR_SIZE]));
            self.slots[idx].valid = false;
            return Ok(idx);
        }
        let victim_idx = self.find_clock_victim().ok_or(ClaimErr::Busy)?;
        if self.slots[victim_idx].valid && self.slots[victim_idx].dirty {
            let s = &mut self.slots[victim_idx];
            s.flushing = true;
            return Err(ClaimErr::NeedFlush(s.dev, s.lba, s.data, s.gen));
        }
        Ok(victim_idx)
    }

    fn claim_slot_clean(
        &mut self,
        dev: BlockDeviceId,
        lba: u64,
        data: &[u8; BLOCK_SECTOR_SIZE],
        dirty: bool,
        overwrite: bool,
    ) -> Result<(), ClaimErr> {
        let key = (dev_key(dev), lba);
        if let Some(&idx) = self.index.get(&key) {
            if !overwrite {
                let slot = &mut self.slots[idx];
                slot.referenced = true;
                return Err(ClaimErr::AlreadyPresent(slot.data));
            }
            let wg = self.next_gen();
            let slot = &mut self.slots[idx];
            slot.data.copy_from_slice(data);
            slot.referenced = true;
            slot.gen = wg;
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
                let wg = self.next_gen();
                self.slots[idx] = CacheSlot::new(dev, lba, dirty, wg, data);
                self.index.insert(key, idx);
                if dirty {
                    self.dirty_count += 1;
                }
                self.sync_counters();
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    fn complete_flush_slot(&mut self, dev: BlockDeviceId, lba: u64, snap_gen: u64, success: bool) -> bool {
        let mut cleared_dirty = false;
        if let Some(&idx) = self.index.get(&(dev_key(dev), lba)) {
            let slot = &mut self.slots[idx];
            slot.flushing = false;
            if success && slot.gen == snap_gen && slot.dirty {
                slot.dirty = false;
                self.dirty_count = self.dirty_count.saturating_sub(1);
                cleared_dirty = true;
            }
            self.sync_counters();
        }
        cleared_dirty
    }
}

static BLOCK_CACHE: SpinLock<BlockCache> = SpinLock::new(BlockCache::new());

// All hardware refills, evictions, write-throughs and drains share this task-context gate.
static CACHE_IO: crate::sync::IoMutex<()> = crate::sync::IoMutex::new(());

fn ensure_slot_and_insert(
    dev: BlockDeviceId,
    lba: u64,
    data: &[u8; BLOCK_SECTOR_SIZE],
    dirty: bool,
    overwrite: bool,
) -> Result<Option<[u8; BLOCK_SECTOR_SIZE]>, &'static str> {
    let need_pre_flush = {
        let cache = BLOCK_CACHE.lock();
        cache.slots.len() >= BLOCK_CACHE_SLOTS && cache.dirty_count >= (BLOCK_CACHE_SLOTS * 3) / 4
    };
    if need_pre_flush {
        let _ = flush_filter(None, Some(128));
    }
    for _ in 0..8 {
        let claim_res = {
            let mut cache = BLOCK_CACHE.lock();
            if dev == BlockDeviceId::Usb0 && !crate::bus::usb::msc::is_msc_ready() {
                return Err("USB Mass Storage desconectado");
            }
            cache.claim_slot_clean(dev, lba, data, dirty, overwrite)
        };
        match claim_res {
            Err(ClaimErr::Busy) => continue,
            Ok(()) => return Ok(None),
            Err(ClaimErr::AlreadyPresent(existing)) => return Ok(Some(existing)),
            Err(ClaimErr::NeedFlush(vdev, vlba, vdata, snap_gen)) => {
                let wres = raw_write_device_sectors(vdev, vlba, 1, &vdata);
                let ok_w = wres.is_ok();
                if BLOCK_CACHE.lock().complete_flush_slot(vdev, vlba, snap_gen, ok_w) {
                    CACHE_WRITEBACKS.fetch_add(1, Ordering::Relaxed);
                }
                wres?;
            }
        }
    }
    Err("Contencion al desalojar cache de bloques LRU")
}

/// Reads a single 512-byte sector from `(dev, lba)` using the unified LRU block cache.
fn read_cached_sector(
    dev: BlockDeviceId,
    lba: u64,
    dst: &mut [u8; BLOCK_SECTOR_SIZE],
) -> Result<(), &'static str> {
    {
        let mut cache = BLOCK_CACHE.lock();
        if let Some(&idx) = cache.index.get(&(dev_key(dev), lba)) {
            cache.slots[idx].referenced = true;
            dst.copy_from_slice(&cache.slots[idx].data);
            CACHE_HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    }

    let _io = CACHE_IO.lock();
    if let Some(data) = {
        let cache = BLOCK_CACHE.lock();
        cache.index.get(&(dev_key(dev), lba)).map(|&idx| cache.slots[idx].data)
    } {
        *dst = data;
        return Ok(());
    }
    CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
    raw_read_device_sectors(dev, lba, 1, dst)?;

    if let Some(newer) = ensure_slot_and_insert(dev, lba, dst, false, false)? {
        dst.copy_from_slice(&newer);
    }
    Ok(())
}

/// Reads `sector_count` contiguous sectors from `(dev, lba)` using a single multi-sector DMA
/// command whenever a 2..=8 sector range misses the cache cleanly (up to 8x fewer NVMe/AHCI IOs).
pub fn read_cached_sectors_batch(
    dev: BlockDeviceId,
    lba: u64,
    sector_count: usize,
    dst: &mut [u8],
) -> Result<(), &'static str> {
    check_sector_io(dev, lba, sector_count, dst.len())?;
    if sector_count == 0 {
        return Ok(());
    }
    if sector_count == 1 {
        let mut sec = [0u8; BLOCK_SECTOR_SIZE];
        read_cached_sector(dev, lba, &mut sec)?;
        dst[..BLOCK_SECTOR_SIZE].copy_from_slice(&sec);
        return Ok(());
    }
    if sector_count <= 8 {
        let dk = dev_key(dev);
        let (all_hit, any_hit) = {
            let mut cache = BLOCK_CACHE.lock();
            let mut hits = 0usize;
            for i in 0..sector_count {
                if let Some(&idx) = cache.index.get(&(dk, lba + i as u64)) {
                    cache.slots[idx].referenced = true;
                    let off = i * BLOCK_SECTOR_SIZE;
                    dst[off..off + BLOCK_SECTOR_SIZE].copy_from_slice(&cache.slots[idx].data);
                    hits += 1;
                }
            }
            (hits == sector_count, hits > 0)
        };
        if all_hit {
            CACHE_HITS.fetch_add(sector_count as u64, Ordering::Relaxed);
            return Ok(());
        }
        if !any_hit {
            let _io = CACHE_IO.lock();
            let still_none = {
                let cache = BLOCK_CACHE.lock();
                (0..sector_count).all(|i| !cache.index.contains_key(&(dk, lba + i as u64)))
            };
            if still_none {
                let bytes = sector_count * BLOCK_SECTOR_SIZE;
                CACHE_MISSES.fetch_add(sector_count as u64, Ordering::Relaxed);
                raw_read_device_sectors(dev, lba, sector_count, &mut dst[..bytes])?;
                for i in 0..sector_count {
                    let off = i * BLOCK_SECTOR_SIZE;
                    let mut sec = [0u8; BLOCK_SECTOR_SIZE];
                    sec.copy_from_slice(&dst[off..off + BLOCK_SECTOR_SIZE]);
                    if let Some(newer) = ensure_slot_and_insert(dev, lba + i as u64, &sec, false, false)? {
                        dst[off..off + BLOCK_SECTOR_SIZE].copy_from_slice(&newer);
                    }
                }
                return Ok(());
            }
        }
    }
    for i in 0..sector_count {
        let off = i * BLOCK_SECTOR_SIZE;
        let mut sec = [0u8; BLOCK_SECTOR_SIZE];
        read_cached_sector(dev, lba + i as u64, &mut sec)?;
        dst[off..off + BLOCK_SECTOR_SIZE].copy_from_slice(&sec);
    }
    Ok(())
}

/// Writes a single 512-byte sector to `(dev, lba)` in either write-through or writeback mode.
pub(super) fn write_cached_sector(
    dev: BlockDeviceId,
    lba: u64,
    src: &[u8; BLOCK_SECTOR_SIZE],
    write_through: bool,
) -> Result<(), &'static str> {
    // Serialize resident writes with drains as well, so a flush always makes progress.
    let _io = CACHE_IO.lock();
    if !write_through {
        let mut cache = BLOCK_CACHE.lock();
        if let Some(&idx) = cache.index.get(&(dev_key(dev), lba)) {
            if cache.slots[idx].dirty || cache.dirty_count < BLOCK_CACHE_SLOTS * 3 / 4 {
                // Only mutate a resident slot. The in-flight DMA owns its own byte snapshot.
                let gen = cache.next_gen();
                let slot = &mut cache.slots[idx];
                slot.data = *src;
                slot.gen = gen;
                slot.referenced = true;
                if !slot.dirty {
                    slot.dirty = true;
                    cache.dirty_count += 1;
                }
                cache.sync_counters();
                CACHE_DIRTY_WRITES.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            }
        }
    }
    if write_through {
        ensure_slot_and_insert(dev, lba, src, true, true)?;
        let (gen, snapshot) = {
            let mut cache = BLOCK_CACHE.lock();
            let &idx = cache.index.get(&(dev_key(dev), lba)).ok_or("bloque invalidado durante escritura")?;
            cache.slots[idx].flushing = true;
            (cache.slots[idx].gen, cache.slots[idx].data)
        };
        let result = raw_write_device_sectors(dev, lba, 1, &snapshot);
        BLOCK_CACHE.lock().complete_flush_slot(dev, lba, gen, result.is_ok());
        result?;
        Ok(())
    } else {
        let _ = ensure_slot_and_insert(dev, lba, src, true, true)?;
        CACHE_DIRTY_WRITES.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

fn flush_filter(target: Option<BlockDeviceId>, max_sectors: Option<usize>) -> Result<usize, &'static str> {
    let mut flushed_total = 0usize;
    let mut batch: Vec<(BlockDeviceId, u64, [u8; BLOCK_SECTOR_SIZE], u64)> = Vec::new();
    loop {
        if let Some(lim) = max_sectors {
            if flushed_total >= lim {
                return Ok(flushed_total);
            }
        }
        batch.clear();
        {
            let mut cache = BLOCK_CACHE.lock();
            for s in cache.slots.iter_mut() {
                if s.valid && s.dirty && !s.flushing && target.map_or(true, |t| t == s.dev) {
                    s.flushing = true;
                    batch.push((s.dev, s.lba, s.data, s.gen));
                    if batch.len() >= FLUSH_BATCH_LEN {
                        break;
                    }
                }
            }
            if batch.is_empty() {
                return Ok(flushed_total);
            }
        }

        batch.sort_by_key(|&(d, lba, _, _)| (dev_key(d), lba));

        let mut idx = 0usize;
        while idx < batch.len() {
            let (d, start_lba, _, _) = batch[idx];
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
            let ok_w = res.is_ok();
            {
                let mut cache = BLOCK_CACHE.lock();
                if ok_w {
                    for &(fd, flba, _, fgen) in &batch[idx..idx + run] {
                        if cache.complete_flush_slot(fd, flba, fgen, true) {
                            CACHE_WRITEBACKS.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                } else {
                    for &(fd, flba, _, fgen) in &batch[idx..] {
                        let _ = cache.complete_flush_slot(fd, flba, fgen, false);
                    }
                }
            }
            if let Err(e) = res {
                return Err(e);
            }
            flushed_total += run;
            idx += run;
        }
    }
}

fn flush_to_media(dev: BlockDeviceId) -> Result<usize, &'static str> {
    let sync_usb = dev == BlockDeviceId::Usb0 && crate::bus::usb::msc::is_msc_ready();
    let flushed = flush_filter(Some(dev), None)?;
    if sync_usb {
        crate::bus::usb::msc::synchronize_cache()?;
    }
    Ok(flushed)
}

/// Flushes all dirty writeback sectors belonging to this device to storage.
pub fn flush_device(dev: BlockDeviceId) -> Result<usize, &'static str> {
    let _io = CACHE_IO.lock();
    flush_to_media(dev)
}

/// Attempts writeback on every device even if one fails.
pub fn flush_all() -> Result<usize, &'static str> {
    let _io = CACHE_IO.lock();
    let mut total = 0;
    let mut failure = None;
    for dev in [BlockDeviceId::Sata0, BlockDeviceId::Nvme0n1, BlockDeviceId::Usb0] {
        match flush_to_media(dev) {
            Ok(count) => total += count,
            Err(error) => { failure.get_or_insert(error); }
        }
    }
    failure.map_or(Ok(total), Err)
}

/// Flushes dirty sectors for `dev` and invalidates its resident cache entries.
pub fn invalidate_device(dev: BlockDeviceId) -> Result<(), &'static str> {
    let _io = CACHE_IO.lock();
    flush_filter(Some(dev), None)?;
    discard_cached_device(dev);
    Ok(())
}

pub(crate) fn discard_usb_cache() {
    discard_cached_device(BlockDeviceId::Usb0);
}

fn discard_cached_device(dev: BlockDeviceId) {
    let mut cache = BLOCK_CACHE.lock();
    let mut dirty = 0;
    for slot in cache.slots.iter_mut().filter(|s| s.valid && s.dev == dev) {
        dirty += usize::from(slot.dirty);
        slot.valid = false;
        slot.dirty = false;
        slot.flushing = false;
    }
    cache.dirty_count -= dirty;
    cache.index.retain(|&(key, _), _| key != dev_key(dev));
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
