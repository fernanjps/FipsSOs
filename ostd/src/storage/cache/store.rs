//! Fixed-Capacity Preallocated Block Cache Store & Open-Addressing Hash Index
//! (`ostd::storage::cache::store`) — zero dynamic heap allocations under `SpinLock`.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::super::block::{
    check_sector_io, raw_read_device_sectors, raw_write_device_sectors, BlockDeviceId,
    BLOCK_SECTOR_SIZE,
};
use super::flush::{discard_cached_device_locked, flush_for_eviction};
use super::{
    dev_key, ensure_initialized, CacheIoGuard, BLOCK_CACHE, BLOCK_CACHE_SLOTS, CACHE_DIRTY_SLOTS,
    CACHE_DIRTY_WRITES, CACHE_EVICTIONS, CACHE_HITS, CACHE_MISSES, CACHE_USED_SLOTS,
    CACHE_WRITEBACKS, EMPTY_BUCKET, HASH_BUCKETS, WRITE_BATCH_LEN,
};

#[derive(Clone)]
pub(super) struct CacheSlot {
    pub data: [u8; BLOCK_SECTOR_SIZE],
    pub lba: u64,
    pub gen: u64,
    pub dev: BlockDeviceId,
    pub valid: bool,
    pub dirty: bool,
    pub referenced: bool,
    pub flushing: bool,
}

impl CacheSlot {
    const fn empty() -> Self {
        Self {
            data: [0u8; BLOCK_SECTOR_SIZE],
            lba: 0,
            gen: 0,
            dev: BlockDeviceId::Sata0,
            valid: false,
            dirty: false,
            referenced: false,
            flushing: false,
        }
    }

    #[inline]
    fn populate(&mut self, dev: BlockDeviceId, lba: u64, dirty: bool, gen: u64, data: &[u8; BLOCK_SECTOR_SIZE]) {
        self.data.copy_from_slice(data);
        self.lba = lba;
        self.gen = gen;
        self.dev = dev;
        self.valid = true;
        self.dirty = dirty;
        self.referenced = true;
        self.flushing = false;
    }
}

pub(super) fn allocate_empty_slots() -> Vec<CacheSlot> {
    vec![CacheSlot::empty(); BLOCK_CACHE_SLOTS]
}

pub(super) fn allocate_empty_buckets() -> Vec<u16> {
    vec![EMPTY_BUCKET; HASH_BUCKETS]
}

#[inline]
fn bucket_index(dk: u8, lba: u64) -> usize {
    let mut h = lba ^ ((dk as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    h ^= h >> 33;
    h = h.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 33;
    (h as usize) & (HASH_BUCKETS - 1)
}

pub(super) enum ClaimErr {
    Busy,
    AlreadyPresent([u8; BLOCK_SECTOR_SIZE]),
    NeedFlush(BlockDeviceId, u64, [u8; BLOCK_SECTOR_SIZE], u64),
}

pub(super) struct BlockCache {
    pub(super) slots: Vec<CacheSlot>,
    buckets: Vec<u16>,
    used_count: usize,
    clock_hand: usize,
    pub(super) dirty_count: usize,
    write_gen: u64,
}

impl BlockCache {
    pub(super) const fn new() -> Self {
        Self {
            slots: Vec::new(),
            buckets: Vec::new(),
            used_count: 0,
            clock_hand: 0,
            dirty_count: 0,
            write_gen: 0,
        }
    }

    #[inline]
    pub(super) fn is_initialized(&self) -> bool {
        !self.slots.is_empty() && !self.buckets.is_empty()
    }

    pub(super) fn install_storage(&mut self, slots: Vec<CacheSlot>, buckets: Vec<u16>) {
        self.slots = slots;
        self.buckets = buckets;
        self.used_count = 0;
        self.dirty_count = 0;
        self.clock_hand = 0;
        self.sync_counters();
    }

    #[inline]
    pub(super) fn next_gen(&mut self) -> u64 {
        self.write_gen = self.write_gen.wrapping_add(1);
        self.write_gen
    }

    #[inline]
    pub(super) fn sync_counters(&self) {
        CACHE_USED_SLOTS.store(self.used_count as u64, Ordering::Relaxed);
        CACHE_DIRTY_SLOTS.store(self.dirty_count as u64, Ordering::Relaxed);
    }

    #[inline]
    pub(super) fn lookup(&self, dk: u8, lba: u64) -> Option<usize> {
        if self.buckets.is_empty() {
            return None;
        }
        let mut pos = bucket_index(dk, lba);
        for _ in 0..HASH_BUCKETS {
            let entry = self.buckets[pos];
            if entry == EMPTY_BUCKET {
                return None;
            }
            let idx = entry as usize;
            let s = &self.slots[idx];
            if s.valid && dev_key(s.dev) == dk && s.lba == lba {
                return Some(idx);
            }
            pos = (pos + 1) & (HASH_BUCKETS - 1);
        }
        None
    }

    fn insert_bucket(&mut self, dk: u8, lba: u64, slot_idx: usize) {
        let mut pos = bucket_index(dk, lba);
        for _ in 0..HASH_BUCKETS {
            if self.buckets[pos] == EMPTY_BUCKET {
                self.buckets[pos] = slot_idx as u16;
                self.used_count += 1;
                return;
            }
            pos = (pos + 1) & (HASH_BUCKETS - 1);
        }
    }

    fn remove_bucket(&mut self, dk: u8, lba: u64) {
        let mut pos = bucket_index(dk, lba);
        let mut found = None;
        for _ in 0..HASH_BUCKETS {
            let entry = self.buckets[pos];
            if entry == EMPTY_BUCKET {
                return;
            }
            let s = &self.slots[entry as usize];
            if dev_key(s.dev) == dk && s.lba == lba {
                found = Some(pos);
                break;
            }
            pos = (pos + 1) & (HASH_BUCKETS - 1);
        }
        let Some(mut hole) = found else { return; };
        self.buckets[hole] = EMPTY_BUCKET;
        self.used_count = self.used_count.saturating_sub(1);

        let mut cur = (hole + 1) & (HASH_BUCKETS - 1);
        loop {
            let entry = self.buckets[cur];
            if entry == EMPTY_BUCKET {
                break;
            }
            let s = &self.slots[entry as usize];
            let home = bucket_index(dev_key(s.dev), s.lba);
            let dist_cur = cur.wrapping_sub(home) & (HASH_BUCKETS - 1);
            let dist_hole = hole.wrapping_sub(home) & (HASH_BUCKETS - 1);
            if dist_hole < dist_cur {
                self.buckets[hole] = entry;
                self.buckets[cur] = EMPTY_BUCKET;
                hole = cur;
            }
            cur = (cur + 1) & (HASH_BUCKETS - 1);
        }
    }

    pub(super) fn rebuild_buckets(&mut self) {
        self.buckets.fill(EMPTY_BUCKET);
        self.used_count = 0;
        for idx in 0..self.slots.len() {
            if self.slots[idx].valid {
                let dk = dev_key(self.slots[idx].dev);
                let lba = self.slots[idx].lba;
                self.insert_bucket(dk, lba, idx);
            }
        }
    }

    fn find_clock_victim(&mut self, avoid_dirty_dev: Option<BlockDeviceId>) -> Option<usize> {
        let n = self.slots.len();
        if n == 0 {
            return None;
        }
        let mut first_dirty: Option<usize> = None;
        let mut fallback_dirty: Option<usize> = None;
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
            if avoid_dirty_dev.is_some_and(|ad| ad == s.dev) {
                if fallback_dirty.is_none() {
                    fallback_dirty = Some(idx);
                }
            } else if first_dirty.is_none() {
                first_dirty = Some(idx);
            }
        }
        first_dirty.or(fallback_dirty)
    }

    fn claim_slot_clean(
        &mut self,
        dev: BlockDeviceId,
        lba: u64,
        data: &[u8; BLOCK_SECTOR_SIZE],
        dirty: bool,
        overwrite: bool,
        avoid_dirty_dev: Option<BlockDeviceId>,
    ) -> Result<u64, ClaimErr> {
        let dk = dev_key(dev);
        if let Some(idx) = self.lookup(dk, lba) {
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
            return Ok(wg);
        }

        let victim_idx = self.find_clock_victim(avoid_dirty_dev).ok_or(ClaimErr::Busy)?;
        if self.slots[victim_idx].valid && self.slots[victim_idx].dirty {
            let s = &mut self.slots[victim_idx];
            s.flushing = true;
            return Err(ClaimErr::NeedFlush(s.dev, s.lba, s.data, s.gen));
        }

        if self.slots[victim_idx].valid {
            let old_dk = dev_key(self.slots[victim_idx].dev);
            let old_lba = self.slots[victim_idx].lba;
            self.remove_bucket(old_dk, old_lba);
            CACHE_EVICTIONS.fetch_add(1, Ordering::Relaxed);
        }
        let wg = self.next_gen();
        self.slots[victim_idx].populate(dev, lba, dirty, wg, data);
        self.insert_bucket(dk, lba, victim_idx);
        if dirty {
            self.dirty_count += 1;
        }
        self.sync_counters();
        Ok(wg)
    }

    pub(super) fn complete_flush_slot(&mut self, dev: BlockDeviceId, lba: u64, snap_gen: u64, success: bool) -> bool {
        let mut cleared_dirty = false;
        if let Some(idx) = self.lookup(dev_key(dev), lba) {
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

fn ensure_slot_and_insert(
    dev: BlockDeviceId,
    lba: u64,
    data: &[u8; BLOCK_SECTOR_SIZE],
    dirty: bool,
    overwrite: bool,
) -> Result<(u64, Option<[u8; BLOCK_SECTOR_SIZE]>), &'static str> {
    let need_pre_flush = {
        let cache = BLOCK_CACHE.lock();
        cache.used_count >= BLOCK_CACHE_SLOTS && cache.dirty_count >= (BLOCK_CACHE_SLOTS * 3) / 4
    };
    if need_pre_flush {
        flush_for_eviction(dev, 128)?;
    }

    let mut avoid_dirty: Option<BlockDeviceId> = None;
    for _ in 0..16 {
        let claim_res = {
            let mut cache = BLOCK_CACHE.lock();
            if dev == BlockDeviceId::Usb0 && !crate::bus::usb::msc::is_msc_ready() {
                return Err("USB Mass Storage desconectado");
            }
            cache.claim_slot_clean(dev, lba, data, dirty, overwrite, avoid_dirty)
        };
        match claim_res {
            Err(ClaimErr::Busy) => continue,
            Ok(gen) => return Ok((gen, None)),
            Err(ClaimErr::AlreadyPresent(existing)) => return Ok((0, Some(existing))),
            Err(ClaimErr::NeedFlush(vdev, vlba, vdata, snap_gen)) => {
                // If an unplugged Usb0 still has stale dirty sectors, drop them instead of stalling Sata0/Nvme0n1.
                if vdev == BlockDeviceId::Usb0 && vdev != dev && !crate::bus::usb::msc::is_msc_ready() {
                    discard_cached_device_locked(BlockDeviceId::Usb0);
                    continue;
                }
                let wres = raw_write_device_sectors(vdev, vlba, 1, &vdata);
                let ok_w = wres.is_ok();
                if BLOCK_CACHE.lock().complete_flush_slot(vdev, vlba, snap_gen, ok_w) {
                    CACHE_WRITEBACKS.fetch_add(1, Ordering::Relaxed);
                }
                if let Err(err) = wres {
                    if vdev == dev {
                        return Err(err);
                    }
                    // Isolate failure of another device (e.g. unplugged Usb0): discard offline USB or avoid it.
                    if vdev == BlockDeviceId::Usb0 && !crate::bus::usb::msc::is_msc_ready() {
                        discard_cached_device_locked(BlockDeviceId::Usb0);
                    } else {
                        avoid_dirty = Some(vdev);
                    }
                }
            }
        }
    }
    Err("Contencion al desalojar cache de bloques LRU")
}

fn read_cached_sector(
    dev: BlockDeviceId,
    lba: u64,
    dst: &mut [u8; BLOCK_SECTOR_SIZE],
) -> Result<(), &'static str> {
    ensure_initialized();
    let dk = dev_key(dev);
    {
        let mut cache = BLOCK_CACHE.lock();
        if let Some(idx) = cache.lookup(dk, lba) {
            cache.slots[idx].referenced = true;
            dst.copy_from_slice(&cache.slots[idx].data);
            CACHE_HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
    }

    let _io = CacheIoGuard::lock();
    if let Some(data) = {
        let mut cache = BLOCK_CACHE.lock();
        cache.lookup(dk, lba).map(|idx| {
            cache.slots[idx].referenced = true;
            cache.slots[idx].data
        })
    } {
        *dst = data;
        return Ok(());
    }
    CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
    raw_read_device_sectors(dev, lba, 1, dst)?;

    if let (_, Some(newer)) = ensure_slot_and_insert(dev, lba, dst, false, false)? {
        dst.copy_from_slice(&newer);
    }
    Ok(())
}

/// Reads `sector_count` contiguous sectors from `(dev, lba)` using multi-sector DMA batches
/// whenever a `2..=16` sector range misses the cache cleanly.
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
    ensure_initialized();
    if sector_count == 1 {
        let mut sec = [0u8; BLOCK_SECTOR_SIZE];
        read_cached_sector(dev, lba, &mut sec)?;
        dst[..BLOCK_SECTOR_SIZE].copy_from_slice(&sec);
        return Ok(());
    }

    let dk = dev_key(dev);
    let mut done = 0usize;
    while done < sector_count {
        let chunk = (sector_count - done).min(WRITE_BATCH_LEN);
        let cur_lba = lba + done as u64;
        let base_off = done * BLOCK_SECTOR_SIZE;

        let (all_hit, any_hit) = {
            let mut cache = BLOCK_CACHE.lock();
            let mut hits = 0usize;
            for i in 0..chunk {
                if let Some(idx) = cache.lookup(dk, cur_lba + i as u64) {
                    cache.slots[idx].referenced = true;
                    let off = base_off + i * BLOCK_SECTOR_SIZE;
                    dst[off..off + BLOCK_SECTOR_SIZE].copy_from_slice(&cache.slots[idx].data);
                    hits += 1;
                }
            }
            (hits == chunk, hits > 0)
        };
        if all_hit {
            CACHE_HITS.fetch_add(chunk as u64, Ordering::Relaxed);
            done += chunk;
            continue;
        }
        if !any_hit && chunk >= 2 {
            let _io = CacheIoGuard::lock();
            let still_none = {
                let cache = BLOCK_CACHE.lock();
                (0..chunk).all(|i| cache.lookup(dk, cur_lba + i as u64).is_none())
            };
            if still_none {
                let bytes = chunk * BLOCK_SECTOR_SIZE;
                CACHE_MISSES.fetch_add(chunk as u64, Ordering::Relaxed);
                raw_read_device_sectors(dev, cur_lba, chunk, &mut dst[base_off..base_off + bytes])?;
                for i in 0..chunk {
                    let off = base_off + i * BLOCK_SECTOR_SIZE;
                    let mut sec = [0u8; BLOCK_SECTOR_SIZE];
                    sec.copy_from_slice(&dst[off..off + BLOCK_SECTOR_SIZE]);
                    if let (_, Some(newer)) = ensure_slot_and_insert(dev, cur_lba + i as u64, &sec, false, false)? {
                        dst[off..off + BLOCK_SECTOR_SIZE].copy_from_slice(&newer);
                    }
                }
                done += chunk;
                continue;
            }
        }
        for i in 0..chunk {
            let off = base_off + i * BLOCK_SECTOR_SIZE;
            let mut sec = [0u8; BLOCK_SECTOR_SIZE];
            read_cached_sector(dev, cur_lba + i as u64, &mut sec)?;
            dst[off..off + BLOCK_SECTOR_SIZE].copy_from_slice(&sec);
        }
        done += chunk;
    }
    Ok(())
}

/// Writes `sector_count` contiguous sectors to `(dev, lba)` grouping contiguous DMA
/// transfers in batches of up to 16 sectors in write-through mode.
pub fn write_cached_sectors_batch(
    dev: BlockDeviceId,
    lba: u64,
    sector_count: usize,
    src: &[u8],
    write_through: bool,
) -> Result<(), &'static str> {
    check_sector_io(dev, lba, sector_count, src.len())?;
    if sector_count == 0 {
        return Ok(());
    }
    let _io = CacheIoGuard::lock();
    let dk = dev_key(dev);

    let mut done = 0usize;
    while done < sector_count {
        let chunk = (sector_count - done).min(WRITE_BATCH_LEN);
        let cur_lba = lba + done as u64;
        let base_off = done * BLOCK_SECTOR_SIZE;

        if !write_through {
            for i in 0..chunk {
                let off = base_off + i * BLOCK_SECTOR_SIZE;
                let mut sec = [0u8; BLOCK_SECTOR_SIZE];
                sec.copy_from_slice(&src[off..off + BLOCK_SECTOR_SIZE]);
                let _ = ensure_slot_and_insert(dev, cur_lba + i as u64, &sec, true, true)?;
                CACHE_DIRTY_WRITES.fetch_add(1, Ordering::Relaxed);
            }
            done += chunk;
            continue;
        }

        // Write-through: insert/update all sectors in the contiguous chunk, mark flushing,
        // execute a SINGLE grouped multi-sector DMA write, then clear dirty/flushing flags.
        let mut gens = [0u64; WRITE_BATCH_LEN];
        for i in 0..chunk {
            let off = base_off + i * BLOCK_SECTOR_SIZE;
            let mut sec = [0u8; BLOCK_SECTOR_SIZE];
            sec.copy_from_slice(&src[off..off + BLOCK_SECTOR_SIZE]);
            let (gen, _) = ensure_slot_and_insert(dev, cur_lba + i as u64, &sec, true, true)?;
            gens[i] = gen;
        }
        {
            let mut cache = BLOCK_CACHE.lock();
            for i in 0..chunk {
                if let Some(idx) = cache.lookup(dk, cur_lba + i as u64) {
                    cache.slots[idx].flushing = true;
                    gens[i] = cache.slots[idx].gen;
                }
            }
        }

        let bytes = chunk * BLOCK_SECTOR_SIZE;
        let result = raw_write_device_sectors(dev, cur_lba, chunk, &src[base_off..base_off + bytes]);
        let ok = result.is_ok();
        {
            let mut cache = BLOCK_CACHE.lock();
            for i in 0..chunk {
                let _ = cache.complete_flush_slot(dev, cur_lba + i as u64, gens[i], ok);
            }
        }
        result?;
        done += chunk;
    }
    Ok(())
}
