//! Fixed-Capacity Preallocated Block Cache Store & Open-Addressing Hash Index
//! (`ostd::storage::cache::store`) — zero dynamic heap allocations under `SpinLock`.

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::super::block::{BlockDeviceId, BLOCK_SECTOR_SIZE};
use super::{
    dev_key, BLOCK_CACHE_SLOTS, CACHE_DIRTY_SLOTS, CACHE_EVICTIONS, CACHE_USED_SLOTS,
    EMPTY_BUCKET, HASH_BUCKETS,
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

    // Backward shift repairs the probe chain, including wraparound. There
    // are no tombstones and at least half the buckets are always empty.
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

    pub(super) fn claim_slot_clean(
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
