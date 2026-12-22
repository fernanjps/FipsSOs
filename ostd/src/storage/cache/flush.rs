//! Per-Device Isolated Writeback Flushing, Hardware Media Sync (`ATA FLUSH` / `NVM FLUSH` / `USB SYNC`),
//! and `CACHE_IO`-Synchronized Device Discard (`ostd::storage::cache::flush`).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

// Disconnect callbacks may run before sync reaches Usb0. Report lost data once,
// even if the slots have already been invalidated for a new device.
static USB_DIRTY_LOST: AtomicBool = AtomicBool::new(false);

use super::super::block::{raw_write_device_sectors, BlockDeviceId, BLOCK_SECTOR_SIZE};
use super::{
    current_cpu_tag, dev_key, CacheIoGuard, BLOCK_CACHE, CACHE_IO_OWNER, CACHE_WRITEBACKS,
    FLUSH_BATCH_LEN, USB_DISCARD_PENDING,
};

const ALL_DEVICES: [BlockDeviceId; 3] = [
    BlockDeviceId::Sata0,
    BlockDeviceId::Nvme0n1,
    BlockDeviceId::Usb0,
];

/// Flushes dirty sectors belonging exclusively to one device `dev`.
fn flush_single_device(dev: BlockDeviceId, max_sectors: Option<usize>) -> Result<usize, &'static str> {
    if dev == BlockDeviceId::Usb0 && !crate::bus::usb::msc::is_msc_ready() {
        discard_cached_device_locked(BlockDeviceId::Usb0);
        return if USB_DIRTY_LOST.load(Ordering::Acquire) {
            Err("USB Mass Storage desconectado con sectores sucios")
        } else {
            Ok(0)
        };
    }
    if BLOCK_CACHE.lock().dirty_count == 0 { return Ok(0); }
    let mut flushed_total = 0usize;
    let mut batch: Vec<(u64, [u8; BLOCK_SECTOR_SIZE], u64)> = Vec::with_capacity(FLUSH_BATCH_LEN);
    loop {
        if let Some(lim) = max_sectors {
            if flushed_total >= lim {
                return Ok(flushed_total);
            }
        }
        batch.clear();
        let take_lim = max_sectors
            .map(|lim| lim.saturating_sub(flushed_total).min(FLUSH_BATCH_LEN))
            .unwrap_or(FLUSH_BATCH_LEN);
        if take_lim == 0 {
            return Ok(flushed_total);
        }

        {
            let mut cache = BLOCK_CACHE.lock();
            for s in cache.slots.iter_mut() {
                if s.valid && s.dirty && !s.flushing && s.dev == dev {
                    s.flushing = true;
                    batch.push((s.lba, s.data, s.gen));
                    if batch.len() >= take_lim {
                        break;
                    }
                }
            }
            if batch.is_empty() {
                // CACHE_IO serializes writers. A dirty slot that is still marked
                // flushing here cannot make progress by waiting on our own lock.
                if cache.slots.iter().any(|s| s.valid && s.dirty && s.dev == dev) {
                    return Err("Sector sucio con escritura pendiente");
                }
                return Ok(flushed_total);
            }
        }

        batch.sort_unstable_by_key(|&(lba, _, _)| lba);

        let mut idx = 0usize;
        while idx < batch.len() {
            let start_lba = batch[idx].0;
            let mut run = 1usize;
            while idx + run < batch.len()
                && run < 16
                && batch[idx + run].0 == start_lba + (run as u64)
            {
                run += 1;
            }
            let res = if run == 1 {
                raw_write_device_sectors(dev, start_lba, 1, &batch[idx].1)
            } else {
                let mut contig = [0u8; 16 * BLOCK_SECTOR_SIZE];
                for j in 0..run {
                    contig[j * BLOCK_SECTOR_SIZE..(j + 1) * BLOCK_SECTOR_SIZE]
                        .copy_from_slice(&batch[idx + j].1);
                }
                raw_write_device_sectors(dev, start_lba, run, &contig[..run * BLOCK_SECTOR_SIZE])
            };
            let ok_w = res.is_ok();
            {
                let mut cache = BLOCK_CACHE.lock();
                if ok_w {
                    for &(flba, _, fgen) in &batch[idx..idx + run] {
                        if cache.complete_flush_slot(dev, flba, fgen, true) {
                            CACHE_WRITEBACKS.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                } else {
                    for &(flba, _, fgen) in &batch[idx..] {
                        let _ = cache.complete_flush_slot(dev, flba, fgen, false);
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

/// Eviction pre-flush for `requesting_dev`: flushes `requesting_dev` first, then other ready
/// devices while isolating failures from unrelated devices (e.g., unplugged `Usb0`).
pub(super) fn flush_for_eviction(requesting_dev: BlockDeviceId, budget: usize) -> Result<usize, &'static str> {
    let n = flush_single_device(requesting_dev, Some(budget))?;
    if n != 0 { return Ok(n); }
    let mut failure = None;
    for dev in ALL_DEVICES {
        if dev == requesting_dev { continue; }
        match flush_single_device(dev, Some(budget)) {
            Ok(0) => {}
            Ok(n) => return Ok(n),
            Err(e) => { failure.get_or_insert(e); }
        }
        // A partial flush or a disconnected USB can also free a victim.
        if BLOCK_CACHE.lock().dirty_count < super::BLOCK_CACHE_SLOTS { return Ok(0); }
    }
    failure.map_or(Ok(0), Err)
}

fn flush_to_media(dev: BlockDeviceId) -> Result<usize, &'static str> {
    // A read-only controller cannot have dirty entries. Do not send a
    // hardware FLUSH to an internal device on sync or cache invalidation.
    if crate::storage::check_write(dev).is_err() { return Ok(0); }
    // Eviction of another device must not consume this notification.
    let result = flush_single_device(dev, None);
    if dev == BlockDeviceId::Usb0 && USB_DIRTY_LOST.swap(false, Ordering::AcqRel) {
        return Err("USB Mass Storage desconectado con sectores sucios");
    }
    let flushed = result?;
    match dev {
        BlockDeviceId::Sata0 if super::super::ahci::is_ahci_ready() => {
            super::super::ahci::flush()?;
        }
        BlockDeviceId::Nvme0n1 if super::super::nvme::is_nvme_ready() => {
            super::super::nvme::flush()?;
        }
        BlockDeviceId::Usb0 if crate::bus::usb::msc::is_msc_ready() => {
            crate::bus::usb::msc::synchronize_cache()?;
        }
        _ => {}
    }
    Ok(flushed)
}

/// Flushes all dirty writeback sectors for `dev` and commits hardware drive caches.
pub fn flush_device(dev: BlockDeviceId) -> Result<usize, &'static str> {
    let _io = CacheIoGuard::lock();
    flush_to_media(dev)
}

/// Attempts writeback and hardware media sync on every device, isolating per-device errors.
pub fn flush_all() -> Result<usize, &'static str> {
    let _io = CacheIoGuard::lock();
    let mut total = 0usize;
    let mut failure = None;
    for dev in ALL_DEVICES {
        match flush_to_media(dev) {
            Ok(count) => total += count,
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    failure.map_or(Ok(total), Err)
}

/// Flushes dirty sectors for `dev` and invalidates its resident cache entries.
pub fn invalidate_device(dev: BlockDeviceId) -> Result<(), &'static str> {
    let _io = CacheIoGuard::lock();
    flush_to_media(dev)?;
    discard_cached_device_locked(dev);
    Ok(())
}

/// Discards all cached `Usb0` sectors serialized with `CACHE_IO` (never racing active flushes
/// and never deadlocking when invoked re-entrantly or under xHCI's spinlock).
pub(crate) fn discard_usb_cache() {
    if CACHE_IO_OWNER.load(Ordering::Acquire) == current_cpu_tag() {
        discard_cached_device_locked(BlockDeviceId::Usb0);
        return;
    }
    if crate::sync::current_cpu_spinlock_depth() == 0 {
        let _io = CacheIoGuard::lock();
        discard_cached_device_locked(BlockDeviceId::Usb0);
        return;
    }
    if let Some(_io) = CacheIoGuard::try_lock() {
        discard_cached_device_locked(BlockDeviceId::Usb0);
    } else {
        USB_DISCARD_PENDING.store(true, Ordering::Release);
    }
}

pub(super) fn discard_cached_device_locked(dev: BlockDeviceId) -> usize {
    let mut cache = BLOCK_CACHE.lock();
    if !cache.is_initialized() {
        return 0;
    }
    let target_dk = dev_key(dev);
    let mut dirty = 0usize;
    for slot in cache.slots.iter_mut() {
        if slot.valid && dev_key(slot.dev) == target_dk {
            dirty += usize::from(slot.dirty);
            slot.valid = false;
            slot.dirty = false;
            slot.flushing = false;
        }
    }
    if dirty != 0 && dev == BlockDeviceId::Usb0 {
        USB_DIRTY_LOST.store(true, Ordering::Release);
    }
    cache.dirty_count = cache.dirty_count.saturating_sub(dirty);
    cache.rebuild_buckets();
    cache.sync_counters();
    dirty
}
