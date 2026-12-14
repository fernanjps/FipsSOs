//! Cache misses and writeback. Always acquire CACHE_IO before BLOCK_CACHE.
//! Drop BLOCK_CACHE before calling the device or processing a USB disconnect.
use core::sync::atomic::Ordering;
use super::super::block::{
    check_sector_io, raw_read_device_sectors, raw_write_device_sectors, BlockDeviceId,
    BLOCK_SECTOR_SIZE,
};
use super::flush::{discard_cached_device_locked, flush_for_eviction};
use super::store::ClaimErr;
use super::{
    dev_key, ensure_initialized, CacheIoGuard, BLOCK_CACHE, BLOCK_CACHE_SLOTS,
    CACHE_DIRTY_WRITES, CACHE_HITS, CACHE_MISSES, CACHE_WRITEBACKS, WRITE_BATCH_LEN,
};

fn ensure_slot_and_insert(
    dev: BlockDeviceId,
    lba: u64,
    data: &[u8; BLOCK_SECTOR_SIZE],
    dirty: bool,
    overwrite: bool,
) -> Result<(u64, Option<[u8; BLOCK_SECTOR_SIZE]>), &'static str> {
    let need_pre_flush = {
        let cache = BLOCK_CACHE.lock();
        cache.dirty_count == BLOCK_CACHE_SLOTS && cache.lookup(dev_key(dev), lba).is_none()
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
