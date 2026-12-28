#![forbid(unsafe_code)]

// Immutable snapshots, separate from mutable MAP_SHARED frames and writeback.
// VM_OPERATIONS serializes builders. Take the inode lock before reading or
// looking up a run, and never hold the snapshot lock across filesystem I/O.
use super::{
    private_range, Arc, BTreeMap, IoMutex, Ordering, Vec, VfsDeviceNode, VmFrame, DEV_EXT2,
    PAGE_CACHE, PAGE_SIZE, PC_HITS, PC_MISSES,
};
use crate::syscall::GLOBAL_VFS;
use ostd::mm::{self, frame_refcount};

type FileId = (u32, u64);
const VMO: u32 = 0;
const RUN: usize = crate::ext2::runs::READ_BYTES;

struct File {
    // Keep unlinked inodes from being recycled under live snapshots.
    _pin: Option<Arc<crate::ext2::OpenInode>>,
    pages: BTreeMap<usize, Arc<VmFrame>>,
}

struct Cache {
    files: BTreeMap<FileId, File>,
    in_flight: BTreeMap<u64, (FileId, bool)>,
    count: usize,
    next_load_id: u64,
}

static CLEAN: IoMutex<Cache> = IoMutex::new(Cache {
    files: BTreeMap::new(),
    in_flight: BTreeMap::new(),
    count: 0,
    next_load_id: 1,
});

struct LoadGuard(u64);

impl Drop for LoadGuard {
    fn drop(&mut self) {
        CLEAN.lock().in_flight.remove(&self.0);
    }
}

pub(crate) fn invalidate_private(dev: u32, ino: u64) {
    let mut cache = CLEAN.lock();
    let target = (dev, ino);
    for (id, invalidated) in cache.in_flight.values_mut() {
        if *id == target {
            *invalidated = true;
        }
    }
    if let Some(file) = cache.files.remove(&target) {
        cache.count -= file.pages.len();
    }
}

pub(crate) fn clear_private_device(dev: u32) {
    let mut cache = CLEAN.lock();
    for (id, invalidated) in cache.in_flight.values_mut() {
        if id.0 == dev {
            *invalidated = true;
        }
    }
    cache.files.retain(|id, _| id.0 != dev);
    cache.count = cache.files.values().map(|f| f.pages.len()).sum();
}

/// PTEs own physical references, not Arcs. Sweep after CR3 destruction
/// (including SIGKILL), on failed mappings and under memory pressure.
pub(crate) fn reclaim_private() {
    let mut cache = CLEAN.lock();
    cache.files.retain(|_, file| {
        file.pages
            .retain(|_, frame| Arc::strong_count(frame) > 1 || frame_refcount(frame.paddr()) > 1);
        !file.pages.is_empty()
    });
    cache.count = cache.files.values().map(|f| f.pages.len()).sum();
}

fn file_id(node: &VfsDeviceNode) -> FileId {
    if let Some(inode) = &node.ext2_inode {
        (DEV_EXT2, inode.number().into())
    } else if super::super::fat32_io::is_direct_fat32_node(node) {
        super::fat_raw_identity(&node.path).unwrap_or((VMO, node.handle.raw().into()))
    } else {
        (VMO, node.handle.raw().into())
    }
}

fn size(node: &VfsDeviceNode, dev: u32) -> Result<usize, i64> {
    if let Some(inode) = &node.ext2_inode {
        Ok(inode.stat()?.size as usize)
    } else if dev != VMO {
        if node.stale_fat_path() {
            return Err(-116);
        }
        crate::fat32::stat_path(&node.path)
            .map(|(_, n)| n)
            .ok_or(-2)
    } else {
        Ok(GLOBAL_VFS
            .lock()
            .shared_vmo_state
            .get(&node.handle.raw())
            .map_or(node.file_size, |(n, _)| *n))
    }
}

fn read_run(node: &VfsDeviceNode, dev: u32, offset: usize, buf: &mut [u8]) -> Result<(), i64> {
    if buf.is_empty() {
        return Ok(());
    }
    let n = if let Some(inode) = &node.ext2_inode {
        let n = inode.read(offset, buf)?;
        super::overlay_read_ext2(inode, offset, &mut buf[..n]);
        n
    } else if dev != VMO {
        let (n, _, _) = crate::fat32::read_range(&node.path, offset, buf).map_err(|_| -5i64)?;
        super::overlay_read(&node.path, offset, &mut buf[..n]);
        n
    } else {
        let mut reader = node.clone();
        reader.positional_io(offset);
        GLOBAL_VFS.lock().read_node_vmo(&mut reader, buf)?
    };
    buf[n..].fill(0);
    Ok(())
}

struct Snapshot {
    frames: Vec<Arc<VmFrame>>,
    resident: Vec<u64>,
    resident_count: usize,
    track_resident: bool,
    borrowed: usize,
    zero_pages: usize,
}

impl Snapshot {
    fn reuse(&mut self, frame: &Arc<VmFrame>) {
        self.borrowed += 1;
        if frame_refcount(frame.paddr()) > 1 {
            self.resident_count += 1;
            if self.track_resident {
                self.resident.push(frame.paddr());
            }
        }
        self.frames.push(frame.clone());
        PC_HITS.fetch_add(1, Ordering::Relaxed);
    }
}

fn load(node: &VfsDeviceNode, offset: usize, len: usize) -> Result<Snapshot, i64> {
    let pages = len.div_ceil(PAGE_SIZE);
    let mem = mm::memory_stats();
    if pages > mem.total_usable_frames {
        return Err(-12);
    }
    let cap = (mem.total_usable_frames / 8).min(131072);
    if mem.free_frames < pages.saturating_add(2048) || CLEAN.lock().count >= cap {
        reclaim_private();
    }
    let track_resident = crate::container::has_memory_limit_current();
    let mut out = Snapshot {
        frames: Vec::new(),
        resident: Vec::new(),
        resident_count: 0,
        track_resident,
        borrowed: 0,
        zero_pages: 0,
    };
    out.frames.try_reserve_exact(pages).map_err(|_| -12i64)?;
    if track_resident {
        out.resident.try_reserve_exact(pages).map_err(|_| -12i64)?;
    }
    let id = file_id(node);
    let base = offset / PAGE_SIZE;
    let mut buf = Vec::new();
    let mut checked = [0; PAGE_SIZE];
    let _io = (id.0 != VMO).then(|| super::lock_io_coherence(id.0, id.1));
    let load_id = {
        let mut cache = CLEAN.lock();
        let lid = cache.next_load_id;
        cache.next_load_id = lid.wrapping_add(1);
        cache.in_flight.insert(lid, (id, false));
        lid
    };
    let _load_guard = LoadGuard(load_id);
    let (bytes, full) = private_range::visible(size(node, id.0)?, offset, len);
    // A shared mapping can change via user stores at any time. Snapshot
    // its overlay, but do not publish it for later reuse.
    let shared = id.0 != VMO
        && PAGE_CACHE
            .lock()
            .entries
            .keys()
            .any(|key| (key.dev_id, key.inode_id) == id);
    let cacheable = if shared { 0 } else { full };
    let data_pages = bytes.div_ceil(PAGE_SIZE);
    while out.frames.len() < data_pages {
        let start = out.frames.len();
        let run = {
            let cache = CLEAN.lock();
            let file = cache.files.get(&id);
            let lookup = |i: usize| file.and_then(|f| f.pages.get(&(base + i)));
            if id.0 != VMO && start < cacheable {
                if let Some(frame) = lookup(start) {
                    out.reuse(frame);
                    continue;
                }
            }
            private_range::missing_run(start, data_pages, RUN / PAGE_SIZE, |i| {
                id.0 != VMO && i < cacheable && lookup(i).is_some()
            })
        };
        // Reserve misses before allocating. RAM-backed candidates require a
        // byte comparison first, so charge them individually on mismatch.
        if id.0 != VMO {
            crate::container::check_and_reserve_cgroup_pages(run)?;
        }
        let count = bytes.saturating_sub(start * PAGE_SIZE).min(run * PAGE_SIZE);
        if buf.is_empty() {
            buf.try_reserve_exact(RUN).map_err(|_| -12i64)?;
            buf.resize(RUN, 0);
        }
        read_run(node, id.0, offset + start * PAGE_SIZE, &mut buf[..count])?;
        for j in 0..run {
            let index = start + j;
            let n = count.saturating_sub(j * PAGE_SIZE).min(PAGE_SIZE);
            let src = &buf[j * PAGE_SIZE..j * PAGE_SIZE + n];
            // In-memory VMO handles can be reused and have writable aliases.
            // Compare the complete zero-padded page before borrowing it.
            if id.0 == VMO && index < cacheable {
                let cache = CLEAN.lock();
                if let Some(old) = cache
                    .files
                    .get(&id)
                    .and_then(|f| f.pages.get(&(base + index)))
                {
                    old.read_bytes(0, &mut checked).map_err(|_| -5i64)?;
                    if &checked[..n] == src && checked[n..].iter().all(|&b| b == 0) {
                        out.reuse(old);
                        continue;
                    }
                }
            }
            if id.0 == VMO {
                crate::container::check_and_reserve_cgroup_pages(1)?;
            }
            let frame = Arc::new(VmFrame::allocate().map_err(|_| -12i64)?);
            frame.write_bytes(0, src).map_err(|_| -5i64)?;
            if index < cacheable {
                let mut cache = CLEAN.lock();
                let still_valid = cache
                    .in_flight
                    .get(&load_id)
                    .is_some_and(|&(_, invalidated)| !invalidated);
                if still_valid && cache.count < cap {
                    let file = cache.files.entry(id).or_insert_with(|| File {
                        _pin: node.ext2_inode.clone(),
                        pages: BTreeMap::new(),
                    });
                    if file.pages.insert(base + index, frame.clone()).is_none() {
                        cache.count += 1;
                    }
                }
            }
            out.frames.push(frame);
            PC_MISSES.fetch_add(1, Ordering::Relaxed);
        }
    }
    // ELF BSS reservations (notably libscudo) can span hundreds of MiB
    // past EOF. Give every zero leaf a physical ref, but allocate once.
    out.zero_pages = pages - data_pages;
    if out.zero_pages != 0 {
        crate::container::check_and_reserve_cgroup_pages(1)?;
        let zero = Arc::new(VmFrame::allocate().map_err(|_| -12i64)?);
        out.frames.resize(pages, zero);
    }
    Ok(out)
}

pub(crate) struct PrivateMapStats {
    pub pages: usize,
    pub resident: usize,
    pub zero: usize,
}

fn finish_map_file_private_locked(
    target: u64,
    len: usize,
    writable: bool,
    executable: bool,
    fixed_noreplace: bool,
    mut snapshot: Snapshot,
) -> Result<(u64, PrivateMapStats), i64> {
    if fixed_noreplace && mm::has_user_mapping_overlap(target, len) {
        return Err(-17); // -EEXIST
    }
    // A capped group must be able to commit a writable zero tail.
    // One page was reserved by load(). RefreshVmOnDrop subsequently
    // reconciles the actual unique PFNs and faults charge further copies.
    let commitment = if writable { snapshot.zero_pages.saturating_sub(1) } else { 0 };
    crate::container::reserve_file_pages(snapshot.borrowed + commitment, &mut snapshot.resident)?;
    let cr3 = mm::active_vm_space_token();
    if target != 0 {
        super::unmap_shared_range(cr3, target, len)?;
        crate::syscall::cap_ipc::on_munmap_range(cr3, target, len);
        super::super::memfd::on_munmap_range(cr3, target, len);
    }
    let va = mm::vm_space::map_private_frames_to_user(
        target,
        &snapshot.frames,
        writable,
        executable,
    )
    .map_err(|_| -12i64)?;
    Ok((va, PrivateMapStats {
        pages: snapshot.frames.len(),
        resident: snapshot.resident_count,
        zero: snapshot.zero_pages,
    }))
}

pub(crate) fn map_file_private(
    target: u64,
    len: usize,
    writable: bool,
    executable: bool,
    fixed_noreplace: bool,
    node: &VfsDeviceNode,
    offset: usize,
) -> Result<(u64, PrivateMapStats), i64> {
    let _usage = crate::container::RefreshVmOnDrop;
    let result = (|| {
        // Load/read file pages under per-inode coherence lock OUTSIDE global VM_OPERATIONS so
        // large `.so` reads never stall concurrent mprotect/mmap/brk/fork in other processes.
        let snapshot = load(node, offset, len)?;
        let _vm = super::lock_vm_operations();
        finish_map_file_private_locked(target, len, writable, executable, fixed_noreplace, snapshot)
    })();
    if result.is_err() {
        reclaim_private();
    }
    result
}

/// Fallback entry point when the caller already holds `VM_OPERATIONS` (`CapabilityVfs::mmap`).
pub(crate) fn map_file_private_locked(
    target: u64,
    len: usize,
    writable: bool,
    executable: bool,
    node: &VfsDeviceNode,
    offset: usize,
) -> Result<(u64, PrivateMapStats), i64> {
    let result = load(node, offset, len)
        .and_then(|snap| finish_map_file_private_locked(target, len, writable, executable, false, snap));
    if result.is_err() {
        reclaim_private();
    }
    result
}
