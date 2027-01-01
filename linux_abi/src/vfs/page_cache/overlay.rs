#![forbid(unsafe_code)]

use super::{
    fat_raw_identity, Ordering, PageCacheKey, DEV_EXT2, PAGE_CACHE, PAGE_SIZE, PC_HITS,
};

/// Resolves `(dev_id, inode_id, generation)` for both `ext2` (`DEV_EXT2`, inode number) and FAT32 paths (`L12-17`).
fn resolve_cache_identity(file_path: &str) -> Option<(u32, u64, Option<u64>)> {
    if let Some((dev_id, inode_id)) = fat_raw_identity(file_path) {
        return Some((dev_id, inode_id, None));
    }
    if crate::ext2::split_ext2_path(file_path).is_some() && file_path != "/mnt/ext2" {
        if crate::vfs::network_files::live_ro_container_net_file(file_path).is_some() {
            return None;
        }
        if let Ok(st) = crate::ext2::stat_path(file_path) {
            return Some((DEV_EXT2, u64::from(st.ino), Some(0)));
        }
    }
    None
}

/// Applies live resident Page Cache frame contents over `dst` read from `[offset .. offset + dst.len()]`,
/// covering both FAT32 and `ext2` so `read()`, `execve`, and `MAP_PRIVATE` always observe `MAP_SHARED` writes.
pub fn overlay_read(file_path: &str, offset: usize, dst: &mut [u8]) {
    if dst.is_empty() {
        return;
    }
    if let Some((dev_id, inode_id, fixed_gen)) = resolve_cache_identity(file_path) {
        read_cached(dev_id, inode_id, fixed_gen, offset, dst);
    }
}

pub fn overlay_read_ext2(inode: &crate::ext2::OpenInode, offset: usize, dst: &mut [u8]) {
    if dst.is_empty() {
        return;
    }
    read_cached(DEV_EXT2, u64::from(inode.number()), Some(0), offset, dst);
}

pub(in crate::vfs) fn overlay_read_fat(file: &crate::fat32::OpenFile, offset: usize, dst: &mut [u8]) {
    let (dev, ino) = file.cache_id();
    read_cached(dev, ino, Some(file.epoch), offset, dst);
}

pub(in crate::vfs) fn overlay_write_fat(file: &crate::fat32::OpenFile, offset: usize, src: &[u8]) {
    let (dev, ino) = file.cache_id();
    write_cached(dev, ino, Some(file.epoch), offset, src);
}

fn read_cached(
    dev_id: u32,
    inode_id: u64,
    fixed_gen: Option<u64>,
    offset: usize,
    dst: &mut [u8],
) {
    let st = PAGE_CACHE.lock();
    let generation = fixed_gen.unwrap_or_else(|| st.fat_generation(dev_id, inode_id));
    let mut done = 0usize;
    while done < dst.len() {
        let pos = offset + done;
        let page_idx = (pos / PAGE_SIZE) as u64;
        let in_page = pos % PAGE_SIZE;
        let take = (dst.len() - done).min(PAGE_SIZE - in_page);
        let key = PageCacheKey {
            dev_id,
            inode_id,
            generation,
            page_index: page_idx,
        };
        if let Some(entry) = st.entries.get(&key) {
            if entry
                .frame
                .read_bytes(in_page, &mut dst[done..done + take])
                .is_ok()
            {
                PC_HITS.fetch_add(1, Ordering::Relaxed);
            }
        }
        done += take;
    }
}

/// Propagates `write()` / `pwrite()` mutations into any resident Page Cache frames for live `MAP_SHARED` coherence.
pub fn overlay_write(file_path: &str, offset: usize, src: &[u8]) {
    if src.is_empty() {
        return;
    }
    if let Some((dev_id, inode_id, fixed_gen)) = resolve_cache_identity(file_path) {
        write_cached(dev_id, inode_id, fixed_gen, offset, src);
    }
}

pub fn overlay_write_ext2(inode: &crate::ext2::OpenInode, offset: usize, src: &[u8]) {
    if src.is_empty() {
        return;
    }
    write_cached(DEV_EXT2, u64::from(inode.number()), Some(0), offset, src);
}

fn write_cached(
    dev_id: u32,
    inode_id: u64,
    fixed_gen: Option<u64>,
    offset: usize,
    src: &[u8],
) {
    super::invalidate_private(dev_id, inode_id);
    let mut st = PAGE_CACHE.lock();
    let generation = fixed_gen.unwrap_or_else(|| st.fat_generation(dev_id, inode_id));
    let mut done = 0usize;
    while done < src.len() {
        let pos = offset + done;
        let page_idx = (pos / PAGE_SIZE) as u64;
        let in_page = pos % PAGE_SIZE;
        let put = (src.len() - done).min(PAGE_SIZE - in_page);
        let key = PageCacheKey {
            dev_id,
            inode_id,
            generation,
            page_index: page_idx,
        };
        if let Some(entry) = st.entries.get_mut(&key) {
            if entry
                .frame
                .write_bytes(in_page, &src[done..done + put])
                .is_ok()
            {
                entry.dirty = true;
            }
        }
        done += put;
    }
}

/// Discard cached bytes after the preserved prefix when an `ext2` file is resized.
pub fn resize_ext2(inode: &crate::ext2::OpenInode, preserved: usize) {
    super::invalidate_private(DEV_EXT2, u64::from(inode.number()));
    let zeros = [0; PAGE_SIZE];
    let state = PAGE_CACHE.lock();
    for (key, entry) in &state.entries {
        if key.dev_id != DEV_EXT2 || key.inode_id != u64::from(inode.number()) {
            continue;
        }
        let start = key.page_index as usize * PAGE_SIZE;
        let keep = preserved.saturating_sub(start).min(PAGE_SIZE);
        if keep < PAGE_SIZE {
            let _ = entry.frame.write_bytes(keep, &zeros[..PAGE_SIZE - keep]);
        }
    }
}
