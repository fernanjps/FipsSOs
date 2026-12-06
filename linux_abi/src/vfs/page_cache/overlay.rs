#![forbid(unsafe_code)]

use super::{fat_identity, DEV_EXT2, PageCacheKey, PAGE_CACHE, PC_HITS, PAGE_SIZE, Ordering};

/// Applies live resident Page Cache frame contents over `dst` read from `[offset .. offset + dst.len()]`.
pub fn overlay_read(file_path: &str, offset: usize, dst: &mut [u8]) {
    if let Some((dev_id, inode_id)) = fat_identity(file_path) {
        read_cached(dev_id, inode_id, offset, dst);
    }
}

pub fn overlay_read_ext2(inode: &crate::ext2::OpenInode, offset: usize, dst: &mut [u8]) {
    read_cached(DEV_EXT2, u64::from(inode.number()), offset, dst);
}

fn read_cached(dev_id: u32, inode_id: u64, offset: usize, dst: &mut [u8]) {
    let st = PAGE_CACHE.lock();
    let mut done = 0usize;
    while done < dst.len() {
        let pos = offset + done;
        let page_idx = (pos / PAGE_SIZE) as u64;
        let in_page = pos % PAGE_SIZE;
        let take = (dst.len() - done).min(PAGE_SIZE - in_page);
        let key = PageCacheKey {
            dev_id,
            inode_id,
            page_index: page_idx,
        };
        if let Some(entry) = st.entries.get(&key) {
            if entry.frame.read_bytes(in_page, &mut dst[done..done + take]).is_ok() {
                PC_HITS.fetch_add(1, Ordering::Relaxed);
            }
        }
        done += take;
    }
}

/// Propagates `write()` / `pwrite()` mutations into any resident Page Cache frames for live `MAP_SHARED` coherence.
pub fn overlay_write(file_path: &str, offset: usize, src: &[u8]) {
    if let Some((dev_id, inode_id)) = fat_identity(file_path) {
        write_cached(dev_id, inode_id, offset, src);
    }
}

pub fn overlay_write_ext2(inode: &crate::ext2::OpenInode, offset: usize, src: &[u8]) {
    write_cached(DEV_EXT2, u64::from(inode.number()), offset, src);
}

fn write_cached(dev_id: u32, inode_id: u64, offset: usize, src: &[u8]) {
    let mut st = PAGE_CACHE.lock();
    let mut done = 0usize;
    while done < src.len() {
        let pos = offset + done;
        let page_idx = (pos / PAGE_SIZE) as u64;
        let in_page = pos % PAGE_SIZE;
        let put = (src.len() - done).min(PAGE_SIZE - in_page);
        let key = PageCacheKey {
            dev_id,
            inode_id,
            page_index: page_idx,
        };
        if let Some(entry) = st.entries.get_mut(&key) {
            if entry.frame.write_bytes(in_page, &src[done..done + put]).is_ok() {
                entry.dirty = true;
            }
        }
        done += put;
    }
}

/// Discard cached bytes after the preserved prefix when a file is resized.
pub fn resize_ext2(inode: &crate::ext2::OpenInode, preserved: usize) {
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
