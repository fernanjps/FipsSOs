#![forbid(unsafe_code)]

use super::{resolve_cache_identity, PageCacheKey, PAGE_CACHE, PC_HITS, PAGE_SIZE, Ordering};

/// Applies live resident Page Cache frame contents over `dst` read from `[offset .. offset + dst.len()]`.
pub fn overlay_read(file_path: &str, offset: usize, dst: &mut [u8]) {
    let Some((dev_id, inode_id, _)) = resolve_cache_identity(file_path) else {
        return;
    };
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
    let _ = st;
}

/// Propagates `write()` / `pwrite()` mutations into any resident Page Cache frames for live `MAP_SHARED` coherence.
pub fn overlay_write(file_path: &str, offset: usize, src: &[u8]) {
    let Some((dev_id, inode_id, _)) = resolve_cache_identity(file_path) else {
        return;
    };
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
                let end = offset + done + put;
                if end > entry.file_size {
                    entry.file_size = end;
                }
            }
        }
        done += put;
    }
}
