#![forbid(unsafe_code)]

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use ostd::sync::SpinLock;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::alloc::free_inode;
use super::dir::{dir_read_from_offset, Ext2DirEntry};
use super::inode::{
    read_inode, read_inode_data, truncate_inode_blocks, truncate_inode_to_len, write_inode,
    write_inode_data, Ext2Inode,
};
use super::superblock::{ext2_now_secs, Ext2Fs, EXT2_S_IFMT};
use super::{inode_stat, split_ext2_path, walk_ino, Ext2Stat, EXT2_FS};

// Always take EXT2_FS before PINS, including during the final close.
static PINS: SpinLock<BTreeMap<u32, Arc<AtomicUsize>>> = SpinLock::new(BTreeMap::new());

pub struct OpenInode(u32, Arc<AtomicUsize>);

impl OpenInode {
    pub fn open(path: &str) -> Result<Arc<Self>, i64> {
        let rel = split_ext2_path(path).ok_or(-2i64)?;
        let guard = EXT2_FS.lock();
        let fs = guard.as_ref().ok_or(-19i64)?;
        let ino = walk_ino(fs, rel)?;
        let count = PINS.lock().entry(ino).or_default().clone();
        count.fetch_add(1, Ordering::Relaxed);
        Ok(Arc::new(Self(ino, count)))
    }

    pub fn number(&self) -> u32 {
        self.0
    }

    pub fn stat(&self) -> Result<Ext2Stat, i64> {
        let guard = EXT2_FS.lock();
        let fs = guard.as_ref().ok_or(-19i64)?;
        Ok(inode_stat(self.0, &read_inode(fs, self.0)?))
    }

    pub fn read(&self, offset: usize, dst: &mut [u8]) -> Result<usize, i64> {
        let guard = EXT2_FS.lock();
        let fs = guard.as_ref().ok_or(-19i64)?;
        let node = read_inode(fs, self.0)?;
        if node.is_dir() {
            return Err(-21);
        }
        read_inode_data(fs, &node, offset, dst)
    }

    pub fn write(&self, offset: usize, src: &[u8], within_eof: bool) -> Result<usize, i64> {
        let mut guard = EXT2_FS.lock();
        let fs = guard.as_mut().ok_or(-19i64)?;
        if fs.read_only {
            return Err(-30);
        }
        let mut node = read_inode(fs, self.0)?;
        if node.is_dir() {
            return Err(-21);
        }
        // Check EOF under the same filesystem lock as the write, including after truncate.
        let cur_sz = node.full_size() as usize;
        let len = if within_eof { src.len().min(cur_sz.saturating_sub(offset)) } else { src.len() };
        if len == 0 {
            return Ok(0);
        }
        write_inode_data(fs, self.0, &mut node, offset, &src[..len])
    }

    pub fn truncate(&self, new_len: u64) -> Result<(), i64> {
        let mut guard = EXT2_FS.lock();
        let fs = guard.as_mut().ok_or(-19i64)?;
        if fs.read_only {
            return Err(-30);
        }
        let mut node = read_inode(fs, self.0)?;
        if node.is_dir() {
            return Err(-21);
        }
        truncate_inode_to_len(fs, self.0, &mut node, new_len)
    }

    pub fn chmod(&self, mode: u16) -> Result<(), i64> {
        let mut guard = EXT2_FS.lock();
        let fs = guard.as_mut().ok_or(-19i64)?;
        if fs.read_only {
            return Err(-30);
        }
        let mut node = read_inode(fs, self.0)?;
        let ftype = node.i_mode & EXT2_S_IFMT;
        node.i_mode = ftype | (mode & 0o7777);
        node.i_ctime = ext2_now_secs();
        write_inode(fs, self.0, &node)
    }

    pub fn chown(&self, uid: u32, gid: u32) -> Result<(), i64> {
        if uid == u32::MAX && gid == u32::MAX {
            return Ok(());
        }
        let mut guard = EXT2_FS.lock();
        let fs = guard.as_mut().ok_or(-19i64)?;
        if fs.read_only {
            return Err(-30);
        }
        let mut node = read_inode(fs, self.0)?;
        if uid != u32::MAX {
            node.set_uid(uid);
        }
        if gid != u32::MAX {
            node.set_gid(gid);
        }
        node.i_ctime = ext2_now_secs();
        write_inode(fs, self.0, &node)
    }

    pub fn read_dir_from(&self, offset: u64, max_entries: usize) -> Result<Vec<(u64, Ext2DirEntry)>, i64> {
        let guard = EXT2_FS.lock();
        let fs = guard.as_ref().ok_or(-19i64)?;
        dir_read_from_offset(fs, self.0, offset, max_entries)
    }

    pub fn replace_contents(&self, contents: &[u8]) -> Result<(), i64> {
        let mut guard = EXT2_FS.lock();
        let fs = guard.as_mut().ok_or(-19i64)?;
        if fs.read_only {
            return Err(-30);
        }
        let mut node = read_inode(fs, self.0)?;
        if node.is_dir() {
            return Err(-21);
        }
        truncate_inode_blocks(fs, self.0, &mut node)?;
        if !contents.is_empty() {
            write_inode_data(fs, self.0, &mut node, 0, contents)?;
        }
        Ok(())
    }
}

// A zero count in PINS is the deferred unlink record. It is allocated on
// open, so final close never spins, allocates, or takes a filesystem lock.
// EXT2_FS serializes opening the same inode with removing its last pin.
pub fn drain_deferred_open_inodes() {
    if ostd::sync::current_cpu_spinlock_depth() != 0 || ostd::sync::current_cpu_irq_depth() != 0 {
        return;
    }
    let mut guard = EXT2_FS.lock();
    let Some(fs) = guard.as_mut() else { return };
    let mut cursor = 0;
    loop {
        let pending = PINS.lock().range(cursor..)
            .find(|(_, count)| count.load(Ordering::Acquire) == 0)
            .map(|(&ino, _)| ino);
        let Some(ino) = pending else { break };
        let Ok(mut node) = read_inode(fs, ino) else {
            ostd::scheduler::reap::set_deferred_reap_pending(true);
            break;
        };
        PINS.lock().remove(&ino);
        if node.i_links_count == 0 {
            if let Err(e) = remove_unlinked_inode(fs, ino, &mut node) {
                ostd::early_println!("[ext2] final unlink failed ino={} errno={}", ino, e);
            }
        }
        let Some(next) = ino.checked_add(1) else { break };
        cursor = next;
    }
}

impl Drop for OpenInode {
    fn drop(&mut self) {
        if self.1.fetch_sub(1, Ordering::Release) == 1 {
            ostd::scheduler::reap::set_deferred_reap_pending(true);
        }
    }
}

pub(super) fn remove_unlinked_inode(fs: &mut Ext2Fs, ino: u32, node: &mut Ext2Inode) -> Result<(), i64> {
    if node.i_links_count != 0 || PINS.lock().contains_key(&ino) {
        return write_inode(fs, ino, node);
    }
    truncate_inode_blocks(fs, ino, node)?;
    free_inode(fs, ino, node.is_dir())
}
