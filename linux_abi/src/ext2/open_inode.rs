#![forbid(unsafe_code)]

use alloc::{collections::BTreeMap, sync::Arc};
use ostd::sync::SpinLock;

use super::{inode_stat, split_ext2_path, walk_ino, Ext2Stat, EXT2_FS};
use super::alloc::free_inode;
use super::inode::{
    read_inode, read_inode_data, truncate_inode_blocks, write_inode, write_inode_data, Ext2Inode,
};
use super::superblock::Ext2Fs;

// Always take EXT2_FS before PINS, including during the final close.
static PINS: SpinLock<BTreeMap<u32, usize>> = SpinLock::new(BTreeMap::new());

pub struct OpenInode(u32);

impl OpenInode {
    pub fn open(path: &str) -> Result<Arc<Self>, i64> {
        let rel = split_ext2_path(path).ok_or(-2i64)?;
        let guard = EXT2_FS.lock();
        let fs = guard.as_ref().ok_or(-19i64)?;
        let ino = walk_ino(fs, rel)?;
        *PINS.lock().entry(ino).or_default() += 1;
        Ok(Arc::new(Self(ino)))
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
        let mut node = read_inode(fs, self.0)?;
        if node.is_dir() {
            return Err(-21);
        }
        // Check EOF under the same filesystem lock as the write, including after truncate.
        let len = if within_eof { src.len().min((node.i_size as usize).saturating_sub(offset)) } else { src.len() };
        if len == 0 {
            return Ok(0);
        }
        write_inode_data(fs, self.0, &mut node, offset, &src[..len])
    }

    pub fn replace_contents(&self, contents: &[u8]) -> Result<(), i64> {
        let mut guard = EXT2_FS.lock();
        let fs = guard.as_mut().ok_or(-19i64)?;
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

struct DeferredUnlinkQueue {
    slots: [u32; 128],
    len: usize,
    overflow: alloc::vec::Vec<u32>,
}

impl DeferredUnlinkQueue {
    const fn new() -> Self {
        Self {
            slots: [0; 128],
            len: 0,
            overflow: alloc::vec::Vec::new(),
        }
    }

    fn push(&mut self, ino: u32) {
        if self.len < self.slots.len() {
            self.slots[self.len] = ino;
            self.len += 1;
        } else {
            self.overflow.push(ino);
        }
    }
}

static DEFERRED_UNLINKS: ostd::sync::SpinLock<DeferredUnlinkQueue> =
    ostd::sync::SpinLock::new(DeferredUnlinkQueue::new());

fn release_open_inode(ino: u32) {
    let mut guard = EXT2_FS.lock();
    let mut pins = PINS.lock();
    let Some(count) = pins.get_mut(&ino) else {
        return;
    };
    *count -= 1;
    if *count != 0 {
        return;
    }
    pins.remove(&ino);
    drop(pins);
    if let Some(fs) = guard.as_mut() {
        if let Ok(mut node) = read_inode(fs, ino) {
            if node.i_links_count == 0 {
                let _ = remove_unlinked_inode(fs, ino, &mut node);
            }
        }
    }
}

/// Completa el teardown de inodos `OpenInode` cuyo `Drop` ocurrió bajo un `SpinLock` o en contexto ISR.
pub fn drain_deferred_open_inodes() {
    if ostd::sync::current_cpu_spinlock_depth() > 0 || ostd::sync::current_cpu_irq_depth() > 0 {
        return;
    }
    loop {
        let (local_slots, local_len, overflow) = {
            let mut q = DEFERRED_UNLINKS.lock();
            let len = q.len;
            let mut buf = [0u32; 128];
            buf[..len].copy_from_slice(&q.slots[..len]);
            q.len = 0;
            let ov = core::mem::take(&mut q.overflow);
            (buf, len, ov)
        };
        if local_len == 0 && overflow.is_empty() {
            break;
        }
        for &ino in &local_slots[..local_len] {
            release_open_inode(ino);
        }
        for ino in overflow {
            release_open_inode(ino);
        }
    }
}

impl Drop for OpenInode {
    fn drop(&mut self) {
        if ostd::sync::current_cpu_spinlock_depth() > 0 || ostd::sync::current_cpu_irq_depth() > 0 {
            DEFERRED_UNLINKS.lock().push(self.0);
            ostd::scheduler::reap::set_deferred_reap_pending(true);
            return;
        }
        release_open_inode(self.0);
    }
}

pub(super) fn remove_unlinked_inode(fs: &mut Ext2Fs, ino: u32, node: &mut Ext2Inode) -> Result<(), i64> {
    if node.i_links_count != 0 || PINS.lock().contains_key(&ino) {
        return write_inode(fs, ino, node);
    }
    truncate_inode_blocks(fs, ino, node)?;
    free_inode(fs, ino, node.is_dir())
}
