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

impl Drop for OpenInode {
    fn drop(&mut self) {
        let mut guard = EXT2_FS.lock();
        let mut pins = PINS.lock();
        let Some(count) = pins.get_mut(&self.0) else { return; };
        *count -= 1;
        if *count != 0 {
            return;
        }
        pins.remove(&self.0);
        drop(pins);
        if let Some(fs) = guard.as_mut() {
            if let Ok(mut node) = read_inode(fs, self.0) {
                if node.i_links_count == 0 {
                    let _ = remove_unlinked_inode(fs, self.0, &mut node);
                }
            }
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
