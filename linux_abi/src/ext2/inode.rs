#![forbid(unsafe_code)]

//! Fachada unificada de inodos `ext2` (`inode_raw` + `block_map`).

pub use super::block_map::{
    get_or_alloc_data_block, map_data_block, read_inode_data, truncate_inode_blocks,
    truncate_inode_to_len, write_inode_data,
};
pub use super::inode_raw::{
    init_inode_slot, read_inode, read_symlink_target, write_inode, write_symlink_target,
    Ext2Inode, MAX_FAST_SYMLINK_LEN,
};
