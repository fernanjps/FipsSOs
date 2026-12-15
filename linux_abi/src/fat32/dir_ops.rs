#![forbid(unsafe_code)]

//! Fachada de operaciones de directorio y archivos FAT32 (`dir_walk` + `dir_mut`).

pub use super::dir_mut::{
    create_directory, create_empty_file, remove_entry, truncate_file_size, write_file_bytes,
    write_file_range,
};
pub use super::dir_walk::{
    list_cluster_entries, read_file_bytes, read_file_range, resolve_parent_and_entry, Fat32Entry,
    ATTR_ARCHIVE, ATTR_DIRECTORY, ATTR_LONG_NAME, ATTR_READ_ONLY, ATTR_VOLUME_ID,
};
pub(crate) use super::dir_walk::BOOTCFG_RESERVED;
