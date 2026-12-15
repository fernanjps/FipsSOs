#![forbid(unsafe_code)]

//! Facade re-exporting `dev_consts`, `sysfs_gen`, and `procfs_extra`.

pub use super::dev_consts::*;
pub use super::procfs_extra::*;
pub use super::sysfs_gen::*;
