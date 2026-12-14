#![forbid(unsafe_code)]

//! Streaming ELF64 file reader, POSIX `argv`/`envp` byte-array importer (`>=512` args, `>=256` envs,
//! `128 KiB` non-UTF-8 safe), and shared `PT_INTERP` streaming loader (`L12-04`, `L12-05`).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_objects::KernelObject;
use ostd::arch::syscall::read_user_bytes;

use crate::elf::{Elf64Loader, ElfError, ElfReadAt, LoadedElf64, DEFAULT_INTERP_BASE};
use super::GLOBAL_VFS;

pub const MAX_EXEC_ARGS: usize = 512;
pub const MAX_EXEC_ENVS: usize = 256;
pub const MAX_EXEC_TOTAL_BYTES: usize = 128 * 1024;

/// Streaming positional reader for executable images across `ext2`, RAM/TarFS/DiskFS VMOs, and FAT32.
pub enum VfsExecFile {
    Ext2 {
        inode: Arc<crate::ext2::OpenInode>,
    },
    Vmo {
        obj: Arc<dyn KernelObject>,
        size: usize,
        path: String,
    },
    Buf {
        data: Vec<u8>,
    },
}

impl VfsExecFile {
    /// Opens a regular file for execution (streaming without reading the entire image into the kernel heap).
    /// Enforces `S_ISREG` and, when `require_exec` is true, checks POSIX execute permission (`mode & 0o111 != 0`).
    pub fn open(resolved_path: &str, require_exec: bool) -> Result<(Self, u64), i64> {
        if crate::vfs::ext2_io::is_any_virtual_char_dev(resolved_path)
            || crate::vfs::pty::is_ptmx_path(resolved_path)
            || crate::vfs::pty::is_pts_dir_path(resolved_path)
            || crate::vfs::pty::is_active_pts_path(resolved_path)
        {
            return Err(-13); // -EACCES (not a regular file)
        }

        if crate::ext2::split_ext2_path(resolved_path).is_some() {
            if resolved_path == "/mnt/ext2" {
                return Err(-13); // -EACCES (directory)
            }
            let inode = crate::ext2::OpenInode::open(resolved_path)?;
            let st = inode.stat()?;
            let ftype = st.mode & 0o170000;
            if ftype != 0o100000 {
                return Err(-13); // -EACCES: must be regular file (S_ISREG)
            }
            if require_exec && (st.mode & 0o111) == 0 {
                return Err(-13); // -EACCES: missing +x permission
            }
            return Ok((Self::Ext2 { inode }, st.size));
        }

        if crate::fat32::is_fat32_path(resolved_path) {
            if matches!(resolved_path, "/mnt/fat0" | "/mnt/nvme0" | "/mnt/usb0") {
                return Err(-13);
            }
            let (is_dir, _) = crate::fat32::stat_path(resolved_path).ok_or(-2i64)?;
            if is_dir {
                return Err(-13); // -EACCES (directory)
            }
            let mut data = crate::fat32::read_file(resolved_path).map_err(|_| -2i64)?;
            crate::vfs::page_cache::overlay_read(resolved_path, 0, &mut data);
            let len = data.len() as u64;
            return Ok((Self::Buf { data }, len));
        }

        let vfs = GLOBAL_VFS.lock();
        if vfs.is_directory(resolved_path) {
            return Err(-13); // -EACCES (directory)
        }
        let (obj, size, mode) = vfs.open_vmo_for_read(resolved_path)?;
        drop(vfs);
        if (mode & 0o170000) != 0o100000 {
            return Err(-13);
        }
        if require_exec && (mode & 0o111) == 0 {
            return Err(-13); // -EACCES: missing +x permission
        }
        Ok((
            Self::Vmo {
                obj,
                size,
                path: String::from(resolved_path),
            },
            size as u64,
        ))
    }

    /// Reads up to `buf.len()` bytes from the start of the file (for shebang `#!` or ELF header inspection).
    pub fn read_prefix(&mut self, buf: &mut [u8]) -> Result<usize, i64> {
        let mut total = 0usize;
        while total < buf.len() {
            match self.read_at(total as u64, &mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(_) => return Err(-5), // -EIO
            }
        }
        Ok(total)
    }
}

impl ElfReadAt for VfsExecFile {
    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<usize, ElfError> {
        let off = usize::try_from(offset).map_err(|_| ElfError::SegmentOutOfBounds)?;
        match self {
            Self::Ext2 { inode } => {
                let _coh = crate::vfs::page_cache::lock_io_coherence(
                    crate::vfs::page_cache::DEV_EXT2,
                    u64::from(inode.number()),
                );
                let n = inode.read(off, dst).map_err(|_| ElfError::SegmentOutOfBounds)?;
                if n > 0 {
                    crate::vfs::page_cache::overlay_read_ext2(inode, off, &mut dst[..n]);
                }
                Ok(n)
            }
            Self::Vmo { obj, size, path } => {
                if off >= *size {
                    return Ok(0);
                }
                let step = dst.len().min(*size - off);
                let vmo = obj.as_vmo().ok_or(ElfError::SegmentOutOfBounds)?;
                vmo.read(off, &mut dst[..step])
                    .map_err(|_| ElfError::SegmentOutOfBounds)?;
                crate::vfs::page_cache::overlay_read(path, off, &mut dst[..step]);
                Ok(step)
            }
            Self::Buf { data } => {
                if off >= data.len() {
                    return Ok(0);
                }
                let step = dst.len().min(data.len() - off);
                dst[..step].copy_from_slice(&data[off..off + step]);
                Ok(step)
            }
        }
    }
}

/// Reads a NULL-terminated array of NUL-terminated byte strings (`argv` or `envp`) from user memory
/// in page-clamped blocks with checked arithmetic, preserving arbitrary non-UTF-8 byte sequences.
pub fn read_user_byte_array(
    vec_vaddr: u64,
    max_items: usize,
    remaining_bytes: &mut usize,
) -> Result<Vec<Vec<u8>>, i64> {
    let mut out = Vec::new();
    if vec_vaddr == 0 {
        return Ok(out);
    }
    let mut chunk = [0u8; 256];
    for i in 0..=max_items {
        let slot_addr = vec_vaddr
            .checked_add((i as u64).checked_mul(8).ok_or(-14i64)?)
            .ok_or(-14i64)?;
        let mut ptr_bytes = [0u8; 8];
        read_user_bytes(slot_addr, &mut ptr_bytes).map_err(|_| -14i64)?;
        let str_vaddr = u64::from_le_bytes(ptr_bytes);
        if str_vaddr == 0 {
            return Ok(out);
        }
        if i == max_items {
            return Err(-7); // -E2BIG
        }

        let mut item = Vec::new();
        let mut off = 0usize;
        let mut found_nul = false;
        while *remaining_bytes > 0 {
            let cur_addr = str_vaddr.checked_add(off as u64).ok_or(-14i64)?;
            let to_page_end = 4096usize - ((cur_addr as usize) & 0xFFF);
            let step = (*remaining_bytes).min(chunk.len()).min(to_page_end);
            read_user_bytes(cur_addr, &mut chunk[..step]).map_err(|_| -14i64)?;
            if let Some(nul_pos) = chunk[..step].iter().position(|&b| b == 0) {
                item.extend_from_slice(&chunk[..nul_pos]);
                *remaining_bytes = remaining_bytes.saturating_sub(nul_pos + 1);
                found_nul = true;
                break;
            }
            item.extend_from_slice(&chunk[..step]);
            *remaining_bytes = remaining_bytes.saturating_sub(step);
            off += step;
        }
        if !found_nul {
            return Err(-7); // -E2BIG
        }
        out.push(item);
    }
    Ok(out)
}

/// Result of streaming a main ELF64 binary and optional `PT_INTERP` dynamic linker into the active VM space.
pub struct StreamedExecImage {
    pub entry_point: u64,
    pub interp_base: u64,
    pub main_elf: LoadedElf64,
    pub total_segs: usize,
}

/// Streams `main_file` and (if present) its `PT_INTERP` interpreter into the active `VmSpace`,
/// configures dynamic `brk_base = align_up(main_elf.max_vaddr, 4096)`, and verifies stack non-overlap.
pub fn load_elf_and_interp_streaming(
    main_file: &mut VfsExecFile,
    main_size: u64,
    resolved_label: &str,
    resolve_interp: impl Fn(&str) -> Result<String, i64>,
) -> Result<StreamedExecImage, i64> {
    let main_elf = match Elf64Loader::load_stream(main_file, main_size, None) {
        Ok(loaded) => loaded,
        Err(err) => {
            ostd::early_println!(
                "[linux_abi::execve] Error al cargar ELF64 \"{}\": {:?}",
                resolved_label,
                err
            );
            return Err(-8); // -ENOEXEC
        }
    };
    let overlaps_stack = main_elf.max_vaddr > ostd::mm::USER_STACK_MIN_VADDR
        && main_elf.min_vaddr < ostd::mm::USER_STACK_TOP_VADDR;
    if overlaps_stack {
        return Err(-8); // -ENOEXEC
    }

    // Place user heap break dynamically right above the main ELF's highest mapped PT_LOAD page.
    ostd::mm::set_user_brk_base(main_elf.max_vaddr);

    let (entry_point, interp_base, total_segs) = if let Some(ref raw_interp) = main_elf.interp_path {
        let resolved_interp = resolve_interp(raw_interp)?;
        let (mut interp_file, interp_size) = match VfsExecFile::open(&resolved_interp, false) {
            Ok(pair) => pair,
            Err(errno) => {
                ostd::early_println!(
                    "[linux_abi::elf] PT_INTERP \"{}\" (resuelto \"{}\") no encontrado (err={})",
                    raw_interp,
                    resolved_interp,
                    errno
                );
                return Err(errno);
            }
        };
        let requested_interp_base = if main_elf.max_vaddr.saturating_add(0x0010_0000) >= DEFAULT_INTERP_BASE
            && main_elf.min_vaddr < (DEFAULT_INTERP_BASE + 0x0100_0000)
        {
            (main_elf.max_vaddr.saturating_add(0x0010_0000) + 0xFFF) & !0xFFF
        } else {
            DEFAULT_INTERP_BASE
        };
        let interp_elf = match Elf64Loader::load_stream(
            &mut interp_file,
            interp_size,
            Some(requested_interp_base),
        ) {
            Ok(loaded) => loaded,
            Err(err) => {
                ostd::early_println!(
                    "[linux_abi::elf] Error cargando PT_INTERP \"{}\": {:?}",
                    resolved_interp,
                    err
                );
                return Err(-8); // -ENOEXEC
            }
        };
        let overlaps_main =
            interp_elf.max_vaddr > main_elf.min_vaddr && interp_elf.min_vaddr < main_elf.max_vaddr;
        let interp_hits_stack = interp_elf.max_vaddr > ostd::mm::USER_STACK_MIN_VADDR
            && interp_elf.min_vaddr < ostd::mm::USER_STACK_TOP_VADDR;
        if overlaps_main || interp_hits_stack {
            return Err(-8); // -ENOEXEC
        }
        ostd::early_println!(
            "[linux_abi::elf] PT_INTERP=\"{}\" Base={:#x} -> Entry={:#x} (MainEntry={:#x})",
            raw_interp,
            interp_elf.load_bias,
            interp_elf.entry_point,
            main_elf.entry_point
        );
        (
            interp_elf.entry_point,
            interp_elf.load_bias,
            main_elf.segments_loaded + interp_elf.segments_loaded,
        )
    } else {
        (main_elf.entry_point, 0, main_elf.segments_loaded)
    };

    Ok(StreamedExecImage {
        entry_point,
        interp_base,
        main_elf,
        total_segs,
    })
}
