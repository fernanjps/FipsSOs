#![forbid(unsafe_code)]

//! Streaming ELF64 loader (`PT_LOAD` loaded in 64 KiB chunks without buffering the entire binary
//! on the kernel heap, strict W^X, validated `AT_PHDR`, and `PT_GNU_RELRO` protection) (`L12-04`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use ostd::mm::{
    map_user_segment_preserve, protect_user_segment, write_user_bytes, VirtAddr,
    USER_STACK_MIN_VADDR,
};

use super::parse::{
    choose_pie_base_from_loads, compute_load_bias, parse_header, parse_program_headers,
    phdr_table_byte_len, resolve_at_phdr, ElfError, DEFAULT_PIE_BASE, ELF64_EHDR_SIZE,
    ELF64_PHDR_SIZE, ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_X86_64, ET_EXEC, PF_R, PF_W, PF_X,
    PT_LOAD,
};

const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Streaming positional reader for ELF64 files (implemented over `ext2` `OpenInode`, VMO, or slices).
pub trait ElfReadAt {
    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<usize, ElfError>;
}

struct SliceReader<'a>(&'a [u8]);

impl ElfReadAt for SliceReader<'_> {
    fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<usize, ElfError> {
        let off = usize::try_from(offset).map_err(|_| ElfError::SegmentOutOfBounds)?;
        if off >= self.0.len() {
            return Ok(0);
        }
        let n = dst.len().min(self.0.len() - off);
        dst[..n].copy_from_slice(&self.0[off..off + n]);
        Ok(n)
    }
}

fn read_exact_at(src: &mut impl ElfReadAt, mut offset: u64, mut dst: &mut [u8]) -> Result<(), ElfError> {
    while !dst.is_empty() {
        let n = src.read_at(offset, dst)?;
        if n == 0 {
            return Err(ElfError::SegmentOutOfBounds);
        }
        offset = offset.checked_add(n as u64).ok_or(ElfError::SegmentOutOfBounds)?;
        dst = &mut dst[n..];
    }
    Ok(())
}

#[inline]
fn elf_map_seg(vaddr: VirtAddr, size: usize, writable: bool, exec: bool) -> Result<(), ElfError> {
    map_user_segment_preserve(vaddr, size, writable, exec)
        .map(|_| ())
        .map_err(ElfError::MappingFailed)
}

/// Metadata describing an ELF64 binary loaded into Lower-Half User Space.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedElf64 {
    pub entry_point: VirtAddr,
    pub load_bias: VirtAddr,
    pub elf_type: u16,
    pub segments_loaded: usize,
    pub total_mapped_bytes: usize,
    pub phdr_vaddr: VirtAddr,
    pub phentsize: u16,
    pub phnum: u16,
    pub interp_path: Option<String>,
    pub min_vaddr: VirtAddr,
    pub max_vaddr: VirtAddr,
    pub relro_vaddr: VirtAddr,
    pub relro_size: usize,
}

/// Safe ELF64 (`ET_EXEC` / `ET_DYN` `x86_64`) parser and streaming loader for `linux_abi`.
pub struct Elf64Loader;

impl Elf64Loader {
    /// Validates the 64-byte ELF64 header without allocating memory or modifying `CR3`.
    pub fn validate_header(hdr_bytes: &[u8]) -> Result<(), ElfError> {
        parse_header(hdr_bytes).map(|_| ())
    }

    /// Selects a non-overlapping PIE base for `ET_DYN` images from an in-memory buffer.
    pub fn choose_pie_base(elf_bytes: &[u8]) -> Option<VirtAddr> {
        let hdr = parse_header(elf_bytes).ok()?;
        let table_bytes = phdr_table_byte_len(&hdr, elf_bytes.len() as u64).ok()?;
        let phoff = hdr.e_phoff as usize;
        let parsed = parse_program_headers(
            &hdr,
            elf_bytes.get(phoff..phoff + table_bytes)?,
            elf_bytes.len() as u64,
        )
        .ok()?;
        Some(choose_pie_base_from_loads(hdr.e_type, &parsed.loads, USER_STACK_MIN_VADDR))
    }

    /// Streams an ELF64 image from `source` in 64 KiB chunks into Lower-Half User Space.
    /// Pass `pie_base = None` to automatically choose a non-overlapping PIE base, or `Some(base)`
    /// (including `Some(0)`) to honor an explicit load bias without double-shifting (`L12-04`).
    pub fn load_stream(
        source: &mut impl ElfReadAt,
        file_size: u64,
        pie_base: Option<VirtAddr>,
    ) -> Result<LoadedElf64, ElfError> {
        if file_size < ELF64_EHDR_SIZE as u64 {
            return Err(ElfError::BufferTooSmall);
        }
        let mut hdr_buf = [0u8; ELF64_EHDR_SIZE];
        read_exact_at(source, 0, &mut hdr_buf)?;
        let hdr = parse_header(&hdr_buf)?;
        let table_bytes = phdr_table_byte_len(&hdr, file_size)?;
        let mut phdr_buf = vec![0u8; table_bytes];
        read_exact_at(source, hdr.e_phoff, &mut phdr_buf)?;
        let parsed = parse_program_headers(&hdr, &phdr_buf, file_size)?;

        let chosen_base = match pie_base {
            Some(b) => Some(b),
            None => Some(choose_pie_base_from_loads(
                hdr.e_type,
                &parsed.loads,
                USER_STACK_MIN_VADDR,
            )),
        };
        let load_bias = compute_load_bias(hdr.e_type, chosen_base);
        let entry_point = hdr
            .e_entry
            .checked_add(load_bias)
            .ok_or(ElfError::SegmentOutOfBounds)?;

        let interp_path = if let Some((p_offset, p_filesz)) = parsed.interp {
            let mut ibuf = vec![0u8; p_filesz as usize];
            read_exact_at(source, p_offset, &mut ibuf)?;
            let path = ibuf.strip_suffix(&[0]).ok_or(ElfError::SegmentOutOfBounds)?;
            if !path.starts_with(b"/") || path.contains(&0) {
                return Err(ElfError::InvalidProgramHeaderTable);
            }
            let s = core::str::from_utf8(path).map_err(|_| ElfError::SegmentOutOfBounds)?;
            Some(String::from(s))
        } else {
            None
        };

        let (relro_vaddr, relro_size) = if let Some((rv, rs)) = parsed.relro {
            let v = rv.checked_add(load_bias).ok_or(ElfError::SegmentOutOfBounds)?;
            let sz = usize::try_from(rs).map_err(|_| ElfError::SegmentOutOfBounds)?;
            (v, sz)
        } else {
            (0, 0)
        };

        let mut protections: Vec<(u64, u64, u32)> = Vec::new();
        let mut previous_end = 0u64;
        let mut executable_entry = false;
        let mut segments_loaded = 0usize;
        let mut total_mapped_bytes = 0usize;
        let mut min_vaddr = u64::MAX;
        let mut max_vaddr = 0u64;

        let mut stream_buf = vec![0u8; STREAM_CHUNK_BYTES];
        let zero_buf = [0u8; 4096];

        for seg in &parsed.loads {
            let p_vaddr = seg
                .p_vaddr
                .checked_add(load_bias)
                .ok_or(ElfError::SegmentOutOfBounds)?;
            let p_filesz = usize::try_from(seg.p_filesz).map_err(|_| ElfError::SegmentOutOfBounds)?;
            let p_memsz = usize::try_from(seg.p_memsz).map_err(|_| ElfError::SegmentOutOfBounds)?;

            let executable = (seg.p_flags & PF_X) != 0;
            let end = p_vaddr
                .checked_add(p_memsz as u64)
                .ok_or(ElfError::SegmentOutOfBounds)?;
            if p_vaddr < previous_end {
                return Err(ElfError::SegmentOutOfBounds);
            }
            previous_end = end;
            executable_entry |= executable && (p_vaddr..end).contains(&entry_point);

            let seg_start_pg = p_vaddr & !0xFFF;
            let seg_end_pg = end
                .checked_add(0xFFF)
                .ok_or(ElfError::SegmentOutOfBounds)?
                & !0xFFF;
            let mut start = seg_start_pg;
            if let Some(&(lo, hi, flags)) = protections.last() {
                if start < hi {
                    let merged = flags | seg.p_flags;
                    if merged & (PF_W | PF_X) == (PF_W | PF_X) {
                        return Err(ElfError::MappingFailed(
                            "W^X: permisos incompatibles en pagina compartida",
                        ));
                    }
                    protections.pop();
                    if lo < start {
                        protections.push((lo, start, flags));
                    }
                    protections.push((start, hi, merged));
                    start = hi;
                }
            }
            if start < seg_end_pg {
                protections.push((start, seg_end_pg, seg.p_flags));
            }

            // Map RW+NX while streaming file payload in 64 KiB chunks.
            elf_map_seg(p_vaddr, p_memsz, true, false)?;

            let mut copied = 0usize;
            while copied < p_filesz {
                let step = (p_filesz - copied).min(stream_buf.len());
                read_exact_at(
                    source,
                    seg.p_offset + (copied as u64),
                    &mut stream_buf[..step],
                )?;
                write_user_bytes(p_vaddr + (copied as u64), &stream_buf[..step])
                    .map_err(ElfError::MappingFailed)?;
                copied += step;
            }

            // Zero `.bss` tail (`p_filesz..p_memsz`).
            let mut bss_done = 0usize;
            let bss_len = p_memsz - p_filesz;
            let bss_start = p_vaddr + (p_filesz as u64);
            while bss_done < bss_len {
                let step = (bss_len - bss_done).min(zero_buf.len());
                write_user_bytes(bss_start + (bss_done as u64), &zero_buf[..step])
                    .map_err(ElfError::MappingFailed)?;
                bss_done += step;
            }

            min_vaddr = min_vaddr.min(seg_start_pg);
            max_vaddr = max_vaddr.max(seg_end_pg);
            segments_loaded += 1;
            total_mapped_bytes = total_mapped_bytes
                .checked_add(p_memsz)
                .ok_or(ElfError::SegmentOutOfBounds)?;
        }

        if segments_loaded == 0 || !executable_entry {
            return Err(ElfError::SegmentOutOfBounds);
        }

        for (lo, hi, flags) in protections {
            let readable = (flags & PF_R != 0) || (flags & (PF_W | PF_X) != 0);
            protect_user_segment(
                lo,
                (hi - lo) as usize,
                readable,
                flags & PF_W != 0,
                flags & PF_X != 0,
            )
            .map_err(ElfError::MappingFailed)?;
        }

        // Apply read-only PT_GNU_RELRO immediately only for freestanding static binaries without
        // CRT/dynamic relocations (PT_INTERP / PT_DYNAMIC / PT_TLS); libc/ld.so protects RELRO via
        // `mprotect` after initializing GOT / `__libc_stack_end` / TLS (`L12-04`).
        if !parsed.has_crt_reloc && relro_size > 0 && relro_vaddr >= min_vaddr {
            let relro_start = relro_vaddr & !0xFFF;
            let relro_end = relro_vaddr
                .saturating_add(relro_size as u64)
                .min(max_vaddr)
                & !0xFFF;
            if relro_end > relro_start {
                let _ = protect_user_segment(
                    relro_start,
                    (relro_end - relro_start) as usize,
                    true,
                    false,
                    false,
                );
            }
        }

        let phdr_vaddr = resolve_at_phdr(&hdr, &parsed.loads, load_bias, table_bytes as u64);
        if min_vaddr == u64::MAX {
            min_vaddr = 0;
        }

        if crate::syscall::SYSCALL_TRACE_VERBOSE {
            ostd::early_println!(
                "[linux_abi::elf] Binario ELF64 cargado por streaming ({} segs, {} B) -> Entry={:#x} PHDR={:#x}",
                segments_loaded, total_mapped_bytes, entry_point, phdr_vaddr
            );
        }

        Ok(LoadedElf64 {
            entry_point,
            load_bias,
            elf_type: hdr.e_type,
            segments_loaded,
            total_mapped_bytes,
            phdr_vaddr,
            phentsize: hdr.e_phentsize,
            phnum: hdr.e_phnum,
            interp_path,
            min_vaddr,
            max_vaddr,
            relro_vaddr,
            relro_size,
        })
    }

    /// Loads an in-memory ELF64 slice with an explicit `Option<VirtAddr>` PIE base (`None` = auto).
    pub fn load_with_base(
        elf_bytes: &[u8],
        pie_base: Option<VirtAddr>,
    ) -> Result<LoadedElf64, ElfError> {
        let mut reader = SliceReader(elf_bytes);
        Self::load_stream(&mut reader, elf_bytes.len() as u64, pie_base)
    }

    /// Compatibility wrapper loading an in-memory ELF64 buffer (`pie_base_offset == 0` auto-selects PIE base).
    pub fn load(elf_bytes: &[u8], pie_base_offset: VirtAddr) -> Result<LoadedElf64, ElfError> {
        let opt = if pie_base_offset == 0 { None } else { Some(pie_base_offset) };
        Self::load_with_base(elf_bytes, opt)
    }

    /// Builds a valid, standards-compliant 64-bit `x86_64` `ET_EXEC` ELF binary image in memory
    /// containing a single `PT_LOAD` segment at `segment_vaddr`.
    pub fn build_single_segment_elf64(
        segment_vaddr: VirtAddr,
        code_bytes: &[u8],
        rodata_offset: usize,
        rodata_bytes: &[u8],
    ) -> Vec<u8> {
        let segment_file_offset: usize = 0x1000;
        let payload_size = rodata_offset + rodata_bytes.len();
        let total_file_size = segment_file_offset + payload_size;

        let mut img = vec![0u8; total_file_size];
        img[0..4].copy_from_slice(&ELF_MAGIC);
        img[4] = ELFCLASS64;
        img[5] = ELFDATA2LSB;
        img[6] = 1;
        img[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        img[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        img[20..24].copy_from_slice(&1u32.to_le_bytes());
        img[24..32].copy_from_slice(&segment_vaddr.to_le_bytes());
        img[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_le_bytes());
        img[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
        img[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
        img[56..58].copy_from_slice(&1u16.to_le_bytes());

        let ph = ELF64_EHDR_SIZE;
        let flags = PF_R | PF_X;
        img[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        img[ph + 4..ph + 8].copy_from_slice(&flags.to_le_bytes());
        img[ph + 8..ph + 16].copy_from_slice(&(segment_file_offset as u64).to_le_bytes());
        img[ph + 16..ph + 24].copy_from_slice(&segment_vaddr.to_le_bytes());
        img[ph + 24..ph + 32].copy_from_slice(&segment_vaddr.to_le_bytes());
        let mem_size = ((payload_size + 4095) & !4095) as u64;
        img[ph + 32..ph + 40].copy_from_slice(&(payload_size as u64).to_le_bytes());
        img[ph + 40..ph + 48].copy_from_slice(&mem_size.to_le_bytes());
        img[ph + 48..ph + 56].copy_from_slice(&4096u64.to_le_bytes());

        img[segment_file_offset..segment_file_offset + code_bytes.len()].copy_from_slice(code_bytes);
        let ro_start = segment_file_offset + rodata_offset;
        img[ro_start..ro_start + rodata_bytes.len()].copy_from_slice(rodata_bytes);

        let _ = DEFAULT_PIE_BASE;
        img
    }
}
