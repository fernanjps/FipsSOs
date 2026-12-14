#![forbid(unsafe_code)]

//! Pure ELF64 header and program-header parser (`linux_abi::elf::parse`).
//! Kept independent of `ostd` runtime state so it can be unit-tested directly on host.

use alloc::vec::Vec;

/// Standard ELF64 constants (`x86_64` System V ABI).
pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 0x3E;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_RELRO: u32 = 0x6474_E552;

/// Default base addresses when loading `ET_DYN` main PIE binaries and `PT_INTERP` linkers.
pub const DEFAULT_PIE_BASE: u64 = 0x0000_0000_0040_0000;
pub const DEFAULT_INTERP_BASE: u64 = 0x0000_0000_7000_0000;

pub const PF_X: u32 = 1 << 0;
pub const PF_W: u32 = 1 << 1;
pub const PF_R: u32 = 1 << 2;

pub const ELF64_EHDR_SIZE: usize = 64;
pub const ELF64_PHDR_SIZE: usize = 56;
pub const MAX_PHDR_TABLE_BYTES: usize = 64 * 1024;

/// Errors returned when parsing or loading an ELF64 executable image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    BufferTooSmall,
    InvalidMagic,
    UnsupportedClassOrEndian,
    UnsupportedType(u16),
    UnsupportedMachine(u16),
    InvalidProgramHeaderTable,
    SegmentOutOfBounds,
    NoLoadableSegments,
    IoError(i64),
    MappingFailed(&'static str),
}

/// Validated 64-byte ELF64 header metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Header {
    pub e_type: u16,
    pub e_machine: u16,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_phentsize: u16,
    pub e_phnum: u16,
}

/// Validated `PT_LOAD` segment descriptor (pre-bias raw addresses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadSegment {
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
}

/// Parsed program header table metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedProgramHeaders {
    pub loads: Vec<LoadSegment>,
    pub interp: Option<(u64, u64)>, // (p_offset, p_filesz)
    pub relro: Option<(u64, u64)>,  // (raw_vaddr, p_memsz)
    pub has_crt_reloc: bool,        // PT_INTERP, PT_DYNAMIC, or PT_TLS present (userspace protects RELRO)
}

#[inline]
pub fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, ElfError> {
    let slice = buf.get(offset..offset + 2).ok_or(ElfError::BufferTooSmall)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
pub fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, ElfError> {
    let slice = buf.get(offset..offset + 4).ok_or(ElfError::BufferTooSmall)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
pub fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, ElfError> {
    let slice = buf.get(offset..offset + 8).ok_or(ElfError::BufferTooSmall)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Parses and validates the 64-byte ELF64 header without reading the rest of the file.
pub fn parse_header(hdr_bytes: &[u8]) -> Result<Elf64Header, ElfError> {
    if hdr_bytes.len() < ELF64_EHDR_SIZE {
        return Err(ElfError::BufferTooSmall);
    }
    if hdr_bytes[0..4] != ELF_MAGIC {
        return Err(ElfError::InvalidMagic);
    }
    if hdr_bytes[4] != ELFCLASS64 || hdr_bytes[5] != ELFDATA2LSB {
        return Err(ElfError::UnsupportedClassOrEndian);
    }
    let e_type = read_u16_le(hdr_bytes, 16)?;
    if e_type != ET_EXEC && e_type != ET_DYN {
        return Err(ElfError::UnsupportedType(e_type));
    }
    let e_machine = read_u16_le(hdr_bytes, 18)?;
    if e_machine != EM_X86_64 {
        return Err(ElfError::UnsupportedMachine(e_machine));
    }
    let e_entry = read_u64_le(hdr_bytes, 24)?;
    let e_phoff = read_u64_le(hdr_bytes, 32)?;
    let e_phentsize = read_u16_le(hdr_bytes, 54)?;
    let e_phnum = read_u16_le(hdr_bytes, 56)?;
    if e_phnum == 0 {
        return Err(ElfError::NoLoadableSegments);
    }
    if (e_phentsize as usize) < ELF64_PHDR_SIZE {
        return Err(ElfError::InvalidProgramHeaderTable);
    }
    Ok(Elf64Header { e_type, e_machine, e_entry, e_phoff, e_phentsize, e_phnum })
}

/// Computes the byte length of the Program Header Table, bounded by `file_size` and `MAX_PHDR_TABLE_BYTES`.
pub fn phdr_table_byte_len(hdr: &Elf64Header, file_size: u64) -> Result<usize, ElfError> {
    let total = (hdr.e_phentsize as u64)
        .checked_mul(hdr.e_phnum as u64)
        .ok_or(ElfError::InvalidProgramHeaderTable)?;
    let end = hdr
        .e_phoff
        .checked_add(total)
        .ok_or(ElfError::InvalidProgramHeaderTable)?;
    if end > file_size || total as usize > MAX_PHDR_TABLE_BYTES {
        return Err(ElfError::InvalidProgramHeaderTable);
    }
    Ok(total as usize)
}

/// Parses program headers from `phdr_bytes` (sliced starting at `e_phoff`) and validates W^X & bounds.
pub fn parse_program_headers(
    hdr: &Elf64Header,
    phdr_bytes: &[u8],
    file_size: u64,
) -> Result<ParsedProgramHeaders, ElfError> {
    let phent = hdr.e_phentsize as usize;
    let phnum = hdr.e_phnum as usize;
    let needed = phent
        .checked_mul(phnum)
        .ok_or(ElfError::InvalidProgramHeaderTable)?;
    if phdr_bytes.len() < needed {
        return Err(ElfError::InvalidProgramHeaderTable);
    }

    let mut loads = Vec::new();
    let mut interp: Option<(u64, u64)> = None;
    let mut previous_end = 0u64;
    let mut relro: Option<(u64, u64)> = None;
    let mut has_crt_reloc = false;

    for i in 0..phnum {
        let base = i * phent;
        let p_type = read_u32_le(phdr_bytes, base)?;
        match p_type {
            PT_DYNAMIC | PT_TLS => {
                has_crt_reloc = true;
            }
            PT_GNU_RELRO => {
                let vaddr = read_u64_le(phdr_bytes, base + 16)?;
                let memsz = read_u64_le(phdr_bytes, base + 40)?;
                if relro.is_some() || vaddr.checked_add(memsz).is_none() {
                    return Err(ElfError::SegmentOutOfBounds);
                }
                relro = Some((vaddr, memsz));
            }
            PT_INTERP => {
                has_crt_reloc = true;
                let p_offset = read_u64_le(phdr_bytes, base + 8)?;
                let p_filesz = read_u64_le(phdr_bytes, base + 32)?;
                let end = p_offset
                    .checked_add(p_filesz)
                    .ok_or(ElfError::SegmentOutOfBounds)?;
                if interp.is_some() || end > file_size || p_filesz == 0 || p_filesz > 256 {
                    return Err(ElfError::InvalidProgramHeaderTable);
                }
                interp = Some((p_offset, p_filesz));
            }
            PT_LOAD => {
                let p_flags = read_u32_le(phdr_bytes, base + 4)?;
                let p_offset = read_u64_le(phdr_bytes, base + 8)?;
                let p_vaddr = read_u64_le(phdr_bytes, base + 16)?;
                let p_filesz = read_u64_le(phdr_bytes, base + 32)?;
                let p_memsz = read_u64_le(phdr_bytes, base + 40)?;
                if p_filesz > p_memsz || (p_memsz != 0 && p_vaddr < previous_end) {
                    return Err(ElfError::SegmentOutOfBounds);
                }
                if p_memsz == 0 {
                    continue;
                }
                previous_end = p_vaddr.checked_add(p_memsz).ok_or(ElfError::SegmentOutOfBounds)?;
                if (p_vaddr & 0xFFF) != (p_offset & 0xFFF) {
                    return Err(ElfError::MappingFailed(
                        "Segmento PT_LOAD desalineado respecto a pagina 4 KiB",
                    ));
                }
                let file_end = p_offset
                    .checked_add(p_filesz)
                    .ok_or(ElfError::SegmentOutOfBounds)?;
                if file_end > file_size {
                    return Err(ElfError::SegmentOutOfBounds);
                }
                if (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
                    return Err(ElfError::MappingFailed(
                        "Violacion W^X en segmento PT_LOAD (PF_W | PF_X prohibido)",
                    ));
                }
                loads.push(LoadSegment { p_flags, p_offset, p_vaddr, p_filesz, p_memsz });
            }
            _ => {}
        }
    }

    if loads.is_empty() {
        return Err(ElfError::NoLoadableSegments);
    }
    Ok(ParsedProgramHeaders {
        loads,
        interp,
        relro,
        has_crt_reloc,
    })
}

/// Selects a non-overlapping PIE base for `ET_DYN` images relative to `stack_min_vaddr`.
/// Returns `0` when an `ET_DYN` binary already carries non-zero link addresses in `[DEFAULT_PIE_BASE, stack_min_vaddr]`.
pub fn choose_pie_base_from_loads(
    e_type: u16,
    loads: &[LoadSegment],
    stack_min_vaddr: u64,
) -> u64 {
    if e_type != ET_DYN {
        return 0;
    }
    let mut lo = u64::MAX;
    let mut hi = 0u64;
    for seg in loads {
        lo = lo.min(seg.p_vaddr & !0xFFF);
        hi = hi.max(seg.p_vaddr.saturating_add(seg.p_memsz));
    }
    if lo == u64::MAX {
        return DEFAULT_PIE_BASE;
    }
    let span = hi.saturating_sub(lo);
    if lo >= DEFAULT_PIE_BASE && hi <= stack_min_vaddr {
        0
    } else if span <= 0x0020_0000 {
        DEFAULT_PIE_BASE
    } else if span <= 0x0160_0000 {
        0x0090_0000
    } else {
        0x5555_0000_0000
    }
}

/// Computes the exact load bias without double-shifting an `ET_DYN` when `pie_base_override` is `Some(0)` (`L12-04`).
#[inline]
pub const fn compute_load_bias(e_type: u16, pie_base_override: Option<u64>) -> u64 {
    if e_type != ET_DYN {
        return 0;
    }
    match pie_base_override {
        Some(base) => base,
        None => DEFAULT_PIE_BASE,
    }
}

/// Computes `AT_PHDR` strictly if a `PT_LOAD` segment actually maps `[e_phoff, e_phoff + table_bytes)`.
/// Returns `0` if the program header table is not mapped by any `PT_LOAD` segment (`L12-04`).
pub fn resolve_at_phdr(
    hdr: &Elf64Header,
    loads: &[LoadSegment],
    load_bias: u64,
    table_bytes: u64,
) -> u64 {
    let Some(ph_end) = hdr.e_phoff.checked_add(table_bytes) else {
        return 0;
    };
    for seg in loads {
        let Some(seg_file_end) = seg.p_offset.checked_add(seg.p_filesz) else {
            continue;
        };
        if seg.p_offset <= hdr.e_phoff && seg_file_end >= ph_end {
            if let Some(vaddr) = seg
                .p_vaddr
                .checked_add(load_bias)
                .and_then(|v| v.checked_add(hdr.e_phoff - seg.p_offset))
            {
                return vaddr;
            }
        }
    }
    0
}
