#![forbid(unsafe_code)]

//! Streaming ELF64 (`x86_64` System V ABI) parser and loader (`linux_abi::elf`).

pub mod loader;
pub mod parse;

pub use loader::{Elf64Loader, ElfReadAt, LoadedElf64};
pub use parse::{
    choose_pie_base_from_loads, compute_load_bias, parse_header, parse_program_headers,
    Elf64Header, ElfError, LoadSegment, ParsedProgramHeaders, DEFAULT_INTERP_BASE,
    DEFAULT_PIE_BASE, ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_X86_64, ET_DYN, ET_EXEC, PF_R, PF_W,
    PF_X, PT_GNU_RELRO, PT_INTERP, PT_LOAD,
};
