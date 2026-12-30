#![forbid(unsafe_code)]

//! Host unit tests for FipSOs v9.11:
//!   1. 256-slot `[AtomicU64; 4]` bitset scalability & boundary safety (L0-17 / L0-32).
//!   2. 64-bucket `futex` hash partitioning & canonical bucket ordering (L0-34).
//!   3. Real `linux_abi/src/elf/parse.rs` parser, `Option<u64>` PIE bias, `AT_PHDR`, W^X & `PT_GNU_RELRO` (L12-04).

extern crate alloc;

use core::sync::atomic::{AtomicU64, Ordering};

#[path = "../../linux_abi/src/elf/parse.rs"]
pub mod elf_parse;

use elf_parse::{
    choose_pie_base_from_loads, compute_load_bias, parse_header, parse_program_headers,
    phdr_table_byte_len, resolve_at_phdr, ElfError, LoadSegment, DEFAULT_PIE_BASE,
    ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_X86_64, ET_DYN,
    ET_EXEC, PF_R, PF_W, PF_X, PT_GNU_RELRO, PT_INTERP, PT_LOAD,
};

#[path = "../../ostd/src/scheduler/slot_bits.rs"]
mod slot_bits;
use slot_bits::{slot_bitset_contains, slot_bitset_is_empty, slot_word_and_bit, SlotBitset,
                MAX_PROCESS_SLOTS, MAX_PROCESSES, SLOT_BITSET_WORDS};

struct AtomicSlotBitset([AtomicU64; SLOT_BITSET_WORDS]);

impl AtomicSlotBitset {
    const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; SLOT_BITSET_WORDS])
    }

    fn set(&self, slot: usize) {
        if let Some((word, bit)) = slot_word_and_bit(slot as u64) {
            self.0[word].fetch_or(bit, Ordering::AcqRel);
        }
    }

    fn clear(&self, slot: usize) {
        if let Some((word, bit)) = slot_word_and_bit(slot as u64) {
            self.0[word].fetch_and(!bit, Ordering::AcqRel);
        }
    }

    fn any(&self) -> bool {
        self.0.iter().any(|w| w.load(Ordering::Acquire) != 0)
    }

    fn take_all(&self) -> SlotBitset {
        let mut out = [0u64; SLOT_BITSET_WORDS];
        for (i, word) in self.0.iter().enumerate() {
            out[i] = word.swap(0, Ordering::AcqRel);
        }
        out
    }
}

#[path = "../../ostd/src/scheduler/futex_hash.rs"]
mod futex_hash;
use futex_hash::{bucket_order, futex_bucket_index, FUTEX_BUCKET_COUNT};

#[path = "../../ostd/src/arch/x86_64/fp_image.rs"]
mod fp_image;

fn write_u16(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn write_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u64(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

fn build_ehdr(e_type: u16, e_entry: u64, e_phoff: u64, e_phnum: u16) -> [u8; ELF64_EHDR_SIZE] {
    let mut hdr = [0u8; ELF64_EHDR_SIZE];
    hdr[0..4].copy_from_slice(&ELF_MAGIC);
    hdr[4] = ELFCLASS64;
    hdr[5] = ELFDATA2LSB;
    hdr[6] = 1;
    write_u16(&mut hdr, 16, e_type);
    write_u16(&mut hdr, 18, EM_X86_64);
    write_u32(&mut hdr, 20, 1);
    write_u64(&mut hdr, 24, e_entry);
    write_u64(&mut hdr, 32, e_phoff);
    write_u16(&mut hdr, 52, ELF64_EHDR_SIZE as u16);
    write_u16(&mut hdr, 54, ELF64_PHDR_SIZE as u16);
    write_u16(&mut hdr, 56, e_phnum);
    hdr
}

fn build_phdr(
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
) -> [u8; ELF64_PHDR_SIZE] {
    let mut ph = [0u8; ELF64_PHDR_SIZE];
    write_u32(&mut ph, 0, p_type);
    write_u32(&mut ph, 4, p_flags);
    write_u64(&mut ph, 8, p_offset);
    write_u64(&mut ph, 16, p_vaddr);
    write_u64(&mut ph, 24, p_vaddr);
    write_u64(&mut ph, 32, p_filesz);
    write_u64(&mut ph, 40, p_memsz);
    write_u64(&mut ph, 48, 0x1000);
    ph
}

#[test]
fn slot_bitset_512_covers_all_eight_words_and_ignores_oob() {
    assert_eq!(MAX_PROCESS_SLOTS, 512);
    let bs = AtomicSlotBitset::new();
    assert!(slot_bitset_is_empty(&bs.take_all()));
    assert!(!bs.any());

    let targets = [0usize, 1, 31, 32, 63, 64, 65, 127, 128, 191, 192, 254, 255, 256, 383, 510, 511];
    for &s in &targets {
        bs.set(s);
    }
    // Out-of-bounds slots must be ignored cleanly without panicking.
    bs.set(512);
    bs.set(1024);
    bs.clear(65);
    assert!(bs.any());

    let taken = bs.take_all();
    assert!(!bs.any());

    for s in 0..520 {
        let expected = targets.contains(&s) && s != 65;
        assert_eq!(slot_bitset_contains(&taken, s as u64), expected, "slot={}", s);
    }
    for s in 0..MAX_PROCESSES {
        bs.set(s);
    }
    for s in (0..MAX_PROCESSES).step_by(2) {
        bs.clear(s);
    }
    assert_eq!(bs.take_all(), [0xaaaa_aaaa_aaaa_aaaa; SLOT_BITSET_WORDS]);
    assert!(!bs.any());
}

#[test]
fn futex_hash_buckets_distribute_evenly_and_isolate_offsets() {
    let mut counts = [0usize; FUTEX_BUCKET_COUNT];
    for i in 0..512u64 {
        let frame = 0x1000_0000u64 + (i / 4) * 4096;
        let offset = (i % 4) * 4;
        let b = futex_bucket_index(frame, offset);
        assert!(b < FUTEX_BUCKET_COUNT);
        counts[b] += 1;
    }
    let non_empty = counts.iter().filter(|&&c| c > 0).count();
    assert!(non_empty >= 56, "poor bucket spread: {}/64", non_empty);

    // Adjacent 4-byte futex words on the same page should hash cleanly into valid buckets.
    let b0 = futex_bucket_index(0x2000_0000, 0);
    let b1 = futex_bucket_index(0x2000_0000, 4);
    let b2 = futex_bucket_index(0x2000_0000, 8);
    assert!(b0 != b1 || b1 != b2);
}

#[test]
fn elf_pie_bias_does_not_double_shift_zero_override() {
    const STACK_MIN: u64 = 0x0060_0000;
    // ET_DYN pre-linked at 0x0040_0000..0x0045_0000 chooses base 0 and must stay 0 (no double shift).
    let prelinked = [LoadSegment {
        p_flags: PF_R | PF_X,
        p_offset: 0,
        p_vaddr: DEFAULT_PIE_BASE,
        p_filesz: 0x5_0000,
        p_memsz: 0x5_0000,
    }];
    let chosen = choose_pie_base_from_loads(ET_DYN, &prelinked, STACK_MIN);
    assert_eq!(chosen, 0);
    assert_eq!(compute_load_bias(ET_DYN, Some(chosen)), 0);
    assert_eq!(compute_load_bias(ET_DYN, None), DEFAULT_PIE_BASE);
    assert_eq!(compute_load_bias(ET_EXEC, Some(0x1000_0000)), 0);

    // PIE > 2 MiB must be relocated above stack (> 0x0080_4000) so it never collides with stack or legacy brk.
    let medium_pie = [LoadSegment {
        p_flags: PF_R | PF_X,
        p_offset: 0,
        p_vaddr: 0,
        p_filesz: 0x0035_0000,
        p_memsz: 0x0035_0000,
    }];
    assert_eq!(choose_pie_base_from_loads(ET_DYN, &medium_pie, STACK_MIN), 0x0090_0000);

    let huge_pie = [LoadSegment {
        p_flags: PF_R | PF_X,
        p_offset: 0,
        p_vaddr: 0,
        p_filesz: 0x0200_0000,
        p_memsz: 0x0200_0000,
    }];
    assert_eq!(choose_pie_base_from_loads(ET_DYN, &huge_pie, STACK_MIN), 0x5555_0000_0000);
}

#[test]
fn elf_parse_validates_phdrs_at_phdr_relro_and_wx() {
    let hdr_bytes = build_ehdr(ET_DYN, 0x1200, ELF64_EHDR_SIZE as u64, 3);
    let hdr = parse_header(&hdr_bytes).expect("valid ELF64 header");
    let table_len = phdr_table_byte_len(&hdr, 0x10000).expect("valid phdr table len");
    assert_eq!(table_len, 3 * ELF64_PHDR_SIZE);

    let mut phdrs = alloc::vec::Vec::new();
    phdrs.extend_from_slice(&build_phdr(PT_LOAD, PF_R | PF_X, 0, 0, 0x2000, 0x2000));
    phdrs.extend_from_slice(&build_phdr(PT_INTERP, PF_R, 0x300, 0x300, 28, 28));
    phdrs.extend_from_slice(&build_phdr(PT_GNU_RELRO, PF_R, 0x2000, 0x3000, 0x1000, 0x1000));

    let parsed = parse_program_headers(&hdr, &phdrs, 0x10000).expect("valid program headers");
    assert_eq!(parsed.loads.len(), 1);
    assert_eq!(parsed.interp, Some((0x300, 28)));
    assert_eq!(parsed.relro, Some((0x3000, 0x1000)));

    // AT_PHDR inside PT_LOAD -> load_bias + e_phoff.
    let at_phdr = resolve_at_phdr(&hdr, &parsed.loads, DEFAULT_PIE_BASE, table_len as u64);
    assert_eq!(at_phdr, DEFAULT_PIE_BASE + (ELF64_EHDR_SIZE as u64));

    // AT_PHDR outside any PT_LOAD -> must return 0 (never fabricate invalid address).
    let unmapped_hdr = parse_header(&build_ehdr(ET_DYN, 0x1200, 0x5000, 1)).unwrap();
    assert_eq!(resolve_at_phdr(&unmapped_hdr, &parsed.loads, DEFAULT_PIE_BASE, 56), 0);

    // W^X violation (PF_W | PF_X) must be rejected.
    let wx_phdr = build_phdr(PT_LOAD, PF_R | PF_W | PF_X, 0, 0, 0x1000, 0x1000);
    let one_hdr = parse_header(&build_ehdr(ET_EXEC, 0x401000, 64, 1)).unwrap();
    assert!(matches!(
        parse_program_headers(&one_hdr, &wx_phdr, 0x4000),
        Err(ElfError::MappingFailed(_))
    ));
}

#[test]
fn requeue_order_is_direction_independent() {
    for from in 0..FUTEX_BUCKET_COUNT {
        for to in 0..FUTEX_BUCKET_COUNT {
            let (a, b) = bucket_order(from, to);
            assert_eq!((a, b), (from.min(to), from.max(to)));
            assert_eq!((a, b), bucket_order(to, from));
        }
    }
}

#[test]
fn sigreturn_rejects_reserved_header_and_mxcsr_bits() {
    let mut image = [0u8; 832];
    write_u32(&mut image, 24, 0x1f80);
    assert!(fp_image::valid_user_image(&image, 0, 0xffbf));
    image[512] = 7;
    assert!(fp_image::valid_user_image(&image, 7, 0xffff));
    assert!(!fp_image::valid_user_image(&image, 3, 0xffff));
    for i in 513..576 {
        image[i] = 0x80;
        assert!(!fp_image::valid_user_image(&image, 7, 0xffff));
        image[i] = 0;
    }
    write_u32(&mut image, 24, 1 << 6);
    assert!(!fp_image::valid_user_image(&image, 7, 0xffbf));
    write_u32(&mut image, 24, 1 << 31);
    assert!(!fp_image::valid_user_image(&image, 7, u32::MAX));
}

#[test]
fn elf_bss_cannot_overlap_next_load_but_may_share_a_page() {
    let hdr = parse_header(&build_ehdr(ET_EXEC, 0x400000, 64, 2)).unwrap();
    let first = build_phdr(PT_LOAD, PF_R | PF_X, 0, 0x400000, 128, 0x880);
    for (offset, valid) in [(0x800, false), (0x880, true), (0x1000, true)] {
        let second = build_phdr(PT_LOAD, PF_R, offset, 0x400000 + offset, 1, 256);
        let ph = [first, second].concat();
        assert_eq!(parse_program_headers(&hdr, &ph, 0x2000).is_ok(), valid);
    }
    let one = parse_header(&build_ehdr(ET_EXEC, 0x400000, 64, 1)).unwrap();
    for ph in [build_phdr(PT_LOAD, PF_R, 0, 0, 1, 0),
               build_phdr(PT_LOAD, PF_R, 0, u64::MAX - 4095, 1, 4096)] {
        assert!(parse_program_headers(&one, &ph, 0x2000).is_err());
    }
}
