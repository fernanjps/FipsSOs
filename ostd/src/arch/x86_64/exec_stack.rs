//! System V AMD64 ABI Initial User Stack (`argc`, `argv`, `envp`, `auxv`) and Per-Slot TLS `FS.base`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::mm::{
    vm_space::{map_user_segment, write_user_bytes, USER_STACK_DEFAULT_BASE},
    PAGE_SIZE,
};

pub const USER_CHILD_STACK_BASE_VADDR: u64 = USER_STACK_DEFAULT_BASE;
pub const USER_CHILD_STACK_PAGES: usize = 4;

const MAX_FS_SLOTS: usize = 32;
static SLOT_FS_BASES: [AtomicU64; MAX_FS_SLOTS] = [const { AtomicU64::new(0) }; MAX_FS_SLOTS];

/// Linux x86_64 Auxiliary Vector (`auxv`) types.
pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_CLKTCK: u64 = 17;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;
pub const AT_EXECFN: u64 = 31;

/// Metadata for constructing a standard Linux x86_64 `execve` initial user stack.
#[derive(Debug, Clone, Copy)]
pub struct ExecStackParams {
    pub main_entry_rip: u64,
    pub phdr_vaddr: u64,
    pub phent: u16,
    pub phnum: u16,
    pub interp_base: u64,
}

#[inline]
pub fn is_canonical_user_addr(addr: u64) -> bool {
    addr < 0x0000_8000_0000_0000
}

#[inline]
pub fn record_slot_fs_base(slot: u64, fs_base: u64) {
    let idx = slot as usize;
    if idx < MAX_FS_SLOTS {
        SLOT_FS_BASES[idx].store(fs_base, Ordering::Release);
    }
}

#[inline]
pub fn slot_fs_base(slot: u64) -> u64 {
    let idx = slot as usize;
    if idx < MAX_FS_SLOTS {
        SLOT_FS_BASES[idx].load(Ordering::Acquire)
    } else {
        0
    }
}

fn push_user_cstrs(
    items: &[&str],
    str_cursor: &mut u64,
) -> Result<Vec<u64>, &'static str> {
    let mut vaddrs = Vec::with_capacity(items.len());
    for item in items {
        let bytes = item.as_bytes();
        let copy_len = bytes.len();
        *str_cursor = ((*str_cursor).saturating_sub((copy_len + 1) as u64)) & !7;
        write_user_bytes(*str_cursor, &bytes[..copy_len])?;
        write_user_bytes(*str_cursor + (copy_len as u64), &[0u8])?;
        vaddrs.push(*str_cursor);
    }
    Ok(vaddrs)
}

/// Builds complete System V AMD64 ABI initial stack (`argc`, `argv`, `envp`, `auxv`) with `AT_EXECFN`.
pub fn setup_sysv_abi_user_stack_exec(
    args: &[&str],
    envs: &[&str],
    execfn: &str,
    params: ExecStackParams,
) -> Result<u64, &'static str> {
    let stack_base = USER_CHILD_STACK_BASE_VADDR;
    let stack_size = USER_CHILD_STACK_PAGES * PAGE_SIZE;
    map_user_segment(stack_base, stack_size, true, false)?;

    // Place 16 random bytes (ChaCha20 CSPRNG, TSC fallback) at top of stack for AT_RANDOM.
    let random_vaddr = stack_base + (stack_size as u64) - 32;
    let mut random_bytes = [0u8; 16];
    if super::entropy::fill_bytes(&mut random_bytes).is_err() {
        let t = crate::time::read_tsc() ^ 0xF195_6400_CAFE_BABE;
        let t2 = t.rotate_left(19) ^ 0x9E37_79B9_7F4A_7C15;
        random_bytes[0..8].copy_from_slice(&t.to_le_bytes());
        random_bytes[8..16].copy_from_slice(&t2.to_le_bytes());
    }
    write_user_bytes(random_vaddr, &random_bytes)?;

    let mut str_cursor = random_vaddr;
    let exec_str = if execfn.is_empty() {
        args.first().copied().unwrap_or("/bin/sh")
    } else {
        execfn
    };
    let exec_vaddrs = push_user_cstrs(&[exec_str], &mut str_cursor)?;
    let execfn_vaddr = exec_vaddrs[0];
    let env_vaddrs = push_user_cstrs(envs, &mut str_cursor)?;
    let arg_vaddrs = push_user_cstrs(args, &mut str_cursor)?;

    let argc = arg_vaddrs.len();
    let envc = env_vaddrs.len();
    let auxv: [(u64, u64); 16] = [
        (AT_PHDR, params.phdr_vaddr),
        (AT_PHENT, params.phent as u64),
        (AT_PHNUM, params.phnum as u64),
        (AT_PAGESZ, PAGE_SIZE as u64),
        (AT_BASE, params.interp_base),
        (AT_FLAGS, 0),
        (AT_ENTRY, params.main_entry_rip),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_CLKTCK, 100),
        (AT_SECURE, 0),
        (AT_RANDOM, random_vaddr),
        (AT_EXECFN, execfn_vaddr),
        (AT_NULL, 0),
    ];

    let total_words = 1 + argc + 1 + envc + 1 + auxv.len() * 2;
    let table_bytes = total_words * 8;
    let rsp_vaddr = (str_cursor.saturating_sub((table_bytes + 16) as u64)) & !0xF;

    let mut table = alloc::vec![0u64; total_words];
    table[0] = argc as u64;
    for (i, &vaddr) in arg_vaddrs.iter().enumerate() {
        table[1 + i] = vaddr;
    }
    table[1 + argc] = 0;

    let env_start = 2 + argc;
    for (i, &vaddr) in env_vaddrs.iter().enumerate() {
        table[env_start + i] = vaddr;
    }
    table[env_start + envc] = 0;

    let mut idx = env_start + envc + 1;
    for (t, v) in auxv {
        table[idx] = t;
        table[idx + 1] = v;
        idx += 2;
    }

    let mut table_raw = alloc::vec![0u8; total_words * 8];
    for (i, word) in table.iter().enumerate() {
        table_raw[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    write_user_bytes(rsp_vaddr, &table_raw)?;
    Ok(rsp_vaddr)
}

/// Builds complete System V AMD64 ABI initial stack (`argc`, `argv`, `envp`, `auxv`).
pub fn setup_sysv_abi_user_stack_full(
    args: &[&str],
    envs: &[&str],
    params: ExecStackParams,
) -> Result<u64, &'static str> {
    let execfn = args.first().copied().unwrap_or("");
    setup_sysv_abi_user_stack_exec(args, envs, execfn, params)
}

/// Compatibility wrapper preserving single-binary SysV ABI initial stack creation.
pub fn setup_sysv_abi_user_stack_args(
    args: &[&str],
    entry_rip: u64,
    phdr_vaddr: u64,
    phent: u16,
    phnum: u16,
) -> Result<u64, &'static str> {
    setup_sysv_abi_user_stack_full(
        args,
        &[],
        ExecStackParams {
            main_entry_rip: entry_rip,
            phdr_vaddr,
            phent,
            phnum,
            interp_base: 0,
        },
    )
}

/// Single-argument SysV ABI stack setup helper.
pub fn setup_sysv_abi_user_stack(
    program_path: &str,
    entry_rip: u64,
    phdr_vaddr: u64,
    phent: u16,
    phnum: u16,
) -> Result<u64, &'static str> {
    setup_sysv_abi_user_stack_args(&[program_path], entry_rip, phdr_vaddr, phent, phnum)
}
