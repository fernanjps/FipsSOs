/*
 * FipSOs v6.4 - Dynamic Linker / ELF64 PT_INTERP (/lib/ld-fipsos.so)
 * Parses Linux System V auxv, maps DT_NEEDED shared objects under W^X,
 * applies R_X86_64_{RELATIVE,GLOB_DAT,JUMP_SLOT,64} relocations, and transfers
 * control cleanly to AT_ENTRY while preserving the original user stack.
 */
#include <stdint.h>

#define PT_LOAD    1U
#define PT_DYNAMIC 2U
#define PT_PHDR    6U

#define DT_NULL     0LL
#define DT_NEEDED   1LL
#define DT_PLTRELSZ 2LL
#define DT_STRTAB   5LL
#define DT_SYMTAB   6LL
#define DT_RELA     7LL
#define DT_RELASZ   8LL
#define DT_RELAENT  9LL
#define DT_STRSZ    10LL
#define DT_JMPREL   23LL

#define R_X86_64_64        1U
#define R_X86_64_GLOB_DAT  6U
#define R_X86_64_JUMP_SLOT 7U
#define R_X86_64_RELATIVE  8U

#define AT_NULL   0ULL
#define AT_PHDR   3ULL
#define AT_PHENT  4ULL
#define AT_PHNUM  5ULL
#define AT_BASE   7ULL
#define AT_ENTRY  9ULL

#define SYS_READ     0L
#define SYS_WRITE    1L
#define SYS_OPEN     2L
#define SYS_CLOSE    3L
#define SYS_LSEEK    8L
#define SYS_MMAP     9L
#define SYS_MPROTECT 10L
#define SYS_EXIT     60L

#define SEEK_SET      0L

#define O_RDONLY      0
#define PROT_READ     1
#define PROT_WRITE    2
#define PROT_EXEC     4
#define MAP_PRIVATE   0x02
#define MAP_ANONYMOUS 0x20

typedef struct {
    uint8_t  e_ident[16];
    uint16_t e_type, e_machine;
    uint32_t e_version;
    uint64_t e_entry, e_phoff, e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t p_type, p_flags;
    uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align;
} Elf64_Phdr;

typedef struct {
    int64_t  d_tag;
    uint64_t d_val;
} Elf64_Dyn;

typedef struct {
    uint32_t st_name;
    uint8_t  st_info, st_other;
    uint16_t st_shndx;
    uint64_t st_value, st_size;
} Elf64_Sym;

typedef struct {
    uint64_t r_offset, r_info;
    int64_t  r_addend;
} Elf64_Rela;

typedef struct { uint64_t entry, orig_rsp; } DlTransfer;

__asm__(
    ".text\n"
    ".globl _dl_start\n"
    ".type _dl_start, @function\n"
    "_dl_start:\n"
    "    mov %rsp, %rdi\n"
    "    and $-16, %rsp\n"
    "    call ld_main\n"
    "    mov %rdx, %rsp\n"
    "    xor %rdx, %rdx\n"
    "    jmp *%rax\n"
);

static inline long dl_sys3(long n, long a0, long a1, long a2) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return r;
}

static inline long dl_sys6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    long r;
    register long r10 __asm__("r10") = a3;
    register long r8  __asm__("r8")  = a4;
    register long r9  __asm__("r9")  = a5;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return r;
}

static void dl_die(const char *msg, int code) {
    long n = 0;
    while (msg[n]) n++;
    dl_sys3(SYS_WRITE, 2, (long)(uintptr_t)msg, n);
    dl_sys3(SYS_EXIT, code, 0, 0);
    for (;;) {}
}

static int dl_streq(const char *a, const char *b) {
    while (*a && *b) {
        if (*a != *b) return 0;
        a++; b++;
    }
    return *a == *b;
}

typedef struct {
    uint64_t bias;
    const char *strtab;
    uint64_t strsz;
    const Elf64_Sym *symtab;
    uint32_t nsyms;
    const Elf64_Rela *rela;
    uint64_t relasz;
    const Elf64_Rela *jmprel;
    uint64_t pltrelsz;
    uint64_t needed_offs[8];
    int n_needed;
} DynInfo;

static inline uint64_t fix_ptr(uint64_t val, uint64_t bias) {
    return (val != 0 && bias != 0 && val < bias) ? (bias + val) : val;
}

static void parse_dynamic(const Elf64_Dyn *dyn, uint64_t bias, DynInfo *out) {
    for (int i = 0; i < (int)sizeof(*out); i++) ((uint8_t *)out)[i] = 0;
    out->bias = bias;
    if (!dyn) return;
    for (const Elf64_Dyn *d = dyn; d->d_tag != DT_NULL; d++) {
        switch (d->d_tag) {
            case DT_STRTAB:   out->strtab = (const char *)(uintptr_t)fix_ptr(d->d_val, bias); break;
            case DT_STRSZ:    out->strsz = d->d_val; break;
            case DT_SYMTAB:   out->symtab = (const Elf64_Sym *)(uintptr_t)fix_ptr(d->d_val, bias); break;
            case DT_RELA:     out->rela = (const Elf64_Rela *)(uintptr_t)fix_ptr(d->d_val, bias); break;
            case DT_RELASZ:   out->relasz = d->d_val; break;
            case DT_JMPREL:   out->jmprel = (const Elf64_Rela *)(uintptr_t)fix_ptr(d->d_val, bias); break;
            case DT_PLTRELSZ: out->pltrelsz = d->d_val; break;
            case DT_NEEDED:
                if (out->n_needed < 8) out->needed_offs[out->n_needed++] = d->d_val;
                break;
            default: break;
        }
    }
    if (out->symtab && out->strtab && (uintptr_t)out->strtab > (uintptr_t)out->symtab) {
        uint64_t n = ((uintptr_t)out->strtab - (uintptr_t)out->symtab) / sizeof(Elf64_Sym);
        out->nsyms = (n > 512ULL) ? 512U : (uint32_t)n;
    } else {
        out->nsyms = 256U;
    }
}

static const Elf64_Sym *find_export_in_symtab(const DynInfo *d, const char *name) {
    if (!d->symtab || !d->strtab) return 0;
    for (uint32_t i = 1; i < d->nsyms; i++) {
        const Elf64_Sym *s = &d->symtab[i];
        if (s->st_shndx == 0 && s->st_value == 0 && s->st_name == 0 && s->st_info == 0) break;
        if (d->strsz != 0 && s->st_name >= d->strsz) continue;
        if (s->st_shndx != 0 && s->st_value != 0 && dl_streq(d->strtab + s->st_name, name)) {
            return s;
        }
    }
    return 0;
}

static uint64_t lookup_global(const char *name, const DynInfo *libs, int nlibs, const DynInfo *main_d) {
    for (int i = 0; i < nlibs; i++) {
        const Elf64_Sym *s = find_export_in_symtab(&libs[i], name);
        if (s) return libs[i].bias + s->st_value;
    }
    const Elf64_Sym *ms = find_export_in_symtab(main_d, name);
    return ms ? (main_d->bias + ms->st_value) : 0;
}

static void apply_rela_table(const Elf64_Rela *arr, uint64_t sz_bytes, const DynInfo *obj,
                             const DynInfo *libs, int nlibs, const DynInfo *main_d) {
    if (!arr || sz_bytes == 0) return;
    uint64_t count = sz_bytes / sizeof(Elf64_Rela);
    for (uint64_t i = 0; i < count; i++) {
        const Elf64_Rela *r = &arr[i];
        uint32_t rtype = (uint32_t)(r->r_info & 0xFFFFFFFFULL);
        uint32_t symi  = (uint32_t)(r->r_info >> 32);
        uint64_t *slot = (uint64_t *)(uintptr_t)(obj->bias + r->r_offset);
        if (rtype == R_X86_64_RELATIVE) {
            *slot = obj->bias + (uint64_t)r->r_addend;
        } else if (rtype == R_X86_64_GLOB_DAT || rtype == R_X86_64_JUMP_SLOT || rtype == R_X86_64_64) {
            if (!obj->symtab || !obj->strtab) continue;
            const char *sname = obj->strtab + obj->symtab[symi].st_name;
            uint64_t target = lookup_global(sname, libs, nlibs, main_d);
            if (target != 0) *slot = target + (rtype == R_X86_64_64 ? (uint64_t)r->r_addend : 0ULL);
        }
    }
}

static int read_exact_at(long fd, uint64_t off, void *dst, uint64_t len) {
    if (dl_sys3(SYS_LSEEK, fd, (long)off, SEEK_SET) < 0) return -1;
    uint8_t *p = (uint8_t *)dst;
    uint64_t got = 0;
    while (got < len) {
        long nr = dl_sys3(SYS_READ, fd, (long)(uintptr_t)(p + got), (long)(len - got));
        if (nr <= 0) return -1;
        got += (uint64_t)nr;
    }
    return 0;
}

static int map_shared_object(const char *soname, DynInfo *out_info) {
    char path[128];
    const char *pfx = "/lib/";
    int p = 0;
    if (soname[0] != '/') { while (pfx[p]) { path[p] = pfx[p]; p++; } }
    int k = 0;
    while (soname[k] && p < 126) path[p++] = soname[k++];
    path[p] = '\0';

    long fd = dl_sys3(SYS_OPEN, (long)(uintptr_t)path, O_RDONLY, 0);
    if (fd < 0) return -1;

    Elf64_Ehdr eh;
    if (read_exact_at(fd, 0, &eh, sizeof(eh)) != 0 || eh.e_ident[0] != 0x7F || eh.e_ident[1] != 'E') {
        dl_sys3(SYS_CLOSE, fd, 0, 0);
        return -1;
    }

    uint16_t phnum = eh.e_phnum > 16 ? 16 : eh.e_phnum;
    Elf64_Phdr phs[16];
    if (phnum == 0 || read_exact_at(fd, eh.e_phoff, phs, (uint64_t)phnum * sizeof(Elf64_Phdr)) != 0) {
        dl_sys3(SYS_CLOSE, fd, 0, 0);
        return -1;
    }

    uint64_t max_end = 0;
    const Elf64_Phdr *dyn_ph = 0;
    for (uint16_t i = 0; i < phnum; i++) {
        if (phs[i].p_type == PT_LOAD) {
            uint64_t end = phs[i].p_vaddr + phs[i].p_memsz;
            if (end > max_end) max_end = end;
        } else if (phs[i].p_type == PT_DYNAMIC) {
            dyn_ph = &phs[i];
        }
    }
    uint64_t span = (max_end + 4095ULL) & ~4095ULL;
    long mapped = dl_sys6(SYS_MMAP, 0, (long)span, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped < 0) {
        dl_sys3(SYS_CLOSE, fd, 0, 0);
        return -1;
    }
    uint64_t base = (uint64_t)mapped;

    for (uint16_t i = 0; i < phnum; i++) {
        if (phs[i].p_type != PT_LOAD || phs[i].p_memsz == 0) continue;
        if (phs[i].p_filesz > 0 && read_exact_at(fd, phs[i].p_offset, (void *)(uintptr_t)(base + phs[i].p_vaddr), phs[i].p_filesz) != 0) {
            dl_sys3(SYS_CLOSE, fd, 0, 0);
            return -1;
        }
        uint64_t pg_start = (base + phs[i].p_vaddr) & ~4095ULL;
        uint64_t pg_end = ((base + phs[i].p_vaddr + phs[i].p_memsz) + 4095ULL) & ~4095ULL;
        int prot = PROT_READ;
        if (phs[i].p_flags & 1U) prot |= PROT_EXEC;
        else if (phs[i].p_flags & 2U) prot |= PROT_WRITE;
        dl_sys3(SYS_MPROTECT, (long)pg_start, (long)(pg_end - pg_start), prot);
    }
    dl_sys3(SYS_CLOSE, fd, 0, 0);

    const Elf64_Dyn *so_dyn = dyn_ph ? (const Elf64_Dyn *)(uintptr_t)(base + dyn_ph->p_vaddr) : 0;
    parse_dynamic(so_dyn, base, out_info);
    return 0;
}

DlTransfer ld_main(uint64_t *stack) {
    uint64_t *p = stack;
    uint64_t argc = *p++;
    p += argc + 1; /* skip argv + NULL */
    while (*p != 0) p++;
    p++;           /* skip envp NULL */

    uint64_t at_phdr = 0, at_phnum = 0, at_base = 0, at_entry = 0;
    for (; p[0] != AT_NULL; p += 2) {
        if (p[0] == AT_PHDR) at_phdr = p[1];
        else if (p[0] == AT_PHNUM) at_phnum = p[1];
        else if (p[0] == AT_BASE) at_base = p[1];
        else if (p[0] == AT_ENTRY) at_entry = p[1];
    }
    if (!at_entry || !at_phdr) dl_die("ld-fipsos.so: auxv incompleto\n", 127);

    const Elf64_Phdr *phs = (const Elf64_Phdr *)(uintptr_t)at_phdr;
    uint64_t main_bias = 0;
    const Elf64_Phdr *main_dyn_ph = 0;
    for (uint64_t i = 0; i < at_phnum; i++) {
        if (phs[i].p_type == PT_PHDR) main_bias = at_phdr - phs[i].p_vaddr;
        else if (phs[i].p_type == PT_DYNAMIC) main_dyn_ph = &phs[i];
    }

    /* Self-relocate ld-fipsos.so RELA entries if needed */
    if (at_base) {
        const Elf64_Ehdr *leh = (const Elf64_Ehdr *)(uintptr_t)at_base;
        const Elf64_Phdr *lph = (const Elf64_Phdr *)(uintptr_t)(at_base + leh->e_phoff);
        for (uint16_t i = 0; i < leh->e_phnum; i++) {
            if (lph[i].p_type == PT_DYNAMIC) {
                DynInfo self_d;
                parse_dynamic((const Elf64_Dyn *)(uintptr_t)(at_base + lph[i].p_vaddr), at_base, &self_d);
                apply_rela_table(self_d.rela, self_d.relasz, &self_d, 0, 0, &self_d);
                break;
            }
        }
    }

    DynInfo main_d;
    parse_dynamic(main_dyn_ph ? (const Elf64_Dyn *)(uintptr_t)(main_bias + main_dyn_ph->p_vaddr) : 0, main_bias, &main_d);

    DynInfo libs[8];
    int nlibs = 0;
    for (int i = 0; i < main_d.n_needed && nlibs < 8; i++) {
        const char *soname = main_d.strtab + main_d.needed_offs[i];
        if (map_shared_object(soname, &libs[nlibs]) != 0) {
            dl_die("ld-fipsos.so: falta libreria compartida en /lib\n", 127);
        }
        apply_rela_table(libs[nlibs].rela, libs[nlibs].relasz, &libs[nlibs], libs, nlibs, &main_d);
        apply_rela_table(libs[nlibs].jmprel, libs[nlibs].pltrelsz, &libs[nlibs], libs, nlibs, &main_d);
        nlibs++;
    }

    apply_rela_table(main_d.rela, main_d.relasz, &main_d, libs, nlibs, &main_d);
    apply_rela_table(main_d.jmprel, main_d.pltrelsz, &main_d, libs, nlibs, &main_d);

    DlTransfer xfer = { at_entry, (uint64_t)(uintptr_t)stack };
    return xfer;
}
