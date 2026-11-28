/*
 * FipSOs v6.4 - Dynamic PIE ELF64 Test Program (/bin/dyn_hello.elf)
 * Validates PT_INTERP (/lib/ld-fipsos.so), ET_DYN relocation, System V auxv
 * (AT_PHDR, AT_BASE, AT_ENTRY, AT_RANDOM), ARCH_SET_FS / ARCH_GET_FS (%fs:0),
 * and shared library PLT/GOT calls against /lib/libfips_dyn.so.
 */
#include <stdint.h>

extern const char *fips_dyn_version(void);
extern int fips_dyn_add(int a, int b);
extern int fips_dyn_verify_tls(uint64_t expected);

#define SYS_WRITE      1L
#define SYS_EXIT       60L
#define SYS_ARCH_PRCTL 158L

#define ARCH_SET_FS 0x1002L
#define ARCH_GET_FS 0x1003L

#define AT_NULL   0ULL
#define AT_PHDR   3ULL
#define AT_BASE   7ULL
#define AT_ENTRY  9ULL
#define AT_RANDOM 25ULL

__asm__(
    ".text\n"
    ".globl _start\n"
    ".type _start, @function\n"
    "_start:\n"
    "    mov %rsp, %rdi\n"
    "    and $-16, %rsp\n"
    "    call dyn_main\n"
    "    mov %eax, %edi\n"
    "    mov $60, %eax\n"
    "    syscall\n"
);

static inline long sc2(long n, long a0, long a1) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a0), "S"(a1) : "rcx", "r11", "memory");
    return r;
}

static inline long sc3(long n, long a0, long a1, long a2) {
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a0), "S"(a1), "d"(a2) : "rcx", "r11", "memory");
    return r;
}

static char *put_s(char *p, const char *s) {
    while (*s) *p++ = *s++;
    return p;
}

static char *put_hex(char *p, uint64_t v) {
    const char *hex = "0123456789abcdef";
    *p++ = '0'; *p++ = 'x';
    int started = 0;
    for (int sh = 60; sh >= 0; sh -= 4) {
        uint8_t d = (uint8_t)((v >> sh) & 0xFU);
        if (d || started || sh == 0) { started = 1; *p++ = hex[d]; }
    }
    return p;
}

static char *put_u64(char *p, uint64_t v) {
    char tmp[24];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    while (v > 0) { tmp[n++] = (char)('0' + (v % 10ULL)); v /= 10ULL; }
    while (n > 0) *p++ = tmp[--n];
    return p;
}

int dyn_main(uint64_t *stack) {
    uint64_t *p = stack;
    uint64_t argc = *p++;
    p += argc + 1;
    while (*p != 0) p++;
    p++;

    uint64_t at_phdr = 0, at_base = 0, at_entry = 0, at_rand_ptr = 0;
    for (; p[0] != AT_NULL; p += 2) {
        if (p[0] == AT_PHDR) at_phdr = p[1];
        else if (p[0] == AT_BASE) at_base = p[1];
        else if (p[0] == AT_ENTRY) at_entry = p[1];
        else if (p[0] == AT_RANDOM) at_rand_ptr = p[1];
    }

    uint64_t rand_val = at_rand_ptr ? *(const volatile uint64_t *)(uintptr_t)at_rand_ptr : 0ULL;

    static __attribute__((aligned(64))) uint64_t tls_block[8];
    const uint64_t magic = 0xF1956400CAFEBABEULL;
    tls_block[0] = magic;

    if (sc2(SYS_ARCH_PRCTL, ARCH_SET_FS, (long)(uintptr_t)&tls_block[0]) != 0) return 2;
    uint64_t fs_direct = 0, fs_get = 0;
    __asm__ volatile("mov %%fs:0, %0" : "=r"(fs_direct));
    if (sc2(SYS_ARCH_PRCTL, ARCH_GET_FS, (long)(uintptr_t)&fs_get) != 0) return 3;

    const char *ver = fips_dyn_version();
    int sum = fips_dyn_add(40, 24);
    int tls_so = fips_dyn_verify_tls(magic);

    char out[320];
    char *c = out;
    c = put_s(c, "[dyn_hello] ELF64 ET_DYN PT_INTERP=/lib/ld-fipsos.so AT_BASE=");
    c = put_hex(c, at_base);
    c = put_s(c, " AT_PHDR=");
    c = put_hex(c, at_phdr);
    c = put_s(c, " AT_ENTRY=");
    c = put_hex(c, at_entry);
    c = put_s(c, " AT_RANDOM=");
    c = put_hex(c, rand_val);
    c = put_s(c, " ARCH_GET_FS=");
    c = put_hex(c, fs_get);
    c = put_s(c, " FS0=");
    c = put_hex(c, fs_direct);
    c = put_s(c, " SO=");
    c = put_s(c, ver);
    c = put_s(c, " ADD=");
    c = put_u64(c, (uint64_t)sum);
    c = put_s(c, " TLS_SO=");
    c = put_u64(c, (uint64_t)tls_so);
    int ok = (at_base == 0x70000000ULL && at_phdr != 0 && at_entry != 0 && rand_val != 0
              && fs_get == (uint64_t)(uintptr_t)&tls_block[0] && fs_direct == magic
              && sum == 64 && tls_so == 1);
    c = put_s(c, ok ? " OK\n" : " FAIL\n");
    sc3(SYS_WRITE, 1, (long)(uintptr_t)out, (long)(c - out));
    return ok ? 0 : 1;
}
