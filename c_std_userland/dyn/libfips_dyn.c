/*
 * FipSOs v6.4 - Shared Library Example (/lib/libfips_dyn.so)
 * Compiled as PIC ELF64 DSO resolved dynamically by /lib/ld-fipsos.so.
 */
#include <stdint.h>

const char *fips_dyn_version(void) {
    return "fipsos-dyn-so-6.4";
}

int fips_dyn_add(int a, int b) {
    return a + b;
}

int fips_dyn_verify_tls(uint64_t expected) {
    uint64_t val = 0;
    __asm__ volatile("mov %%fs:0, %0" : "=r"(val));
    return val == expected ? 1 : 0;
}
