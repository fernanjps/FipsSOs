/*
 * FipSOs v7.1 - SMP Preemptive AVX2 YMM0..YMM15 Context Preservation (XSAVE64/XRSTOR64),
 * rt_sigreturn AVX2 Isolation, and 3-Phase munmap/TLB Stress Probe (/bin/avx_smp_probe)
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define SYS_FUTEX      202L
#define SYS_GETTID     186L
#define SYS_TGKILL     234L
#define SYS_RT_SIGACT  13L
#define SYS_SCHED_YIELD 24L

#define CLONE_VM             0x00000100UL
#define CLONE_FS             0x00000200UL
#define CLONE_FILES          0x00000400UL
#define CLONE_SIGHAND        0x00000800UL
#define CLONE_THREAD         0x00010000UL
#define CLONE_PARENT_SETTID  0x00100000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL

#define SA_SIGINFO   0x00000004UL
#define SA_RESTORER  0x04000000UL
#define SIGUSR1      10

#define WORKERS      2
#define STACK_BYTES  (64 * 1024)

extern long syscall(long number, ...);

struct ksigaction {
    unsigned long sa_handler;
    unsigned long sa_flags;
    unsigned long sa_restorer;
    unsigned long sa_mask;
};

extern long __fipsos_spawn_thread(
    unsigned long flags, void *stack_top, int *ptid, int *ctid,
    unsigned long tls, int (*fn)(void *), void *arg);
void __fipsos_restore_rt(void);

__asm__(
".global __fipsos_spawn_thread\n"
"__fipsos_spawn_thread:\n"
"    mov 8(%rsp), %rax\n"
"    and $-16, %rsi\n"
"    sub $16, %rsi\n"
"    mov %r9, 0(%rsi)\n"
"    mov %rax, 8(%rsi)\n"
"    mov %rcx, %r10\n"
"    mov $56, %rax\n"
"    syscall\n"
"    test %rax, %rax\n"
"    jnz 1f\n"
"    xor %rbp, %rbp\n"
"    pop %rax\n"
"    pop %rdi\n"
"    call *%rax\n"
"    mov %eax, %edi\n"
"    mov $60, %eax\n"
"    syscall\n"
"    hlt\n"
"1:\n"
"    ret\n"
"\n"
".global __fipsos_restore_rt\n"
"__fipsos_restore_rt:\n"
"    mov $15, %rax\n"
"    syscall\n"
);

static volatile int g_worker_tids[WORKERS];
static volatile int g_worker_ctids[WORKERS];
static volatile int g_worker_started[WORKERS];
static volatile int g_worker_rounds[WORKERS];
static volatile int g_worker_sig_hits[WORKERS];
static volatile int g_worker_err[WORKERS];
static volatile int g_stop_flag = 0;

static uint64_t g_poison[4] __attribute__((aligned(64))) = {
    0xDEADDEADDEAD0001ULL, 0xDEADDEADDEAD0002ULL,
    0xBEEFBEEFBEEF0003ULL, 0xCAFEBABECAFE0004ULL
};

static void on_sigusr1(int sig, void *si, void *uctx) {
    (void)sig;
    (void)si;
    (void)uctx;
    long tid = syscall(SYS_GETTID);
    for (int i = 0; i < WORKERS; i++) {
        if (g_worker_tids[i] == (int)tid) {
            __sync_fetch_and_add(&g_worker_sig_hits[i], 1);
        }
    }
    /* Intentionally clobber ALL 16 YMM registers (including upper 128-bit lanes). */
    __asm__ volatile(
        "vmovdqu (%0), %%ymm0\n\t"
        "vpaddq %%ymm0, %%ymm0, %%ymm1\n\t"
        "vpaddq %%ymm1, %%ymm0, %%ymm2\n\t"
        "vpaddq %%ymm2, %%ymm0, %%ymm3\n\t"
        "vpaddq %%ymm3, %%ymm0, %%ymm4\n\t"
        "vpaddq %%ymm4, %%ymm0, %%ymm5\n\t"
        "vpaddq %%ymm5, %%ymm0, %%ymm6\n\t"
        "vpaddq %%ymm6, %%ymm0, %%ymm7\n\t"
        "vpaddq %%ymm7, %%ymm0, %%ymm8\n\t"
        "vpaddq %%ymm8, %%ymm0, %%ymm9\n\t"
        "vpaddq %%ymm9, %%ymm0, %%ymm10\n\t"
        "vpaddq %%ymm10, %%ymm0, %%ymm11\n\t"
        "vpaddq %%ymm11, %%ymm0, %%ymm12\n\t"
        "vpaddq %%ymm12, %%ymm0, %%ymm13\n\t"
        "vpaddq %%ymm13, %%ymm0, %%ymm14\n\t"
        "vpaddq %%ymm14, %%ymm0, %%ymm15\n\t"
        :
        : "r"(g_poison)
        : "memory", "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
          "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15"
    );
}

__attribute__((noinline))
static void avx2_hold_and_yield(const uint64_t exp[16][4], uint64_t obs[16][4]) {
    __asm__ volatile(
        "vmovdqu   0(%%rdi), %%ymm0\n\t"
        "vmovdqu  32(%%rdi), %%ymm1\n\t"
        "vmovdqu  64(%%rdi), %%ymm2\n\t"
        "vmovdqu  96(%%rdi), %%ymm3\n\t"
        "vmovdqu 128(%%rdi), %%ymm4\n\t"
        "vmovdqu 160(%%rdi), %%ymm5\n\t"
        "vmovdqu 192(%%rdi), %%ymm6\n\t"
        "vmovdqu 224(%%rdi), %%ymm7\n\t"
        "vmovdqu 256(%%rdi), %%ymm8\n\t"
        "vmovdqu 288(%%rdi), %%ymm9\n\t"
        "vmovdqu 320(%%rdi), %%ymm10\n\t"
        "vmovdqu 352(%%rdi), %%ymm11\n\t"
        "vmovdqu 384(%%rdi), %%ymm12\n\t"
        "vmovdqu 416(%%rdi), %%ymm13\n\t"
        "vmovdqu 448(%%rdi), %%ymm14\n\t"
        "vmovdqu 480(%%rdi), %%ymm15\n\t"
        "movl $120, %%edx\n\t"
        "1:\n\t"
        "movl $24, %%eax\n\t"
        "syscall\n\t"
        "pause\n\t"
        "decl %%edx\n\t"
        "jnz 1b\n\t"
        "vmovdqu %%ymm0,   0(%%rsi)\n\t"
        "vmovdqu %%ymm1,  32(%%rsi)\n\t"
        "vmovdqu %%ymm2,  64(%%rsi)\n\t"
        "vmovdqu %%ymm3,  96(%%rsi)\n\t"
        "vmovdqu %%ymm4, 128(%%rsi)\n\t"
        "vmovdqu %%ymm5, 160(%%rsi)\n\t"
        "vmovdqu %%ymm6, 192(%%rsi)\n\t"
        "vmovdqu %%ymm7, 224(%%rsi)\n\t"
        "vmovdqu %%ymm8, 256(%%rsi)\n\t"
        "vmovdqu %%ymm9, 288(%%rsi)\n\t"
        "vmovdqu %%ymm10, 320(%%rsi)\n\t"
        "vmovdqu %%ymm11, 352(%%rsi)\n\t"
        "vmovdqu %%ymm12, 384(%%rsi)\n\t"
        "vmovdqu %%ymm13, 416(%%rsi)\n\t"
        "vmovdqu %%ymm14, 448(%%rsi)\n\t"
        "vmovdqu %%ymm15, 480(%%rsi)\n\t"
        "vzeroupper\n\t"
        :
        : "D"(exp), "S"(obs)
        : "rax", "rcx", "rdx", "r11", "memory", "cc",
          "ymm0", "ymm1", "ymm2", "ymm3", "ymm4", "ymm5", "ymm6", "ymm7",
          "ymm8", "ymm9", "ymm10", "ymm11", "ymm12", "ymm13", "ymm14", "ymm15"
    );
}

static int worker_fn(void *arg) {
    int idx = (int)(uintptr_t)arg;
    uint64_t exp[16][4] __attribute__((aligned(64)));
    uint64_t obs[16][4] __attribute__((aligned(64)));

    g_worker_tids[idx] = (int)syscall(SYS_GETTID);
    __sync_synchronize();
    g_worker_started[idx] = 1;

    for (uint64_t r = 0; r < 16; r++) {
        uint64_t idtag = ((uint64_t)(idx + 1) << 16) | r;
        exp[r][0] = 0x1122334455660000ULL ^ idtag;
        exp[r][1] = 0x778899AABBCC0000ULL ^ (idtag * 3ULL);
        exp[r][2] = 0xA5A55A5AF0F00F0FULL ^ (idtag * 7ULL);
        exp[r][3] = 0xCAFEBABE13572468ULL ^ (idtag * 13ULL);
    }

    while (!g_stop_flag || g_worker_rounds[idx] < 6 || g_worker_sig_hits[idx] < 2) {
        memset(obs, 0, sizeof(obs));
        avx2_hold_and_yield(exp, obs);
        for (int r = 0; r < 16; r++) {
            for (int lane = 0; lane < 4; lane++) {
                if (obs[r][lane] != exp[r][lane]) {
                    g_worker_err[idx] = (r << 8) | lane | 0x10000;
                    return 1;
                }
            }
        }
        __sync_fetch_and_add(&g_worker_rounds[idx], 1);
    }
    return 0;
}

static int parse_meminfo_field(const char *buf, const char *key, long *out_val) {
    const char *p = strstr(buf, key);
    if (!p) return -1;
    p += strlen(key);
    while (*p == ' ' || *p == '\t') p++;
    *out_val = strtol(p, NULL, 10);
    return 0;
}

int main(void) {
    struct ksigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = (unsigned long)on_sigusr1;
    sa.sa_flags = SA_SIGINFO | SA_RESTORER;
    sa.sa_restorer = (unsigned long)__fipsos_restore_rt;
    if (syscall(SYS_RT_SIGACT, SIGUSR1, &sa, NULL, 8) != 0) {
        printf("[AVX_SMP_PROBE] rt_sigaction failed\n");
        return 1;
    }

    int pid = getpid();
    void *stacks[WORKERS];
    for (int i = 0; i < WORKERS; i++) {
        g_worker_ctids[i] = 1;
        stacks[i] = mmap(NULL, STACK_BYTES, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (stacks[i] == MAP_FAILED) return 2;
        long tid = __fipsos_spawn_thread(
            CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
            CLONE_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID,
            (char *)stacks[i] + STACK_BYTES,
            (int *)&g_worker_tids[i], (int *)&g_worker_ctids[i],
            0, worker_fn, (void *)(uintptr_t)i);
        if (tid <= 0) return 3;
    }

    while (!g_worker_started[0] || !g_worker_started[1]) {
        syscall(SYS_SCHED_YIELD);
    }

    for (int burst = 0; burst < 16; burst++) {
        for (int i = 0; i < WORKERS; i++) {
            syscall(SYS_TGKILL, pid, g_worker_tids[i], SIGUSR1);
        }
        for (int y = 0; y < 8; y++) syscall(SYS_SCHED_YIELD);
    }
    g_stop_flag = 1;
    __sync_synchronize();

    for (int i = 0; i < WORKERS; i++) {
        while (g_worker_ctids[i] != 0) {
            syscall(SYS_SCHED_YIELD);
        }
        munmap(stacks[i], STACK_BYTES);
        if (g_worker_err[i] != 0) {
            printf("[AVX_SMP_PROBE] FAIL worker=%d err=%#x (rounds=%d sigs=%d)\n",
                   i, g_worker_err[i], g_worker_rounds[i], g_worker_sig_hits[i]);
            return 4;
        }
    }

    /* Stress 3-phase munmap/TLB shootdown loop */
    for (int iter = 0; iter < 64; iter++) {
        volatile uint8_t *m = (volatile uint8_t *)mmap(
            NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if ((void *)m == MAP_FAILED) return 5;
        m[0] = (uint8_t)iter;
        m[4096] = (uint8_t)(iter ^ 0x55);
        m[8192] = (uint8_t)(iter ^ 0xAA);
        if (munmap((void *)m, 16384) != 0) return 6;
    }

    FILE *f = fopen("/proc/meminfo", "r");
    char meminfo[2048];
    long tlb_to = -1, quar = -1;
    if (f) {
        size_t n = fread(meminfo, 1, sizeof(meminfo) - 1, f);
        meminfo[n] = '\0';
        fclose(f);
        parse_meminfo_field(meminfo, "TlbTimeouts:", &tlb_to);
        parse_meminfo_field(meminfo, "QuarantinedFr:", &quar);
    }
    if (tlb_to != 0 || quar != 0) {
        printf("[AVX_SMP_PROBE] FAIL meminfo tlb_to=%ld quar=%ld\n", tlb_to, quar);
        return 7;
    }

    printf("AVX_SMP_PROBE_OK rounds=[%d,%d] sigs=[%d,%d] tlb_to=%ld quar=%ld\n",
           g_worker_rounds[0], g_worker_rounds[1],
           g_worker_sig_hits[0], g_worker_sig_hits[1], tlb_to, quar);
    return 0;
}
