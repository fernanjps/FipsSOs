/*
 * FipSOs v9.8 Memory & POSIX FD Hardening Probe (/bin/v98_mm_fd_probe.elf)
 * Validates PROT_NONE, SMP multithreaded CoW stress, POSIX FD recycling,
 * ext2 page_cache coherence, and mmap/MAP_FIXED virtual gap reuse.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CLONE_VM             0x00000100UL
#define CLONE_FS             0x00000200UL
#define CLONE_FILES          0x00000400UL
#define CLONE_SIGHAND        0x00000800UL
#define CLONE_THREAD         0x00010000UL
#define CLONE_SETTLS         0x00080000UL
#define CLONE_PARENT_SETTID  0x00100000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL
#define CLONE_CHILD_SETTID   0x01000000UL

#define COW_WORKERS   4
#define COW_PAGES     16
#define WORKER_STACK  (32 * 1024)

int test_posix_fd_recycling(void);
int test_ext2_page_cache_coherence(void);
int test_mmap_gap_reuse_and_fixed(void);

extern long __v98_spawn_thread(
    unsigned long flags,
    void *stack_top,
    int *ptid,
    int *ctid,
    unsigned long tls,
    int (*fn)(void *),
    void *arg
);

__asm__(
".global __v98_spawn_thread\n"
"__v98_spawn_thread:\n"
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
);

int v98_fail(const char *msg) {
    printf("[v98_probe] FAIL: %s (errno=%d)\n", msg, errno);
    fflush(stdout);
    return 1;
}

static int test_prot_none(void) {
    uint8_t *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) return v98_fail("mmap for PROT_NONE failed");

    static const char kMagic[] = "FIPSOS_V98_PROT_NONE_CANARY_42";
    memcpy(page, kMagic, sizeof(kMagic));
    uint64_t *tail = (uint64_t *)(page + 4088);
    *tail = 0xCAFEBABE98009800ULL;

    if (mprotect(page, 4096, PROT_NONE) != 0) {
        munmap(page, 4096);
        return v98_fail("mprotect(PROT_NONE) failed");
    }

    int pipefd[2];
    if (pipe(pipefd) != 0) return v98_fail("pipe for uaccess");
    if (write(pipefd[1], page, 1) != -1 || errno != EFAULT ||
        write(pipefd[1], "x", 1) != 1 ||
        read(pipefd[0], page, 1) != -1 || errno != EFAULT)
        return v98_fail("PROT_NONE uaccess must return EFAULT");
    close(pipefd[0]);
    close(pipefd[1]);

    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        munmap(page, 4096);
        return v98_fail("fork for PROT_NONE child failed");
    }
    if (pid == 0) {
        volatile uint8_t v = *(volatile uint8_t *)page;
        (void)v;
        _exit(99);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) != pid) {
        munmap(page, 4096);
        return v98_fail("waitpid for PROT_NONE child failed");
    }
    if (!WIFSIGNALED(status) || WTERMSIG(status) != 11) {
        munmap(page, 4096);
        printf("[v98_probe] FAIL prot_none: status=0x%x sig=%d\n", status, WTERMSIG(status));
        return 1;
    }

    if (mprotect(page, 4096, PROT_READ | PROT_WRITE) != 0) {
        munmap(page, 4096);
        return v98_fail("mprotect(PROT_READ|PROT_WRITE) restore failed");
    }
    if (memcmp(page, kMagic, sizeof(kMagic)) != 0 || *tail != 0xCAFEBABE98009800ULL) {
        munmap(page, 4096);
        return v98_fail("PROT_NONE page contents corrupted after restore");
    }
    page[64] = 0x7E;
    if (page[64] != 0x7E) {
        munmap(page, 4096);
        return v98_fail("restored page not writable");
    }
    // fork creates a CoW write grant. An explicit read-only mprotect must revoke it.
    pid = fork();
    if (pid == 0) {
        if (mprotect(page, 4096, PROT_READ) != 0) _exit(97);
        *(volatile uint8_t *)page = 1;
        _exit(98);
    }
    if (pid < 0 || waitpid(pid, &status, 0) != pid ||
        !WIFSIGNALED(status) || WTERMSIG(status) != 11)
        return v98_fail("read-only child retained CoW write access");
    if (munmap(page, 4096) != 0) return v98_fail("munmap after PROT_NONE restore failed");

    void *direct_none = mmap(NULL, 8192, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (direct_none == MAP_FAILED) return v98_fail("direct mmap(PROT_NONE) failed");
    if (munmap(direct_none, 8192) != 0) return v98_fail("munmap of direct PROT_NONE failed");

    printf("[v98_probe] PASS 1/5 prot_none (child_sig=11 restore_ok=1)\n");
    return 0;
}

struct CowSharedCtx {
    uint64_t *arena;
    volatile uint32_t ready_cnt;
    volatile uint32_t go_flag;
    volatile uint32_t ok_mask;
};

static struct CowSharedCtx g_cow;
static int g_cow_ptid[COW_WORKERS];
static int g_cow_ctid[COW_WORKERS];
static uint64_t g_cow_tls[COW_WORKERS][4] __attribute__((aligned(64)));

static int cow_worker_fn(void *arg) {
    int tid = (int)(intptr_t)arg;
    __atomic_fetch_add(&g_cow.ready_cnt, 1U, __ATOMIC_ACQ_REL);
    while (__atomic_load_n(&g_cow.go_flag, __ATOMIC_ACQUIRE) == 0U) {
        __asm__ volatile("pause");
    }
    for (int p = 0; p < COW_PAGES; ++p) {
        uint64_t *pg = g_cow.arena + (size_t)p * 512U;
        uint64_t val = 0xC0DE000000000000ULL | ((uint64_t)tid << 32) | (uint64_t)p;
        pg[tid * 8 + 1] = val;
        pg[tid * 8 + 2] = val ^ 0x55AA55AAULL;
    }
    for (int p = 0; p < COW_PAGES; ++p) {
        uint64_t *pg = g_cow.arena + (size_t)p * 512U;
        uint64_t val = 0xC0DE000000000000ULL | ((uint64_t)tid << 32) | (uint64_t)p;
        if (pg[tid * 8 + 1] != val || pg[tid * 8 + 2] != (val ^ 0x55AA55AAULL)) return 2;
    }
    __atomic_fetch_or(&g_cow.ok_mask, (1U << tid), __ATOMIC_ACQ_REL);
    return 0;
}

static int test_cow_smp_stress(void) {
    size_t bytes = (size_t)COW_PAGES * 4096U;
    uint64_t *arena = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (arena == MAP_FAILED) return v98_fail("mmap CoW arena failed");

    for (int p = 0; p < COW_PAGES; ++p) {
        uint64_t *pg = arena + (size_t)p * 512U;
        for (int w = 0; w < 64; ++w) {
            pg[w] = 0xA5A5000000000000ULL | ((uint64_t)p << 16) | (uint64_t)w;
        }
    }

    for (int round = 0; round < 3; ++round) {
        fflush(stdout);
        pid_t child = fork();
        if (child < 0) {
            munmap(arena, bytes);
            return v98_fail("fork in CoW SMP stress failed");
        }
        if (child == 0) {
            void *stacks[COW_WORKERS];
            g_cow.arena = arena;
            g_cow.ready_cnt = 0;
            g_cow.go_flag = 0;
            g_cow.ok_mask = 0;
            unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                                  CLONE_THREAD | CLONE_SETTLS | CLONE_PARENT_SETTID |
                                  CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
            for (int i = 0; i < COW_WORKERS; ++i) {
                stacks[i] = mmap(NULL, WORKER_STACK, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                if (stacks[i] == MAP_FAILED) _exit(10 + i);
                g_cow_ptid[i] = 0;
                g_cow_ctid[i] = 1;
                g_cow_tls[i][0] = (uint64_t)(uintptr_t)&g_cow_tls[i][0];
                long rc = __v98_spawn_thread(
                    flags,
                    (char *)stacks[i] + WORKER_STACK,
                    &g_cow_ptid[i],
                    &g_cow_ctid[i],
                    (unsigned long)(uintptr_t)&g_cow_tls[i][0],
                    cow_worker_fn,
                    (void *)(intptr_t)i
                );
                if (rc <= 0) _exit(20 + i);
            }
            while (__atomic_load_n(&g_cow.ready_cnt, __ATOMIC_ACQUIRE) < (uint32_t)COW_WORKERS) {
                __asm__ volatile("pause");
            }
            __atomic_store_n(&g_cow.go_flag, 1U, __ATOMIC_RELEASE);
            for (int i = 0; i < COW_WORKERS; ++i) {
                while (__atomic_load_n(&g_cow_ctid[i], __ATOMIC_ACQUIRE) != 0) {
                    syscall(SYS_futex, &g_cow_ctid[i], 0, g_cow_ctid[i], NULL, NULL, 0);
                }
                munmap(stacks[i], WORKER_STACK);
            }
            _exit(g_cow.ok_mask == ((1U << COW_WORKERS) - 1U) ? 0 : 30);
        }

        int st = 0;
        if (waitpid(child, &st, 0) != child || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            munmap(arena, bytes);
            printf("[v98_probe] FAIL cow_smp round=%d status=0x%x\n", round, st);
            return 1;
        }
        for (int p = 0; p < COW_PAGES; ++p) {
            uint64_t *pg = arena + (size_t)p * 512U;
            for (int w = 0; w < 64; ++w) {
                uint64_t expect = 0xA5A5000000000000ULL | ((uint64_t)p << 16) | (uint64_t)w;
                if (pg[w] != expect) {
                    munmap(arena, bytes);
                    return v98_fail("parent CoW arena corrupted by child SMP workers");
                }
            }
        }
    }

    if (mprotect(arena, 4096, PROT_READ) != 0) {
        munmap(arena, bytes);
        return v98_fail("mprotect(PROT_READ) before fork failed");
    }
    fflush(stdout);
    pid_t ro_child = fork();
    if (ro_child < 0) {
        munmap(arena, bytes);
        return v98_fail("fork for RO->RW mprotect CoW failed");
    }
    if (ro_child == 0) {
        if (mprotect(arena, 4096, PROT_READ | PROT_WRITE) != 0) _exit(41);
        arena[0] = 0xBAD0BEEF00009898ULL;
        _exit(0);
    }
    int ro_st = 0;
    if (waitpid(ro_child, &ro_st, 0) != ro_child || !WIFEXITED(ro_st) || WEXITSTATUS(ro_st) != 0) {
        munmap(arena, bytes);
        return v98_fail("RO->RW child failed");
    }
    if (arena[0] != 0xA5A5000000000000ULL) {
        munmap(arena, bytes);
        return v98_fail("mprotect(RW) after fork broke CoW isolation");
    }
    munmap(arena, bytes);
    printf("[v98_probe] PASS 2/5 cow_smp_stress (rounds=3 workers=%d pages=%d)\n",
           COW_WORKERS, COW_PAGES);
    return 0;
}

int main(void) {
    if (test_prot_none() != 0) return 1;
    if (test_cow_smp_stress() != 0) return 1;
    if (test_posix_fd_recycling() != 0) return 1;
    if (test_ext2_page_cache_coherence() != 0) return 1;
    if (test_mmap_gap_reuse_and_fixed() != 0) return 1;
    printf("[v98_probe] ALL_PASS\n");
    fflush(stdout);
    return 0;
}
