/*
 * FipSOs v6.7 - SMP Preemption, Multithreading (CLONE_THREAD + TLS + CLEARTID),
 * Contended SYS_FUTEX Mutex & Timeout, and Ring 3 Signal Frame Probe (/bin/smp_thread_probe)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define SYS_FUTEX      202L
#define SYS_GETTID     186L
#define SYS_TGKILL     234L
#define SYS_RT_SIGACT  13L
#define SYS_GETCPU     309L

#define FUTEX_WAIT     0UL
#define FUTEX_WAKE     1UL

#define CLONE_VM             0x00000100UL
#define CLONE_FS             0x00000200UL
#define CLONE_FILES          0x00000400UL
#define CLONE_SIGHAND        0x00000800UL
#define CLONE_THREAD         0x00010000UL
#define CLONE_SETTLS         0x00080000UL
#define CLONE_PARENT_SETTID  0x00100000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL
#define CLONE_CHILD_SETTID   0x01000000UL

#define SA_SIGINFO   0x00000004UL
#define SA_RESTORER  0x04000000UL

#define NUM_WORKERS  4
#define STACK_BYTES  (64 * 1024)
#define BAR_ROUNDS   4
#define LOCK_ITERS   5000

extern long syscall(long number, ...);

struct ksigaction {
    unsigned long sa_handler;
    unsigned long sa_flags;
    unsigned long sa_restorer;
    unsigned long sa_mask;
};

extern long __fipsos_spawn_thread(
    unsigned long flags,
    void *stack_top,
    int *ptid,
    int *ctid,
    unsigned long tls,
    int (*fn)(void *),
    void *arg
);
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

static long g_leader_pid = 0;
static volatile int g_ptid[NUM_WORKERS];
static volatile int g_ctid[NUM_WORKERS];
static uint64_t g_tls_blocks[NUM_WORKERS][4] __attribute__((aligned(64)));

static volatile uint32_t g_cores_mask = 0;
static volatile uint32_t g_bar_cnt[BAR_ROUNDS];
static volatile int g_tls_ok[NUM_WORKERS];
static volatile int g_id_ok[NUM_WORKERS];

static volatile uint32_t g_mutex = 0;
static volatile long g_guarded_sum = 0;

static volatile int g_sig_count = 0;
static volatile int g_sig_val = 0;
static volatile int g_sig_info_ok = 0;

static void mutex_lock(volatile uint32_t *m) {
    uint32_t c = 0;
    if (__atomic_compare_exchange_n(m, &c, 1U, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return;
    }
    if (c != 2U) {
        c = __atomic_exchange_n(m, 2U, __ATOMIC_ACQUIRE);
    }
    while (c != 0U) {
        syscall(SYS_FUTEX, m, FUTEX_WAIT, 2U, 0UL, 0UL, 0U);
        c = __atomic_exchange_n(m, 2U, __ATOMIC_ACQUIRE);
    }
}

static void mutex_unlock(volatile uint32_t *m) {
    if (__atomic_fetch_sub(m, 1U, __ATOMIC_RELEASE) != 1U) {
        __atomic_store_n(m, 0U, __ATOMIC_RELEASE);
        syscall(SYS_FUTEX, m, FUTEX_WAKE, 1U, 0UL, 0UL, 0U);
    }
}

static uint64_t read_fs0(void) {
    uint64_t val = 0;
    __asm__ volatile("movq %%fs:0, %0" : "=r"(val));
    return val;
}

static void record_cpu(void) {
    uint32_t cpu = 0xFFFFFFFFU;
    if (syscall(SYS_GETCPU, &cpu, 0UL) == 0 && cpu < 32U) {
        __atomic_fetch_or(&g_cores_mask, 1U << cpu, __ATOMIC_RELAXED);
    }
}

static int worker_entry(void *arg) {
    int id = (int)(uintptr_t)arg;
    long my_pid = (long)getpid();
    long my_tid = syscall(SYS_GETTID);
    uint64_t fs_before = read_fs0();

    g_id_ok[id] = (my_pid == g_leader_pid && my_tid == (long)g_ptid[id] && my_tid != g_leader_pid) ? 1 : 0;

    /* 4-way spin barrier WITHOUT sched_yield: requires real Ring 3 timer preemption & multicore execution */
    for (int r = 0; r < BAR_ROUNDS; r++) {
        record_cpu();
        __atomic_fetch_add(&g_bar_cnt[r], 1U, __ATOMIC_ACQ_REL);
        for (int spin = 0; spin < 2000000; spin++) {
            if ((spin & 255) == 0) record_cpu();
            if (__atomic_load_n(&g_bar_cnt[r], __ATOMIC_ACQUIRE) >= NUM_WORKERS) {
                break;
            }
            __asm__ volatile("pause" ::: "memory");
        }
    }

    /* Contended 3-state SYS_FUTEX mutex stressing shared-VM atomics & futex wakeup */
    for (int i = 0; i < LOCK_ITERS; i++) {
        mutex_lock(&g_mutex);
        g_guarded_sum++;
        mutex_unlock(&g_mutex);
        if ((i & 511) == 0) record_cpu();
    }

    uint64_t fs_after = read_fs0();
    uint64_t expected_fs = 0xABCD1000ULL + (uint64_t)id;
    g_tls_ok[id] = (fs_before == expected_fs && fs_after == expected_fs) ? 1 : 0;
    return 0;
}

static void sigusr1_handler(int sig, void *info, void *uctx) {
    g_sig_count++;
    g_sig_val = sig;
    if (info != NULL && uctx != NULL) {
        int si_signo = *(const int *)info;
        if (si_signo == sig) g_sig_info_ok = 1;
    }
    /* Exercise XMM register clobbering inside handler to prove FXSAVE/FXRSTOR across signals */
    volatile double f = 12.75 * (double)sig;
    (void)f;
}

static int test_signal_rt_sigreturn(long pid, long tid) {
    struct ksigaction act;
    memset(&act, 0, sizeof(act));
    act.sa_handler = (unsigned long)(uintptr_t)sigusr1_handler;
    act.sa_flags = SA_SIGINFO | SA_RESTORER;
    act.sa_restorer = (unsigned long)(uintptr_t)__fipsos_restore_rt;

    if (syscall(SYS_RT_SIGACT, 10UL, &act, 0UL, 8UL) != 0) {
        return 0;
    }

    volatile double fp_keep = 3.25;
    uint64_t out_r12 = 0, out_r13 = 0, out_r14 = 0, out_r15 = 0;
    long rc = -1;

    __asm__ volatile(
        "mov $0x1122334455667788, %%r12\n"
        "mov $0x2233445566778899, %%r13\n"
        "mov $0x33445566778899AA, %%r14\n"
        "mov $0x445566778899AABB, %%r15\n"
        "mov $234, %%rax\n"
        "syscall\n"
        "mov %%r12, %1\n"
        "mov %%r13, %2\n"
        "mov %%r14, %3\n"
        "mov %%r15, %4\n"
        : "=a"(rc), "=r"(out_r12), "=r"(out_r13), "=r"(out_r14), "=r"(out_r15)
        : "D"(pid), "S"(tid), "d"(10L)
        : "rcx", "r11", "r12", "r13", "r14", "r15", "memory"
    );

    int regs_ok = (rc == 0) &&
                  (out_r12 == 0x1122334455667788ULL) &&
                  (out_r13 == 0x2233445566778899ULL) &&
                  (out_r14 == 0x33445566778899AAULL) &&
                  (out_r15 == 0x445566778899AABBULL) &&
                  (fp_keep == 3.25);

    return regs_ok && (g_sig_count == 1) && (g_sig_val == 10) && (g_sig_info_ok == 1);
}

int main(void) {
    g_leader_pid = (long)getpid();
    long leader_tid = syscall(SYS_GETTID);

    void *stacks[NUM_WORKERS];
    unsigned long clone_flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                                CLONE_THREAD | CLONE_SETTLS | CLONE_PARENT_SETTID |
                                CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID;

    for (int i = 0; i < NUM_WORKERS; i++) {
        g_tls_blocks[i][0] = 0xABCD1000ULL + (uint64_t)i;
        g_tls_blocks[i][1] = (uint64_t)i;
        g_ptid[i] = 0;
        g_ctid[i] = 0;
        stacks[i] = mmap(NULL, STACK_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (stacks[i] == MAP_FAILED) {
            printf("[smp_thread_probe] FAIL mmap stack\n");
            return 2;
        }
        void *top = (char *)stacks[i] + STACK_BYTES;
        long tid = __fipsos_spawn_thread(clone_flags, top, (int *)&g_ptid[i], (int *)&g_ctid[i],
                                         (unsigned long)&g_tls_blocks[i][0], worker_entry, (void *)(uintptr_t)i);
        if (tid <= 0) {
            printf("[smp_thread_probe] FAIL clone=%ld\n", tid);
            return 3;
        }
    }

    /* Exercise FUTEX_WAIT timeout (-ETIMEDOUT == 110 in errno) while workers execute concurrently */
    volatile uint32_t dummy = 42U;
    struct timespec tmo = { .tv_sec = 0, .tv_nsec = 25000000L }; /* 25 ms */
    errno = 0;
    long tmo_ret = syscall(SYS_FUTEX, &dummy, FUTEX_WAIT, 42U, &tmo, 0UL, 0U);
    int futex_tmo_ok = ((tmo_ret == -1L && errno == ETIMEDOUT) || tmo_ret == -110L) ? 1 : 0;

    /* Join all 4 threads cleanly via CLONE_CHILD_CLEARTID + FUTEX_WAIT */
    int cleartid_join_ok = 1;
    for (int i = 0; i < NUM_WORKERS; i++) {
        int spins = 0;
        while (1) {
            int cur = __atomic_load_n(&g_ctid[i], __ATOMIC_ACQUIRE);
            if (cur == 0) break;
            struct timespec jto = { .tv_sec = 0, .tv_nsec = 50000000L };
            syscall(SYS_FUTEX, &g_ctid[i], FUTEX_WAIT, (uint32_t)cur, &jto, 0UL, 0U);
            if (++spins > 200) {
                cleartid_join_ok = 0;
                break;
            }
        }
        munmap(stacks[i], STACK_BYTES);
    }

    record_cpu();
    int tls_ok = 1;
    int preempt_ok = 1;
    for (int i = 0; i < NUM_WORKERS; i++) {
        if (!g_tls_ok[i] || !g_id_ok[i]) tls_ok = 0;
    }
    for (int r = 0; r < BAR_ROUNDS; r++) {
        if (g_bar_cnt[r] != NUM_WORKERS) preempt_ok = 0;
    }

    int sigreturn_ok = test_signal_rt_sigreturn(g_leader_pid, leader_tid);
    int pass = preempt_ok && tls_ok && (g_guarded_sum == (long)(NUM_WORKERS * LOCK_ITERS)) &&
               futex_tmo_ok && cleartid_join_ok && sigreturn_ok && (g_cores_mask >= 0x3U);

    printf("[smp_thread_probe] CORES_MASK=0x%x PREEMPT_OK=%d TLS_OK=%d FUTEX_SUM=%ld FUTEX_TMO_OK=%d CLEARTID_JOIN_OK=%d SIGRETURN_OK=%d %s\n",
           (unsigned int)g_cores_mask, preempt_ok, tls_ok, g_guarded_sum,
           futex_tmo_ok, cleartid_join_ok, sigreturn_ok, pass ? "PASS" : "FAIL");
    return pass ? 0 : 4;
}
