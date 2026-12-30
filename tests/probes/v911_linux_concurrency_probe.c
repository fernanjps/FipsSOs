/*
 * FipSOs v9.11 Concurrency, RT Signals, CLONE_VFORK, Streaming ELF & Lazy mmap Probe
 * (/bin/v911_linux_concurrency_probe.elf)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

extern char **environ;

#ifndef FUTEX_WAIT
#define FUTEX_WAIT 0
#define FUTEX_WAKE 1
#define FUTEX_REQUEUE 3
#define FUTEX_CMP_REQUEUE 4
#define FUTEX_PRIVATE_FLAG 128
#endif
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#ifndef MREMAP_MAYMOVE
#define MREMAP_MAYMOVE 1
#endif
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif
#ifndef SA_RESTORER
#define SA_RESTORER 0x04000000UL
#endif

#define NUM_PROCS 68
#define NUM_THREADS 8
#define RT_SIG_TEST 34
#define RT_SIG_MASK_TEST 35
#define EXEC_ARGC_TARGET 100
#define EXEC_ENV_COUNT 48

struct ksigaction {
    unsigned long k_handler;
    unsigned long k_flags;
    unsigned long k_restorer;
    unsigned long k_mask;
};

extern long __v911_spawn_thread(
    unsigned long flags, void *stack_top, int *ptid, int *ctid,
    unsigned long tls, int (*fn)(void *), void *arg
);
void __v911_restore_rt(void);

__asm__(
".global __v911_spawn_thread\n"
"__v911_spawn_thread:\n"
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
".global __v911_restore_rt\n"
"__v911_restore_rt:\n"
"    mov $15, %rax\n"
"    syscall\n"
);

extern int v9111_vm_edges(void);
extern int v911_run_exec_child_mode(int argc, char **argv);
extern int v911_test_3_exec_mmap_and_posix(void);

static int fail(const char *msg) {
    printf("[v911_probe] FAIL: %s (errno=%d)\n", msg, errno);
    fflush(stdout);
    return 1;
}

/* ==================== TEST 1: 68 concurrent tasks + futex + wait4 ==================== */
struct shared_sync {
    uint32_t go;
    uint32_t moved;
    uint32_t ready_cnt;
    uint32_t done_cnt;
};

struct thread_sync {
    uint32_t go;
    uint32_t ready;
    uint32_t done;
};

static int futex_worker_fn(void *arg) {
    struct thread_sync *ts = (struct thread_sync *)arg;
    __atomic_fetch_add(&ts->ready, 1, __ATOMIC_SEQ_CST);
    while (__atomic_load_n(&ts->go, __ATOMIC_ACQUIRE) == 0) {
        syscall(SYS_futex, &ts->go, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0);
    }
    __atomic_fetch_add(&ts->done, 1, __ATOMIC_SEQ_CST);
    return 0;
}

static int test_1_scalability_and_futex(void) {
    struct shared_sync *sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) return fail("mmap shared sync page failed");
    memset(sh, 0, sizeof(*sh));

    pid_t pids[NUM_PROCS];
    for (int i = 0; i < NUM_PROCS; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            __atomic_store_n(&sh->go, 1, __ATOMIC_RELEASE);
            syscall(SYS_futex, &sh->go, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
            for (int j = 0; j < i; j++) wait4(pids[j], NULL, 0, NULL);
            munmap(sh, 4096);
            return fail("fork >32 concurrent processes failed");
        }
        if (pid == 0) {
            __atomic_fetch_add(&sh->ready_cnt, 1, __ATOMIC_SEQ_CST);
            while (__atomic_load_n(&sh->go, __ATOMIC_ACQUIRE) == 0) {
                syscall(SYS_futex, &sh->go, FUTEX_WAIT, 0, NULL, NULL, 0);
            }
            __atomic_fetch_add(&sh->done_cnt, 1, __ATOMIC_SEQ_CST);
            _exit((i + 1) & 0x7F);
        }
        pids[i] = pid;
    }

    int spins = 0;
    while (__atomic_load_n(&sh->ready_cnt, __ATOMIC_ACQUIRE) < NUM_PROCS && spins < 5000) {
        struct timespec ts = {0, 2 * 1000 * 1000};
        nanosleep(&ts, NULL);
        spins++;
    }
    if (__atomic_load_n(&sh->ready_cnt, __ATOMIC_ACQUIRE) != NUM_PROCS) {
        __atomic_store_n(&sh->go, 1, __ATOMIC_RELEASE);
        syscall(SYS_futex, &sh->go, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
        for (int i = 0; i < NUM_PROCS; i++) wait4(pids[i], NULL, 0, NULL);
        munmap(sh, 4096);
        return fail("not all 68 children reached futex wait concurrently");
    }

    __atomic_store_n(&sh->go, 1, __ATOMIC_RELEASE);
    /* Compare against a mismatched value first, then transfer in both directions. */
    long bad = syscall(SYS_futex, &sh->go, FUTEX_CMP_REQUEUE, 0, INT_MAX, &sh->moved, 0);
    int cmp_errno = errno;
    long moved = syscall(SYS_futex, &sh->go, FUTEX_CMP_REQUEUE, 0, INT_MAX, &sh->moved, 1);
    long back = syscall(SYS_futex, &sh->moved, FUTEX_REQUEUE, 0, INT_MAX, &sh->go, 0);
    long woken = syscall(SYS_futex, &sh->go, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
    syscall(SYS_futex, &sh->moved, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
    if (bad != -1 || cmp_errno != EAGAIN || moved <= 0 || moved != back || woken != moved)
        return fail("FUTEX_CMP_REQUEUE / FUTEX_REQUEUE roundtrip failed");
    if (woken < 0) {
        munmap(sh, 4096);
        return fail("FUTEX_WAKE failed");
    }

    for (int i = 0; i < NUM_PROCS; i++) {
        int st = 0;
        struct rusage ru;
        memset(&ru, 0xCC, sizeof(ru));
        pid_t r = wait4(pids[i], &st, 0, &ru);
        if (r != pids[i] || !WIFEXITED(st) || WEXITSTATUS(st) != ((i + 1) & 0x7F)) {
            munmap(sh, 4096);
            return fail("wait4 child exit mismatch");
        }
        if (ru.ru_utime.tv_sec < 0 || ru.ru_utime.tv_usec < 0 || ru.ru_utime.tv_usec >= 1000000) {
            munmap(sh, 4096);
            return fail("wait4 rusage not zero-initialized/valid");
        }
    }
    if (__atomic_load_n(&sh->done_cnt, __ATOMIC_ACQUIRE) != NUM_PROCS) {
        munmap(sh, 4096);
        return fail("done_cnt != 68 after futex wake");
    }

    /* Timed futex wait -> ETIMEDOUT */
    uint32_t zero_word = 0;
    struct timespec rel = {0, 20 * 1000 * 1000};
    errno = 0;
    long trc = syscall(SYS_futex, &zero_word, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 0, &rel, NULL, 0);
    if (trc != -1 || errno != ETIMEDOUT) {
        munmap(sh, 4096);
        return fail("timed FUTEX_WAIT did not return ETIMEDOUT");
    }
    munmap(sh, 4096);

    /* 8 concurrent CLONE_THREAD workers synchronized via private futex + CLEARTID */
    struct thread_sync ts = {0, 0, 0};
    void *stacks[NUM_THREADS];
    int ptids[NUM_THREADS], ctids[NUM_THREADS];
    unsigned long tflags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND
                         | CLONE_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
    for (int i = 0; i < NUM_THREADS; i++) {
        stacks[i] = mmap(NULL, 32768, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (stacks[i] == MAP_FAILED) return fail("thread stack mmap failed");
        ptids[i] = 0;
        ctids[i] = 1;
        long tid = __v911_spawn_thread(tflags, (char *)stacks[i] + 32768,
                                       &ptids[i], &ctids[i], 0, futex_worker_fn, &ts);
        if (tid <= 0) return fail("CLONE_THREAD spawn failed");
    }
    for (int s = 0; s < 2000 && __atomic_load_n(&ts.ready, __ATOMIC_ACQUIRE) < NUM_THREADS; s++) {
        struct timespec sl = {0, 1000000};
        nanosleep(&sl, NULL);
    }
    __atomic_store_n(&ts.go, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &ts.go, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, INT_MAX, NULL, NULL, 0);
    for (int i = 0; i < NUM_THREADS; i++) {
        while (__atomic_load_n(&ctids[i], __ATOMIC_ACQUIRE) != 0) {
            int cur = __atomic_load_n(&ctids[i], __ATOMIC_ACQUIRE);
            if (cur == 0) break;
            struct timespec sl = {0, 5 * 1000 * 1000};
            syscall(SYS_futex, &ctids[i], FUTEX_WAIT | FUTEX_PRIVATE_FLAG, cur, &sl, NULL, 0);
        }
        munmap(stacks[i], 32768);
    }
    if (__atomic_load_n(&ts.done, __ATOMIC_ACQUIRE) != NUM_THREADS)
        return fail("CLONE_THREAD futex workers incomplete");

    printf("[v911_probe] PASS 1/3: %d concurrent procs + %d threads + partitioned futex + wait4(rusage)\n",
           NUM_PROCS, NUM_THREADS);
    fflush(stdout);
    return 0;
}

/* ==================== TEST 2: CLONE_VFORK (posix_spawn) + RT signals + sigaltstack ==================== */
static unsigned char g_alt_stack[16384] __attribute__((aligned(16)));
static volatile int g_rt_count = 0;
static volatile int g_rt_sig_seen = 0;
static volatile int g_rt_si_signo = 0;
static volatile int g_rt_on_altstack = 0;

static void rt_sig_handler(int sig, siginfo_t *info, void *uctx) {
    volatile int local_var = 42;
    uintptr_t sp = (uintptr_t)&local_var;
    uintptr_t lo = (uintptr_t)g_alt_stack;
    uintptr_t hi = lo + sizeof(g_alt_stack);
    const ucontext_t *uc = uctx;
    if ((uintptr_t)info != (uintptr_t)uctx + 304 ||
        !uc->uc_mcontext.fpregs || ((uintptr_t)uc->uc_mcontext.fpregs & 63))
        return;
    ++g_rt_count;
    g_rt_sig_seen = sig;
    g_rt_si_signo = info ? info->si_signo : -1;
    g_rt_on_altstack = (sp >= lo && sp < hi) ? 1 : 0;
}

struct sigmask_thr_ctx {
    uint32_t masked_ready;
    uint32_t release;
    uint64_t thread_mask_read;
};

static int sigmask_thread_fn(void *arg) {
    struct sigmask_thr_ctx *c = (struct sigmask_thr_ctx *)arg;
    uint64_t bit = 1ULL << (RT_SIG_MASK_TEST - 1);
    syscall(SYS_rt_sigprocmask, SIG_BLOCK, &bit, NULL, 8);
    uint64_t cur = 0;
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, NULL, &cur, 8);
    c->thread_mask_read = cur;
    __atomic_store_n(&c->masked_ready, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &c->masked_ready, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0);
    while (__atomic_load_n(&c->release, __ATOMIC_ACQUIRE) == 0) {
        struct timespec sl = {0, 5 * 1000 * 1000};
        syscall(SYS_futex, &c->release, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 0, &sl, NULL, 0);
    }
    return 0;
}

static int vfork_child(void *arg) {
    int sig = (int)(uintptr_t)arg;
    if (sig) {
        syscall(SYS_kill, syscall(SYS_getpid), sig);
        return 99;
    }
    return 23;
}

static int exec_from_worker(void *arg) {
    (void)arg;
    char *args[] = {"/bin/v911_linux_concurrency_probe.elf", "--new-leader", NULL};
    syscall(SYS_execve, args[0], args, NULL);
    syscall(SYS_exit_group, 91);
    return 91;
}

static int check_exec_from_worker(void) {
    pid_t pid = fork();
    if (pid < 0) return fail("fork for de_thread");
    if (pid == 0) {
        void *stack = mmap(NULL, 32768, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (stack == MAP_FAILED) _exit(92);
        unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
        if (__v911_spawn_thread(flags, (char *)stack + 32768, NULL, NULL, 0, exec_from_worker, NULL) <= 0)
            _exit(93);
        struct timespec delay = {5, 0};
        syscall(SYS_nanosleep, &delay, NULL);
        _exit(94);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 37)
        return fail("exec from non-leader failed");
    return 0;
}

static int check_restart_and_reset(void) {
    int fds[2], st = 0;
    if (pipe(fds)) return fail("pipe for SA_RESTART");
    struct ksigaction act = {
        .k_handler = (uintptr_t)rt_sig_handler,
        .k_flags = SA_SIGINFO | SA_RESTORER | SA_RESTART | SA_RESETHAND,
        .k_restorer = (uintptr_t)__v911_restore_rt,
    };
    if (syscall(SYS_rt_sigaction, SIGUSR1, &act, NULL, 8)) return fail("install SA_RESTART");
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid < 0) return fail("fork for SA_RESTART");
    if (!pid) {
        close(fds[0]);
        usleep(60000);
        if (kill(parent, SIGUSR1)) _exit(1);
        usleep(60000);
        _exit(write(fds[1], "R", 1) == 1 ? 0 : 2);
    }
    close(fds[1]);
    char buf = 0;
    ssize_t n = read(fds[0], &buf, 1);
    close(fds[0]);
    if (waitpid(pid, &st, 0) != pid || st || n != 1 || buf != 'R' ||
        g_rt_sig_seen != SIGUSR1 || syscall(SYS_rt_sigaction, SIGUSR1, NULL, &act, 8) ||
        act.k_handler != 0)
        return fail("SA_RESTART pipe read / SA_RESETHAND");
    return 0;
}

static int test_2_vfork_and_rt_signals(void) {
    /* The parent must retain its CR3 and wait status on every exit path. */
    void *stack = mmap(NULL, 32768, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) return fail("vfork stack mmap");
    const int signals[] = {0, SIGKILL, SIGSEGV};
    for (size_t i = 0; i < sizeof(signals) / sizeof(signals[0]); ++i) {
        int sig = signals[i], status = 0;
        long pid = __v911_spawn_thread(CLONE_VM | CLONE_VFORK | SIGCHLD,
            (char *)stack + 32768, NULL, NULL, 0, vfork_child, (void *)(uintptr_t)sig);
        if (pid <= 0 || waitpid((pid_t)pid, &status, 0) != pid ||
            (sig ? (!WIFSIGNALED(status) || WTERMSIG(status) != sig)
                 : (!WIFEXITED(status) || WEXITSTATUS(status) != 23)))
            return fail("vfork exit/signal status");
    }
    munmap(stack, 32768);

    /* 2a. posix_spawn("/no/existe") must propagate ENOENT from CLONE_VM|CLONE_VFORK child */
    pid_t sp_pid = -1;
    char *sp_argv[] = {"/no/existe", NULL};
    int sp_rc = posix_spawn(&sp_pid, "/no/existe", NULL, NULL, sp_argv, environ);
    if (sp_rc != ENOENT) {
        printf("[v911_probe] posix_spawn returned %d (expected ENOENT=%d)\n", sp_rc, ENOENT);
        return fail("posix_spawn('/no/existe') did not propagate ENOENT");
    }

    /* Unsupported CLONE_NEWPID must return -EINVAL */
    errno = 0;
    long ns_rc = syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
    if (ns_rc != -1 || errno != EINVAL)
        return fail("clone(CLONE_NEWPID) did not return EINVAL");

    /* 2b. sigaltstack + SA_ONSTACK + RT signal 34 (SIGSYNCCALL) + rt_sigpending */
    stack_t ss;
    ss.ss_sp = g_alt_stack;
    ss.ss_size = sizeof(g_alt_stack);
    ss.ss_flags = 0;
    if (sigaltstack(&ss, NULL) != 0) return fail("sigaltstack install failed");

    struct ksigaction act;
    memset(&act, 0, sizeof(act));
    act.k_handler = (unsigned long)(uintptr_t)rt_sig_handler;
    act.k_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTORER;
    act.k_restorer = (unsigned long)(uintptr_t)__v911_restore_rt;
    if (syscall(SYS_rt_sigaction, RT_SIG_TEST, &act, NULL, 8) != 0)
        return fail("rt_sigaction(34) failed");

    /* Block sig 34, send via tgkill, verify rt_sigpending sees bit 34, then unblock & verify handler */
    uint64_t bit34 = 1ULL << (RT_SIG_TEST - 1);
    if (syscall(SYS_rt_sigprocmask, SIG_BLOCK, &bit34, NULL, 8) != 0)
        return fail("rt_sigprocmask block 34 failed");
    long tid = syscall(SYS_gettid);
    if (syscall(SYS_tgkill, getpid(), tid, RT_SIG_TEST) != 0)
        return fail("tgkill(34) failed");
    uint64_t pending = 0;
    if (syscall(SYS_rt_sigpending, &pending, 8) != 0 || (pending & bit34) == 0)
        return fail("rt_sigpending did not report blocked RT signal 34");
    if (g_rt_sig_seen != 0) return fail("blocked RT signal 34 delivered prematurely");

    if (syscall(SYS_rt_sigprocmask, SIG_UNBLOCK, &bit34, NULL, 8) != 0)
        return fail("rt_sigprocmask unblock 34 failed");
    if (g_rt_sig_seen != RT_SIG_TEST || g_rt_si_signo != RT_SIG_TEST || !g_rt_on_altstack)
        return fail("RT signal 34 handler or SA_ONSTACK altstack failed");

    /* Without an enabled altstack SA_ONSTACK uses the ordinary stack. */
    stack_t disabled = { .ss_flags = SS_DISABLE };
    if (sigaltstack(&disabled, NULL) != 0) return fail("disable altstack");
    for (int sig = 32; sig <= 64; sig += 32) {
        uint64_t bit = UINT64_C(1) << (sig - 1);
        int before = g_rt_count;
        struct ksigaction saved = {0};
        if (syscall(SYS_rt_sigaction, sig, &act, &saved, 8) ||
            syscall(SYS_rt_sigprocmask, SIG_BLOCK, &bit, NULL, 8))
            return fail("RT boundary setup");
        for (int i = 0; i < 2; ++i) {
            if (syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), sig))
                return fail("RT boundary enqueue");
        }
        if (syscall(SYS_rt_sigprocmask, SIG_UNBLOCK, &bit, NULL, 8))
            return fail("RT boundary unblock");
        for (int i = 0; i < 4 && g_rt_count < before + 2; ++i)
            syscall(SYS_gettid);
        if (g_rt_count != before + 2 || g_rt_sig_seen != sig || g_rt_on_altstack)
            return fail("RT repetitions or SA_ONSTACK fallback");
        if (syscall(SYS_rt_sigaction, sig, &saved, NULL, 8))
            return fail("restore RT boundary handler");
    }

    if (check_restart_and_reset() || check_exec_from_worker()) return 1;

    /* 2c. Per-thread rt_sigprocmask isolation */
    void *tstack = mmap(NULL, 32768, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tstack == MAP_FAILED) return fail("sigmask thread stack mmap failed");
    struct sigmask_thr_ctx ctx = {0, 0, 0};
    int ptid = 0, ctid = 1;
    unsigned long tf = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND
                     | CLONE_THREAD | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
    if (__v911_spawn_thread(tf, (char *)tstack + 32768, &ptid, &ctid, 0, sigmask_thread_fn, &ctx) <= 0)
        return fail("sigmask thread clone failed");
    while (__atomic_load_n(&ctx.masked_ready, __ATOMIC_ACQUIRE) == 0) {
        struct timespec sl = {0, 5 * 1000 * 1000};
        syscall(SYS_futex, &ctx.masked_ready, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 0, &sl, NULL, 0);
    }
    uint64_t parent_mask = 0;
    syscall(SYS_rt_sigprocmask, SIG_SETMASK, NULL, &parent_mask, 8);
    uint64_t bit35 = 1ULL << (RT_SIG_MASK_TEST - 1);
    int iso_ok = ((ctx.thread_mask_read & bit35) != 0) && ((parent_mask & bit35) == 0);
    __atomic_store_n(&ctx.release, 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, &ctx.release, FUTEX_WAKE | FUTEX_PRIVATE_FLAG, 1, NULL, NULL, 0);
    while (__atomic_load_n(&ctid, __ATOMIC_ACQUIRE) != 0) {
        int cur = __atomic_load_n(&ctid, __ATOMIC_ACQUIRE);
        if (cur == 0) break;
        struct timespec sl = {0, 5 * 1000 * 1000};
        syscall(SYS_futex, &ctid, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, cur, &sl, NULL, 0);
    }
    munmap(tstack, 32768);
    if (!iso_ok) return fail("per-thread rt_sigprocmask leaked into parent thread");

    /* 2d. Fatal SIG_DFL on SIGABRT and SIGPIPE */
    pid_t p_abrt = fork();
    if (p_abrt < 0) return fail("fork for SIGABRT failed");
    if (p_abrt == 0) {
        signal(SIGABRT, SIG_DFL);
        kill(getpid(), SIGABRT);
        _exit(0);
    }
    int st = 0;
    if (waitpid(p_abrt, &st, 0) != p_abrt || !WIFSIGNALED(st) || WTERMSIG(st) != SIGABRT)
        return fail("SIGABRT SIG_DFL did not terminate child with SIGABRT");

    pid_t p_pipe = fork();
    if (p_pipe < 0) return fail("fork for SIGPIPE failed");
    if (p_pipe == 0) {
        int pf[2];
        if (pipe(pf) != 0) _exit(99);
        close(pf[0]);
        signal(SIGPIPE, SIG_DFL);
        ssize_t w = write(pf[1], "X", 1);
        (void)w;
        _exit(0);
    }
    st = 0;
    if (waitpid(p_pipe, &st, 0) != p_pipe || !WIFSIGNALED(st) || WTERMSIG(st) != SIGPIPE)
        return fail("SIGPIPE SIG_DFL did not terminate child with SIGPIPE");

    printf("[v911_probe] PASS 2/3: vfork + RT 32/34/64 + altstack + restart/reset + de_thread + SIGABRT/SIGPIPE\n");
    fflush(stdout);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--new-leader") == 0)
        return syscall(SYS_gettid) == syscall(SYS_getpid) ? 37 : 95;
    if (argc >= 2 && strcmp(argv[1], "--exec-child") == 0) {
        return v911_run_exec_child_mode(argc, argv);
    }
    printf("=== FipSOs v9.11 Concurrency, RT Signals, CLONE_VFORK, ELF & mmap Probe ===\n");
    fflush(stdout);
    if (test_1_scalability_and_futex() != 0) return 1;
    if (test_2_vfork_and_rt_signals() != 0) return 2;
    if (v9111_vm_edges() != 0) return 3;
    if (v911_test_3_exec_mmap_and_posix() != 0) return 3;
    printf("[v911_probe] ALL 3/3 CHECKS PASSED!\n");
    fflush(stdout);
    return 0;
}
