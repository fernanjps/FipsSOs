/*
 * FipSOs v10.4.1 Ring 3 Seccomp-BPF, SIGSYS/ucontext Broker, TSYNC,
 * Namespaces and wait4/SIGCHLD Verification Probe (WITH_PROBES=1 only).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/membarrier.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef SYS_seccomp
#define SYS_seccomp 317
#endif
#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef SECCOMP_RET_LOG
#define SECCOMP_RET_LOG 0x7ffc0000U
#endif
#ifndef SECCOMP_GET_ACTION_AVAIL
#define SECCOMP_GET_ACTION_AVAIL 2
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC 1UL
#endif

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            printf("V104_SECCOMP_PROBE FAIL line=%d errno=%d (%s)\n",        \
                   __LINE__, errno, #cond);                                  \
            fflush(stdout);                                                  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

int v104_check_boundaries(void);
int v104_check_network(void);
int v104_check_exec(void);
int v104_check_chroot(void);

static long do_seccomp(unsigned int op, unsigned int flags, void *args) {
    return syscall(SYS_seccomp, op, flags, args);
}

static int run_in_child(int (*fn)(void)) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int rc = fn();
        fflush(stdout);
        _exit(rc == 0 ? 0 : 1);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : 1;
}

static int test_probes_and_verifier(void) {
    CHECK(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 0);
    CHECK(prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == 0);

    uint32_t actions[] = {
        SECCOMP_RET_ALLOW, SECCOMP_RET_LOG, SECCOMP_RET_ERRNO,
        SECCOMP_RET_TRAP, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_KILL_PROCESS
    };
    for (size_t i = 0; i < sizeof(actions) / sizeof(actions[0]); ++i) {
        CHECK(do_seccomp(SECCOMP_GET_ACTION_AVAIL, 0, &actions[i]) == 0);
    }
    uint32_t bogus_act = 0x12340000U;
    errno = 0;
    CHECK(do_seccomp(SECCOMP_GET_ACTION_AVAIL, 0, &bogus_act) == -1 && errno == EOPNOTSUPP);

    /* Gecko SandboxInfo::HasSeccompBPF & HasSeccompTSync NULL-fprog probes must yield EFAULT. */
    errno = 0;
    CHECK(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, 0, 0, 0) == -1 && errno == EFAULT);
    errno = 0;
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, NULL) == -1 &&
          errno == EFAULT);

    /* After dropping CAP_SYS_ADMIN without NO_NEW_PRIVS, filter installation must fail with EACCES. */
    struct __user_cap_header_struct drop_hdr = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct drop_dat[2];
    memset(drop_dat, 0, sizeof(drop_dat));
    CHECK(syscall(SYS_capset, &drop_hdr, drop_dat) == 0);

    struct sock_filter allow_one[] = {
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog ok_prog = { .len = 1, .filter = allow_one };
    errno = 0;
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &ok_prog) == -1 && errno == EACCES);

    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    CHECK(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);

    /* Reject empty filter. */
    struct sock_fprog empty_prog = { .len = 0, .filter = allow_one };
    errno = 0;
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &empty_prog) == -1 && errno == EINVAL);

    /* Reject OOB seccomp_data load (offset 64) and unaligned load (offset 2). */
    struct sock_filter oob_load[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 64),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p_oob = { .len = 2, .filter = oob_load };
    errno = 0;
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &p_oob) == -1 && errno == EINVAL);

    struct sock_filter unaligned[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 2),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p_unal = { .len = 2, .filter = unaligned };
    errno = 0;
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &p_unal) == -1 && errno == EINVAL);

    /* Reject div-by-zero constant. */
    struct sock_filter div0[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_IMM, 10),
        BPF_STMT(BPF_ALU | BPF_DIV | BPF_K, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p_div0 = { .len = 3, .filter = div0 };
    errno = 0;
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &p_div0) == -1 && errno == EINVAL);

    div0[1].code = BPF_ALU | BPF_MOD | BPF_K;
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &p_div0) == -1 && errno == EINVAL);

    /* Reject jump past end and missing RET at end. */
    struct sock_filter bad_jmp[] = {
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 5, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p_jmp = { .len = 2, .filter = bad_jmp };
    errno = 0;
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &p_jmp) == -1 && errno == EINVAL);

    bad_jmp[0] = (struct sock_filter)BPF_STMT(BPF_JMP | BPF_JA, UINT32_MAX);
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &p_jmp) == -1 && errno == EINVAL);
    bad_jmp[0] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ, 0, 0, 255);
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &p_jmp) == -1 && errno == EINVAL);

    struct sock_filter no_ret[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_IMM, 1),
    };
    struct sock_fprog p_noret = { .len = 1, .filter = no_ret };
    errno = 0;
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &p_noret) == -1 && errno == EINVAL);

    return 0;
}

static int test_errno_stacking_and_fork(void) {
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);

    struct sock_filter f1[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p1 = { .len = 4, .filter = f1 };
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &p1) == 0);
    CHECK(prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == 2);

    errno = 0;
    CHECK(syscall(SYS_getuid) == -1 && errno == EPERM);
    CHECK(syscall(SYS_getgid) >= 0);

    /* Stack second filter blocking getgid with EACCES while allowing getuid -> BOTH stay blocked. */
    struct sock_filter f2[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getgid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p2 = { .len = 4, .filter = f2 };
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &p2) == 0);

    errno = 0;
    CHECK(syscall(SYS_getuid) == -1 && errno == EPERM);
    errno = 0;
    CHECK(syscall(SYS_getgid) == -1 && errno == EACCES);

    /* Check /proc/self/status fields. */
    int fd = open("/proc/self/status", O_RDONLY);
    CHECK(fd >= 0);
    char buf[2048];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    CHECK(n > 0);
    buf[n] = '\0';
    CHECK(strstr(buf, "NoNewPrivs:\t1") != NULL);
    CHECK(strstr(buf, "Seccomp:\t2") != NULL);
    CHECK(strstr(buf, "Seccomp_filters:\t2") != NULL);

    /* Fork grandchild and confirm inheritance of full filter chain. */
    CHECK(syscall(SYS_membarrier, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0) == 0);
    pid_t gc = fork();
    CHECK(gc >= 0);
    if (gc == 0) {
        int ok = 1;
        errno = 0;
        if (syscall(SYS_getuid) != -1 || errno != EPERM) ok = 0;
        errno = 0;
        if (syscall(SYS_getgid) != -1 || errno != EACCES) ok = 0;
        if (syscall(SYS_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0)) ok = 0;
        if (!ok) _exit(2);
        execl("/bin/v104_seccomp_probe.elf", "v104_seccomp_probe", "--inherited", (char *)NULL);
        _exit(3);
    }
    int st = 0;
    CHECK(waitpid(gc, &st, 0) == gc && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    return 0;
}

static volatile sig_atomic_t g_sigsys_hits = 0;
static volatile sig_atomic_t g_sigsys_ok = 1;

static void sigsys_broker_handler(int sig, siginfo_t *info, void *uctx_raw) {
    ucontext_t *uc = (ucontext_t *)uctx_raw;
    if (sig != SIGSYS || !info || !uc) {
        g_sigsys_ok = 0;
        return;
    }
    if (info->si_signo != SIGSYS || info->si_code != SYS_SECCOMP ||
        info->si_syscall != SYS_getpid || info->si_arch != AUDIT_ARCH_X86_64 ||
        info->si_errno != 0x2A || info->si_call_addr == NULL) {
        g_sigsys_ok = 0;
        return;
    }
    if (uc->uc_mcontext.gregs[REG_RAX] != SYS_getpid) {
        g_sigsys_ok = 0;
        return;
    }
    /* Ignore the frame selectors and keep IF set on both returns. */
    if ((uc->uc_mcontext.gregs[REG_CSGSFS] & 0xffff) != 0x23 ||
        (uc->uc_mcontext.gregs[REG_EFL] & 0x27200) != 0x200) g_sigsys_ok = 0;
    uc->uc_mcontext.gregs[REG_CSGSFS] = 0x08;
    uc->uc_mcontext.gregs[REG_EFL] = 0x27000; /* IF clear, IOPL=3, NT and VM */
    long arg0 = (long)uc->uc_mcontext.gregs[REG_RDI];
    uc->uc_mcontext.gregs[REG_RAX] = 0x1040L + arg0;
    g_sigsys_hits++;
}

static int test_sigsys_trap_broker(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigsys_broker_handler;
    sa.sa_flags = SA_SIGINFO;
    CHECK(sigaction(SIGSYS, &sa, NULL) == 0);
    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);

    struct sock_filter filt[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | 0x2A),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { .len = 7, .filter = filt };
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &prog) == 0);

    long r1 = syscall(SYS_getpid, 7L);
    long r2 = syscall(SYS_getpid, 33L);
    CHECK(g_sigsys_ok == 1);
    CHECK(g_sigsys_hits == 2);
    CHECK(r1 == 0x1040L + 7L);
    CHECK(r2 == 0x1040L + 33L);
    return 0;
}

enum { TSYNC_THREADS = 3 };
static _Alignas(16) unsigned char g_tsync_stacks[TSYNC_THREADS][32768];
static _Atomic int g_tsync_tids[TSYNC_THREADS];
static _Atomic int g_tsync_ready;
static _Atomic int g_tsync_go;
static _Atomic int g_tsync_pass;

static int tsync_worker(void *arg) {
    (void)arg;
    /* Before TSYNC: getgid must succeed. */
    if (syscall(SYS_getgid) < 0) return 1;
    atomic_fetch_add(&g_tsync_ready, 1);
    while (atomic_load(&g_tsync_go) == 0) {
        syscall(SYS_futex, &g_tsync_go, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
    }
    /* After TSYNC: getgid must fail with EPERM and PR_GET_SECCOMP == 2. */
    if (syscall(SYS_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0)) return 1;
    errno = 0;
    long r = syscall(SYS_getgid);
    int mode = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    if (r != -1 || errno != EPERM || mode != 2) return 1;
    struct sock_filter allow[] = { BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) };
    struct sock_fprog prog = { .len = 1, .filter = allow };
    for (int n = 0; n < 4; n++) {
        if (do_seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog)) return 1;
    }
    if (syscall(SYS_getgid) == -1 && errno == EPERM) {
        atomic_fetch_add(&g_tsync_pass, 1);
    }
    return 0;
}

static int test_tsync_multithread(void) {
    atomic_store(&g_tsync_ready, 0);
    atomic_store(&g_tsync_go, 0);
    atomic_store(&g_tsync_pass, 0);
    int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
              | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
    for (int i = 0; i < TSYNC_THREADS; ++i) {
        atomic_store(&g_tsync_tids[i], 0);
        CHECK(clone(tsync_worker, g_tsync_stacks[i] + sizeof(g_tsync_stacks[i]), flags, NULL,
                    &g_tsync_tids[i], NULL, &g_tsync_tids[i]) > 0);
    }
    while (atomic_load(&g_tsync_ready) < TSYNC_THREADS) sched_yield();
    CHECK(syscall(SYS_membarrier, MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0) == 0);

    CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    struct sock_filter filt[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getgid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { .len = 4, .filter = filt };
    CHECK(do_seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog) == 0);

    atomic_store(&g_tsync_go, 1);
    syscall(SYS_futex, &g_tsync_go, FUTEX_WAKE_PRIVATE, TSYNC_THREADS, NULL, NULL, 0);
    for (int j = 0; j < 8; j++) {
        pid_t child = (pid_t)syscall(SYS_fork);
        CHECK(child >= 0);
        if (!child) _exit(syscall(SYS_getgid) == -1 && errno == EPERM ? 0 : 1);
        int st;
        CHECK(waitpid(child, &st, 0) == child && WIFEXITED(st) && !WEXITSTATUS(st));
        CHECK(waitpid(child, &st, WNOHANG) == -1 && errno == ECHILD);
    }
    for (int i = 0; i < TSYNC_THREADS; ++i) {
        while (atomic_load(&g_tsync_tids[i]) != 0) sched_yield();
    }
    CHECK(atomic_load(&g_tsync_pass) == TSYNC_THREADS);
    return 0;
}

static _Alignas(16) unsigned char g_kill_stack[16384];
static _Atomic int g_kill_tid;
static _Atomic int g_kill_ready;

static int kill_helper_thread(void *arg) {
    (void)arg;
    atomic_store(&g_kill_ready, 1);
    for (;;) usleep(50000);
    return 0;
}

static int test_kill_process(void) {
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (pid == 0) {
        atomic_store(&g_kill_ready, 0);
        int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
                  | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
        if (clone(kill_helper_thread, g_kill_stack + sizeof(g_kill_stack), flags, NULL,
                  &g_kill_tid, NULL, &g_kill_tid) < 0) _exit(99);
        while (atomic_load(&g_kill_ready) == 0) sched_yield();
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(98);
        struct sock_filter filt[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getuid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = { .len = 4, .filter = filt };
        if (do_seccomp(SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) _exit(97);
        (void)syscall(SYS_getuid);
        _exit(96);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS);
    return 0;
}

static int write_proc_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    ssize_t n = write(fd, s, strlen(s));
    int saved = errno;
    close(fd);
    errno = saved;
    return n == (ssize_t)strlen(s) ? 0 : -1;
}

static int test_namespaces_and_caps(void) {
    char ns_before[64] = {0}, ns_after[64] = {0};
    ssize_t l0 = readlink("/proc/self/ns/user", ns_before, sizeof(ns_before) - 1);
    CHECK(l0 > 0 && strncmp(ns_before, "user:[", 6) == 0);

    CHECK(unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWNS | CLONE_NEWUTS) == 0);

    ssize_t l1 = readlink("/proc/self/ns/user", ns_after, sizeof(ns_after) - 1);
    CHECK(l1 > 0 && strncmp(ns_after, "user:[", 6) == 0 && strcmp(ns_before, ns_after) != 0);

    CHECK(write_proc_str("/proc/self/uid_map", "0 0 2\n1 3 1\n") < 0 && errno == EINVAL);
    CHECK(write_proc_str("/proc/self/gid_map", "0 4294967295 1\n") < 0 && errno == EINVAL);
    CHECK(write_proc_str("/proc/self/setgroups", "deny") == 0);
    CHECK(write_proc_str("/proc/self/setgroups", "deny") < 0 && errno == EPERM);
    CHECK(write_proc_str("/proc/self/setgroups", "allow") < 0 && errno == EPERM);
    CHECK(syscall(SYS_setgroups, 0, NULL) < 0 && errno == EPERM);
    CHECK(write_proc_str("/proc/self/uid_map", "0 0 1\n") == 0);
    CHECK(write_proc_str("/proc/self/gid_map", "0 0 1\n") == 0);

    CHECK(write_proc_str("/proc/self/gid_map", "0 0 1\n") < 0 && errno == EPERM);
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/uid_map", getpid());
    CHECK(write_proc_str(path, "0 0 1\n") < 0 && errno == EPERM);

    /* Second write to uid_map must be rejected with EPERM. */
    errno = 0;
    CHECK(write_proc_str("/proc/self/uid_map", "0 0 1\n") == -1 && errno == EPERM);

    int fd = open("/proc/self/uid_map", O_RDONLY);
    CHECK(fd >= 0);
    char ubuf[128] = {0};
    ssize_t un = read(fd, ubuf, sizeof(ubuf) - 1);
    close(fd);
    CHECK(un > 0 && strstr(ubuf, "0") != NULL);

    /* AF_UNIX IPC must keep working inside isolated CLONE_NEWNET. */
    int sp[2] = {-1, -1};
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    CHECK(write(sp[0], "ok", 2) == 2);
    char ping[4] = {0};
    CHECK(read(sp[1], ping, 2) == 2 && memcmp(ping, "ok", 2) == 0);
    close(sp[0]);
    close(sp[1]);

    /* capget / capset. */
    struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
    struct __user_cap_data_struct dat[2];
    memset(dat, 0, sizeof(dat));
    CHECK(syscall(SYS_capget, &hdr, dat) == 0);
    CHECK((dat[0].effective | dat[1].effective) != 0);

    memset(dat, 0, sizeof(dat));
    CHECK(syscall(SYS_capset, &hdr, dat) == 0);
    CHECK(syscall(SYS_capget, &hdr, dat) == 0);
    CHECK(dat[0].effective == 0 && dat[1].effective == 0);
    dat[0].permitted = dat[0].effective = 1U << CAP_SYS_ADMIN;
    CHECK(syscall(SYS_capset, &hdr, dat) < 0 && errno == EPERM);
    dat[0].permitted = dat[0].effective = 0;
    dat[0].inheritable = 1U << CAP_SYS_ADMIN;
    CHECK(syscall(SYS_capset, &hdr, dat) < 0 && errno == EPERM);
    CHECK(chroot("/tmp") < 0 && errno == EPERM);
    return 0;
}

static volatile sig_atomic_t g_sigchld_count = 0;
static void sigchld_handler(int sig) {
    (void)sig;
    g_sigchld_count++;
}

static _Alignas(16) unsigned char g_wait_stacks[2][16384];
static _Atomic int g_wait_tids[2];

static int wait_child_worker(void *arg) {
    (void)arg;
    usleep(2000);
    return 0;
}

static int test_wait4_sigchld_race(void) {
    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sigchld_handler;
    sa.sa_flags = SA_RESTART;
    CHECK(sigaction(SIGCHLD, &sa, &old_sa) == 0);

    /* Strict single-child check: after SIGCHLD arrives, waitpid(WNOHANG) must reap on 1st call! */
    for (int iter = 0; iter < 16; ++iter) {
        sig_atomic_t before = g_sigchld_count;
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (pid == 0) {
            int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
                      | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
            for (int t = 0; t < 2; ++t) {
                atomic_store(&g_wait_tids[t], 0);
                if (clone(wait_child_worker, g_wait_stacks[t] + sizeof(g_wait_stacks[t]),
                            flags, NULL, &g_wait_tids[t], NULL, &g_wait_tids[t]) < 0) _exit(99);
            }
            /* Exit group while worker threads are active, reproducing Firefox/Chromium race. */
            usleep((useconds_t)((iter % 3) * 1000));
            _exit(40 + (iter % 10));
        }
        int spins = 0;
        while (g_sigchld_count == before && spins < 2000) {
            usleep(1000);
            spins++;
        }
        CHECK(g_sigchld_count > before);
        int st = 0;
        errno = 0;
        siginfo_t info = {0};
        CHECK(waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT) == 0 && info.si_pid == pid);
        CHECK(syscall(SYS_wait4, pid, (void *)(uintptr_t)1, WNOHANG, NULL) < 0 && errno == EFAULT);
        pid_t rc = waitpid(pid, &st, WNOHANG);
        /* Must NEVER return -1/ECHILD, and must already be reapable on WNOHANG! */
        CHECK(rc == pid);
        CHECK(waitpid(pid, NULL, WNOHANG) == -1 && errno == ECHILD);
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 40 + (iter % 10));
    }

    /* Verify explicit SIG_IGN auto-reaps children (POSIX). */
    struct sigaction ign;
    memset(&ign, 0, sizeof(ign));
    ign.sa_handler = SIG_IGN;
    CHECK(sigaction(SIGCHLD, &ign, NULL) == 0);
    pid_t ign_pid = fork();
    CHECK(ign_pid >= 0);
    if (ign_pid == 0) _exit(7);
    usleep(40000);
    int st2 = 0;
    errno = 0;
    CHECK(waitpid(ign_pid, &st2, 0) == -1 && errno == ECHILD);

    /* Linux still notifies a caught SIGCHLD when the status is discarded. */
    sa.sa_flags = SA_RESTART | SA_NOCLDWAIT;
    CHECK(sigaction(SIGCHLD, &sa, NULL) == 0);
    sig_atomic_t before = g_sigchld_count;
    pid_t auto_pid = fork();
    CHECK(auto_pid >= 0);
    if (!auto_pid) _exit(8);
    for (int n = 0; n < 2000 && before == g_sigchld_count; ++n) usleep(1000);
    CHECK(g_sigchld_count == before + 1);
    CHECK(waitpid(auto_pid, &st2, WNOHANG) == -1 && errno == ECHILD);

    CHECK(sigaction(SIGCHLD, &old_sa, NULL) == 0);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--inherited")) return v104_check_exec();
    CHECK(v104_check_boundaries() == 0);
    CHECK(run_in_child(v104_check_network) == 0);
    CHECK(run_in_child(v104_check_chroot) == 0);
    puts("[v104_probe] signal boundaries, X=0, network, chroot OK");
    CHECK(run_in_child(test_probes_and_verifier) == 0);
    printf("[v104_probe] verifier+probes OK\n");
    CHECK(run_in_child(test_errno_stacking_and_fork) == 0);
    printf("[v104_probe] errno+stacking+fork OK\n");
    CHECK(run_in_child(test_sigsys_trap_broker) == 0);
    printf("[v104_probe] sigsys_trap_broker OK\n");
    CHECK(run_in_child(test_tsync_multithread) == 0);
    printf("[v104_probe] tsync_multithread OK\n");
    CHECK(test_kill_process() == 0);
    printf("[v104_probe] kill_process OK\n");
    CHECK(run_in_child(test_namespaces_and_caps) == 0);
    printf("[v104_probe] namespaces+caps OK\n");
    CHECK(test_wait4_sigchld_race() == 0);
    printf("[v104_probe] wait4_sigchld_race OK\n");
    printf("V104_SECCOMP_PROBE PASS\n");
    fflush(stdout);
    return 0;
}
