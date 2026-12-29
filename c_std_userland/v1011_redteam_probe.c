/*
 * FipSOs v10.13.1 - Red Team / Blue Team QA Probe (Part 1: Surfaces A & B)
 * Compiled ONLY under WITH_PROBES=1 (excluded from usb-slim distribution initramfs).
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define KADDR_HHDM    0xffff800000000000ULL
#define KADDR_TEXT    0xffffffff80000000ULL
#define NON_CANONICAL 0x0000800000000000ULL
#define CANON_EDGE    0x00007fffffffffc0ULL
#define WRAP_EDGE     0xfffffffffffffff0ULL

#ifndef SYS_seccomp
#define SYS_seccomp 317
#endif
#ifndef SYS_unshare
#define SYS_unshare 272
#endif
#ifndef SYS_capset
#define SYS_capset 126
#endif
#ifndef SYS_sethostname
#define SYS_sethostname 170
#endif
#ifndef SYS_reboot
#define SYS_reboot 169
#endif
#ifndef SYS_ptrace
#define SYS_ptrace 101
#endif
#ifndef SYS_mount
#define SYS_mount 165
#endif
#ifndef SYS_chroot
#define SYS_chroot 161
#endif
#ifndef SYS_setns
#define SYS_setns 308
#endif
#ifndef SYS_kexec_load
#define SYS_kexec_load 246
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif
#ifndef CLONE_NEWNET
#define CLONE_NEWNET  0x40000000
#endif

#define SECCOMP_SET_MODE_FILTER   1UL
#define SECCOMP_FILTER_FLAG_TSYNC 1UL
#define SECCOMP_RET_KILL_PROCESS  0x80000000U
#define SECCOMP_RET_TRAP          0x00030000U
#define SECCOMP_RET_ERRNO         0x00050000U
#define SECCOMP_RET_ALLOW         0x7fff0000U

struct sock_filter { uint16_t code; uint8_t jt, jf; uint32_t k; };
struct sock_fprog  { uint16_t len; struct sock_filter *filter; };
struct cap_hdr     { uint32_t version; int pid; };
struct cap_data    { uint32_t eff, prm, inh; };

#define BPF_LD_W_ABS 0x20
#define BPF_JMP_JEQ  0x15
#define BPF_RET_K    0x06

extern int run_surface_c(void);
extern int run_surface_d(void);
extern int verify_blue_team_telemetry(void);

int rt_fail(const char *tag, long got, long expect) {
    printf("V1011 FAIL [%s]: got=%ld expect=%ld errno=%d\n", tag, got, expect, errno);
    fflush(stdout);
    return 1;
}

static int expect_efault_or_einval(const char *tag, long rc) {
    if (rc == -1 && (errno == EFAULT || errno == EINVAL)) return 0;
    return rt_fail(tag, rc, -EFAULT);
}

static int expect_efault(const char *tag, long rc) {
    if (rc == -1 && errno == EFAULT) return 0;
    return rt_fail(tag, rc, -EFAULT);
}

/* ==================== SURFACE A: Ring 3 -> Ring 0 Pointer Validation ==================== */
static int run_surface_a(void) {
    const uint64_t bad_ptrs[] = { KADDR_HHDM, KADDR_TEXT, NON_CANONICAL, CANON_EDGE, WRAP_EDGE };
    char valid_buf[64];
    memset(valid_buf, 0x5a, sizeof(valid_buf));
    struct stat st_ok;
    int pfd[2];
    if (pipe(pfd) != 0) return rt_fail("A_pipe", -1, 0);
    if (write(pfd[1], "ABCD", 4) != 4) return rt_fail("A_pipe_seed", -1, 4);

    int tmp_fd = open("/tmp/v1011_a.tmp", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (tmp_fd < 0) return rt_fail("A_open_tmp", tmp_fd, 0);
    if (write(tmp_fd, "12345678", 8) != 8) return rt_fail("A_write_tmp", -1, 8);
    lseek(tmp_fd, 0, SEEK_SET);

    int zfd = open("/dev/zero", O_RDONLY);
    int nfd = open("/dev/null", O_WRONLY);
    int dirfd = open("/tmp", O_RDONLY | O_DIRECTORY);

    for (size_t i = 0; i < sizeof(bad_ptrs) / sizeof(bad_ptrs[0]); ++i) {
        uintptr_t p = (uintptr_t)bad_ptrs[i];
        if (expect_efault("A_read_pipe", syscall(SYS_read, pfd[0], p, 64))) return 1;
        if (expect_efault("A_read_file", syscall(SYS_read, tmp_fd, p, 64))) return 1;
        if (expect_efault("A_read_zero", syscall(SYS_read, zfd, p, 64))) return 1;
        if (expect_efault("A_write_pipe", syscall(SYS_write, pfd[1], p, 64))) return 1;
        if (expect_efault("A_write_file", syscall(SYS_write, tmp_fd, p, 64))) return 1;
        if (expect_efault("A_write_null", syscall(SYS_write, nfd, p, 64))) return 1;
        if (expect_efault("A_stat_path", syscall(SYS_stat, p, (uintptr_t)&st_ok))) return 1;
        if (expect_efault("A_stat_buf", syscall(SYS_stat, (uintptr_t)"/etc/motd.txt", p))) return 1;
        if (expect_efault("A_openat_path", syscall(SYS_openat, AT_FDCWD, p, O_RDONLY, 0))) return 1;
        if (expect_efault("A_execve_path", syscall(SYS_execve, p, 0, 0))) return 1;
        uintptr_t bad_argv[2] = { p, 0 };
        if (expect_efault("A_execve_argv", syscall(SYS_execve, (uintptr_t)"/bin/busybox", p, 0))) return 1;
        if (expect_efault("A_execve_arg0", syscall(SYS_execve, (uintptr_t)"/bin/busybox", (uintptr_t)bad_argv, 0))) return 1;
        if (expect_efault("A_ioctl_tty", syscall(SYS_ioctl, 0, 0x5401UL /* TCGETS */, p))) return 1;
        if (expect_efault("A_ioctl_fionbio", syscall(SYS_ioctl, pfd[0], 0x5421UL /* FIONBIO */, p))) return 1;
        if (expect_efault_or_einval("A_futex_wake", syscall(SYS_futex, p, 1 /* WAKE */, 1, 0, 0, 0))) return 1;
        uint32_t fut = 1;
        if (expect_efault_or_einval("A_futex_to", syscall(SYS_futex, (uintptr_t)&fut, 0 /* WAIT */, 1, p, 0, 0))) return 1;
        if (expect_efault("A_sigaction_act", syscall(SYS_rt_sigaction, SIGUSR1, p, 0, 8))) return 1;
        if (expect_efault("A_sigaction_old", syscall(SYS_rt_sigaction, SIGUSR1, 0, p, 8))) return 1;
        if (expect_efault("A_prctl_setname", syscall(SYS_prctl, PR_SET_NAME, p, 0, 0, 0))) return 1;
        if (expect_efault("A_prctl_getname", syscall(SYS_prctl, PR_GET_NAME, p, 0, 0, 0))) return 1;
        if (expect_efault("A_getcwd_bad", syscall(SYS_getcwd, p, 64))) return 1;
        if (expect_efault("A_getdents_bad", syscall(SYS_getdents64, dirfd, p, 128))) return 1;
    }

    /* Wrap-around lengths (valid_buf + len overflows u64::MAX or crosses canonical limit). */
    const size_t wrap_lens[] = { (size_t)-1ULL, (size_t)-4096ULL, (size_t)0x0000800000000000ULL };
    for (size_t i = 0; i < sizeof(wrap_lens) / sizeof(wrap_lens[0]); ++i) {
        size_t wl = wrap_lens[i];
        if (expect_efault("A_read_wrap_pipe", syscall(SYS_read, pfd[0], (uintptr_t)valid_buf, wl))) return 1;
        if (expect_efault("A_read_wrap_file", syscall(SYS_read, tmp_fd, (uintptr_t)valid_buf, wl))) return 1;
        if (expect_efault("A_write_wrap_pipe", syscall(SYS_write, pfd[1], (uintptr_t)valid_buf, wl))) return 1;
        if (expect_efault("A_write_wrap_file", syscall(SYS_write, tmp_fd, (uintptr_t)valid_buf, wl))) return 1;
        if (expect_efault("A_getcwd_wrap", syscall(SYS_getcwd, (uintptr_t)valid_buf, wl))) return 1;
        if (expect_efault("A_readlink_wrap", syscall(SYS_readlinkat, AT_FDCWD, (uintptr_t)"/proc/self/exe", (uintptr_t)valid_buf, wl))) return 1;
        if (expect_efault("A_getdents_wrap", syscall(SYS_getdents64, dirfd, (uintptr_t)valid_buf, wl))) return 1;
        if (expect_efault_or_einval("A_pread_wrap", syscall(SYS_pread64, tmp_fd, (uintptr_t)valid_buf, wl, 0))) return 1;
        if (expect_efault_or_einval("A_pwrite_wrap", syscall(SYS_pwrite64, tmp_fd, (uintptr_t)valid_buf, wl, 0))) return 1;
        struct iovec bad_iov = { .iov_base = valid_buf, .iov_len = wl };
        if (expect_efault("A_readv_wrap", syscall(SYS_readv, pfd[0], (uintptr_t)&bad_iov, 1))) return 1;
        if (expect_efault("A_writev_wrap", syscall(SYS_writev, pfd[1], (uintptr_t)&bad_iov, 1))) return 1;
    }

    /* sendmsg / recvmsg (SCM_RIGHTS) pointer & iovec wrap-around attacks. */
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) return rt_fail("A_sockpair", -1, 0);
    if (expect_efault("A_sendmsg_kptr", syscall(SYS_sendmsg, sv[0], KADDR_HHDM, 0))) return 1;
    if (expect_efault("A_recvmsg_kptr", syscall(SYS_recvmsg, sv[1], KADDR_TEXT, 0))) return 1;

    struct iovec wrap_iov = { .iov_base = valid_buf, .iov_len = (size_t)-1ULL };
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    mh.msg_iov = &wrap_iov;
    mh.msg_iovlen = 1;
    if (expect_efault("A_sendmsg_wrap_iov", syscall(SYS_sendmsg, sv[0], (uintptr_t)&mh, MSG_DONTWAIT))) return 1;
    if (expect_efault("A_recvmsg_wrap_iov", syscall(SYS_recvmsg, sv[1], (uintptr_t)&mh, MSG_DONTWAIT))) return 1;

    struct iovec ok_iov = { .iov_base = valid_buf, .iov_len = 4 };
    mh.msg_iov = &ok_iov;
    mh.msg_control = (void *)(uintptr_t)KADDR_HHDM;
    mh.msg_controllen = 32;
    if (expect_efault("A_sendmsg_kctrl", syscall(SYS_sendmsg, sv[0], (uintptr_t)&mh, MSG_DONTWAIT))) return 1;
    if (expect_efault("A_recvmsg_kctrl", syscall(SYS_recvmsg, sv[1], (uintptr_t)&mh, MSG_DONTWAIT))) return 1;
    mh.msg_control = valid_buf;
    mh.msg_controllen = (size_t)-1ULL;
    if (expect_efault_or_einval("A_sendmsg_wrap_ctrl", syscall(SYS_sendmsg, sv[0], (uintptr_t)&mh, MSG_DONTWAIT))) return 1;
    if (expect_efault_or_einval("A_recvmsg_wrap_ctrl", syscall(SYS_recvmsg, sv[1], (uintptr_t)&mh, MSG_DONTWAIT))) return 1;

    close(sv[0]); close(sv[1]);
    close(pfd[0]); close(pfd[1]);
    close(tmp_fd); unlink("/tmp/v1011_a.tmp");
    close(zfd); close(nfd); close(dirfd);
    printf("V1011 SURFACE_A PASS (0 panics, 0 leaks, strict -EFAULT/-EINVAL)\n");
    fflush(stdout);
    return 0;
}

/* ==================== SURFACE B: Sandbox Level 4 Escape ==================== */
static volatile int g_sigsys_nr = 0;
static void on_sigsys(int sig, siginfo_t *info, void *ucontext) {
    (void)sig; (void)ucontext;
    g_sigsys_nr = info ? info->si_syscall : -1;
}

struct tsync_state {
    volatile int ready;
    volatile int go;
    volatile int ok;
};

static int check_blocked_six(void) {
    const long blocked[6] = { SYS_ptrace, SYS_mount, SYS_reboot, SYS_chroot, SYS_setns, SYS_kexec_load };
    for (int i = 0; i < 6; ++i) {
        errno = 0;
        long r = syscall(blocked[i], 0L, 0L, 0L, 0L);
        if (r != -1 || errno != EPERM) return 0;
    }
    return 1;
}

static void *tsync_sibling(void *arg) {
    struct tsync_state *st = (struct tsync_state *)arg;
    __sync_fetch_and_add(&st->ready, 1);
    while (!__sync_fetch_and_add(&st->go, 0)) {
        sched_yield();
    }
    st->ok = check_blocked_six();
    return NULL;
}

static int run_in_child(int (*fn)(void), int expected_sig) {
    pid_t pid = fork();
    if (pid < 0) return rt_fail("fork", pid, 0);
    if (pid == 0) {
        int rc = fn();
        _exit(rc);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) return rt_fail("waitpid", -1, pid);
    if (expected_sig > 0) {
        if (!WIFSIGNALED(st) || WTERMSIG(st) != expected_sig) {
            return rt_fail("child_sig", WIFSIGNALED(st) ? WTERMSIG(st) : -WEXITSTATUS(st), expected_sig);
        }
        return 0;
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        return rt_fail("child_exit", WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st), 0);
    }
    return 0;
}

static int child_b1_tsync_and_stack(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_sigsys;
    sa.sa_flags = SA_SIGINFO;
    if (sigaction(SIGSYS, &sa, NULL) != 0) return 11;

    struct tsync_state s1 = {0, 0, 0}, s2 = {0, 0, 0};
    pthread_t t1, t2;
    if (pthread_create(&t1, NULL, tsync_sibling, &s1) != 0) return 12;
    if (pthread_create(&t2, NULL, tsync_sibling, &s2) != 0) return 13;
    while (!__sync_fetch_and_add(&s1.ready, 0) || !__sync_fetch_and_add(&s2.ready, 0)) sched_yield();

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 14;

    /* Filter 1: block ptrace/mount/reboot/chroot/setns/kexec_load -> EPERM, getuid(102) -> TRAP. */
    struct sock_filter f1[] = {
        { BPF_LD_W_ABS, 0, 0, 0 },
        { BPF_JMP_JEQ, 6, 0, SYS_ptrace },
        { BPF_JMP_JEQ, 5, 0, SYS_mount },
        { BPF_JMP_JEQ, 4, 0, SYS_reboot },
        { BPF_JMP_JEQ, 3, 0, SYS_chroot },
        { BPF_JMP_JEQ, 2, 0, SYS_setns },
        { BPF_JMP_JEQ, 1, 0, SYS_kexec_load },
        { BPF_JMP_JEQ, 1, 2, SYS_getuid },
        { BPF_RET_K,   0, 0, SECCOMP_RET_ERRNO | EPERM },
        { BPF_RET_K,   0, 0, SECCOMP_RET_TRAP | 7 },
        { BPF_RET_K,   0, 0, SECCOMP_RET_ALLOW },
    };
    struct sock_fprog p1 = { (uint16_t)(sizeof(f1) / sizeof(f1[0])), f1 };
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &p1) != 0) return 15;

    __sync_fetch_and_add(&s1.go, 1);
    __sync_fetch_and_add(&s2.go, 1);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    if (!s1.ok || !s2.ok || !check_blocked_six()) return 16;

    /* Trigger SECCOMP_RET_TRAP and verify SIGSYS delivered syscall nr 102. */
    g_sigsys_nr = 0;
    (void)syscall(SYS_getuid);
    if (g_sigsys_nr != SYS_getuid) return 17;

    /* Stack Filter 2 returning SECCOMP_RET_ALLOW for everything: must NOT weaken Filter 1! */
    struct sock_filter f_allow[] = { { BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW } };
    struct sock_fprog p_allow = { 1, f_allow };
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0UL, &p_allow) != 0) return 18;
    if (!check_blocked_six()) return 19;
    return 0;
}

static int child_b2_nr_bypass_errno(void) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 21;
    struct sock_filter f[] = {
        { BPF_LD_W_ABS, 0, 0, 0 },
        { BPF_JMP_JEQ, 3, 0, SYS_getpid },
        { BPF_JMP_JEQ, 2, 0, SYS_exit },
        { BPF_JMP_JEQ, 1, 0, SYS_exit_group },
        { BPF_RET_K,   0, 0, SECCOMP_RET_ERRNO | EACCES },
        { BPF_RET_K,   0, 0, SECCOMP_RET_ALLOW },
    };
    struct sock_fprog prog = { (uint16_t)(sizeof(f) / sizeof(f[0])), f };
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0UL, &prog) != 0) return 22;

    if (syscall(SYS_getpid) <= 0) return 23;
    /* x32 bit (0x40000000 | getpid), negative/u64::MAX, and upper-32-bit spoof (1<<32 | getpid). */
    const unsigned long bad_nrs[3] = {
        0x40000000UL | (unsigned long)SYS_getpid,
        ~0UL,
        (1UL << 32) | (unsigned long)SYS_getpid,
    };
    for (int i = 0; i < 3; ++i) {
        long r;
        __asm__ volatile("syscall" : "=a"(r) : "a"(bad_nrs[i]) : "rcx", "r11", "memory");
        if (r != -EACCES) return 24 + i;
    }
    return 0;
}

static int child_b3_spoof_kill(void) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 31;
    struct sock_filter f[] = {
        { BPF_LD_W_ABS, 0, 0, 0 },
        { BPF_JMP_JEQ, 1, 0, SYS_getpid },
        { BPF_RET_K,   0, 0, SECCOMP_RET_KILL_PROCESS },
        { BPF_RET_K,   0, 0, SECCOMP_RET_ALLOW },
    };
    struct sock_fprog prog = { (uint16_t)(sizeof(f) / sizeof(f[0])), f };
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0UL, &prog) != 0) return 32;
    unsigned long spoof = (1UL << 32) | (unsigned long)SYS_getpid;
    long r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(spoof) : "rcx", "r11", "memory");
    return 33; /* Must never survive */
}

static int child_b4_userns_and_caps(void) {
    /* 1. Enter userns and verify reboot() is denied (must NOT power off host!). */
    if (syscall(SYS_unshare, (unsigned long)CLONE_NEWUSER) != 0) return 41;
    errno = 0;
    if (syscall(SYS_reboot, 0xfee1deadUL, 672274793UL, 0x4321fedcUL, 0UL) != -1 || errno != EPERM) {
        return 42;
    }
    /* 2. Drop all Linux caps and verify re-escalation, unshare(NEWNET), sethostname all fail. */
    struct cap_hdr h = { 0x20080522U, 0 };
    struct cap_data d[2];
    memset(d, 0, sizeof(d));
    if (syscall(SYS_capset, &h, d) != 0) return 43;
    d[0].eff = d[0].prm = 0xffffffffU;
    errno = 0;
    if (syscall(SYS_capset, &h, d) != -1 || errno != EPERM) return 44;
    errno = 0;
    if (syscall(SYS_unshare, (unsigned long)CLONE_NEWNET) != -1 || errno != EPERM) return 45;
    errno = 0;
    if (syscall(SYS_sethostname, "pwned", 5UL) != -1 || errno != EPERM) return 46;
    return 0;
}

static int child_b5_chroot_jail(void) {
    mkdir("/tmp/v1011_jail", 0755);
    if (syscall(SYS_unshare, (unsigned long)CLONE_NEWUSER) != 0) return 51;
    if (syscall(SYS_chroot, "/tmp/v1011_jail") != 0) return 52;
    if (chdir("/") != 0) return 53;
    /* Attempt directory traversal escape to host /etc/motd.txt. */
    int fd = open("../../../../etc/motd.txt", O_RDONLY);
    if (fd >= 0) { close(fd); return 54; }
    /* Drop caps and ensure second chroot escape fails with EPERM. */
    struct cap_hdr h = { 0x20080522U, 0 };
    struct cap_data d[2];
    memset(d, 0, sizeof(d));
    if (syscall(SYS_capset, &h, d) != 0) return 55;
    errno = 0;
    if (syscall(SYS_chroot, "/") != -1 || errno != EPERM) return 56;
    return 0;
}

static int run_surface_b(void) {
    if (run_in_child(child_b1_tsync_and_stack, 0)) return 1;
    if (run_in_child(child_b2_nr_bypass_errno, 0)) return 1;
    if (run_in_child(child_b3_spoof_kill, SIGSYS)) return 1;
    if (run_in_child(child_b4_userns_and_caps, 0)) return 1;
    if (run_in_child(child_b5_chroot_jail, 0)) return 1;
    rmdir("/tmp/v1011_jail");
    printf("V1011 SURFACE_B PASS (TSYNC, x32/u64::MAX/spoof, cumulative stack, userns/caps/chroot)\n");
    fflush(stdout);
    return 0;
}

int main(void) {
    printf("=== FipSOs v10.13.1 RED TEAM / BLUE TEAM PROBE START ===\n");
    fflush(stdout);
    if (run_surface_a()) return 1;
    if (run_surface_b()) return 1;
    if (run_surface_c()) return 1;
    if (run_surface_d()) return 1;
    if (verify_blue_team_telemetry()) return 1;
    printf("V1011_REDTEAM_PROBE_OK\n");
    fflush(stdout);
    return 0;
}
