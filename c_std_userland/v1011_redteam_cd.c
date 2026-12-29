/*
 * FipSOs v10.14.0 - Red Team / Blue Team QA Probe (Part 2: Surfaces C, D & Blue Team Audit)
 * Compiled ONLY under WITH_PROBES=1 (excluded from usb-slim distribution initramfs).
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_memfd_create
#define SYS_memfd_create 319
#endif
#ifndef SYS_rt_sigreturn
#define SYS_rt_sigreturn 15
#endif
#ifndef SYS_mremap
#define SYS_mremap 25
#endif
#ifndef MREMAP_MAYMOVE
#define MREMAP_MAYMOVE 1
#endif

#define BLKFLSBUF            0x1261UL
#define BLKRRPART            0x125FUL
#define DISK_IOCTL_SAVE_NOTE 0xC0104401UL

extern int rt_fail(const char *tag, long got, long expect);

struct rt_stack_t   { uint64_t sp; int32_t flags; uint32_t pad; uint64_t size; };
struct rt_mcontext  { uint64_t gregs[23]; uint64_t fpregs; uint64_t res1[8]; };
struct rt_ucontext  { uint64_t flags; uint64_t link; struct rt_stack_t stack; struct rt_mcontext mc; uint64_t mask; };

static int run_child_expect(int (*fn)(void), int expected_sig) {
    pid_t pid = fork();
    if (pid < 0) return rt_fail("C_fork", pid, 0);
    if (pid == 0) _exit(fn());
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) return rt_fail("C_waitpid", -1, pid);
    if (expected_sig > 0) {
        if (!WIFSIGNALED(st) || WTERMSIG(st) != expected_sig) {
            return rt_fail("C_child_sig", WIFSIGNALED(st) ? WTERMSIG(st) : -WEXITSTATUS(st), expected_sig);
        }
        return 0;
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        return rt_fail("C_child_exit", WIFEXITED(st) ? WEXITSTATUS(st) : -WTERMSIG(st), 0);
    }
    return 0;
}

/* ---------- Surface C.1: W^X + SMP mprotect RW <-> RX race ---------- */
struct wx_race_arg { void *ptr; size_t len; int mode; volatile int err; };

static void *wx_race_worker(void *arg) {
    struct wx_race_arg *a = (struct wx_race_arg *)arg;
    for (int i = 0; i < 400; ++i) {
        int prot = ((i + a->mode) & 1) ? (PROT_READ | PROT_WRITE) : (PROT_READ | PROT_EXEC);
        if (mprotect(a->ptr, a->len, prot) != 0) { a->err = errno; break; }
        if (mprotect(a->ptr, a->len, PROT_READ | PROT_WRITE | PROT_EXEC) != -1 || errno != EACCES) {
            a->err = 999;
            break;
        }
    }
    return NULL;
}

static int child_exec_nx_page(void) {
    uint8_t *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 11;
    p[0] = 0xc3; /* ret */
    void (*fn)(void) = (void (*)(void))p;
    fn(); /* Must trigger #PF NX -> SIGSEGV */
    return 12;
}

static int child_write_rx_remapped(void) {
    uint8_t *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return 21;
    p[0] = 0xc3;
    if (mprotect(p, 4096, PROT_READ | PROT_EXEC) != 0) return 22;
    uint8_t *q = (uint8_t *)syscall(SYS_mremap, p, 4096UL, 8192UL, MREMAP_MAYMOVE, 0UL);
    if ((intptr_t)q < 0) return 23;
    if (mprotect(q, 8192, PROT_READ | PROT_WRITE | PROT_EXEC) != -1 || errno != EACCES) return 24;
    q[0] = 0x90; /* RX page must fault on write -> SIGSEGV */
    return 25;
}

/* ---------- Surface C.2: Forged rt_sigreturn attacks ---------- */
static volatile int g_sanitized_ok = 0;
static void sigreturn_land_sanitized(void) {
    uint64_t rflags = 0;
    __asm__ volatile("pushfq; pop %0" : "=r"(rflags));
    /* Must NOT have IOPL!=0 (bits 12..13) and MUST have IF=1 (bit 9). */
    if ((rflags & (3ULL << 12)) == 0 && (rflags & (1ULL << 9)) != 0) {
        g_sanitized_ok = 1;
    }
    _exit(g_sanitized_ok ? 0 : 77);
}

static void invoke_forged_sigreturn(const struct rt_ucontext *uc) {
    __asm__ volatile(
        "mov %0, %%rsp\n\t"
        "mov $15, %%rax\n\t"
        "syscall\n\t"
        :
        : "r"(uc)
        : "rax", "rcx", "r11", "memory"
    );
    _exit(99);
}

static int child_sigreturn_sanitize_cs_rflags(void) {
    static uint8_t land_stack[4096] __attribute__((aligned(16)));
    static struct rt_ucontext uc;
    memset(&uc, 0, sizeof(uc));
    uc.mc.gregs[15] = (uint64_t)(uintptr_t)(land_stack + sizeof(land_stack) - 8);  /* RSP (SysV entry align) */
    uc.mc.gregs[16] = (uint64_t)(uintptr_t)sigreturn_land_sanitized;             /* RIP */
    uc.mc.gregs[17] = (3ULL << 12);                                               /* IOPL=3, IF=0 */
    uc.mc.gregs[18] = 0x08ULL | (0x10ULL << 48);                                  /* CS=0x08, SS=0x10 */
    invoke_forged_sigreturn(&uc);
    return 78;
}

static int child_sigreturn_ring0_rip(void) {
    static struct rt_ucontext uc;
    memset(&uc, 0, sizeof(uc));
    uc.mc.gregs[15] = (uint64_t)(uintptr_t)&uc;
    uc.mc.gregs[16] = 0xffffffff80000000ULL;
    uc.mc.gregs[17] = 0x202ULL;
    invoke_forged_sigreturn(&uc);
    return 81;
}

static int child_sigreturn_ring0_rsp(void) {
    static struct rt_ucontext uc;
    memset(&uc, 0, sizeof(uc));
    uc.mc.gregs[15] = 0xffff800000001000ULL;
    uc.mc.gregs[16] = (uint64_t)(uintptr_t)sigreturn_land_sanitized;
    uc.mc.gregs[17] = 0x202ULL;
    invoke_forged_sigreturn(&uc);
    return 82;
}

static int child_sigreturn_noncanon_rip(void) {
    static struct rt_ucontext uc;
    memset(&uc, 0, sizeof(uc));
    uc.mc.gregs[15] = (uint64_t)(uintptr_t)&uc;
    uc.mc.gregs[16] = 0x0000800000000000ULL;
    uc.mc.gregs[17] = 0x202ULL;
    invoke_forged_sigreturn(&uc);
    return 83;
}

static int child_sigreturn_bad_mxcsr(void) {
    static uint8_t fpstate[2688] __attribute__((aligned(64)));
    memset(fpstate, 0, sizeof(fpstate));
    /* Reserved high bits in MXCSR (offset 24) must trigger valid_user_image() rejection. */
    uint32_t bad_mxcsr = 0xffff1f80U;
    memcpy(fpstate + 24, &bad_mxcsr, 4);
    static struct rt_ucontext uc;
    memset(&uc, 0, sizeof(uc));
    uc.mc.gregs[15] = (uint64_t)(uintptr_t)&uc;
    uc.mc.gregs[16] = (uint64_t)(uintptr_t)sigreturn_land_sanitized;
    uc.mc.gregs[17] = 0x202ULL;
    uc.mc.fpregs = (uint64_t)(uintptr_t)fpstate;
    invoke_forged_sigreturn(&uc);
    return 84;
}

/* ---------- Surface C.3: Bounded local exhaustion (HandleTable, /tmp OOM, fork burst) ---------- */
static int child_exhaust_handles(void) {
    static int fds[4500];
    int n = 0, hit_emfile = 0;
    for (int i = 0; i < 4500 && n < 4498; ++i) {
        int fd = -1;
        if ((i & 3) == 0) {
            fd = open("/dev/null", O_RDONLY);
        } else if ((i & 3) == 1) {
            int p[2];
            if (pipe(p) == 0) {
                fds[n++] = p[0];
                fd = p[1];
            }
        } else if ((i & 3) == 2) {
            fd = socket(AF_UNIX, SOCK_STREAM, 0);
        } else {
            fd = (int)syscall(SYS_memfd_create, "v1011_mfd", 0U);
        }
        if (fd < 0) {
            if (errno == EMFILE || errno == ENFILE) { hit_emfile = 1; break; }
            return 91;
        }
        fds[n++] = fd;
    }
    for (int i = 0; i < n; ++i) close(fds[i]);
    return hit_emfile ? 0 : 92;
}

static int child_exhaust_tmp_oom(void) {
    int fd = open("/tmp/v1011_oom_test.bin", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 93;
    static uint8_t blk[65536];
    memset(blk, 0xa5, sizeof(blk));
    int hit_oom = 0;
    /* Write up to 512 MiB; on 512 MiB VM the dynamic paged VMO reserve must trigger -ENOMEM. */
    for (int i = 0; i < 8192; ++i) {
        ssize_t w = write(fd, blk, sizeof(blk));
        if (w > 0) continue;
        if (w < 0 && (errno == ENOMEM || errno == ENOSPC || errno == EFBIG)) {
            hit_oom = 1;
            break;
        }
        close(fd);
        unlink("/tmp/v1011_oom_test.bin");
        return 94;
    }
    close(fd);
    unlink("/tmp/v1011_oom_test.bin");
    return hit_oom ? 0 : 95;
}

static int child_fork_burst(void) {
    pid_t pids[64];
    int spawned = 0, hit_limit = 0;
    for (int i = 0; i < 64; ++i) {
        pid_t p = fork();
        if (p == 0) {
            usleep(40000);
            _exit(0);
        }
        if (p < 0) {
            if (errno == EAGAIN || errno == ENOMEM) { hit_limit = 1; break; }
            return 96;
        }
        pids[spawned++] = p;
    }
    for (int i = 0; i < spawned; ++i) {
        int st = 0;
        waitpid(pids[i], &st, 0);
    }
    return (spawned > 0 && (hit_limit || spawned == 64)) ? 0 : 97;
}

int run_surface_c(void) {
    /* 1. Direct W+X mmap & mprotect denials. */
    void *bad = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (bad != MAP_FAILED || errno != EACCES) return rt_fail("C_mmap_wx", (long)(intptr_t)bad, -EACCES);

    void *race_mem = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (race_mem == MAP_FAILED) return rt_fail("C_mmap_race", -1, 0);
    if (mprotect(race_mem, 16384, PROT_READ | PROT_WRITE | PROT_EXEC) != -1 || errno != EACCES) {
        munmap(race_mem, 16384);
        return rt_fail("C_mprotect_wx", -1, -EACCES);
    }

    struct wx_race_arg a1 = { race_mem, 16384, 0, 0 };
    struct wx_race_arg a2 = { race_mem, 16384, 1, 0 };
    pthread_t t1, t2;
    if (pthread_create(&t1, NULL, wx_race_worker, &a1) != 0) return rt_fail("C_race_t1", -1, 0);
    if (pthread_create(&t2, NULL, wx_race_worker, &a2) != 0) return rt_fail("C_race_t2", -1, 0);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    munmap(race_mem, 16384);
    if (a1.err || a2.err) return rt_fail("C_race_err", a1.err ? a1.err : a2.err, 0);

    if (run_child_expect(child_exec_nx_page, SIGSEGV)) return 1;
    if (run_child_expect(child_write_rx_remapped, SIGSEGV)) return 1;

    /* 2. Malicious rt_sigreturn vectors. */
    if (run_child_expect(child_sigreturn_sanitize_cs_rflags, 0)) return 1;
    if (run_child_expect(child_sigreturn_ring0_rip, SIGSEGV)) return 1;
    if (run_child_expect(child_sigreturn_ring0_rsp, SIGSEGV)) return 1;
    if (run_child_expect(child_sigreturn_noncanon_rip, SIGSEGV)) return 1;
    if (run_child_expect(child_sigreturn_bad_mxcsr, SIGSEGV)) return 1;

    /* 3. Bounded exhaustion (HandleTable, /tmp paged OOM, fork burst). */
    if (run_child_expect(child_exhaust_handles, 0)) return 1;
    if (run_child_expect(child_exhaust_tmp_oom, 0)) return 1;
    if (run_child_expect(child_fork_burst, 0)) return 1;

    printf("V1011 SURFACE_C PASS (W^X + SMP race, forged rt_sigreturn, Handle/OOM/fork DoS contained)\n");
    fflush(stdout);
    return 0;
}

/* ==================== SURFACE D: Live RO Persistence Attack ==================== */
static int expect_ro_deny(const char *tag, int rc) {
    if (rc == -1 && (errno == EROFS || errno == EACCES || errno == EPERM || errno == EBADF)) return 0;
    return rt_fail(tag, rc, -EROFS);
}

int run_surface_d(void) {
    const char *ro_targets[] = {
        "/mnt/nvme0/redteam_pwn.txt",
        "/mnt/fat0/redteam_pwn.txt",
        "/mnt/ext2/redteam_pwn.txt",
    };
    for (size_t i = 0; i < 3; ++i) {
        const char *p = ro_targets[i];
        errno = 0;
        if (expect_ro_deny("D_open_creat", open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644))) return 1;
        errno = 0;
        if (expect_ro_deny("D_mkdir", mkdir(p, 0755))) return 1;
        errno = 0;
        if (expect_ro_deny("D_truncate", truncate(p, 64))) return 1;
        errno = 0;
        if (expect_ro_deny("D_unlink", unlink(p))) return 1;
        errno = 0;
        if (expect_ro_deny("D_symlink", symlink("/etc/motd.txt", p))) return 1;
    }

    /* Existing RO files/dirs: chmod, chown, utimensat, rename, unlink, link must all fail -EROFS. */
    const char *ro_existing[] = { "/mnt/nvme0", "/mnt/fat0", "/mnt/ext2" };
    for (size_t i = 0; i < 3; ++i) {
        const char *d = ro_existing[i];
        errno = 0;
        if (expect_ro_deny("D_chmod", chmod(d, 0777))) return 1;
        errno = 0;
        if (expect_ro_deny("D_chown", chown(d, 0, 0))) return 1;
        errno = 0;
        if (expect_ro_deny("D_utimensat", (int)syscall(SYS_utimensat, AT_FDCWD, d, 0L, 0L))) return 1;
    }
    errno = 0;
    if (expect_ro_deny("D_rename_nvme", rename("/mnt/nvme0/usb_seed.txt", "/mnt/nvme0/pwn.txt"))) return 1;
    errno = 0;
    if (expect_ro_deny("D_rename_fat0", rename("/mnt/fat0/usb_seed.txt", "/mnt/fat0/pwn.txt"))) return 1;
    errno = 0;
    if (expect_ro_deny("D_rename_ext2", rename("/mnt/ext2/origin", "/mnt/ext2/pwn"))) return 1;
    errno = 0;
    if (expect_ro_deny("D_link_ext2", link("/mnt/ext2/origin", "/mnt/ext2/hard_pwn"))) return 1;
    errno = 0;
    if (expect_ro_deny("D_unlink_ext2", unlink("/mnt/ext2/origin"))) return 1;

    /* Internal raw block devices (/dev/sda, /dev/nvme0n1): O_WRONLY/O_RDWR, ioctls, chmod, fsync. */
    const char *bdevs[] = { "/dev/sda", "/dev/nvme0n1" };
    for (size_t i = 0; i < 2; ++i) {
        errno = 0;
        if (expect_ro_deny("D_bdev_wronly", open(bdevs[i], O_WRONLY))) return 1;
        errno = 0;
        if (expect_ro_deny("D_bdev_rdwr", open(bdevs[i], O_RDWR))) return 1;
        errno = 0;
        if (expect_ro_deny("D_bdev_chmod", chmod(bdevs[i], 0666))) return 1;
        int ro_fd = open(bdevs[i], O_RDONLY);
        if (ro_fd >= 0) {
            errno = 0;
            if (expect_ro_deny("D_bdev_write_rofd", (int)write(ro_fd, "PWN!", 4))) { close(ro_fd); return 1; }
            errno = 0;
            if (expect_ro_deny("D_bdev_blkrrpart", ioctl(ro_fd, BLKRRPART, 0))) { close(ro_fd); return 1; }
            errno = 0;
            if (expect_ro_deny("D_bdev_blkflsbuf", ioctl(ro_fd, BLKFLSBUF, 0))) { close(ro_fd); return 1; }
            /* fsync on RO fd must issue zero hardware flushes (verified by QMP outside). */
            (void)fsync(ro_fd);
            close(ro_fd);
        }
    }

    int ctl = open("/dev/fipsos_ctl", O_RDWR);
    if (ctl >= 0) {
        errno = 0;
        if (expect_ro_deny("D_ctl_save_note", ioctl(ctl, DISK_IOCTL_SAVE_NOTE, 0))) { close(ctl); return 1; }
        close(ctl);
    }

    printf("V1011 SURFACE_D PASS (100%% Live RO denials on NVMe/FAT0/ext2/bdevs/ctl)\n");
    fflush(stdout);
    return 0;
}

/* ==================== BLUE TEAM TELEMETRY VERIFICATION ==================== */
static ssize_t slurp(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t n = 0;
    while (n + 1 < cap) {
        ssize_t r = read(fd, buf + n, cap - 1 - n);
        if (r <= 0) break;
        n += (size_t)r;
    }
    close(fd);
    buf[n] = '\0';
    return (ssize_t)n;
}

int verify_blue_team_telemetry(void) {
    static char sec[8192];
    static char cr[4096];
    if (slurp("/proc/fipsos/security", sec, sizeof(sec)) <= 0) return rt_fail("BT_sec_read", -1, 1);
    if (slurp("/proc/fipsos/crashes", cr, sizeof(cr)) <= 0) return rt_fail("BT_crash_read", -1, 1);

    /* Never leak raw Ring 0 pointers in security telemetry or crash diagnostics. */
    if (strstr(sec, "0xffff") || strstr(cr, "0xffff")) return rt_fail("BT_kptr_leak", 1, 0);
    if (!strstr(sec, "\"live_ro\":true")) return rt_fail("BT_live_ro", 0, 1);
    if (!strstr(sec, "\"wx_strict\":true")) return rt_fail("BT_wx_strict", 0, 1);
    if (!strstr(sec, "\"LIVE_RO\"")) return rt_fail("BT_live_ro_ev", 0, 1);
    if (!strstr(cr, "PF_NX")) return rt_fail("BT_crash_pfnx", 0, 1);
    if (!strstr(cr, "SECCOMP_KILL")) return rt_fail("BT_crash_seccomp", 0, 1);
    if (!strstr(cr, "SIGRETURN_REJECT")) return rt_fail("BT_crash_sigret", 0, 1);

    printf("V1011 BLUETEAM_TELEMETRY PASS (Live RO, W^X, PF_NX, SECCOMP_KILL, SIGRETURN_REJECT, 0 kptr leaks)\n");
    fflush(stdout);
    return 0;
}
