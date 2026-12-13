/*
 * FipSOs v9.7 Hardening Probe (/bin/v97_hardening_probe.elf)
 * Validates:
 *   1) Ring 3 -> Ring 0 syscalls with DF=1 (std; syscall; cld)
 *   2) User #GP fault delivers SIGSEGV (11), not SIGPIPE (13)
 *   3) Unknown ioctl on regular files returns -ENOTTY (-25)
 *   4) ext2 unlink-while-open reads cleanly and closes without SpinLock deadlock
 *   5) Admin ioctls rejected on fd=0 (-ENOTTY) + bounded OOB /dev/shm/io_ring check
 *   6) --container-probe / --container-alpine validates container isolation boundaries
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define VMO_RING_MAGIC         0x564D4F52U
#define VMO_RING_QUEUE_DEPTH   32U
#define VMO_RING_OP_NOP        0U
#define VMO_RING_OP_3D_XFORM   2U
#define VMO_RING_OP_MEM_CRC    4U

struct VmoSqEntry {
    uint32_t opcode;
    uint32_t flags;
    uint64_t user_data;
    uint64_t buffer_offset;
    uint32_t len;
    uint32_t reserved;
};

struct VmoCqEntry {
    uint64_t user_data;
    int32_t  result;
    uint32_t flags;
};

struct VmoRingHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t sq_size;
    uint32_t cq_size;
    uint32_t sq_head;
    uint32_t sq_tail;
    uint32_t cq_head;
    uint32_t cq_tail;
    uint32_t flags;
    uint32_t reserved;
};

static int fail(const char *msg) {
    printf("[v97_probe] FAIL: %s (errno=%d)\n", msg, errno);
    return 1;
}

static long syscall_df1_1(long nr, long a1, uint64_t *flags_out) {
    long ret = 0;
    uint64_t rf = 0;
    __asm__ volatile(
        "std\n\t"
        "syscall\n\t"
        "pushfq\n\t"
        "popq %1\n\t"
        "cld\n\t"
        : "=a"(ret), "=r"(rf)
        : "0"(nr), "D"(a1)
        : "rcx", "r11", "memory"
    );
    if (flags_out) {
        *flags_out = rf;
    }
    return ret;
}

static long syscall_df1_3(long nr, long a1, long a2, long a3) {
    long ret = 0;
    __asm__ volatile(
        "std\n\t"
        "syscall\n\t"
        "cld\n\t"
        : "=a"(ret)
        : "0"(nr), "D"(a1), "S"(a2), "d"(a3)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static int check_df1_syscalls(void) {
    uint64_t rf = 0;
    long pid = syscall_df1_1(SYS_getpid, 0, &rf);
    if (pid <= 0) {
        return fail("DF=1 SYS_getpid failed");
    }

    struct {
        uint64_t lo;
        struct utsname uts;
        uint64_t hi;
    } ubox;
    memset(&ubox, 0, sizeof(ubox));
    ubox.lo = 0x1122334455667788ULL;
    ubox.hi = 0x8877665544332211ULL;
    long urc = syscall_df1_1(SYS_uname, (long)&ubox.uts, &rf);
    if (urc != 0 || ubox.lo != 0x1122334455667788ULL ||
        ubox.hi != 0x8877665544332211ULL ||
        strncmp(ubox.uts.sysname, "FipSOs", 6) != 0) {
        return fail("DF=1 SYS_uname corrupted stack or failed");
    }

    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) {
        return fail("pipe for DF=1 failed");
    }
    static const char kMsg[] = "FIPSOS_V97_DF1_PIPE_FORWARD_COPY";
    long w = syscall_df1_3(SYS_write, pfd[1], (long)kMsg, (long)(sizeof(kMsg) - 1));
    struct {
        uint64_t lo;
        char buf[48];
        uint64_t hi;
    } rbox;
    memset(&rbox, 0, sizeof(rbox));
    rbox.lo = 0xCAFEBABE12345678ULL;
    rbox.hi = 0xDEADBEEF87654321ULL;
    long r = syscall_df1_3(SYS_read, pfd[0], (long)rbox.buf, (long)(sizeof(kMsg) - 1));
    close(pfd[0]);
    close(pfd[1]);
    if (w != (long)(sizeof(kMsg) - 1) || r != w ||
        rbox.lo != 0xCAFEBABE12345678ULL || rbox.hi != 0xDEADBEEF87654321ULL ||
        memcmp(rbox.buf, kMsg, (size_t)w) != 0) {
        return fail("DF=1 pipe copy mismatch");
    }
    printf("[v97_probe] PASS 1/5 df1_syscall (pid=%ld rel=%s)\n", pid, ubox.uts.release);
    return 0;
}

static int check_gp_sigsegv(void) {
    fflush(stdout);
    fflush(stderr);
    pid_t child = fork();
    if (child < 0) {
        return fail("fork for #GP test failed");
    }
    if (child == 0) {
        __asm__ volatile("cli\n\tud2\n\t" ::: "memory");
        _exit(99);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        return fail("waitpid for #GP child failed");
    }
    if (!WIFSIGNALED(status) || WTERMSIG(status) != 11) {
        printf("[v97_probe] FAIL gp_sigsegv: status=0x%x signaled=%d sig=%d\n",
               status, WIFSIGNALED(status), WTERMSIG(status));
        return 1;
    }
    printf("[v97_probe] PASS 2/5 gp_sigsegv (sig=%d)\n", WTERMSIG(status));
    return 0;
}

static int check_unknown_ioctl_enotty(void) {
    int fd = open("/etc/motd.txt", O_RDONLY);
    if (fd < 0) {
        return fail("open /etc/motd.txt failed");
    }
    errno = 0;
    long rc = ioctl(fd, 0xDEAD1234UL, 0UL);
    int err = errno;
    close(fd);
    if (rc != -1 || err != ENOTTY) {
        printf("[v97_probe] FAIL unknown_ioctl: rc=%ld errno=%d\n", rc, err);
        return 1;
    }
    printf("[v97_probe] PASS 3/5 unknown_ioctl_enotty (errno=%d)\n", err);
    return 0;
}

static int check_ext2_unlink_while_open(void) {
    const char *path = "/mnt/ext2/v97_unlk.tmp";
    const char *payload = "FIPSOS_V97_UNLINK_OPEN_OK";
    size_t plen = strlen(payload);
    (void)unlink(path);

    int fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) {
        return fail("open ext2 temp file failed");
    }
    if (write(fd, payload, plen) != (ssize_t)plen) {
        close(fd);
        (void)unlink(path);
        return fail("write ext2 temp file failed");
    }
    if (unlink(path) != 0) {
        close(fd);
        return fail("unlink ext2 while open failed");
    }
    char rbuf[64];
    memset(rbuf, 0, sizeof(rbuf));
    if (lseek(fd, 0, SEEK_SET) != 0 || read(fd, rbuf, sizeof(rbuf)) != (ssize_t)plen ||
        memcmp(rbuf, payload, plen) != 0) {
        close(fd);
        return fail("read unlinked open ext2 inode failed");
    }
    if (close(fd) != 0) {
        return fail("close unlinked ext2 inode failed");
    }
    errno = 0;
    int reopen = open(path, O_RDONLY);
    if (reopen >= 0 || errno != ENOENT) {
        if (reopen >= 0) close(reopen);
        return fail("unlinked ext2 path still visible after close");
    }
    printf("[v97_probe] PASS 4/5 ext2_unlink_while_open\n");
    return 0;
}

static int check_host_admin_reject_and_ipc(void) {
    static const unsigned long admin_cmds[] = {
        0xC010530CUL, /* FIPSOS_IOCTL_FIREWALL_CTL */
        0xC0105003UL, /* VFS_IOCTL_TASK_CONTROL */
        0xC010530AUL, /* FIPSOS_IOCTL_BOOTCFG_CTL */
        0xC0105309UL, /* FIPSOS_IOCTL_NETCFG_CTL */
        0xC0105307UL, /* FIPSOS_IOCTL_CONTAINER_CTL */
        0xC0105304UL, /* FIPSOS_IOCTL_LIVE_KERNEL_TELEMETRY */
    };
    uint8_t dummy[800];
    memset(dummy, 0, sizeof(dummy));
    for (size_t i = 0; i < sizeof(admin_cmds) / sizeof(admin_cmds[0]); ++i) {
        errno = 0;
        long rc = ioctl(0, admin_cmds[i], dummy);
        if (rc != -1 || errno != ENOTTY) {
            printf("[v97_probe] FAIL fd0_admin_reject cmd=0x%lx rc=%ld errno=%d\n",
                   admin_cmds[i], rc, errno);
            return 1;
        }
    }

    int rfd = open("/dev/shm/io_ring", O_RDWR);
    if (rfd < 0) {
        return fail("open /dev/shm/io_ring failed");
    }
    void *mem = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
    if (mem == MAP_FAILED) {
        close(rfd);
        return fail("mmap /dev/shm/io_ring failed");
    }
    volatile struct VmoRingHeader *hdr = (volatile struct VmoRingHeader *)mem;
    if (hdr->magic != VMO_RING_MAGIC) {
        munmap(mem, 65536);
        close(rfd);
        return fail("io_ring bad magic");
    }
    volatile struct VmoSqEntry *sqes = (volatile struct VmoSqEntry *)((char *)mem + 64);
    volatile struct VmoCqEntry *cqes = (volatile struct VmoCqEntry *)((char *)mem + 64 + 32 * sizeof(struct VmoSqEntry));

    uint32_t tail = __atomic_load_n(&hdr->sq_tail, __ATOMIC_ACQUIRE);
    uint32_t cq_head = __atomic_load_n(&hdr->cq_head, __ATOMIC_ACQUIRE);

    uint32_t i0 = tail % VMO_RING_QUEUE_DEPTH;
    sqes[i0].opcode = VMO_RING_OP_3D_XFORM;
    sqes[i0].flags = 0;
    sqes[i0].user_data = 0x9702ULL;
    sqes[i0].buffer_offset = UINT64_MAX;
    sqes[i0].len = 24U;
    tail++;

    uint32_t i1 = tail % VMO_RING_QUEUE_DEPTH;
    sqes[i1].opcode = VMO_RING_OP_MEM_CRC;
    sqes[i1].flags = 0;
    sqes[i1].user_data = 0x9704ULL;
    sqes[i1].buffer_offset = 65536 - 2048 - 255;
    sqes[i1].len = 256U;
    tail++;

    // Exactly ending at the mapping limit, including subnormals and NaNs.
    const uint32_t inputs[] = {0, 0x80000000U, 1, 11, 0x807fffffU, 0x00800000U,
        0x3f800000U, 0x7f7fffffU, 0xff800000U, 0x7fa00001U, 0x7fc00002U, 0x00400000U};
    const size_t start = 65536 - sizeof(inputs);
    memcpy((char *)mem + start, inputs, sizeof(inputs));
    sqes[tail++ % VMO_RING_QUEUE_DEPTH] = (struct VmoSqEntry){
        VMO_RING_OP_3D_XFORM, 0, 0x9710, start - 2048, sizeof(inputs), 0};
    sqes[tail++ % VMO_RING_QUEUE_DEPTH] = (struct VmoSqEntry){
        VMO_RING_OP_3D_XFORM, 0, 0x9711, 0, 13, 0};
    __atomic_store_n(&hdr->sq_tail, tail, __ATOMIC_RELEASE);

    unsigned seen = 0;
    struct timespec ts = {0, 2000000L};
    for (int iter = 0; iter < 500 && seen != 15; ++iter) {
        uint32_t cq_tail = __atomic_load_n(&hdr->cq_tail, __ATOMIC_ACQUIRE);
        while (cq_head != cq_tail) {
            uint32_t cidx = cq_head % VMO_RING_QUEUE_DEPTH;
            uint64_t ud = cqes[cidx].user_data;
            int32_t res = cqes[cidx].result;
            if (ud == 0x9710 && res == (int32_t)sizeof(inputs)) {
                seen |= 8;
            } else if (ud == 0x9702 || ud == 0x9704 || ud == 0x9711) {
                if (res != -22) {
                    munmap(mem, 65536);
                    close(rfd);
                    return fail("io_ring OOB entry was not rejected with -EINVAL");
                }
                seen |= ud == 0x9702 ? 1U : ud == 0x9704 ? 2U : 4U;
            }
            cq_head++;
        }
        __atomic_store_n(&hdr->cq_head, cq_head, __ATOMIC_RELEASE);
        if (seen != 15) {
            nanosleep(&ts, NULL);
        }
    }

    for (size_t i = 0; i < sizeof(inputs) / sizeof(*inputs); i++) {
        uint32_t got, expected;
        float value;
        memcpy(&got, (char *)mem + start + 4*i, 4);
        memcpy(&value, &inputs[i], 4);
        value *= 1.05f;
        memcpy(&expected, &value, 4);
        if (got != expected) {
            printf("[v97_probe] transform %zu: got %x expected %x\n", i, got, expected);
            munmap(mem, 65536);
            close(rfd);
            return 1;
        }
    }

    for (uint32_t k = 0; k < VMO_RING_QUEUE_DEPTH; ++k) {
        sqes[k].opcode = VMO_RING_OP_NOP;
        sqes[k].flags = 0;
        sqes[k].user_data = 0x97000ULL + k;
        sqes[k].buffer_offset = 0;
        sqes[k].len = 0;
    }
    uint32_t burst_tail = tail + 40U;
    __atomic_store_n(&hdr->sq_tail, burst_tail, __ATOMIC_RELEASE);
    for (int iter = 0; iter < 500; ++iter) {
        uint32_t sh = __atomic_load_n(&hdr->sq_head, __ATOMIC_ACQUIRE);
        if (sh == burst_tail) {
            break;
        }
        nanosleep(&ts, NULL);
    }
    uint32_t final_sq_head = __atomic_load_n(&hdr->sq_head, __ATOMIC_ACQUIRE);
    uint32_t final_cq_tail = __atomic_load_n(&hdr->cq_tail, __ATOMIC_ACQUIRE);
    __atomic_store_n(&hdr->cq_head, final_cq_tail, __ATOMIC_RELEASE);
    munmap(mem, 65536);
    close(rfd);

    if (seen != 15 || final_sq_head != burst_tail) {
        return fail("io_ring bounded drain or OOB verification timed out");
    }
    printf("[v97_probe] PASS 5/5 admin_fd0_enotty + ipc_oob_bounded\n");
    return 0;
}

static int check_container_isolation(int is_alpine) {
    errno = 0;
    int ctl = open("/dev/fipsos_ctl", O_RDONLY);
    if (ctl >= 0 || (errno != EPERM && errno != EACCES && errno != ENOENT)) {
        if (ctl >= 0) close(ctl);
        return fail("container opened /dev/fipsos_ctl unexpectedly");
    }

    if (!is_alpine) {
        struct {
            const char *path;
            int flags;
        } trunc_cases[] = {
            {"/bin/busybox", O_WRONLY | O_TRUNC},
            {"/bin/busybox", O_RDONLY | O_TRUNC},
            {"/lib/ld-fipsos.so", O_WRONLY | O_TRUNC},
        };
        for (size_t i = 0; i < sizeof(trunc_cases) / sizeof(trunc_cases[0]); ++i) {
            errno = 0;
            int fd = open(trunc_cases[i].path, trunc_cases[i].flags);
            if (fd >= 0 || (errno != EACCES && errno != EROFS && errno != EPERM)) {
                if (fd >= 0) close(fd);
                printf("[v97_container_probe] FAIL O_TRUNC %s fd=%d errno=%d\n",
                       trunc_cases[i].path, fd, errno);
                return 1;
            }
        }
    }

    static const unsigned long admin_cmds[] = {
        0xC010530CUL, /* FIREWALL_CTL */
        0xC0105309UL, /* NETCFG_CTL */
        0xC010530AUL, /* BOOTCFG_CTL */
        0xC0105307UL, /* CONTAINER_CTL */
        0xC0105003UL, /* TASK_CONTROL */
        0xC0105304UL, /* LIVE_KERNEL_TELEMETRY */
    };
    uint8_t dummy[800];
    memset(dummy, 0, sizeof(dummy));
    for (size_t i = 0; i < sizeof(admin_cmds) / sizeof(admin_cmds[0]); ++i) {
        for (int fd = 0; fd <= 1; ++fd) {
            errno = 0;
            long rc = ioctl(fd, admin_cmds[i], dummy);
            if (rc != -1 || (errno != ENOTTY && errno != EPERM && errno != EACCES)) {
                printf("[v97_container_probe] FAIL admin ioctl fd=%d cmd=0x%lx rc=%ld errno=%d\n",
                       fd, admin_cmds[i], rc, errno);
                return 1;
            }
        }
    }

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return fail("container socket failed");
    }
    uint16_t port = 18080;
    errno = 0;
    int sopt = setsockopt(sock, SOL_SOCKET, 0x4648, &port, sizeof(port));
    int serr = errno;
    close(sock);
    if (sopt != -1 || (serr != EPERM && serr != EACCES)) {
        printf("[v97_container_probe] FAIL setsockopt(0x4648) rc=%d errno=%d\n", sopt, serr);
        return 1;
    }

    int ep = epoll_create1(0);
    if (ep < 0) {
        return fail("container epoll_create1 failed");
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    int alias = dup(ep);
    if (alias < 0 || epoll_ctl(ep, EPOLL_CTL_ADD, alias, &ev) != -1 || errno != EINVAL) {
        if (alias >= 0) close(alias);
        close(ep);
        return fail("epoll accepted alias of itself");
    }
    close(alias);
    int foreign_fds[2] = {5, 99};
    for (size_t i = 0; i < 2; ++i) {
        errno = 0;
        if (ioctl(foreign_fds[i], TCGETS, dummy) != -1 || errno != EBADF) {
            close(ep);
            return fail("TTY ioctl did not reject foreign fd");
        }
        errno = 0;
        int rc = epoll_ctl(ep, EPOLL_CTL_ADD, foreign_fds[i], &ev);
        if (rc != -1 || errno != EBADF) {
            close(ep);
            printf("[v97_container_probe] FAIL epoll foreign fd=%d rc=%d errno=%d\n",
                   foreign_fds[i], rc, errno);
            return 1;
        }
    }
    close(ep);
    printf("[v97_container_probe] ALL_PASS\n");
    return 0;
}

static int cmd_stat_check(const char *path) {
    struct stat st;
    memset(&st, 0, sizeof(st));
    if (stat(path, &st) != 0 || st.st_size <= 0) {
        return fail("stat failed");
    }
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return fail("open read check failed");
    }
    uint8_t hdr[16] = {0};
    ssize_t n = read(fd, hdr, sizeof(hdr));
    close(fd);
    if (n != 16 || hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') {
        return fail("ELF header check failed");
    }
    printf("[v97_stat] path=%s size=%lld elf_ok=1\n", path, (long long)st.st_size);
    return 0;
}

static int cmd_stage_copy(const char *src_path, const char *dst_path) {
    int in_fd = open(src_path, O_RDONLY);
    if (in_fd < 0) {
        return fail("open self probe failed");
    }
    int out_fd = open(dst_path, O_CREAT | O_WRONLY | O_TRUNC, 0755);
    if (out_fd < 0) {
        close(in_fd);
        return fail("open stage dst failed");
    }
    uint8_t buf[4096];
    ssize_t n;
    while ((n = read(in_fd, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out_fd, buf + off, (size_t)(n - off));
            if (w <= 0) {
                close(in_fd);
                close(out_fd);
                return fail("write stage dst failed");
            }
            off += w;
        }
    }
    close(in_fd);
    close(out_fd);
    if (n < 0) return fail("read self probe failed");
    printf("[v97_stage] dst=%s ok=1\n", dst_path);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "--stat") == 0) {
        return cmd_stat_check(argv[2]);
    }
    if (argc >= 3 && strcmp(argv[1], "--stage") == 0) {
        return cmd_stage_copy("/bin/v97_hardening_probe.elf", argv[2]);
    }
    if (argc >= 2 && strcmp(argv[1], "--container-probe") == 0) {
        return check_container_isolation(0);
    }
    if (argc >= 2 && strcmp(argv[1], "--container-alpine") == 0) {
        return check_container_isolation(1);
    }
    if (check_df1_syscalls() != 0) return 1;
    if (check_gp_sigsegv() != 0) return 1;
    if (check_unknown_ioctl_enotty() != 0) return 1;
    if (check_ext2_unlink_while_open() != 0) return 1;
    if (check_host_admin_reject_and_ipc() != 0) return 1;
    printf("[v97_probe] ALL_PASS\n");
    return 0;
}
