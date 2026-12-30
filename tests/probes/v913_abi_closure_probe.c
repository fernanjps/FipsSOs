/*
 * FipSOs v9.13 Layers 1–2 Audit Closure Probe
 * (/bin/v913_abi_closure_probe.elf, WITH_PROBES=1 only)
 *
 * Validates:
 *   1. Direct FAT32 >64 KiB (256 KiB) streaming R/W, real cross-process flock(),
 *      and 120 LFN files with identical long prefix (zero FIPS~99 collisions).
 *   2. Dynamic /proc/self/fd/<N>, /proc/self/{cmdline,status,maps}, /proc/<pid>/status,
 *      evdev ioctl(EVIOCGRAB / EVIOCSCLOCKID), and O_RDONLY write rejection on /dev/sda.
 *   3. Containers & Cgroups: memory quota enforcement across /tmp, file_mmap, and VMO,
 *      isolated /proc/self/fd + hidden host PIDs, host PTY & ServiceListener isolation,
 *      and single-attempt `docker rm -f` on a running container.
 *   4. Lossless cap_ipc CHAN_MSG_RECV: -EMSGSIZE preserves message for next valid read.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SYS_FIPS_CAP              501L
#define FIPS_CAP_CHAN_CREATE      5L
#define FIPS_CAP_CLOSE            8L
#define FIPS_CAP_COUNT            9L
#define FIPS_CAP_CREATE_PAGED_VMO 10L
#define FIPS_CAP_MAP_VMO          11L
#define FIPS_CAP_UNMAP_VMO        12L
#define FIPS_CAP_CHAN_MSG_SEND    13L
#define FIPS_CAP_CHAN_MSG_RECV    14L
#define FIPS_CAP_SVC_REGISTER     15L
#define FIPS_CAP_SVC_CONNECT      17L

#define RIGHT_READ                (1UL << 0)
#define RIGHT_WRITE               (1UL << 1)

#define EVIOCGRAB_REQ             0x40044590UL
#define EVIOCSCLOCKID_REQ         0x400445A0UL
#define TIOCGPTN_REQ              0x80045430UL
#define TIOCSPTLCK_REQ            0x40045431UL

#define BIG_FILE_BYTES            (256 * 1024)
#define LFN_COUNT                 120

struct ChanMsgDesc {
    uint64_t data_ptr;
    uint32_t data_len;
    uint32_t data_cap;
    uint32_t handles[4];
    uint32_t handle_count;
    uint32_t atten_rights;
    uint64_t reserved;
};
_Static_assert(sizeof(struct ChanMsgDesc) == 48, "ChanMsgDesc ABI mismatch");

static inline long raw_sc6(long n, long a0, long a1, long a2, long a3, long a4, long a5) {
    long ret = syscall(n, a0, a1, a2, a3, a4, a5);
    return ret == -1 ? -errno : ret;
}

static int fail(const char *msg, long code) {
    printf("[v913_probe] FAIL: %s (code=%ld errno=%d)\n", msg, code, errno);
    fflush(stdout);
    return 1;
}

static uint8_t pattern_byte(size_t off) {
    return (uint8_t)(((off >> 12) * 37U + (off & 0xFFU)) ^ 0x5AU);
}

static int run_cmd(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -errno;
    if (pid == 0) {
        execv(argv[0], argv);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid) return -ECHILD;
    if (!WIFEXITED(st)) return -1;
    return WEXITSTATUS(st);
}

static ssize_t read_file_text(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = read(fd, buf + total, cap - 1 - total);
        if (n <= 0) break;
        total += (size_t)n;
    }
    close(fd);
    buf[total] = '\0';
    return (ssize_t)total;
}

/* ======================== CHECK 1: FAT32 DIRECT + FLOCK + 120 LFN ======================== */
static int test_1_fat32_direct_flock_lfn(void) {
    const char *big_path = "/mnt/fat0/v913_big256k.bin";
    const char *lfn_dir = "/mnt/fat0/v913_lfn_dir";
    int fd = open(big_path, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return fail("open FAT32 256 KiB file failed", fd);

    if (flock(fd, LOCK_EX | LOCK_NB)) return fail("lock before first allocation", errno);
    int peer = open(big_path, O_RDWR);
    if (peer < 0 || pwrite(peer, "xyz", 3, 4095) != 3)
        return fail("unaligned first allocation", errno);
    int later = open(big_path, O_RDWR);
    if (later < 0 || flock(later, LOCK_EX | LOCK_NB) != -1 || errno != EAGAIN)
        return fail("lost flock on first cluster promotion", errno);
    char edge[6];
    if (ftruncate(peer, 4096) || ftruncate(peer, 4099) ||
        pread(fd, edge, sizeof edge, 4093) != 6 || memcmp(edge, "\0\0x\0\0\0", 6))
        return fail("truncate and zero extension", errno);
    if (ftruncate(peer, 0) || flock(later, LOCK_EX | LOCK_NB) != -1 || errno != EAGAIN)
        return fail("lost flock on zero truncate", errno);
    close(peer);
    close(later);
    uint8_t chunk[4096];
    for (size_t off = 0; off < BIG_FILE_BYTES; off += sizeof(chunk)) {
        for (size_t i = 0; i < sizeof(chunk); i++) {
            chunk[i] = pattern_byte(off + i);
        }
        ssize_t w = write(fd, chunk, sizeof(chunk));
        if (w != (ssize_t)sizeof(chunk)) {
            close(fd);
            unlink(big_path);
            return fail("FAT32 256 KiB write failed", (long)w);
        }
    }
    if (lseek(fd, 0, SEEK_SET) != 0) {
        close(fd);
        unlink(big_path);
        return fail("FAT32 lseek(0) failed", -1);
    }
    for (size_t off = 0; off < BIG_FILE_BYTES; off += sizeof(chunk)) {
        ssize_t r = read(fd, chunk, sizeof(chunk));
        if (r != (ssize_t)sizeof(chunk)) {
            close(fd);
            unlink(big_path);
            return fail("FAT32 256 KiB read failed", (long)r);
        }
        for (size_t i = 0; i < sizeof(chunk); i++) {
            if (chunk[i] != pattern_byte(off + i)) {
                close(fd);
                unlink(big_path);
                return fail("FAT32 256 KiB byte mismatch", (long)(off + i));
            }
        }
    }

    unsigned char *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (shared == MAP_FAILED) return fail("FAT32 mmap", errno);
    shared[17] = 42;
    if (pread(fd, edge, 1, 17) != 1 || edge[0] != 42 ||
        pwrite(fd, "q", 1, 17) != 1 || shared[17] != 'q' || munmap(shared, 4096))
        return fail("FAT32 direct I/O and MAP_SHARED coherence", errno);
    /* Cross-process flock() exclusion on FAT32 */
    if (flock(fd, LOCK_EX) != 0) {
        close(fd);
        unlink(big_path);
        return fail("parent flock(LOCK_EX) on FAT32 failed", -1);
    }
    int p_ready[2], p_go[2];
    if (pipe(p_ready) != 0 || pipe(p_go) != 0) {
        close(fd);
        unlink(big_path);
        return fail("pipe for FAT32 flock test failed", -1);
    }
    pid_t child = fork();
    if (child < 0) {
        close(fd);
        unlink(big_path);
        return fail("fork for FAT32 flock test failed", child);
    }
    if (child == 0) {
        close(fd);
        close(p_ready[0]);
        close(p_go[1]);
        int cfd = open(big_path, O_RDWR);
        if (cfd < 0) _exit(10);
        int r1 = flock(cfd, LOCK_EX | LOCK_NB);
        int e1 = errno;
        if (r1 == 0 || (e1 != EAGAIN && e1 != EWOULDBLOCK)) _exit(11);
        char sig = 'R';
        if (write(p_ready[1], &sig, 1) != 1) _exit(12);
        if (read(p_go[0], &sig, 1) != 1) _exit(13);
        int r2 = flock(cfd, LOCK_EX | LOCK_NB);
        if (r2 != 0) _exit(14);
        flock(cfd, LOCK_UN);
        close(cfd);
        _exit(0);
    }
    close(p_ready[1]);
    close(p_go[0]);
    char tok = 0;
    if (read(p_ready[0], &tok, 1) != 1) {
        close(fd);
        unlink(big_path);
        return fail("parent wait child flock handshake failed", -1);
    }
    if (flock(fd, LOCK_UN) != 0) {
        close(fd);
        unlink(big_path);
        return fail("parent flock(LOCK_UN) failed", -1);
    }
    if (write(p_go[1], "G", 1) != 1) {
        close(fd);
        unlink(big_path);
        return fail("parent signal child failed", -1);
    }
    close(p_ready[0]);
    close(p_go[1]);
    int cst = 0;
    pid_t wr = waitpid(child, &cst, 0);
    close(fd);
    unlink(big_path);
    if (wr != child || !WIFEXITED(cst) || WEXITSTATUS(cst) != 0) {
        return fail("FAT32 cross-process flock exclusion failed", (long)WEXITSTATUS(cst));
    }

    /* 120 LFN files with identical long prefix (zero FIPS~99 collisions) */
    (void)mkdir(lfn_dir, 0755);
    char fpath[160];
    for (int i = 0; i < LFN_COUNT; i++) {
        snprintf(fpath, sizeof(fpath), "%s/v913_shared_long_prefix_document_%03d.dat", lfn_dir, i);
        int lfd = open(fpath, O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (lfd < 0) return fail("LFN create failed", i);
        close(lfd);
    }

    uint8_t seen[LFN_COUNT];
    memset(seen, 0, sizeof(seen));
    DIR *dir = opendir(lfn_dir);
    if (!dir) return fail("opendir FAT32 LFN dir failed", -1);
    struct dirent *de;
    int bad_collision = 0;
    while ((de = readdir(dir)) != NULL) {
        if (strcasecmp(de->d_name, "fips~99.dat") == 0) {
            bad_collision = 1;
        }
        int num = -1;
        if (sscanf(de->d_name, "v913_shared_long_prefix_document_%3d.dat", &num) == 1 &&
            num >= 0 && num < LFN_COUNT) {
            seen[num] = 1;
        }
    }
    closedir(dir);

    int found_cnt = 0;
    for (int i = 0; i < LFN_COUNT; i++) {
        if (seen[i]) found_cnt++;
        snprintf(fpath, sizeof(fpath), "%s/v913_shared_long_prefix_document_%03d.dat", lfn_dir, i);
        (void)unlink(fpath);
    }
    (void)rmdir(lfn_dir);

    if (bad_collision || found_cnt != LFN_COUNT) {
        return fail("FAT32 LFN 120-file verification failed", found_cnt);
    }

    printf("[v913_probe] PASS 1/4: FAT32 256 KiB direct R/W + cross-process flock() + %d LFN files (0 collisions)\n",
           found_cnt);
    fflush(stdout);
    return 0;
}

/* ======================== CHECK 2: procfs, evdev & /dev/sda ACL ======================== */
static int test_2_procfs_evdev_blockdev(void) {
    int ref_fd = open("/etc/motd.txt", O_RDONLY);
    if (ref_fd < 0) return fail("open /etc/motd.txt failed", ref_fd);

    char link_path[64], target[256];
    snprintf(link_path, sizeof(link_path), "/proc/self/fd/%d", ref_fd);
    ssize_t rl = readlink(link_path, target, sizeof(target) - 1);
    close(ref_fd);
    if (rl <= 0) return fail("readlink(/proc/self/fd/N) failed", (long)rl);
    target[rl] = '\0';
    if (strcmp(target, "/etc/motd.txt") != 0) {
        return fail("readlink(/proc/self/fd/N) mismatch", rl);
    }

    char buf[4096];
    ssize_t n_cmd = read_file_text("/proc/self/cmdline", buf, sizeof(buf));
    if (n_cmd <= 0 || strstr(buf, "v913_abi_closure_probe") == NULL) {
        return fail("/proc/self/cmdline missing program name", (long)n_cmd);
    }
    ssize_t n_st = read_file_text("/proc/self/status", buf, sizeof(buf));
    if (n_st <= 0 || strstr(buf, "Pid:") == NULL || strstr(buf, "VmSize:") == NULL) {
        return fail("/proc/self/status malformed", (long)n_st);
    }
    ssize_t n_maps = read_file_text("/proc/self/maps", buf, sizeof(buf));
    if (n_maps <= 0 || strstr(buf, "-") == NULL) {
        return fail("/proc/self/maps empty", (long)n_maps);
    }

    char pid_status[64], pid_tag[32];
    pid_t self_pid = getpid();
    snprintf(pid_status, sizeof(pid_status), "/proc/%d/status", (int)self_pid);
    snprintf(pid_tag, sizeof(pid_tag), "Pid:\t%d", (int)self_pid);
    ssize_t n_pst = read_file_text(pid_status, buf, sizeof(buf));
    if (n_pst <= 0 || strstr(buf, pid_tag) == NULL) {
        return fail("/proc/<pid>/status mismatch", (long)n_pst);
    }

    /* evdev EVIOCGRAB & EVIOCSCLOCKID on /dev/input/event0 */
    int evfd = open("/dev/input/event0", O_RDONLY | O_NONBLOCK);
    if (evfd < 0) return fail("open /dev/input/event0 failed", evfd);
    int grab1 = ioctl(evfd, EVIOCGRAB_REQ, (unsigned long)1);
    int second = open("/dev/input/event0", O_RDONLY | O_NONBLOCK);
    if (second < 0 || ioctl(second, EVIOCGRAB_REQ, 1UL) != -1 || errno != EBUSY)
        return fail("second evdev grab", errno);
    close(second);
    int grab0 = ioctl(evfd, EVIOCGRAB_REQ, (unsigned long)0);
    int invalid_clock = -1;
    if (ioctl(evfd, EVIOCSCLOCKID_REQ, &invalid_clock) != -1 || errno != EINVAL)
        return fail("invalid evdev clock", errno);
    int clk_id = 1; /* CLOCK_MONOTONIC */
    int clk_rc = ioctl(evfd, EVIOCSCLOCKID_REQ, &clk_id);
    close(evfd);
    if (grab1 != 0 || grab0 != 0 || clk_rc != 0) {
        return fail("evdev EVIOCGRAB / EVIOCSCLOCKID failed", grab1 ? grab1 : (grab0 ? grab0 : clk_rc));
    }

    /* Raw block device /dev/sda opened O_RDONLY must reject write() with -EBADF or -EACCES */
    int sdafd = open("/dev/sda", O_RDONLY);
    if (sdafd < 0) return fail("open /dev/sda O_RDONLY failed", sdafd);
    uint8_t dummy[512];
    memset(dummy, 0, sizeof(dummy));
    errno = 0;
    ssize_t wr = write(sdafd, dummy, sizeof(dummy));
    int werr = errno;
    close(sdafd);
    if (wr >= 0 || (werr != EBADF && werr != EACCES)) {
        return fail("write(/dev/sda O_RDONLY) was not rejected with EBADF/EACCES", (long)werr);
    }

    printf("[v913_probe] PASS 2/4: /proc/self/* + /proc/%d/status + evdev EVIOCGRAB=0 + /dev/sda RO write rejected (errno=%d)\n",
           (int)self_pid, werr);
    fflush(stdout);
    return 0;
}

/* ======================== CHECK 3 (IN-CONTAINER HELPER) ======================== */
static int run_in_container_checks(const char *host_pid_str, const char *host_pts, const char *host_svc) {
    /* 1. Reject /tmp RAM file growth beyond 2 MiB cgroup limit */
    int tfd = open("/tmp/v913_cg_evade.bin", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (tfd < 0) return fail("container open /tmp/v913_cg_evade.bin failed", tfd);
    uint8_t blk[4096];
    memset(blk, 0xCC, sizeof(blk));
    int tmp_rejected = 0;
    for (int i = 0; i < 768; i++) { /* 3 MiB > 2 MiB limit */
        errno = 0;
        ssize_t w = write(tfd, blk, sizeof(blk));
        if (w != (ssize_t)sizeof(blk)) {
            if (errno == ENOMEM || w < 0) {
                tmp_rejected = 1;
                break;
            }
        }
    }
    close(tfd);
    (void)unlink("/tmp/v913_cg_evade.bin");
    if (!tmp_rejected) return fail("cgroup failed to reject /tmp RAM bypass", 0);

    /* 2. Reject file_mmap MAP_PRIVATE beyond 2 MiB cgroup limit */
    int bfd = open("/bin/v913_abi_closure_probe.elf", O_RDONLY);
    if (bfd < 0) return fail("container open self binary failed", bfd);
    errno = 0;
    void *mp = mmap(NULL, 3UL * 1024UL * 1024UL, PROT_READ | PROT_WRITE, MAP_PRIVATE, bfd, 0);
    int merr = errno;
    close(bfd);
    if (mp != MAP_FAILED) {
        munmap(mp, 3UL * 1024UL * 1024UL);
        return fail("cgroup failed to reject file_mmap bypass", 0);
    }
    if (merr != ENOMEM) return fail("file_mmap cgroup rejection errno != ENOMEM", merr);

    /* 3. Reject VMO_CREATE beyond 2 MiB cgroup limit */
    long vmo_rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CREATE_PAGED_VMO,
                          3L * 1024L * 1024L, (long)(RIGHT_READ | RIGHT_WRITE), 0, 0, 0);
    if (vmo_rc != -ENOMEM) {
        if (vmo_rc > 0) raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, vmo_rc, 0, 0, 0, 0);
        return fail("cgroup failed to reject VMO_CREATE bypass", vmo_rc);
    }

    /* 4. /proc/self/fd works inside container AND host PID is hidden */
    int rfd = open("/etc/os-release", O_RDONLY);
    if (rfd < 0) return fail("container open /etc/os-release failed", rfd);
    char lpath[64], target[256];
    snprintf(lpath, sizeof(lpath), "/proc/self/fd/%d", rfd);
    ssize_t rl = readlink(lpath, target, sizeof(target) - 1);
    close(rfd);
    if (rl <= 0) return fail("container readlink /proc/self/fd failed", (long)rl);
    target[rl] = '\0';
    if (strstr(target, "/etc/os-release") == NULL) {
        return fail("container readlink /proc/self/fd mismatch", (long)rl);
    }

    char host_proc[96];
    snprintf(host_proc, sizeof(host_proc), "/proc/%s/status", host_pid_str);
    int hpfd = open(host_proc, O_RDONLY);
    if (hpfd >= 0) {
        close(hpfd);
        return fail("container could open host /proc/<pid>/status", hpfd);
    }

    /* 5. Host PTY and host ServiceListener must be inaccessible */
    int pfd = open(host_pts, O_RDWR);
    if (pfd >= 0) {
        close(pfd);
        return fail("container could open host PTY", pfd);
    }
    long svc_rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_SVC_CONNECT,
                          (long)host_svc, (long)strlen(host_svc), 0, 0, 0);
    if (svc_rc >= 0) {
        raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, svc_rc, 0, 0, 0, 0);
        return fail("container could connect to host ServiceListener", svc_rc);
    }

    printf("[v913_probe] CONTAINER_ISOLATION_OK\n");
    fflush(stdout);
    return 0;
}

/* ======================== CHECK 3 (HOST ORCHESTRATOR) ======================== */
static int test_3_containers_cgroup_isolation(void) {
    /* 1. Prepare host PTY and host ServiceListener to test container isolation against them */
    int ptmx = open("/dev/ptmx", O_RDWR | O_NOCTTY);
    if (ptmx < 0) return fail("open host /dev/ptmx failed", ptmx);
    int unlock = 0;
    (void)ioctl(ptmx, TIOCSPTLCK_REQ, &unlock);
    uint32_t ptn = 0;
    if (ioctl(ptmx, TIOCGPTN_REQ, &ptn) != 0) {
        close(ptmx);
        return fail("TIOCGPTN on host /dev/ptmx failed", -1);
    }
    char host_pts[32], host_pid[32];
    snprintf(host_pts, sizeof(host_pts), "/dev/pts/%u", ptn);
    snprintf(host_pid, sizeof(host_pid), "%d", (int)getpid());

    const char *host_svc = "v913.host.svc";
    long svc_h = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_SVC_REGISTER,
                         (long)host_svc, (long)strlen(host_svc), 0, 0, 0);
    if (svc_h <= 0) {
        close(ptmx);
        return fail("host SVC_REGISTER failed", svc_h);
    }

    /* Remove any leftover containers from interrupted runs */
    char *rm_old1[] = {"/bin/docker", "rm", "-f", "v913_iso", NULL};
    char *rm_old2[] = {"/bin/docker", "rm", "-f", "v913_rmf", NULL};
    (void)run_cmd(rm_old1);
    (void)run_cmd(rm_old2);

    /* 2. Run container with --mem 2 (2 MiB quota) executing our in-container checks */
    char *run_iso[] = {
        "/bin/docker", "run", "--mem", "2", "--name", "v913_iso",
        "fipsos/base:6.4", "/bin/v913_abi_closure_probe.elf",
        "--in-container", host_pid, host_pts, (char *)host_svc, NULL
    };
    int iso_rc = run_cmd(run_iso);
    raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, svc_h, 0, 0, 0, 0);
    close(ptmx);
    (void)run_cmd(rm_old1);
    if (iso_rc != 0) return fail("in-container cgroup/isolation check failed", iso_rc);

    /* 3. Verify `docker rm -f` completes on a LIVE running detached container in 1 attempt */
    char *run_bg[] = {
        "/bin/docker", "run", "-d", "--name", "v913_rmf",
        "fipsos/base:6.4", "/bin/v913_abi_closure_probe.elf", "--hold", NULL
    };
    int bg_rc = run_cmd(run_bg);
    if (bg_rc != 0) return fail("docker run -d for rm -f check failed", bg_rc);

    struct timespec ts = {0, 150 * 1000 * 1000L}; /* 150 ms */
    nanosleep(&ts, NULL);

    int rmf_rc = run_cmd(rm_old2);
    if (rmf_rc != 0) return fail("docker rm -f failed on first attempt", rmf_rc);

    printf("[v913_probe] PASS 3/4: Cgroup (/tmp + file_mmap + VMO -ENOMEM) + /proc/PTY/Service isolation + docker rm -f (1 attempt)\n");
    fflush(stdout);
    return 0;
}

/* ======================== CHECK 4: cap_ipc LOSSLESS -EMSGSIZE ======================== */
static int test_4_cap_ipc_lossless_recv(void) {
    uint32_t pair[2] = {0, 0};
    long rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CHAN_CREATE, (long)pair, 0, 0, 0, 0);
    if (rc != 0 || pair[0] == 0 || pair[1] == 0) {
        return fail("CHAN_CREATE failed", rc);
    }

    const char payload[] = "FIPSOS_V913_LOSSLESS_IPC_PAYLOAD";
    struct ChanMsgDesc sdesc;
    memset(&sdesc, 0, sizeof(sdesc));
    sdesc.data_ptr = (uint64_t)(uintptr_t)payload;
    sdesc.data_len = 32;
    sdesc.atten_rights = UINT32_MAX;
    rc = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CHAN_MSG_SEND, (long)pair[0], (long)&sdesc, 0, 0, 0);
    if (rc != 0) {
        raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, (long)pair[0], 0, 0, 0, 0);
        raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, (long)pair[1], 0, 0, 0, 0);
        return fail("CHAN_MSG_SEND failed", rc);
    }

    /* Undersized receive buffer (8 < 32) MUST return -EMSGSIZE (-90) without consuming message */
    char small_buf[8];
    struct ChanMsgDesc rdesc;
    memset(&rdesc, 0, sizeof(rdesc));
    rdesc.data_ptr = (uint64_t)(uintptr_t)small_buf;
    rdesc.data_cap = (uint32_t)sizeof(small_buf);
    long r_small = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CHAN_MSG_RECV, (long)pair[1], (long)&rdesc, 0, 0, 0);

    rdesc.data_ptr = UINT64_MAX;
    rdesc.data_cap = 32;
    long fault = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CHAN_MSG_RECV, (long)pair[1], (long)&rdesc, 0, 0, 0);
    if (fault != -EFAULT) return fail("CHAN_MSG_RECV invalid destination", fault);

    /* Subsequent receive with 64-byte buffer MUST recover the exact intact 32-byte payload */
    char full_buf[64];
    memset(full_buf, 0, sizeof(full_buf));
    memset(&rdesc, 0, sizeof(rdesc));
    rdesc.data_ptr = (uint64_t)(uintptr_t)full_buf;
    rdesc.data_cap = (uint32_t)sizeof(full_buf);
    long r_full = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CHAN_MSG_RECV, (long)pair[1], (long)&rdesc, 0, 0, 0);

    raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, (long)pair[0], 0, 0, 0, 0);
    raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, (long)pair[1], 0, 0, 0, 0);
    long end_cnt = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_COUNT, 0, 0, 0, 0, 0);

    if (r_small != -EMSGSIZE) return fail("undersized CHAN_MSG_RECV did not return -EMSGSIZE", r_small);
    if (r_full != 0 || rdesc.data_len != 32 || memcmp(full_buf, payload, 32) != 0) {
        return fail("CHAN_MSG_RECV lost or corrupted message after -EMSGSIZE", r_full);
    }
    if (end_cnt != 0) return fail("cap handle leak after test_4", end_cnt);

    printf("[v913_probe] PASS 4/4: cap_ipc CHAN_MSG_RECV -EMSGSIZE preserved 32B payload intact (handles=%ld)\n",
           end_cnt);
    fflush(stdout);
    return 0;
}

static int test_partial_vmo_unmap(void) {
    long h = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CREATE_PAGED_VMO, 12288,
                     RIGHT_READ | RIGHT_WRITE | (1UL << 3), 0, 0, 0);
    if (h < 0) return fail("create 3-page VMO", h);
    long base = raw_sc6(SYS_FIPS_CAP, FIPS_CAP_MAP_VMO, h, PROT_READ | PROT_WRITE, 0, 12288, 0);
    if (base < 0) return fail("map 3-page VMO", base);
    if (munmap((void *)(base + 4096), 4096) ||
        raw_sc6(SYS_FIPS_CAP, FIPS_CAP_UNMAP_VMO, base, 12288, 0, 0, 0) != -EINVAL ||
        raw_sc6(SYS_FIPS_CAP, FIPS_CAP_UNMAP_VMO, base, 4096, 0, 0, 0) ||
        raw_sc6(SYS_FIPS_CAP, FIPS_CAP_UNMAP_VMO, base + 8192, 4096, 0, 0, 0) ||
        raw_sc6(SYS_FIPS_CAP, FIPS_CAP_CLOSE, h, 0, 0, 0, 0))
        return fail("partial VMO munmap fragments", errno);
    return 0;
}

#include "v102_gs_wait.h"

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--gs-exec")) return check_gs(0) ? 0 : 1;
    if (argc >= 2 && strcmp(argv[1], "--hold") == 0) {
        struct timespec ts = {0, 100 * 1000 * 1000L};
        for (int i = 0; i < 200; i++) {
            nanosleep(&ts, NULL);
        }
        return 0;
    }
    if (argc >= 5 && strcmp(argv[1], "--in-container") == 0) {
        return run_in_container_checks(argv[2], argv[3], argv[4]);
    }
    if (test_gs_wait()) return 1;
    if (test_1_fat32_direct_flock_lfn() != 0) return 1;
    if (test_2_procfs_evdev_blockdev() != 0) return 1;
    if (test_3_containers_cgroup_isolation() != 0) return 1;
    if (test_partial_vmo_unmap()) return 1;
    if (test_4_cap_ipc_lossless_recv() != 0) return 1;
    printf("[v913_probe] ALL_PASS\n");
    fflush(stdout);
    return 0;
}
