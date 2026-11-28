/*
 * FipSOs v7.0 - E2E Probe: ext2 R/W (Indirect Blocks + Cold Reboot),
 * Hard & Symbolic Links (lstat/-ELOOP/chroot), Unified 4KiB Page Cache (MAP_SHARED+msync),
 * and Kernel Event Profiler (perf_event_open + /proc/perf)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern long syscall(long number, ...);

#define SYS_PERF_EVENT_OPEN 298L
#define SYS_SYNC            162L
#define FIPSOS_IOCTL_LIVE_KERNEL_TELEMETRY 0xC0105304ULL
#define FIPSOS_IOCTL_PERF_SNAPSHOT         0xC0105308ULL

struct live_tel_hdr {
    uint64_t total_frames;
    uint64_t used_frames;
    uint64_t free_frames;
    uint8_t  rest[768 - 24];
};

_Static_assert(sizeof(struct live_tel_hdr) == 768, "live_tel size mismatch");

static uint64_t read_free_frames(void) {
    struct live_tel_hdr tel;
    memset(&tel, 0, sizeof(tel));
    int fb = open("/dev/fb0", O_RDONLY);
    int fd = (fb >= 0) ? fb : 0;
    if (ioctl(fd, FIPSOS_IOCTL_LIVE_KERNEL_TELEMETRY, &tel) != 0) {
        if (fb >= 0) close(fb);
        return 0;
    }
    if (fb >= 0) close(fb);
    return tel.free_frames;
}

static int read_whole(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t tot = 0;
    while (tot + 1 < cap) {
        ssize_t n = read(fd, buf + tot, cap - 1 - tot);
        if (n <= 0) break;
        tot += (size_t)n;
    }
    buf[tot] = '\0';
    close(fd);
    return (int)tot;
}

static long read_proc_metric(const char *key) {
    char buf[2048];
    if (read_whole("/proc/meminfo", buf, sizeof(buf)) <= 0) return -1;
    const char *p = strstr(buf, key);
    if (!p) return -1;
    p += strlen(key);
    while (*p == ' ' || *p == ':') p++;
    return strtol(p, NULL, 10);
}

static uint64_t big64k_expected_hash(void) {
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < 65536; ++i) {
        uint8_t b = (uint8_t)(((i * 131u) ^ (i >> 8) ^ 0x5Au) & 0xFFu);
        h ^= b;
        h *= 0x0100000001B3ULL;
    }
    return h;
}

static int verify_big64k(void) {
    int fd = open("/mnt/ext2/v70_dir/big64k.bin", O_RDONLY);
    if (fd < 0) return -1;
    uint8_t buf[4096];
    uint64_t h = 0xCBF29CE484222325ULL;
    size_t tot = 0;
    while (tot < 65536) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        for (ssize_t k = 0; k < n; ++k) {
            h ^= buf[k];
            h *= 0x0100000001B3ULL;
        }
        tot += (size_t)n;
    }
    close(fd);
    if (tot != 65536 || h != big64k_expected_hash()) return -1;
    return 0;
}

static int run_verify_persist(void) {
    char pbuf[1024], mbuf[1024];
    if (read_whole("/proc/partitions", pbuf, sizeof(pbuf)) <= 0 || !strstr(pbuf, "nvme0n1p2")) {
        fprintf(stderr, "[V70_PERSIST] Missing nvme0n1p2\n");
        return 1;
    }
    if (read_whole("/proc/mounts", mbuf, sizeof(mbuf)) <= 0 || !strstr(mbuf, "/mnt/ext2")) {
        fprintf(stderr, "[V70_PERSIST] Missing /mnt/ext2 mount\n");
        return 1;
    }
    if (verify_big64k() != 0) {
        fprintf(stderr, "[V70_PERSIST] big64k.bin (indirect blocks) mismatch\n");
        return 1;
    }

    struct stat st_hl;
    char hl_buf[64];
    if (stat("/mnt/ext2/v70_dir/hl_b.txt", &st_hl) != 0 || st_hl.st_nlink != 1) {
        fprintf(stderr, "[V70_PERSIST] hardlink hl_b.txt stat invalid\n");
        return 1;
    }
    if (read_whole("/mnt/ext2/v70_dir/hl_b.txt", hl_buf, sizeof(hl_buf)) <= 0
        || strcmp(hl_buf, "HARDLINK_EXT2_V70_DATA") != 0) {
        fprintf(stderr, "[V70_PERSIST] hardlink hl_b.txt data invalid\n");
        return 1;
    }

    char lbuf[128];
    ssize_t rl = readlink("/mnt/ext2/v70_dir/sym_slow", lbuf, sizeof(lbuf) - 1);
    if (rl <= 60) {
        fprintf(stderr, "[V70_PERSIST] sym_slow readlink short (%zd)\n", rl);
        return 1;
    }
    char tbuf[64];
    if (read_whole("/mnt/ext2/v70_dir/sym_slow", tbuf, sizeof(tbuf)) <= 0
        || strcmp(tbuf, "SLOW_SYMLINK_TARGET_OK") != 0) {
        fprintf(stderr, "[V70_PERSIST] sym_slow target mismatch\n");
        return 1;
    }

    int sfd = open("/mnt/ext2/v70_dir/shared_pc.bin", O_RDONLY);
    if (sfd < 0) return 1;
    char p0[32], p1[32];
    memset(p0, 0, sizeof(p0));
    memset(p1, 0, sizeof(p1));
    ssize_t r0 = read(sfd, p0, 17);
    if (lseek(sfd, 4096, SEEK_SET) != 4096) { close(sfd); return 1; }
    ssize_t r1 = read(sfd, p1, 17);
    close(sfd);
    if (r0 != 17 || r1 != 17
        || memcmp(p0, "CHILD_LIVE_V70_P0", 17) != 0
        || memcmp(p1, "CHILD_LIVE_V70_P1", 17) != 0) {
        fprintf(stderr, "[V70_PERSIST] shared_pc.bin msync data mismatch\n");
        return 1;
    }

    printf("[V70_PERSIST_OK] big64k(indirect)+hardlink+slow_symlink+shared_msync persisted!\n");
    return 0;
}

static int test_ext2_rw(void) {
    char pbuf[1024], mbuf[1024];
    if (read_whole("/proc/partitions", pbuf, sizeof(pbuf)) <= 0 || !strstr(pbuf, "nvme0n1p2")) return -1;
    if (read_whole("/proc/mounts", mbuf, sizeof(mbuf)) <= 0 || !strstr(mbuf, "/mnt/ext2")) return -1;

    mkdir("/mnt/ext2/v70_dir", 0755);
    mkdir("/mnt/ext2/v70_dir/tmp_d", 0755);
    if (rmdir("/mnt/ext2/v70_dir/tmp_d") != 0) return -1;

    int fd = open("/mnt/ext2/v70_dir/big64k.bin", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return -1;
    uint8_t blk[4096];
    size_t idx = 0;
    for (int page = 0; page < 16; ++page) {
        for (size_t j = 0; j < 4096; ++j, ++idx) {
            blk[j] = (uint8_t)(((idx * 131u) ^ (idx >> 8) ^ 0x5Au) & 0xFFu);
        }
        if (write(fd, blk, sizeof(blk)) != (ssize_t)sizeof(blk)) {
            close(fd);
            return -1;
        }
    }
    fsync(fd);
    close(fd);
    if (verify_big64k() != 0) return -1;

    int rfd = open("/mnt/ext2/v70_dir/ren_a.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (rfd < 0) return -1;
    if (write(rfd, "EXT2_REN", 8) != 8) { close(rfd); return -1; }
    close(rfd);
    if (rename("/mnt/ext2/v70_dir/ren_a.txt", "/mnt/ext2/v70_dir/ren_b.txt") != 0) return -1;
    char rb[16];
    if (read_whole("/mnt/ext2/v70_dir/ren_b.txt", rb, sizeof(rb)) != 8 || strcmp(rb, "EXT2_REN") != 0) {
        return -1;
    }

    printf("[V70_EXT2] /mnt/ext2 R/W OK (64KiB indirect + mkdir/rmdir/rename)\n");
    return 0;
}

static int test_links_and_jail(void) {
    /* 1. Hard link on ext2 */
    unlink("/mnt/ext2/v70_dir/hl_a.txt");
    unlink("/mnt/ext2/v70_dir/hl_b.txt");
    int hfd = open("/mnt/ext2/v70_dir/hl_a.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (hfd < 0) return -1;
    if (write(hfd, "HARDLINK_EXT2_V70_DATA", 22) != 22) { close(hfd); return -1; }
    close(hfd);
    if (link("/mnt/ext2/v70_dir/hl_a.txt", "/mnt/ext2/v70_dir/hl_b.txt") != 0) return -1;

    struct stat sa, sb;
    if (stat("/mnt/ext2/v70_dir/hl_a.txt", &sa) != 0 || stat("/mnt/ext2/v70_dir/hl_b.txt", &sb) != 0) return -1;
    if (sa.st_ino != sb.st_ino || sa.st_nlink != 2 || sb.st_nlink != 2) return -1;
    if (unlink("/mnt/ext2/v70_dir/hl_a.txt") != 0) return -1;
    if (stat("/mnt/ext2/v70_dir/hl_b.txt", &sb) != 0 || sb.st_nlink != 1) return -1;

    /* 2. Fast & Slow Symlink + lstat vs stat */
    unlink("/mnt/ext2/v70_dir/sym_fast");
    unlink("/mnt/ext2/v70_dir/sym_slow");
    if (symlink("/mnt/ext2/v70_dir/hl_b.txt", "/mnt/ext2/v70_dir/sym_fast") != 0) return -1;

    const char *long_dir = "/mnt/ext2/v70_dir/sub_long_directory_name_for_slow_symlink_test_v70";
    const char *long_tgt = "/mnt/ext2/v70_dir/sub_long_directory_name_for_slow_symlink_test_v70/target.txt";
    mkdir(long_dir, 0755);
    int tfd = open(long_tgt, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (tfd < 0) return -1;
    if (write(tfd, "SLOW_SYMLINK_TARGET_OK", 22) != 22) { close(tfd); return -1; }
    close(tfd);
    if (symlink(long_tgt, "/mnt/ext2/v70_dir/sym_slow") != 0) return -1;

    struct stat lst, fst;
    if (lstat("/mnt/ext2/v70_dir/sym_fast", &lst) != 0 || !S_ISLNK(lst.st_mode)) return -1;
    if (stat("/mnt/ext2/v70_dir/sym_fast", &fst) != 0 || !S_ISREG(fst.st_mode)) return -1;

    char rlbuf[128], sbuf[64];
    ssize_t rn = readlink("/mnt/ext2/v70_dir/sym_slow", rlbuf, sizeof(rlbuf) - 1);
    if (rn <= 60) return -1;
    rlbuf[rn] = '\0';
    if (strcmp(rlbuf, long_tgt) != 0) return -1;
    if (read_whole("/mnt/ext2/v70_dir/sym_slow", sbuf, sizeof(sbuf)) != 22
        || strcmp(sbuf, "SLOW_SYMLINK_TARGET_OK") != 0) {
        return -1;
    }

    /* 3. Cycle detection (-ELOOP = 40) */
    unlink("/tmp/v70_loop_a");
    unlink("/tmp/v70_loop_b");
    if (symlink("/tmp/v70_loop_b", "/tmp/v70_loop_a") != 0) return -1;
    if (symlink("/tmp/v70_loop_a", "/tmp/v70_loop_b") != 0) return -1;
    errno = 0;
    int lfd = open("/tmp/v70_loop_a", O_RDONLY);
    if (lfd >= 0 || errno != ELOOP) {
        if (lfd >= 0) close(lfd);
        return -1;
    }

    /* 4. chroot confinement + RAM symlink inside chroot */
    mkdir("/tmp/jail_v70", 0755);
    int jfd = open("/tmp/jail_v70/secret.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (jfd < 0) return -1;
    if (write(jfd, "IN_JAIL_ONLY", 12) != 12) { close(jfd); return -1; }
    close(jfd);
    unlink("/tmp/jail_v70/escape");
    unlink("/tmp/jail_v70/self_ok");
    if (symlink("/etc/motd.txt", "/tmp/jail_v70/escape") != 0) return -1;
    if (symlink("/secret.txt", "/tmp/jail_v70/self_ok") != 0) return -1;

    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        if (chroot("/tmp/jail_v70") != 0) _exit(10);
        int efd = open("/escape", O_RDONLY);
        if (efd >= 0) { close(efd); _exit(11); }
        char jb[32];
        if (read_whole("/self_ok", jb, sizeof(jb)) != 12 || strcmp(jb, "IN_JAIL_ONLY") != 0) {
            _exit(12);
        }
        _exit(0);
    }
    int wst = 0;
    waitpid(pid, &wst, 0);
    if (!WIFEXITED(wst) || WEXITSTATUS(wst) != 0) return -1;

    printf("[V70_LINKS] HardLinks(nlink=2->1) + Symlinks(fast/slow/lstat/-ELOOP/chroot) OK\n");
    return 0;
}

static int test_page_cache(void) {
    int cfd = open("/mnt/ext2/v70_dir/shared_pc.bin", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (cfd < 0) return -1;
    uint8_t init_page[4096];
    memset(init_page, 'A', sizeof(init_page));
    if (write(cfd, init_page, 4096) != 4096 || write(cfd, init_page, 4096) != 4096) {
        close(cfd);
        return -1;
    }
    fsync(cfd);
    close(cfd);

    uint64_t fr_before = read_free_frames();
    int sfd = open("/mnt/ext2/v70_dir/shared_pc.bin", O_RDWR);
    if (sfd < 0) return -1;
    void *map_ptr = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, sfd, 0);
    if (map_ptr == MAP_FAILED) { close(sfd); return -1; }

    pid_t pid = fork();
    if (pid < 0) { munmap(map_ptr, 8192); close(sfd); return -1; }
    if (pid == 0) {
        volatile char *p = (volatile char *)map_ptr;
        const char m0[] = "CHILD_LIVE_V70_P0";
        const char m1[] = "CHILD_LIVE_V70_P1";
        for (size_t i = 0; i < 17; ++i) p[i] = m0[i];
        for (size_t i = 0; i < 17; ++i) p[4096 + i] = m1[i];
        _exit(0);
    }
    int wst = 0;
    waitpid(pid, &wst, 0);
    if (!WIFEXITED(wst) || WEXITSTATUS(wst) != 0) {
        munmap(map_ptr, 8192);
        close(sfd);
        return -1;
    }

    if (memcmp((const void *)map_ptr, "CHILD_LIVE_V70_P0", 17) != 0
        || memcmp((const char *)map_ptr + 4096, "CHILD_LIVE_V70_P1", 17) != 0) {
        munmap(map_ptr, 8192);
        close(sfd);
        return -1;
    }

    /* Verify live coherence with read()/lseek() BEFORE msync */
    char r0[32], r1[32];
    memset(r0, 0, sizeof(r0));
    memset(r1, 0, sizeof(r1));
    if (lseek(sfd, 0, SEEK_SET) != 0 || read(sfd, r0, 17) != 17) {
        munmap(map_ptr, 8192);
        close(sfd);
        return -1;
    }
    if (lseek(sfd, 4096, SEEK_SET) != 4096 || read(sfd, r1, 17) != 17) {
        munmap(map_ptr, 8192);
        close(sfd);
        return -1;
    }
    if (memcmp(r0, "CHILD_LIVE_V70_P0", 17) != 0 || memcmp(r1, "CHILD_LIVE_V70_P1", 17) != 0) {
        munmap(map_ptr, 8192);
        close(sfd);
        return -1;
    }

    if (msync(map_ptr, 8192, MS_SYNC) != 0) {
        munmap(map_ptr, 8192);
        close(sfd);
        return -1;
    }
    if (munmap(map_ptr, 8192) != 0) {
        close(sfd);
        return -1;
    }
    close(sfd);

    uint64_t fr_after = read_free_frames();
    long long delta = (long long)fr_after - (long long)fr_before;
    long hits = read_proc_metric("PageCacheHits:");
    long wb = read_proc_metric("PageCacheWritebacks:");
    if (hits <= 0 || wb <= 0 || delta != 0) {
        fprintf(stderr, "[V70_PAGECACHE] fail hits=%ld wb=%ld delta=%lld\n", hits, wb, delta);
        return -1;
    }

    printf("[V70_PAGECACHE] MAP_SHARED fork coherent + msync + hits=%ld wb=%ld free_delta=%lld OK\n",
           hits, wb, delta);
    return 0;
}

static int test_perf_syscall(void) {
    struct {
        uint32_t type;
        uint32_t size;
        uint64_t config;
        uint64_t reserved[6];
    } attr;
    memset(&attr, 0, sizeof(attr));
    attr.type = 1; /* PERF_TYPE_SOFTWARE */
    attr.size = sizeof(attr);
    attr.config = 9; /* FipSOs syscalls */

    int pfd = (int)syscall(SYS_PERF_EVENT_OPEN, &attr, 0L, -1L, -1L, 0UL);
    if (pfd < 0) return -1;
    for (int i = 0; i < 8; ++i) (void)getpid();
    uint64_t delta_sys = 0;
    ssize_t rn = read(pfd, &delta_sys, sizeof(delta_sys));
    close(pfd);
    if (rn != 8 || delta_sys < 8) return -1;

    char pbuf[1536];
    if (read_whole("/proc/perf", pbuf, sizeof(pbuf)) <= 0
        || !strstr(pbuf, "syscalls:")
        || !strstr(pbuf, "page_faults:")
        || !strstr(pbuf, "tsc_cycles:")) {
        return -1;
    }
    printf("[V70_PERF] perf_event_open(syscalls)=%llu + /proc/perf OK\n",
           (unsigned long long)delta_sys);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--verify-persist") == 0) {
        return run_verify_persist();
    }
    if (test_ext2_rw() != 0) {
        fprintf(stderr, "[V70_PROBE] FAIL in ext2 R/W\n");
        return 1;
    }
    if (test_links_and_jail() != 0) {
        fprintf(stderr, "[V70_PROBE] FAIL in links/symlink/chroot\n");
        return 1;
    }
    if (test_page_cache() != 0) {
        fprintf(stderr, "[V70_PROBE] FAIL in page_cache\n");
        return 1;
    }
    if (test_perf_syscall() != 0) {
        fprintf(stderr, "[V70_PROBE] FAIL in perf\n");
        return 1;
    }
    syscall(SYS_SYNC);
    printf("[V70_PROBE] PASS ALL\n");
    return 0;
}
