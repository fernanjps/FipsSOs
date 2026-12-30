/*
 * FipSOs v9.8 POSIX FD Recycling, ext2 page_cache Coherence & mmap/MAP_FIXED Gap Checks
 * Compiled into /bin/v98_mm_fd_probe.elf alongside c_std_userland/v98_mm_fd_probe.c.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <unistd.h>

int v98_fail(const char *msg);

/* Also linked into the ASan/UBSan host suite as a Linux reference check. */
int check_dup_lifetime(void) {
    int p[2];
    if (pipe2(p, O_CLOEXEC) != 0) return v98_fail("pipe2 CLOEXEC");
    int alias = dup(p[0]);
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = {.events = EPOLLIN, .data.u64 = 981};
    if (alias < 0 || ep < 0 || fcntl(p[0], F_GETFD) != FD_CLOEXEC ||
        fcntl(alias, F_GETFD) != 0 || fcntl(alias, F_SETFD, FD_CLOEXEC) != 0 ||
        dup2(p[0], alias) != alias || fcntl(alias, F_GETFD) != 0 ||
        dup2(p[0], p[0]) != p[0] || fcntl(p[0], F_GETFD) != FD_CLOEXEC)
        return v98_fail("dup2 CLOEXEC per descriptor");
    if (epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev) || close(p[0]) ||
        dup2(p[1], p[0]) != p[0] || write(p[1], "X", 1) != 1)
        return v98_fail("recycle watched descriptor");
    struct epoll_event out = {0};
    if (epoll_wait(ep, &out, 1, 0) != 1 || out.data.u64 != 981 ||
        close(alias) || epoll_wait(ep, &out, 1, 0) != 0)
        return v98_fail("epoll lifetime across dup/last close");
    close(p[0]);
    close(p[1]);
    close(ep);
    return 0;
}

int test_posix_fd_recycling(void) {
    if (check_dup_lifetime()) return 1;
    /* 3a: close(1); dup(pipe_wr) MUST return 1 */
    int saved_out = dup(1);
    if (saved_out < 3) return v98_fail("dup(1) returned invalid saved fd");

    int pfd[2] = {-1, -1};
    if (pipe(pfd) != 0) {
        close(saved_out);
        return v98_fail("pipe for close(1)+dup failed");
    }
    if (close(1) != 0) {
        close(pfd[0]); close(pfd[1]); close(saved_out);
        return v98_fail("close(1) failed");
    }
    int dup_fd = dup(pfd[1]);
    if (dup_fd != 1) {
        dup2(saved_out, 1);
        close(saved_out); close(pfd[0]); close(pfd[1]);
        if (dup_fd >= 0) close(dup_fd);
        printf("[v98_probe] FAIL close(1)+dup expected 1 got %d\n", dup_fd);
        return 1;
    }
    static const char kMsg[] = "DUP1_POSIX_OK";
    ssize_t wr = write(1, kMsg, sizeof(kMsg) - 1);
    char rbuf[32] = {0};
    ssize_t rd = read(pfd[0], rbuf, sizeof(kMsg) - 1);
    int restore_rc = dup2(saved_out, 1);
    close(saved_out);
    close(pfd[0]);
    close(pfd[1]);
    if (restore_rc != 1 || wr != (ssize_t)(sizeof(kMsg) - 1) ||
        rd != wr || memcmp(rbuf, kMsg, (size_t)wr) != 0) {
        return v98_fail("close(1)+dup(fd) pipe redirection mismatch");
    }

    /* 3b: shared file offset across dup() */
    int f1 = open("/etc/motd.txt", O_RDONLY);
    if (f1 < 3) return v98_fail("open /etc/motd.txt failed");
    int f2 = dup(f1);
    if (f2 < 3 || f2 == f1) {
        close(f1);
        return v98_fail("dup of motd failed");
    }
    char a[8] = {0}, b[8] = {0}, full[16] = {0};
    ssize_t ra = read(f1, a, 8);
    pid_t reader = fork();
    if (reader == 0) {
        char byte;
        _exit(read(f2, &byte, 1) == 1 ? 0 : 1);
    }
    int status;
    if (reader < 0 || waitpid(reader, &status, 0) != reader ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        lseek(f1, 0, SEEK_CUR) != 9 || lseek(f1, 8, SEEK_SET) != 8)
        return v98_fail("fork did not share offset");
    ssize_t rb = read(f2, b, 8);
    close(f1);
    close(f2);
    int f3 = open("/etc/motd.txt", O_RDONLY);
    ssize_t rf = read(f3, full, 16);
    close(f3);
    if (ra != 8 || rb != 8 || rf != 16 ||
        memcmp(a, full, 8) != 0 || memcmp(b, full + 8, 8) != 0) {
        return v98_fail("dup() did not share file offset");
    }

    /* 3c: 2000 open/close cycles must recycle low FDs (< 16) and keep select() working */
    int max_seen_fd = 0;
    for (int i = 0; i < 2000; ++i) {
        int fd = open("/etc/motd.txt", O_RDONLY);
        if (fd < 3 || fd >= 16) {
            if (fd >= 0) close(fd);
            printf("[v98_probe] FAIL recycle iter=%d got fd=%d\n", i, fd);
            return 1;
        }
        if (fd > max_seen_fd) max_seen_fd = fd;
        if (close(fd) != 0) return v98_fail("close in 2000-cycle loop failed");
    }

    /* 3d: epoll must not monitor a recycled FD belonging to a new open file description */
    int ep = epoll_create1(0);
    int ep_pipe[2] = {-1, -1};
    if (ep < 0 || pipe(ep_pipe) != 0) {
        if (ep >= 0) close(ep);
        return v98_fail("epoll_create1/pipe failed");
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.u64 = 0x11119898ULL;
    int watched_fd = ep_pipe[0];
    if (epoll_ctl(ep, EPOLL_CTL_ADD, watched_fd, &ev) != 0) {
        close(ep_pipe[0]); close(ep_pipe[1]); close(ep);
        return v98_fail("epoll_ctl ADD failed");
    }
    close(ep_pipe[0]);
    int recycled = open("/etc/motd.txt", O_RDONLY);
    if (recycled != watched_fd) {
        close(recycled); close(ep_pipe[1]); close(ep);
        printf("[v98_probe] FAIL expected recycled fd=%d got %d\n", watched_fd, recycled);
        return 1;
    }
    struct epoll_event out_ev;
    memset(&out_ev, 0, sizeof(out_ev));
    int n_ev = epoll_wait(ep, &out_ev, 1, 0);
    close(recycled);
    close(ep_pipe[1]);
    close(ep);
    if (n_ev != 0) {
        printf("[v98_probe] FAIL epoll monitored recycled fd (n_ev=%d data=0x%llx)\n",
               n_ev, (unsigned long long)out_ev.data.u64);
        return 1;
    }

    /* 3e: child dup2(0, 1024) must NOT affect parent FDs or select() */
    fflush(stdout);
    pid_t child = fork();
    if (child < 0) return v98_fail("fork for dup2(0, 1024) isolation failed");
    if (child == 0) {
        if (dup2(0, 1024) != 1024) _exit(51);
        if (fcntl(1024, F_GETFD) < 0) _exit(52);
        close(1024);
        _exit(0);
    }
    int cst = 0;
    if (waitpid(child, &cst, 0) != child || !WIFEXITED(cst) || WEXITSTATUS(cst) != 0) {
        return v98_fail("child dup2(0, 1024) failed");
    }

    int sp[2] = {-1, -1};
    if (pipe(sp) != 0) return v98_fail("pipe after child dup2(0, 1024) failed");
    if (sp[0] >= 16 || sp[1] >= 16) {
        close(sp[0]); close(sp[1]);
        printf("[v98_probe] FAIL parent leaked high FDs after child dup2: %d,%d\n", sp[0], sp[1]);
        return 1;
    }
    if (write(sp[1], "OK", 2) != 2) {
        close(sp[0]); close(sp[1]);
        return v98_fail("write to select pipe failed");
    }
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(sp[0], &rfds);
    struct timeval tv = {0, 50000};
    int sret = select(sp[0] + 1, &rfds, NULL, NULL, &tv);
    close(sp[0]);
    close(sp[1]);
    if (sret != 1 || !FD_ISSET(sp[0], &rfds)) {
        return v98_fail("select() failed after 2000 cycles + child dup2(0, 1024)");
    }

    printf("[v98_probe] PASS 3/5 posix_fd_recycling (dup1=1 max_fd=%d select=1 epoll_clean=1)\n",
           max_seen_fd);
    return 0;
}

int test_ext2_page_cache_coherence(void) {
    static const char kPath[] = "/mnt/ext2/v98_pc_coherence.bin";
    int fd = open(kPath, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return v98_fail("open ext2 coherence file failed");

    uint8_t init_page[4096];
    memset(init_page, 'A', sizeof(init_page));
    if (write(fd, init_page, sizeof(init_page)) != (ssize_t)sizeof(init_page)) {
        close(fd); unlink(kPath);
        return v98_fail("initial ext2 write failed");
    }

    uint8_t *shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (shared == MAP_FAILED) {
        close(fd); unlink(kPath);
        return v98_fail("mmap(MAP_SHARED) on ext2 failed");
    }
    static const char kTag1[] = "V98_EXT2_MAP_SHARED_LIVE_DATA_01";
    static const char kTag2[] = "V98_EXT2_SECOND_HALF_COHERENT_02";
    memcpy(shared, kTag1, sizeof(kTag1) - 1);
    memcpy(shared + 2048, kTag2, sizeof(kTag2) - 1);

    int fd2 = open(kPath, O_RDONLY);
    if (fd2 < 0) {
        munmap(shared, 4096); close(fd); unlink(kPath);
        return v98_fail("second open of ext2 file failed");
    }
    uint8_t rbuf[4096];
    memset(rbuf, 0, sizeof(rbuf));
    ssize_t n = read(fd2, rbuf, sizeof(rbuf));
    close(fd2);
    if (n != 4096 ||
        memcmp(rbuf, kTag1, sizeof(kTag1) - 1) != 0 ||
        memcmp(rbuf + 2048, kTag2, sizeof(kTag2) - 1) != 0) {
        munmap(shared, 4096); close(fd); unlink(kPath);
        return v98_fail("read() on ext2 did not observe live MAP_SHARED page_cache writes");
    }

    uint8_t *priv = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    if (priv == MAP_FAILED) {
        munmap(shared, 4096); close(fd); unlink(kPath);
        return v98_fail("mmap(MAP_PRIVATE) on ext2 failed");
    }
    int priv_ok = (memcmp(priv, kTag1, sizeof(kTag1) - 1) == 0 &&
                   memcmp(priv + 2048, kTag2, sizeof(kTag2) - 1) == 0);
    munmap(priv, 4096);
    if (!priv_ok) {
        munmap(shared, 4096); close(fd); unlink(kPath);
        return v98_fail("MAP_PRIVATE overlay_read on ext2 missed MAP_SHARED writes");
    }

    static const char kTag3[] = "V98_EXT2_PWRITE_TO_SHARED_OK_003";
    if (pwrite(fd, kTag3, sizeof(kTag3) - 1, 1024) != (ssize_t)(sizeof(kTag3) - 1)) {
        munmap(shared, 4096); close(fd); unlink(kPath);
        return v98_fail("pwrite on ext2 failed");
    }
    if (memcmp(shared + 1024, kTag3, sizeof(kTag3) - 1) != 0) {
        munmap(shared, 4096); close(fd); unlink(kPath);
        return v98_fail("MAP_SHARED did not observe pwrite() mutation");
    }

    if (munmap(shared, 4096) != 0) {
        close(fd); unlink(kPath);
        return v98_fail("munmap of ext2 MAP_SHARED failed");
    }
    close(fd);
    if (unlink(kPath) != 0) return v98_fail("unlink ext2 coherence file failed");

    printf("[v98_probe] PASS 4/5 ext2_page_cache (read_overlay=1 priv_overlay=1 pwrite_live=1)\n");
    return 0;
}

int test_mmap_gap_reuse_and_fixed(void) {
    uint8_t *a = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *b = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    uint8_t *c = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (a == MAP_FAILED || b == MAP_FAILED || c == MAP_FAILED) {
        return v98_fail("initial 64 KiB mmaps failed");
    }
    *(uint64_t *)a = 0x1111222233334444ULL;
    *(uint64_t *)c = 0x5555666677778888ULL;
    if (munmap(b, 65536) != 0) {
        munmap(a, 65536); munmap(c, 65536);
        return v98_fail("munmap middle gap failed");
    }

    uint8_t *fixed_addr = b + 4096;
    uint8_t *pinned = mmap(fixed_addr, 4096, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (pinned != fixed_addr) {
        munmap(a, 65536); munmap(c, 65536);
        return v98_fail("MAP_FIXED anchor placement failed");
    }
    *(uint64_t *)pinned = 0x55AA12349876FEDCULL;

    uintptr_t first_reuse = 0, max_addr = 0;
    int reused_count = 0;
    for (int i = 0; i < 200; ++i) {
        uint8_t *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) {
            munmap(pinned, 4096); munmap(a, 65536); munmap(c, 65536);
            return v98_fail("gap reuse mmap failed");
        }
        uintptr_t u = (uintptr_t)p;
        if (u == (uintptr_t)pinned ||
            (u >= (uintptr_t)a && u < (uintptr_t)a + 65536) ||
            (u >= (uintptr_t)c && u < (uintptr_t)c + 65536)) {
            munmap(p, 4096); munmap(pinned, 4096); munmap(a, 65536); munmap(c, 65536);
            return v98_fail("dynamic mmap collided with existing or MAP_FIXED region");
        }
        if (first_reuse == 0) first_reuse = u;
        else if (u == first_reuse) reused_count++;
        if (u > max_addr) max_addr = u;

        *(uint64_t *)p = 0x98000000ULL | (uint64_t)i;
        if (*(uint64_t *)pinned != 0x55AA12349876FEDCULL) {
            munmap(p, 4096); munmap(pinned, 4096); munmap(a, 65536); munmap(c, 65536);
            return v98_fail("MAP_FIXED anchor corrupted during mmap loop");
        }
        if (munmap(p, 4096) != 0) {
            munmap(pinned, 4096); munmap(a, 65536); munmap(c, 65536);
            return v98_fail("munmap inside gap reuse loop failed");
        }
    }

    uint8_t *replaced = mmap(fixed_addr, 4096, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (replaced != fixed_addr || *(uint64_t *)replaced != 0ULL) {
        munmap(a, 65536); munmap(c, 65536);
        return v98_fail("MAP_FIXED overwrite did not replace with fresh zeroed page");
    }
    int anchors_ok = (*(uint64_t *)a == 0x1111222233334444ULL &&
                      *(uint64_t *)c == 0x5555666677778888ULL);
    munmap(replaced, 4096);
    munmap(a, 65536);
    munmap(c, 65536);
    if (!anchors_ok || reused_count < 150) {
        printf("[v98_probe] FAIL gap_reuse anchors_ok=%d reused=%d\n", anchors_ok, reused_count);
        return 1;
    }

    printf("[v98_probe] PASS 5/5 mmap_gap_fixed (reused=%d max_va=0x%lx)\n",
           reused_count, (unsigned long)max_addr);
    return 0;
}
