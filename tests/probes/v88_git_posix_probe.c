/*
 * FipSOs v8.8.1 - /bin/v88_git_posix_probe.elf
 * Deterministic POSIX verification probe for Git requirements on /mnt/ext2:
 *   1. pread64 / pwrite64 (cursor preservation, -EINVAL on offset < 0, -ESPIPE on pipe)
 *   2. File-backed mmap (MAP_PRIVATE isolation, MAP_SHARED writeback + msync, W^X rejection)
 *   3. Hard link (st_nlink == 2, unlink persistence) + atomic rename over existing target
 *   4. ftruncate (shrink/zero-extend), flock (LOCK_EX|LOCK_NB contention + close auto-release),
 *      pipe2(O_CLOEXEC|O_NONBLOCK), utimensat + statx metadata consistency.
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern long syscall(long number, ...);

#define SYS_PREAD64_NR   17L
#define SYS_PWRITE64_NR  18L
#define SYS_FLOCK_NR     73L
#define SYS_UTIMENSAT_NR 280L
#define SYS_PIPE2_NR     293L
#define SYS_STATX_NR     332L

#ifndef LOCK_SH
#define LOCK_SH 1L
#define LOCK_EX 2L
#define LOCK_NB 4L
#define LOCK_UN 8L
#endif

#define O_CLOEXEC_VAL  0x80000
#define O_NONBLOCK_VAL 0x800
#define AT_FDCWD_VAL   (-100L)

struct probe_timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};

struct probe_statx_ts {
    int64_t tv_sec;
    uint32_t tv_nsec;
    int32_t _pad;
};

struct probe_statx {
    uint32_t stx_mask;
    uint32_t stx_blksize;
    uint64_t stx_attributes;
    uint32_t stx_nlink;
    uint32_t stx_uid;
    uint32_t stx_gid;
    uint16_t stx_mode;
    uint16_t _pad0;
    uint64_t stx_ino;
    uint64_t stx_size;
    uint64_t stx_blocks;
    uint64_t stx_attributes_mask;
    struct probe_statx_ts stx_atime;
    struct probe_statx_ts stx_btime;
    struct probe_statx_ts stx_ctime;
    struct probe_statx_ts stx_mtime;
    uint32_t stx_rdev_major;
    uint32_t stx_rdev_minor;
    uint32_t stx_dev_major;
    uint32_t stx_dev_minor;
    uint64_t _spare[14];
};

static int test_pread_pwrite(void) {
    const char *p = "/mnt/ext2/v88_pos.dat";
    int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) { perror("open pos"); return 1; }
    if (write(fd, "0123456789ABCDEF", 16) != 16) return 1;
    if (lseek(fd, 4, SEEK_SET) != 4) return 1;

    char buf[20];
    memset(buf, 0, sizeof(buf));
    if (syscall(SYS_PREAD64_NR, (long)fd, (long)buf, 4L, 10L) != 4 || memcmp(buf, "ABCD", 4) != 0) {
        fprintf(stderr, "FAIL pread64 data\n");
        close(fd);
        return 1;
    }
    if (lseek(fd, 0, SEEK_CUR) != 4) {
        fprintf(stderr, "FAIL pread64 moved cursor\n");
        close(fd);
        return 1;
    }
    if (syscall(SYS_PWRITE64_NR, (long)fd, (long)"WXYZ", 4L, 2L) != 4) {
        fprintf(stderr, "FAIL pwrite64\n");
        close(fd);
        return 1;
    }
    if (lseek(fd, 0, SEEK_CUR) != 4) {
        fprintf(stderr, "FAIL pwrite64 moved cursor\n");
        close(fd);
        return 1;
    }
    memset(buf, 0, sizeof(buf));
    if (syscall(SYS_PREAD64_NR, (long)fd, (long)buf, 16L, 0L) != 16 || memcmp(buf, "01WXYZ6789ABCDEF", 16) != 0) {
        fprintf(stderr, "FAIL pwrite64 verify: '%s'\n", buf);
        close(fd);
        return 1;
    }
    errno = 0;
    if (syscall(SYS_PREAD64_NR, (long)fd, (long)buf, 4L, -1L) >= 0 || errno != EINVAL) {
        fprintf(stderr, "FAIL pread64 negative offset errno=%d\n", errno);
        close(fd);
        return 1;
    }
    close(fd);
    unlink(p);

    int pfd[2] = { -1, -1 };
    if (syscall(SYS_PIPE2_NR, (long)pfd, 0L) != 0) return 1;
    errno = 0;
    long r_pipe = syscall(SYS_PREAD64_NR, (long)pfd[0], (long)buf, 1L, 0L);
    int e1 = errno;
    errno = 0;
    long w_pipe = syscall(SYS_PWRITE64_NR, (long)pfd[1], (long)"x", 1L, 0L);
    int e2 = errno;
    close(pfd[0]);
    close(pfd[1]);
    if (r_pipe >= 0 || e1 != ESPIPE || w_pipe >= 0 || e2 != ESPIPE) {
        fprintf(stderr, "FAIL pread/pwrite on pipe: r=%ld(%d) w=%ld(%d)\n", r_pipe, e1, w_pipe, e2);
        return 1;
    }
    printf("[v88_probe] PREAD_PWRITE_OK\n");
    return 0;
}

static int test_file_mmap(void) {
    const char *p = "/mnt/ext2/v88_mmap.dat";
    const char *init_s = "HELLO_MMAP_V88\n";
    int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) return 1;
    if (write(fd, init_s, 15) != 15) { close(fd); return 1; }

    /* W^X must reject PROT_WRITE | PROT_EXEC */
    errno = 0;
    void *wx = mmap(NULL, 4096, PROT_WRITE | PROT_EXEC, MAP_PRIVATE, fd, 0);
    if (wx != MAP_FAILED || errno != EACCES) {
        fprintf(stderr, "FAIL mmap W^X not rejected (errno=%d)\n", errno);
        close(fd);
        return 1;
    }

    /* MAP_PRIVATE: read content + zero-fill past EOF, local write does not persist */
    char *priv = (char *)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    if (priv == MAP_FAILED) { perror("mmap MAP_PRIVATE"); close(fd); return 1; }
    if (memcmp(priv, init_s, 15) != 0 || priv[15] != 0 || priv[4095] != 0) {
        fprintf(stderr, "FAIL MAP_PRIVATE content/zero-fill\n");
        munmap(priv, 4096);
        close(fd);
        return 1;
    }
    priv[0] = 'X';
    if (munmap(priv, 4096) != 0) { close(fd); return 1; }

    char check[32];
    memset(check, 0, sizeof(check));
    if (syscall(SYS_PREAD64_NR, (long)fd, (long)check, 15L, 0L) != 15 || memcmp(check, init_s, 15) != 0) {
        fprintf(stderr, "FAIL MAP_PRIVATE leaked to disk: '%s'\n", check);
        close(fd);
        return 1;
    }

    /* MAP_SHARED: write persists after msync + munmap */
    char *sh = (char *)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (sh == MAP_FAILED) { perror("mmap MAP_SHARED"); close(fd); return 1; }
    memcpy(sh, "GIT88", 5);
    if (msync(sh, 4096, MS_SYNC) != 0) { perror("msync"); munmap(sh, 4096); close(fd); return 1; }
    if (munmap(sh, 4096) != 0) { close(fd); return 1; }

    memset(check, 0, sizeof(check));
    if (syscall(SYS_PREAD64_NR, (long)fd, (long)check, 15L, 0L) != 15 || memcmp(check, "GIT88_MMAP_V88\n", 15) != 0) {
        fprintf(stderr, "FAIL MAP_SHARED writeback: '%s'\n", check);
        close(fd);
        return 1;
    }
    close(fd);
    unlink(p);
    printf("[v88_probe] FILE_MMAP_OK\n");
    return 0;
}

static int test_link_and_atomic_rename(void) {
    const char *orig = "/mnt/ext2/v88_orig.txt";
    const char *hard = "/mnt/ext2/v88_hard.txt";
    const char *lockf = "/mnt/ext2/v88_idx.lock";
    unlink(orig); unlink(hard); unlink(lockf);

    int fd = open(orig, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "OBJ_DATA_V88", 12) != 12) return 1;
    close(fd);

    if (link(orig, hard) != 0) { perror("link"); return 1; }
    struct stat st;
    if (stat(orig, &st) != 0 || st.st_nlink != 2) {
        fprintf(stderr, "FAIL link st_nlink=%lu\n", (unsigned long)st.st_nlink);
        return 1;
    }
    if (unlink(orig) != 0) return 1;
    if (stat(hard, &st) != 0 || st.st_nlink != 1 || st.st_size != 12) {
        fprintf(stderr, "FAIL unlink preserved hardlink nlink=%lu sz=%lld\n",
                (unsigned long)st.st_nlink, (long long)st.st_size);
        return 1;
    }

    int lfd = open(lockf, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (lfd < 0 || write(lfd, "NEW_INDEX_V88", 13) != 13) return 1;
    close(lfd);

    if (rename(lockf, hard) != 0) { perror("atomic rename"); return 1; }
    if (stat(lockf, &st) == 0) {
        fprintf(stderr, "FAIL lockfile still exists after rename\n");
        return 1;
    }
    char buf[32];
    memset(buf, 0, sizeof(buf));
    int rfd = open(hard, O_RDONLY);
    if (rfd < 0 || read(rfd, buf, 13) != 13 || memcmp(buf, "NEW_INDEX_V88", 13) != 0) {
        fprintf(stderr, "FAIL atomic rename content: '%s'\n", buf);
        if (rfd >= 0) close(rfd);
        return 1;
    }
    close(rfd);
    unlink(hard);
    printf("[v88_probe] LINK_RENAME_ATOMIC_OK\n");
    return 0;
}

static int test_truncate_flock_pipe2_statx(void) {
    const char *p = "/mnt/ext2/v88_meta.dat";
    int fd = open(p, O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0 || write(fd, "ABCDEFGHIJ", 10) != 10) return 1;
    if (ftruncate(fd, 5) != 0) { perror("ftruncate shrink"); close(fd); return 1; }
    if (ftruncate(fd, 12) != 0) { perror("ftruncate extend"); close(fd); return 1; }
    char zbuf[16];
    memset(zbuf, 0x55, sizeof(zbuf));
    if (syscall(SYS_PREAD64_NR, (long)fd, (long)zbuf, 12L, 0L) != 12 ||
        memcmp(zbuf, "ABCDE", 5) != 0 || zbuf[5] != 0 || zbuf[11] != 0) {
        fprintf(stderr, "FAIL ftruncate shrink/zero-extend\n");
        close(fd);
        return 1;
    }

    /* flock contention + auto-release on close */
    int fd2 = open(p, O_RDWR);
    if (fd2 < 0) { close(fd); return 1; }
    if (syscall(SYS_FLOCK_NR, (long)fd, LOCK_EX | LOCK_NB) != 0) {
        fprintf(stderr, "FAIL flock initial LOCK_EX\n");
        close(fd); close(fd2); return 1;
    }
    errno = 0;
    if (syscall(SYS_FLOCK_NR, (long)fd2, LOCK_EX | LOCK_NB) == 0 || (errno != EWOULDBLOCK && errno != EAGAIN)) {
        fprintf(stderr, "FAIL flock contention LOCK_EX errno=%d\n", errno);
        close(fd); close(fd2); return 1;
    }
    errno = 0;
    if (syscall(SYS_FLOCK_NR, (long)fd2, LOCK_SH | LOCK_NB) == 0 || (errno != EWOULDBLOCK && errno != EAGAIN)) {
        fprintf(stderr, "FAIL flock contention LOCK_SH errno=%d\n", errno);
        close(fd); close(fd2); return 1;
    }
    close(fd); /* auto-releases lock */
    if (syscall(SYS_FLOCK_NR, (long)fd2, LOCK_EX | LOCK_NB) != 0) {
        fprintf(stderr, "FAIL flock reacquire after close\n");
        close(fd2); return 1;
    }
    close(fd2);

    /* pipe2(O_CLOEXEC | O_NONBLOCK) */
    int pfd[2] = { -1, -1 };
    if (syscall(SYS_PIPE2_NR, (long)pfd, (long)(O_CLOEXEC_VAL | O_NONBLOCK_VAL)) != 0) {
        fprintf(stderr, "FAIL pipe2\n");
        return 1;
    }
    int fd_fl = fcntl(pfd[0], F_GETFD);
    int st_fl = fcntl(pfd[0], F_GETFL);
    if ((fd_fl & FD_CLOEXEC) == 0 || (st_fl & O_NONBLOCK_VAL) == 0) {
        fprintf(stderr, "FAIL pipe2 flags fd=%#x fl=%#x\n", fd_fl, st_fl);
        close(pfd[0]); close(pfd[1]); return 1;
    }
    char ch = 0;
    errno = 0;
    if (read(pfd[0], &ch, 1) >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
        fprintf(stderr, "FAIL pipe2 nonblock read errno=%d\n", errno);
        close(pfd[0]); close(pfd[1]); return 1;
    }
    if (write(pfd[1], "G", 1) != 1 || read(pfd[0], &ch, 1) != 1 || ch != 'G') {
        fprintf(stderr, "FAIL pipe2 roundtrip\n");
        close(pfd[0]); close(pfd[1]); return 1;
    }
    close(pfd[0]);
    close(pfd[1]);

    /* utimensat + statx */
    struct probe_timespec ts[2] = { { 1710000111LL, 0 }, { 1710000888LL, 0 } };
    if (syscall(SYS_UTIMENSAT_NR, AT_FDCWD_VAL, (long)p, (long)ts, 0L) != 0) {
        fprintf(stderr, "FAIL utimensat\n");
        unlink(p); return 1;
    }
    struct probe_statx sx;
    memset(&sx, 0, sizeof(sx));
    if (syscall(SYS_STATX_NR, AT_FDCWD_VAL, (long)p, 0L, 0x07FFL, (long)&sx) != 0 ||
        sx.stx_size != 12 || sx.stx_mtime.tv_sec != 1710000888LL) {
        fprintf(stderr, "FAIL statx sz=%llu mtime=%lld\n",
                (unsigned long long)sx.stx_size, (long long)sx.stx_mtime.tv_sec);
        unlink(p); return 1;
    }
    unlink(p);
    printf("[v88_probe] TRUNCATE_FLOCK_PIPE2_STATX_OK\n");
    return 0;
}

static int test_socket_peek(void) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    int accepted = -1;
    int rc = 1;
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(46396),
                                .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    unsigned char short_value[2] = { 0, 0xa5 };
    socklen_t len = 1;
    if (listener < 0 || client < 0) goto out;
    if (getpeername(client, (struct sockaddr *)&addr, &len) != -1 || errno != ENOTCONN) goto out;
    if (setsockopt(client, SOL_SOCKET, SO_KEEPALIVE, short_value, 1) != -1 || errno != EINVAL) goto out;
    if (getsockopt(client, SOL_SOCKET, SO_TYPE, short_value, &len) != 0 ||
        len != 1 || short_value[0] != SOCK_STREAM || short_value[1] != 0xa5) goto out;
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(listener, 1) != 0 ||
        connect(client, (struct sockaddr *)&addr, sizeof(addr)) != 0) goto out;
    accepted = accept(listener, NULL, NULL);
    if (accepted < 0) goto out;
    if (getpeername(client, (struct sockaddr *)short_value, &len) != 0 ||
        len != sizeof(addr) || short_value[0] != AF_INET || short_value[1] != 0xa5) goto out;
    if (send(client, "peek", 4, 0) != 4) goto out;
    char data[4];
    struct iovec iov[] = { { data, 1 }, { data + 1, 2 } };
    struct msghdr msg = { .msg_iov = iov, .msg_iovlen = 2 };
    if (recv(accepted, data, 2, MSG_PEEK | MSG_DONTWAIT) != 2 || memcmp(data, "pe", 2) != 0 ||
        recvmsg(accepted, &msg, MSG_PEEK | MSG_DONTWAIT) != 3 || memcmp(data, "pee", 3) != 0 ||
        recv(accepted, data, sizeof(data), MSG_DONTWAIT) != 4 || memcmp(data, "peek", 4) != 0 ||
        recv(accepted, data, sizeof(data), MSG_DONTWAIT) != -1 || errno != EAGAIN) goto out;
    rc = 0;
out:
    if (accepted >= 0) close(accepted);
    if (client >= 0) close(client);
    if (listener >= 0) close(listener);
    if (rc != 0) fprintf(stderr, "[v88_probe] Socket option/peek check failed (errno=%d)\n", errno);
    return rc;
}

static volatile sig_atomic_t select_signal;

static void select_handler(int signo) {
    select_signal = signo;
}

static int test_select_eintr(void) {
    struct sigaction action = { .sa_handler = select_handler };
    sigemptyset(&action.sa_mask);
    int fds[2];
    if (sigaction(SIGUSR1, &action, NULL) != 0 || pipe(fds) != 0) return 1;
    pid_t parent = getpid();
    pid_t child = fork();
    if (child == 0) {
        usleep(150000);
        _exit(kill(parent, SIGUSR1) == 0 ? 0 : 1);
    }
    int interrupted = 0;
    long result = -2;
    int saved_errno = 0;
    int still_set = 0;
    struct timeval timeout = { .tv_sec = 2 };
    if (child > 0 && fds[0] < FD_SETSIZE) {
        fd_set readset;
        FD_ZERO(&readset);
        FD_SET(fds[0], &readset);
        result = syscall(SYS_select, fds[0] + 1, &readset, NULL, NULL, &timeout);
        saved_errno = errno;
        still_set = FD_ISSET(fds[0], &readset);
        interrupted = result == -1 && saved_errno == EINTR && select_signal == SIGUSR1 &&
                      still_set && timeout.tv_sec < 2 &&
                      (timeout.tv_sec > 0 || timeout.tv_usec > 0);
    }
    close(fds[0]);
    close(fds[1]);
    int status = 0;
    pid_t waited = child > 0 ? waitpid(child, &status, 0) : -1;
    if (waited != child || child <= 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0 || !interrupted) {
        fprintf(stderr, "[v88_probe] select EINTR check failed: rc=%ld errno=%d signal=%d fdset=%d "
                        "remaining=%lld.%06lld child=%lld waited=%lld status=%x\n",
                result, saved_errno, (int)select_signal, still_set,
                (long long)timeout.tv_sec, (long long)timeout.tv_usec,
                (long long)child, (long long)waited, status);
        return 1;
    }
    return 0;
}

int test_v881_posix_edges(void);

int main(int argc, char *argv[]) {
    if (argc == 2 && strcmp(argv[1], "flock-exec-child") == 0) {
        sleep(30);
        return 0;
    }
    if (test_pread_pwrite() != 0) return 1;
    if (test_file_mmap() != 0) return 1;
    if (test_link_and_atomic_rename() != 0) return 1;
    if (test_truncate_flock_pipe2_statx() != 0) return 1;
    if (test_v881_posix_edges() != 0) return 1;
    if (test_socket_peek() != 0 || test_select_eintr() != 0) return 1;
    printf("[v88_probe] V961_SOCKET_SELECT_OK\n");
    printf("[v88_probe] V88_GIT_POSIX_PROBE_ALL_PASS\n");
    return 0;
}
