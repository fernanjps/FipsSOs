/* Release QA only. Run on the disposable Live RO Firefox volume. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define ETC "/mnt/ext2/containers/alpine_firefox-rootfs/etc"
#define SELF "/bin/v10191_overlay_probe.elf"
#define LIST 0xC0105001UL
#define CHECK(expr) do { if (!(expr)) { \
    dprintf(2, "V10191 FAIL line %d errno %d: %s\n", __LINE__, errno, #expr); _exit(1); \
} } while (0)

static void overlay(int dir, const char *name) {
    char data[128], path[256];
    snprintf(path, sizeof(path), "/" ETC "//./../etc/%s", name);
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC);
    struct stat st, by_path;
    struct statx sx;
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && stat(path, &by_path) == 0);
    CHECK(st.st_size > 0 && st.st_size < (off_t)sizeof(data));
    CHECK(st.st_dev == by_path.st_dev && st.st_ino == by_path.st_ino);
    CHECK(st.st_size == by_path.st_size && st.st_mode == by_path.st_mode);
    CHECK(st.st_nlink == by_path.st_nlink && st.st_uid == by_path.st_uid && st.st_gid == by_path.st_gid);
    CHECK(st.st_mtime == by_path.st_mtime && st.st_ctime == by_path.st_ctime);
    CHECK(syscall(SYS_statx, dir, name, 0, STATX_BASIC_STATS, &sx) == 0);
    CHECK(sx.stx_ino == st.st_ino && sx.stx_size == (uint64_t)st.st_size);
    CHECK(lseek(fd, -1, SEEK_END) == st.st_size - 1);
    CHECK(pread(fd, data, sizeof(data), st.st_size + 40) == 0);
    CHECK(pread(fd, data, 1, INT64_MAX) == 0);
    CHECK(pread(fd, data, 1, -1) == -1 && errno == EINVAL);
    CHECK(lseek(fd, INT64_MAX, SEEK_END) == -1 && errno == EOVERFLOW);
    CHECK(read(fd, data, sizeof(data)) == 1 && data[0] == '\n');
    CHECK(lseek(fd, 3, SEEK_END) == st.st_size + 3 && read(fd, data, 1) == 0);
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    const int flags[] = {O_WRONLY, O_RDWR, O_TRUNC, O_CREAT, O_CREAT | O_EXCL, O_RDWR | O_TRUNC};
    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); ++i) {
        CHECK(openat(dir, name, flags[i], 0600) == -1 && errno == EROFS);
    }
    strcat(path, "/.");
    CHECK(open(path, O_RDONLY) == -1 && errno == ENOTDIR);

    int copy = dup(fd);
    int other = openat(dir, "hosts", O_RDONLY);
    CHECK(copy >= 0 && other >= 0 && dup2(copy, other) == other && !close(copy));
    CHECK(fcntl(fd, F_GETFD) == FD_CLOEXEC && fcntl(other, F_GETFD) == 0);
    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        char a[24], b[24];
        snprintf(a, sizeof(a), "%d", fd);
        snprintf(b, sizeof(b), "%d", other);
        execl(SELF, SELF, a, b, (char *)NULL);
        _exit(2);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && status == 0);
    CHECK(!close(fd) && lseek(other, 0, SEEK_CUR) == 1 && !close(other));
}

static atomic_int offsets[1024], ready, go;
static void *read_directory(void *arg) {
    int fd = *(int *)arg;
    char row[40];
    ++ready;
    while (!go) sched_yield();
    for (;;) {
        long n = syscall(SYS_getdents64, fd, row, sizeof(row));
        if (!n) return NULL;
        CHECK(n >= 24 && n <= 40);
        int64_t next;
        memcpy(&next, row + 8, sizeof(next));
        CHECK(next > 0 && next < 1024 && ++offsets[next] == 1);
    }
}

static void check_proc(int ctl) {
    char rows[4097];
    memset(rows, 0x55, sizeof(rows));
    int n = ioctl(ctl, LIST, rows);
    CHECK(n > 0 && n < 4096 && !rows[n] && rows[n + 1] == 0x55 && rows[n - 1] == '\n');
    CHECK(ioctl(ctl, LIST, (void *)UINTPTR_MAX) == -1 && errno == EFAULT);
    char *pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    CHECK(pages != MAP_FAILED && !mprotect(pages + 4096, 4096, PROT_NONE));
    memset(pages, 0x55, 4096);
    CHECK(ioctl(ctl, LIST, pages + 4096 - n) == -1 && errno == EFAULT);
    CHECK(pages[4096 - n] == 0x55 && munmap(pages, 8192) == 0);
    int fd = open("/proc", O_DIRECTORY);
    int copy = dup(fd);
    CHECK(fd >= 0 && copy >= 0);
    CHECK(syscall(SYS_getdents64, fd, rows, 8) == -1 && errno == EINVAL);
    int64_t pos = 0;
    int seen = 0;
    for (;;) {
        n = syscall(SYS_getdents64, (pos & 1) ? fd : copy, rows, 40);
        CHECK(n >= 0 && n <= 40);
        if (!n) break;
        int64_t next;
        unsigned short len;
        memcpy(&next, rows + 8, sizeof(next));
        memcpy(&len, rows + 16, sizeof(len));
        CHECK(len == n && next == ++pos);
        if (atoi(rows + 19) == getpid()) ++seen;
    }
    CHECK(seen == 1 && lseek(copy, 0, SEEK_SET) == 0);
    CHECK(syscall(SYS_getdents64, fd, rows, 40) > 0 && !strcmp(rows + 19, "."));
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    pthread_t worker;
    CHECK(!pthread_create(&worker, NULL, read_directory, &copy));
    while (!ready) sched_yield();
    int status = open("/proc/self/status", O_RDONLY);
    CHECK(status >= 0);
    ssize_t len = read(status, rows, sizeof(rows) - 1);
    CHECK(len > 0 && !close(status));
    rows[len] = '\0';
    CHECK(strstr(rows, "Threads:\t2\n"));
    go = 1;
    read_directory(&fd);
    CHECK(!pthread_join(worker, NULL));
    CHECK(pos < 1024 && lseek(fd, 0, SEEK_CUR) == pos);
    for (int i = 1; i <= pos; ++i) CHECK(offsets[i] == 1);
    CHECK(!close(fd) && !close(copy));
}

int main(int argc, char **argv) {
    if (argc == 3) {
        char ch;
        CHECK(fcntl(atoi(argv[1]), F_GETFD) == -1 && errno == EBADF);
        CHECK(read(atoi(argv[2]), &ch, 1) == 1);
        return 0;
    }
    int dir = open(ETC, O_DIRECTORY | O_CLOEXEC);
    int ctl = open("/dev/fipsos_ctl", O_RDONLY | O_CLOEXEC);
    CHECK(dir >= 0 && ctl >= 0);
    overlay(dir, "resolv.conf");
    overlay(dir, "hosts");
    check_proc(ctl);

    int fd = openat(dir, "resolv.conf", O_RDONLY);
    char old[96], again[96];
    ssize_t n = pread(fd, old, sizeof(old), 0);
    CHECK(n > 0);
    unsigned char cfg[76] = {3, [16] = 10, 0, 2, 15, 255, 255, 255, 0, 10, 0, 2, 2, 1, 1, 1, 1};
    CHECK(ioctl(ctl, 0xC0105309UL, cfg) == 0);
    struct stat st;
    CHECK(!fstat(fd, &st) && st.st_size == n);
    CHECK(pread(fd, again, sizeof(again), 0) == n && !memcmp(old, again, (size_t)n));
    CHECK(!fstatat(dir, "resolv.conf", &st, 0) && st.st_size == 19);
    CHECK(!close(fd) && !close(ctl));

    pid_t pid = fork();
    CHECK(pid >= 0);
    if (!pid) {
        for (int i = 0; i < 32; ++i) {
            int opened = openat(dir, i % 2 ? "hosts" : "resolv.conf", O_RDONLY);
            CHECK(opened >= 0 && dup(opened) >= 0);
        }
        kill(getpid(), SIGKILL);
        _exit(3);
    }
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    CHECK(!close(dir));
    puts("V10191_OVERLAY PASS");
    return 0;
}
