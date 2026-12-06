#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "[v881_probe] FAIL line %d: %s (errno=%d)\n", __LINE__, #expr, errno); \
        return 1; \
    } \
} while (0)

enum { PAGE = 4096, MAP_LENGTH = 4 * PAGE, FILE_LENGTH = 2 * PAGE + 17 };

static int check_file_byte(int fd, off_t size, off_t offset, char expected) {
    struct stat st;
    char value = 0;
    CHECK(fstat(fd, &st) == 0 && st.st_size == size);
    CHECK(pread(fd, &value, 1, offset) == 1 && value == expected);
    CHECK(pread(fd, &value, 1, size) == 0);
    return 0;
}

static int check_exit_writeback(int fd, int abrupt) {
    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(ready[0]);
        volatile char *m = mmap(NULL, MAP_LENGTH, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m == MAP_FAILED) _exit(2);
        m[FILE_LENGTH - 1] = abrupt ? 'K' : 'E';
        m[FILE_LENGTH] = 'X';
        m[MAP_LENGTH - 1] = 'X';
        if (write(ready[1], "r", 1) != 1) _exit(3);
        if (abrupt) {
            sleep(30);
            _exit(4);
        }
        _exit(0);
    }
    CHECK(close(ready[1]) == 0);
    char marker = 0;
    CHECK(read(ready[0], &marker, 1) == 1 && marker == 'r');
    CHECK(close(ready[0]) == 0);
    if (abrupt) CHECK(kill(child, SIGKILL) == 0);
    int status;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(abrupt ? WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL
                 : WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return check_file_byte(fd, FILE_LENGTH, FILE_LENGTH - 1, abrupt ? 'K' : 'E');
}

static int test_mapping_lifecycle(void) {
    const char *path = "/mnt/ext2/v881_map";
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
    CHECK(fd >= 0 && ftruncate(fd, FILE_LENGTH) == 0);
    int ro = open(path, O_RDONLY);
    CHECK(ro >= 0);
    CHECK(mmap(NULL, PAGE, PROT_WRITE, MAP_SHARED, ro, 0) == MAP_FAILED && errno == EACCES);
    char *r = mmap(NULL, PAGE, PROT_READ, MAP_SHARED, ro, 0);
    CHECK(r != MAP_FAILED);
    CHECK(mprotect(r, PAGE, PROT_READ | PROT_WRITE) == -1 && errno == EACCES);
    CHECK(munmap(r, PAGE) == 0 && close(ro) == 0);

    const int kinds[] = {MAP_PRIVATE, MAP_SHARED};
    for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); ++i) {
        CHECK(mmap(NULL, 0, PROT_READ, kinds[i], fd, 0) == MAP_FAILED && errno == EINVAL);
        CHECK(syscall(9L, NULL, PAGE, PROT_READ, kinds[i], fd, 1L) == -1 && errno == EINVAL);
        CHECK(mmap(NULL, PAGE, PROT_WRITE | PROT_EXEC, kinds[i], fd, 0) == MAP_FAILED && errno == EACCES);
    }
    volatile char *m = mmap(NULL, MAP_LENGTH, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(m != MAP_FAILED && m[FILE_LENGTH] == 0 && m[MAP_LENGTH - 1] == 0);
    CHECK(mprotect((void *)m, PAGE, PROT_WRITE | PROT_EXEC) == -1 && errno == EACCES);
    m[PAGE] = 'M';
    m[FILE_LENGTH - 1] = 'S';
    m[FILE_LENGTH] = 'X';
    m[MAP_LENGTH - 1] = 'X';
    CHECK(munmap((void *)(m + PAGE), 1) == 0);
    CHECK(check_file_byte(fd, FILE_LENGTH, PAGE, 'M') == 0);
    CHECK(msync((void *)(m + 2 * PAGE), 2 * PAGE, MS_SYNC) == 0);
    CHECK(munmap((void *)(m + 2 * PAGE), 2 * PAGE) == 0);
    CHECK(check_file_byte(fd, FILE_LENGTH, FILE_LENGTH - 1, 'S') == 0);

    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        m[0] = 'F';
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(m[0] == 'F' && munmap((void *)m, PAGE) == 0);
    CHECK(check_file_byte(fd, FILE_LENGTH, 0, 'F') == 0);
    CHECK(check_exit_writeback(fd, 0) == 0 && check_exit_writeback(fd, 1) == 0);

    m = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 2 * PAGE);
    CHECK(m != MAP_FAILED);
    m[0] = 'T';
    m[8] = 'X';
    CHECK(ftruncate(fd, 2 * PAGE + 1) == 0);
    m[8] = 'Y';
    CHECK(munmap((void *)m, PAGE) == 0);
    CHECK(check_file_byte(fd, 2 * PAGE + 1, 2 * PAGE, 'T') == 0);
    CHECK(close(fd) == 0 && unlink(path) == 0);
    puts("[v881_probe] V881_MMAP_LIFECYCLE_OK");
    return 0;
}

static int test_blocking_eventfd(void) {
    int fd = eventfd(0, 0);
    uint64_t limit = UINT64_MAX - 1;
    CHECK(fd >= 0 && write(fd, &limit, sizeof(limit)) == 8);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        uint64_t one = 1;
        _exit(write(fd, &one, sizeof(one)) == 8 ? 0 : 1);
    }
    CHECK(usleep(10000) == 0);
    int status;
    CHECK(waitpid(child, &status, WNOHANG) == 0);
    uint64_t val;
    CHECK(read(fd, &val, sizeof(val)) == 8 && val == limit);
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(read(fd, &val, sizeof(val)) == 8 && val == 1);
    CHECK(close(fd) == 0);
    return 0;
}

static int test_eventfd(void) {
    CHECK(eventfd(0, 0x4000) == -1 && errno == EINVAL);
    int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
    uint64_t val = 0;
    CHECK(read(fd, &val, 0) == -1 && errno == EINVAL);
    CHECK(read(fd, &val, 7) == -1 && errno == EINVAL);
    CHECK(read(fd, &val, sizeof(val)) == -1 && errno == EAGAIN);
    val = UINT64_MAX;
    CHECK(write(fd, &val, sizeof(val)) == -1 && errno == EINVAL);

    struct pollfd p = { .fd = fd, .events = POLLIN | POLLOUT };
    CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLOUT);
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event watch = { .events = EPOLLIN | EPOLLOUT | EPOLLET, .data.u64 = 81 };
    struct epoll_event ready;
    CHECK(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, fd, &watch) == 0);
    CHECK(epoll_wait(ep, &ready, 1, 0) == 1 && ready.events == EPOLLOUT && ready.data.u64 == 81);
    val = UINT64_MAX - 1;
    CHECK(write(fd, &val, sizeof(val)) == 8);
    val = 1;
    CHECK(write(fd, &val, sizeof(val)) == -1 && errno == EAGAIN);
    CHECK(poll(&p, 1, 0) == 1 && p.revents == POLLIN);
    CHECK(epoll_wait(ep, &ready, 1, 0) == 1 && ready.events == EPOLLIN);
    CHECK(read(fd, &val, sizeof(val)) == 8 && val == UINT64_MAX - 1);
    val = 1;
    CHECK(write(fd, &val, sizeof(val)) == 8 && write(fd, &val, sizeof(val)) == 8);
    CHECK(epoll_wait(ep, &ready, 1, 0) == 1 && ready.events == (EPOLLIN | EPOLLOUT));
    CHECK(epoll_wait(ep, &ready, 1, 0) == 0);
    CHECK(read(fd, &val, sizeof(val)) == 8 && val == 2);
    CHECK(close(ep) == 0 && close(fd) == 0);

    fd = eventfd(2, EFD_NONBLOCK | EFD_SEMAPHORE);
    CHECK(fd >= 0 && read(fd, &val, sizeof(val)) == 8 && val == 1);
    CHECK(read(fd, &val, sizeof(val)) == 8 && val == 1);
    CHECK(read(fd, &val, sizeof(val)) == -1 && errno == EAGAIN);
    CHECK(close(fd) == 0 && test_blocking_eventfd() == 0);
    puts("[v881_probe] V881_EVENTFD_OK");
    return 0;
}

static int check_flock_task_exit(const char *path, int probe, int exec_first) {
    int ready[2];
    CHECK(pipe2(ready, O_CLOEXEC) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(ready[0]);
        int lock = open(path, O_RDWR | O_CLOEXEC);
        if (lock < 0 || flock(lock, LOCK_EX) != 0 || write(ready[1], "r", 1) != 1) _exit(2);
        if (exec_first) {
            const char *probe = "/bin/v88_git_posix_probe.elf";
            execl(probe, probe, "flock-exec-child", (char *)NULL);
            perror("exec flock child");
            _exit(3);
        }
        sleep(30);
        _exit(4);
    }
    CHECK(close(ready[1]) == 0);
    char marker;
    CHECK(read(ready[0], &marker, 1) == 1 && marker == 'r');
    int status;
    if (exec_first) {
        CHECK(read(ready[0], &marker, 1) == 0);
        CHECK(waitpid(child, &status, WNOHANG) == 0);
        CHECK(flock(probe, LOCK_EX | LOCK_NB) == 0 && flock(probe, LOCK_UN) == 0);
    } else {
        CHECK(flock(probe, LOCK_EX | LOCK_NB) == -1 && errno == EAGAIN);
    }
    CHECK(kill(child, SIGKILL) == 0);
    CHECK(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    CHECK(close(ready[0]) == 0);
    CHECK(flock(probe, LOCK_EX | LOCK_NB) == 0 && flock(probe, LOCK_UN) == 0);
    return 0;
}

static int test_ext2_and_flock(void) {
    const char *name = "/mnt/ext2/v881_inode";
    const char *alias = "/mnt/ext2/v881_alias";
    const char *dir = "/mnt/ext2/v881_dir";
    const char *other = "/mnt/ext2/v881_empty";
    int fd = open(name, O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0 && write(fd, "inode", 5) == 5);
    struct stat st, same;
    CHECK(fstat(fd, &st) == 0 && rename(name, name) == 0 && stat(name, &same) == 0);
    CHECK(same.st_ino == st.st_ino && same.st_size == 5);
    CHECK(link(name, alias) == 0 && rename(name, alias) == 0);
    CHECK(stat(name, &same) == 0 && same.st_nlink == 2);

    int peer = open(alias, O_RDONLY);
    int copy = dup(fd);
    CHECK(peer >= 0 && copy >= 0);
    CHECK(check_flock_task_exit(name, peer, 0) == 0);
    CHECK(check_flock_task_exit(name, peer, 1) == 0);
    CHECK(flock(fd, LOCK_EX) == 0 && flock(copy, LOCK_SH) == 0);
    CHECK(flock(peer, LOCK_SH | LOCK_NB) == 0);
    CHECK(flock(fd, LOCK_EX | LOCK_NB) == -1 && errno == EAGAIN);
    CHECK(flock(peer, LOCK_EX | LOCK_NB) == 0 && flock(peer, LOCK_UN) == 0);
    CHECK(flock(copy, LOCK_EX) == 0 && close(copy) == 0);
    CHECK(flock(peer, LOCK_SH | LOCK_NB) == -1 && errno == EAGAIN);

    CHECK(mkdir(dir, 0700) == 0 && mkdir(other, 0700) == 0);
    const char *nested = "/mnt/ext2/v881_dir/entry";
    CHECK(link(name, nested) == 0);
    CHECK(rename(name, dir) == -1 && errno == EISDIR);
    CHECK(rename(other, dir) == -1 && errno == ENOTEMPTY);
    int dirfd = open(dir, O_RDONLY | O_DIRECTORY);
    char buf[6] = {0};
    CHECK(dirfd >= 0 && pread(dirfd, buf, 1, 0) == -1 && errno == EISDIR);
    CHECK(pwrite(dirfd, "x", 1, 0) == -1 && errno == EISDIR);
    CHECK(close(dirfd) == 0 && unlink(nested) == 0 && rmdir(dir) == 0 && rmdir(other) == 0);

    CHECK(pread(fd, buf, 1, INT64_MAX) == -1 && errno == EINVAL);
    CHECK(pwrite(fd, "x", 1, INT64_MAX) == -1 && errno == EINVAL);
    CHECK(lseek(fd, 0, SEEK_CUR) == 5);
    CHECK(unlink(name) == 0 && unlink(alias) == 0);
    CHECK(rename(name, name) == -1 && errno == ENOENT);
    CHECK(fstat(fd, &same) == 0 && same.st_ino == st.st_ino && same.st_nlink == 0);
    int replacement = open(name, O_CREAT | O_EXCL | O_WRONLY, 0600);
    CHECK(replacement >= 0 && write(replacement, "new", 3) == 3 && close(replacement) == 0);
    CHECK(pread(fd, buf, 5, 0) == 5 && memcmp(buf, "inode", 5) == 0);
    CHECK(pwrite(fd, "!", 1, 4) == 1 && close(fd) == 0);
    CHECK(flock(peer, LOCK_EX | LOCK_NB) == 0);
    CHECK(pread(peer, buf, 5, 0) == 5 && memcmp(buf, "inod!", 5) == 0);
    CHECK(close(peer) == 0 && unlink(name) == 0);
    puts("[v881_probe] V881_EXT2_FLOCK_OK");
    return 0;
}

int test_v881_posix_edges(void) {
    return test_mapping_lifecycle() || test_eventfd() || test_ext2_and_flock();
}
