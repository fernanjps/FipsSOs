/* Staged only on the v10.0.1 ext2 test disk, under docker run --mem 8. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/timerfd.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    printf("V1001_CONTAINER_FAIL line=%d errno=%d: %s\n", __LINE__, errno, #expr); \
    return 1; \
} } while (0)

static int check_quota(int fd) {
    struct stat st;
    struct statfs fs;
    CHECK(fd >= 0 && fstatfs(fd, &fs) == 0 && fs.f_type == 0x01021994);
    CHECK(fallocate(fd, 0, 0, 4096) == 0);
    for (int i = 0; i < 2; ++i) {
        errno = 0;
        CHECK(fallocate(fd, 0, 0, 12 * 1024 * 1024) == -1 && errno == ENOMEM);
        CHECK(fstat(fd, &st) == 0 && st.st_size == 4096);
    }
    CHECK(fallocate(fd, 0, 4096, 4096) == 0);
    CHECK(fstat(fd, &st) == 0 && st.st_size == 8192);
    CHECK(close(fd) == 0);
    return 0;
}

static int check_waits(void) {
    int ep = epoll_create1(0);
    int timers[2];
    CHECK(ep >= 0);
    for (int i = 0; i < 2; ++i) {
        timers[i] = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
        struct epoll_event ev = { .events = EPOLLIN | EPOLLET, .data.fd = timers[i] };
        CHECK(timers[i] >= 0 && timers[i] < FD_SETSIZE);
        CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, timers[i], &ev) == 0);
        struct itimerspec its = {0};
        if (i == 0) its.it_value.tv_sec = 10;
        else its.it_value.tv_nsec = 30000000;
        CHECK(timerfd_settime(timers[i], 0, &its, NULL) == 0);
    }
    struct epoll_event out[2];
    CHECK(epoll_wait(ep, out, 2, 1500) == 1 && out[0].data.fd == timers[1]);
    CHECK(epoll_wait(ep, out, 2, 0) == 0);
    struct pollfd pfd = { .fd = timers[1], .events = POLLIN };
    CHECK(poll(&pfd, 1, 0) == 1 && (pfd.revents & POLLIN));
    fd_set set;
    FD_ZERO(&set);
    FD_SET(timers[1], &set);
    struct timeval now = {0};
    CHECK(select(timers[1] + 1, &set, NULL, NULL, &now) == 1 && FD_ISSET(timers[1], &set));
    uint64_t count;
    CHECK(read(timers[1], &count, 8) == 8 && count == 1);
    CHECK(poll(&pfd, 1, 0) == 0);
    close(timers[0]);
    close(timers[1]);
    close(ep);
    return 0;
}

int main(void) {
    CHECK(check_quota(memfd_create("quota", MFD_ALLOW_SEALING)) == 0);
    const char *paths[] = {"/dev/shm/quota", "/run/user/0/quota"};
    for (int i = 0; i < 2; ++i) {
        CHECK(check_quota(open(paths[i], O_CREAT | O_EXCL | O_RDWR, 0600)) == 0);
        CHECK(unlink(paths[i]) == 0);
    }
    CHECK(check_waits() == 0);
    puts("V1001_QUOTA_WAITS_OK");
    return 0;
}
