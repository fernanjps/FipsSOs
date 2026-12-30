/* Full test image only. The TCP peer and packet capture run on the QEMU host. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <linux/futex.h>
#include <poll.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { printf("v1032 fail line %d errno %d\n", __LINE__, errno); return 1; } } while (0)
enum { WORKERS = 12, ROUNDS = 512, CHUNK = 512 * 1024, BURSTS = 8 };
static _Alignas(16) unsigned char stacks[WORKERS][32768];
static _Atomic int generation, waiting, finished, tids[WORKERS];

static int worker(void *arg) {
    (void)arg;
    for (int i = 0; i < ROUNDS; ++i) {
        atomic_fetch_add(&waiting, 1);
        while (atomic_load(&generation) == i)
            syscall(SYS_futex, &generation, FUTEX_WAIT_PRIVATE, i, NULL, NULL, 0);
    }
    atomic_fetch_add(&finished, 1);
    return 0;
}

static int stress_futex(void) {
    int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
              | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
    for (int i = 0; i < WORKERS; ++i) {
        CHECK(clone(worker, stacks[i] + sizeof(stacks[i]), flags, NULL,
                    &tids[i], NULL, &tids[i]) > 0);
    }
    long wakes = 0;
    for (int i = 1; i <= ROUNDS; ++i) {
        while (atomic_load(&waiting) != WORKERS * i) sched_yield();
        atomic_store(&generation, i);
        long n = syscall(SYS_futex, &generation, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
        CHECK(n >= 0 && n <= WORKERS);
        wakes += n;
    }
    for (int i = 0; i < WORKERS; ++i)
        while (atomic_load(&tids[i])) sched_yield();
    CHECK(atomic_load(&finished) == WORKERS && wakes >= ROUNDS * WORKERS / 2);
    printf("FUTEX_OK workers=%d batches=%d woken=%ld\n", WORKERS, ROUNDS, wakes);
    return 0;
}

static int stream(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons(port)};
    CHECK(inet_pton(AF_INET, "10.0.2.2", &peer.sin_addr) == 1);
    CHECK(connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == 0);
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLET, .data.fd = fd};
    CHECK(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    static unsigned char buf[32768];
    size_t total = 0;
    for (int round = 0; round < BURSTS; ++round) {
        // A fresh edge is required after draining each burst to EAGAIN.
        CHECK(recv(fd, buf, sizeof(buf), MSG_DONTWAIT) == -1 && errno == EAGAIN);
        CHECK(send(fd, "g", 1, 0) == 1);
        CHECK(epoll_wait(ep, &ev, 1, 5000) == 1 && (ev.events & EPOLLIN));
        usleep(250000);
        size_t end = total + CHUNK;
        while (total < end) {
            struct pollfd pfd = {.fd = fd, .events = POLLIN};
            CHECK(poll(&pfd, 1, 5000) == 1 && (pfd.revents & POLLIN));
            ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
            CHECK(n > 0 && total + (size_t)n <= end);
            for (ssize_t i = 0; i < n; ++i, ++total) {
                unsigned char expected = (unsigned char)(total * 37u + (total >> 8) + (total >> 16));
                CHECK(buf[i] == expected);
            }
        }
    }
    CHECK(close(ep) == 0 && close(fd) == 0);
    printf("STREAM_OK bytes=%zu edges=%d\n", total, BURSTS);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 1) return stress_futex();
    CHECK(argc == 2 && atoi(argv[1]) > 0 && atoi(argv[1]) < 65536);
    return stream(atoi(argv[1]));
}
