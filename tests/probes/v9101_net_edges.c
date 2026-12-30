/* Shared Linux reference tests and Ring 3 regression checks. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "v9101 failure line %d: %s (errno=%d)\n", __LINE__, #expr, errno); \
    return 1; \
} } while (0)

static volatile sig_atomic_t delivered;

static void catch_usr1(int sig) {
    delivered = sig;
}

static int check_masks(void) {
    struct sigaction old, sa = { .sa_handler = catch_usr1 };
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGUSR1, &sa, &old) == 0);
    sigset_t blocked, before, empty, current;
    sigemptyset(&empty);
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    CHECK(sigprocmask(SIG_BLOCK, &blocked, &before) == 0);
    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0);
    struct epoll_event out;
    CHECK(epoll_pwait(ep, &out, 0, 0, &empty) == -1 && errno == EINVAL);
    CHECK(sigprocmask(SIG_SETMASK, NULL, &current) == 0 && sigismember(&current, SIGUSR1));
    for (int mode = 0; mode < 3; ++mode) {
        struct timespec timeout = {0, 100000000};
        delivered = 0;
        CHECK(kill(getpid(), SIGUSR1) == 0 && delivered == 0);
        int rc = mode == 0 ? ppoll(NULL, 0, &timeout, &empty)
               : mode == 1 ? pselect(0, NULL, NULL, NULL, &timeout, &empty)
                           : epoll_pwait(ep, &out, 1, 100, &empty);
        CHECK(rc == -1 && errno == EINTR && delivered == SIGUSR1);
        CHECK(sigprocmask(SIG_SETMASK, NULL, &current) == 0 && sigismember(&current, SIGUSR1));
    }
    struct timespec brief = {0, 15000000};
    CHECK(ppoll(NULL, 0, &brief, &empty) == 0);
    CHECK(sigprocmask(SIG_SETMASK, NULL, &current) == 0 && sigismember(&current, SIGUSR1));
    CHECK(sigaction(SIGUSR1, &old, NULL) == 0);
    CHECK(sigprocmask(SIG_SETMASK, &before, NULL) == 0);
    return close(ep);
}

static int check_unix(void) {
    struct sockaddr_un un = {.sun_family = AF_UNIX};
    int pid = getpid();
    memcpy(un.sun_path + 1, "v9101\0", 6);
    memcpy(un.sun_path + 7, &pid, sizeof(pid));
    socklen_t len = offsetof(struct sockaddr_un, sun_path) + 7 + sizeof(pid);
    int l = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    int c = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(l >= 0 && c >= 0 && bind(l, (void *)&un, len) == 0 && listen(l, 1) == 0);
    CHECK(accept4(l, NULL, NULL, SOCK_NONBLOCK) == -1 && errno == EAGAIN);
    CHECK(connect(c, (void *)&un, len) == 0);
    int s = accept4(l, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    CHECK(s >= 0 && (fcntl(s, F_GETFD) & FD_CLOEXEC) && (fcntl(s, F_GETFL) & O_NONBLOCK));
    char b[4];
    CHECK(read(s, b, 1) == -1 && errno == EAGAIN);
    int ep = epoll_create1(0);
    struct epoll_event ev = {.events = EPOLLIN | EPOLLET};
    CHECK(ep >= 0 && epoll_ctl(ep, EPOLL_CTL_ADD, s, &ev) == 0);
    CHECK(write(c, "ab", 2) == 2 && epoll_wait(ep, &ev, 1, 0) == 1);
    CHECK(read(s, b, 1) == 1 && b[0] == 'a' && epoll_wait(ep, &ev, 1, 0) == 0);
    CHECK(write(c, "cd", 2) == 2 && epoll_wait(ep, &ev, 1, 0) == 1);
    CHECK(read(s, b, 3) == 3 && memcmp(b, "bcd", 3) == 0);
    CHECK(close(s) == 0 && close(c) == 0 && close(ep) == 0 && close(l) == 0);
    l = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(l >= 0 && bind(l, (void *)&un, len) == 0);
    return close(l);
}

static int check_udp(void) {
    int a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(local);
    CHECK(a >= 0 && b >= 0 && bind(b, (void *)&local, len) == 0);
    CHECK(getsockname(b, (void *)&local, &len) == 0 && local.sin_port);
    char bytes[] = "xy";
    struct iovec vec[] = {{bytes, 1}, {bytes + 1, 1}};
    struct msghdr msg = {.msg_name = &local, .msg_namelen = 8, .msg_iov = vec, .msg_iovlen = 2};
    CHECK(sendmsg(a, &msg, 0) == -1 && errno == EINVAL);
    msg.msg_namelen = len;
    CHECK(sendmsg(a, &msg, 0) == 2);
    unsigned char from[sizeof local] = {0, 0, 0xaa, 0xbb};
    msg.msg_name = from;
    msg.msg_namelen = 2;
    memset(bytes, 0, sizeof bytes);
    CHECK(recvmsg(b, &msg, 0) == 2 && memcmp(bytes, "xy", 2) == 0);
    CHECK(msg.msg_namelen == sizeof(local) && from[0] == AF_INET && from[2] == 0xaa && from[3] == 0xbb);
    CHECK(close(a) == 0 && close(b) == 0);
    return 0;
}

int v9101_net_edges(void) {
    CHECK(check_masks() == 0);
    CHECK(check_unix() == 0);
    CHECK(check_udp() == 0);
    puts("[PASS] v9.10.1 signal masks, abstract sockets, EPOLLET and UDP lengths");
    return 0;
}
