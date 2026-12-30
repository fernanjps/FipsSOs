/*
 * FipSOs v9.10 Real TCP, AF_UNIX, POSIX Sockets, EPOLLET & Monotonic Clock Probe
 * (/bin/v910_net_posix_probe.elf)
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fail(const char *msg) {
    printf("[v910_probe] FAIL: %s (errno=%d)\n", msg, errno);
    fflush(stdout);
    return 1;
}

static uint64_t fnv1a_update(uint64_t h, const uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)buf[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int test_1_af_unix(void) {
    /* 1a. Blocking socketpair across fork (must sleep cooperatively, never hang CPU) */
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return fail("socketpair(AF_UNIX) failed");

    pid_t pid = fork();
    if (pid < 0) return fail("fork for AF_UNIX socketpair failed");
    if (pid == 0) {
        close(sv[0]);
        struct timespec ts = {0, 40 * 1000 * 1000};
        nanosleep(&ts, NULL);
        const char *ping = "UNIX_BLOCK_PING";
        if (write(sv[1], ping, strlen(ping)) != (ssize_t)strlen(ping)) _exit(2);
        char reply[32] = {0};
        ssize_t n = read(sv[1], reply, sizeof(reply) - 1);
        close(sv[1]);
        _exit((n == 15 && memcmp(reply, "UNIX_BLOCK_PONG", 15) == 0) ? 0 : 3);
    }
    close(sv[1]);
    char buf[32] = {0};
    ssize_t n = read(sv[0], buf, sizeof(buf) - 1);
    if (n != 15 || memcmp(buf, "UNIX_BLOCK_PING", 15) != 0) {
        close(sv[0]);
        waitpid(pid, NULL, 0);
        return fail("AF_UNIX blocking socketpair read mismatch");
    }
    if (write(sv[0], "UNIX_BLOCK_PONG", 15) != 15) {
        close(sv[0]);
        waitpid(pid, NULL, 0);
        return fail("AF_UNIX blocking socketpair write failed");
    }
    close(sv[0]);
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return fail("AF_UNIX socketpair child failed");

    /* 1b. Non-blocking AF_UNIX read must return -EAGAIN immediately */
    int nb[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, nb) != 0)
        return fail("socketpair(SOCK_NONBLOCK) failed");
    errno = 0;
    if (read(nb[0], buf, 8) != -1 || errno != EAGAIN) {
        close(nb[0]);
        close(nb[1]);
        return fail("AF_UNIX SOCK_NONBLOCK read did not return EAGAIN");
    }
    close(nb[0]);
    close(nb[1]);

    /* Also test O_NONBLOCK propagated via fcntl(F_SETFL) */
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, nb) != 0)
        return fail("socketpair for fcntl O_NONBLOCK failed");
    if (fcntl(nb[0], F_SETFL, O_NONBLOCK) != 0) {
        close(nb[0]);
        close(nb[1]);
        return fail("fcntl(O_NONBLOCK) on AF_UNIX failed");
    }
    errno = 0;
    if (read(nb[0], buf, 8) != -1 || errno != EAGAIN) {
        close(nb[0]);
        close(nb[1]);
        return fail("AF_UNIX fcntl(O_NONBLOCK) read did not return EAGAIN");
    }
    close(nb[0]);
    close(nb[1]);

    /* 1c. Named AF_UNIX socket (VFS path + abstract namespace) with bind/listen/connect/accept4 */
    const char *sock_path = "/tmp/v910_unix.sock";
    unlink(sock_path);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    if (srv < 0) return fail("socket(AF_UNIX, SOCK_STREAM) failed");
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, sock_path);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr.sun_family) + strlen(sock_path) + 1) != 0) {
        close(srv);
        return fail("bind(AF_UNIX VFS path) failed");
    }
    if (listen(srv, 4) != 0) {
        close(srv);
        return fail("listen(AF_UNIX) failed");
    }

    pid = fork();
    if (pid < 0) {
        close(srv);
        return fail("fork for named AF_UNIX failed");
    }
    if (pid == 0) {
        close(srv);
        int cli = socket(AF_UNIX, SOCK_STREAM, 0);
        if (cli < 0) _exit(10);
        if (connect(cli, (struct sockaddr *)&addr,
                    sizeof(addr.sun_family) + strlen(sock_path) + 1) != 0)
            _exit(11);
        if (write(cli, "NAMED_REQ", 9) != 9) _exit(12);
        char rb[16] = {0};
        ssize_t r = read(cli, rb, sizeof(rb));
        close(cli);
        _exit((r == 10 && memcmp(rb, "NAMED_RESP", 10) == 0) ? 0 : 13);
    }
    struct sockaddr_un peer;
    socklen_t plen = sizeof(peer);
    int acc = accept4(srv, (struct sockaddr *)&peer, &plen, SOCK_CLOEXEC);
    if (acc < 0) {
        close(srv);
        waitpid(pid, NULL, 0);
        return fail("accept4(AF_UNIX) failed");
    }
    memset(buf, 0, sizeof(buf));
    if (read(acc, buf, 9) != 9 || memcmp(buf, "NAMED_REQ", 9) != 0) {
        close(acc);
        close(srv);
        waitpid(pid, NULL, 0);
        return fail("named AF_UNIX read mismatch");
    }
    if (write(acc, "NAMED_RESP", 10) != 10) {
        close(acc);
        close(srv);
        waitpid(pid, NULL, 0);
        return fail("named AF_UNIX write failed");
    }
    close(acc);
    close(srv);
    unlink(sock_path);
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return fail("named AF_UNIX child failed");

    /* Abstract namespace \0v910_abs */
    int asrv = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (asrv < 0) return fail("socket(AF_UNIX abstract) failed");
    struct sockaddr_un aaddr;
    memset(&aaddr, 0, sizeof(aaddr));
    aaddr.sun_family = AF_UNIX;
    aaddr.sun_path[0] = '\0';
    memcpy(aaddr.sun_path + 1, "v910_abs", 8);
    socklen_t alen = (socklen_t)(sizeof(aaddr.sun_family) + 1 + 8);
    if (bind(asrv, (struct sockaddr *)&aaddr, alen) != 0 || listen(asrv, 2) != 0) {
        close(asrv);
        return fail("bind/listen abstract AF_UNIX failed");
    }
    int acli = socket(AF_UNIX, SOCK_STREAM, 0);
    if (acli < 0 || connect(acli, (struct sockaddr *)&aaddr, alen) != 0) {
        close(acli);
        close(asrv);
        return fail("connect abstract AF_UNIX failed");
    }
    int aacc = accept4(asrv, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (aacc < 0) {
        close(acli);
        close(asrv);
        return fail("accept4 abstract AF_UNIX failed");
    }
    if (write(acli, "ABS", 3) != 3 || read(aacc, buf, 3) != 3 || memcmp(buf, "ABS", 3) != 0) {
        close(aacc);
        close(acli);
        close(asrv);
        return fail("abstract AF_UNIX exchange failed");
    }
    close(aacc);
    close(acli);
    close(asrv);

    printf("[v910_probe] PASS 1/4: AF_UNIX blocking+O_NONBLOCK+named+abstract OK\n");
    return 0;
}

static int test_2_posix_sockets_and_sendfile(void) {
    /* 2a. Unconnected TCP poll() must report POLLHUP, NOT false POLLOUT */
    int raw_tcp = socket(AF_INET, SOCK_STREAM, 0);
    if (raw_tcp < 0) return fail("socket(AF_INET) failed");
    struct pollfd pfd = { .fd = raw_tcp, .events = POLLIN | POLLOUT, .revents = 0 };
    if (poll(&pfd, 1, 0) < 0 || (pfd.revents & POLLOUT) != 0 || (pfd.revents & POLLHUP) == 0) {
        close(raw_tcp);
        return fail("unconnected TCP poll returned false POLLOUT or missing POLLHUP");
    }

    /* 2b. setsockopt / getsockopt options including SO_RCVTIMEO=0, TCP_KEEP*, SO_REUSEPORT, SO_ERROR */
    struct timeval tv_zero = {0, 0};
    struct timeval tv_out = {99, 99};
    socklen_t sl = sizeof(tv_out);
    int one = 1, keepidle = 60, keepintvl = 10, keepcnt = 4, uto = 5000, ttl = 42, val = 0;
    struct linger lg = {1, 5}, lg_out = {0, 0};
    if (setsockopt(raw_tcp, SOL_SOCKET, SO_RCVTIMEO, &tv_zero, sizeof(tv_zero)) != 0 ||
        getsockopt(raw_tcp, SOL_SOCKET, SO_RCVTIMEO, &tv_out, &sl) != 0 ||
        tv_out.tv_sec != 0 || tv_out.tv_usec != 0) {
        close(raw_tcp);
        return fail("SO_RCVTIMEO={0,0} roundtrip failed");
    }
    if (setsockopt(raw_tcp, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) != 0 ||
        setsockopt(raw_tcp, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one)) != 0 ||
        setsockopt(raw_tcp, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one)) != 0 ||
        setsockopt(raw_tcp, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) != 0 ||
        setsockopt(raw_tcp, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
        setsockopt(raw_tcp, IPPROTO_TCP, TCP_KEEPIDLE, &keepidle, sizeof(keepidle)) != 0 ||
        setsockopt(raw_tcp, IPPROTO_TCP, TCP_KEEPINTVL, &keepintvl, sizeof(keepintvl)) != 0 ||
        setsockopt(raw_tcp, IPPROTO_TCP, TCP_KEEPCNT, &keepcnt, sizeof(keepcnt)) != 0 ||
        setsockopt(raw_tcp, IPPROTO_TCP, TCP_USER_TIMEOUT, &uto, sizeof(uto)) != 0 ||
        setsockopt(raw_tcp, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) != 0) {
        close(raw_tcp);
        return fail("setsockopt standard options failed");
    }
    sl = sizeof(val);
    if (getsockopt(raw_tcp, SOL_SOCKET, SO_REUSEPORT, &val, &sl) != 0 || val != 1 ||
        getsockopt(raw_tcp, IPPROTO_TCP, TCP_KEEPIDLE, &val, &sl) != 0 || val != 60 ||
        getsockopt(raw_tcp, IPPROTO_TCP, TCP_USER_TIMEOUT, &val, &sl) != 0 || val != 5000 ||
        getsockopt(raw_tcp, IPPROTO_IP, IP_TTL, &val, &sl) != 0 || val != 42 ||
        getsockopt(raw_tcp, SOL_SOCKET, SO_ERROR, &val, &sl) != 0 || val != 0) {
        close(raw_tcp);
        return fail("getsockopt verification mismatch");
    }
    sl = sizeof(lg_out);
    if (getsockopt(raw_tcp, SOL_SOCKET, SO_LINGER, &lg_out, &sl) != 0 ||
        lg_out.l_onoff != 1 || lg_out.l_linger != 5) {
        close(raw_tcp);
        return fail("SO_LINGER getsockopt mismatch");
    }
    close(raw_tcp);

    /* 2c. sendfile() from regular file -> TCP loopback bound to 127.0.0.1 + accept4 addr/O_NONBLOCK */
    const size_t SF_BYTES = 24 * 1024;
    const char *sf_path = "/tmp/v910_sf.dat";
    int ffd = open(sf_path, O_CREAT | O_TRUNC | O_RDWR, 0644);
    if (ffd < 0) return fail("open /tmp/v910_sf.dat failed");
    uint8_t *expected = malloc(SF_BYTES);
    if (!expected) { close(ffd); return fail("malloc expected failed"); }
    for (size_t i = 0; i < SF_BYTES; i++) expected[i] = (uint8_t)((i * 73u + 19u) & 0xFFu);
    if (write(ffd, expected, SF_BYTES) != (ssize_t)SF_BYTES) {
        free(expected); close(ffd); unlink(sf_path);
        return fail("write /tmp/v910_sf.dat failed");
    }

    int srv = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (srv < 0) { free(expected); close(ffd); unlink(sf_path); return fail("tcp srv socket"); }
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = htons(0);
    if (bind(srv, (struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(srv, 4) != 0) {
        close(srv); free(expected); close(ffd); unlink(sf_path);
        return fail("bind(127.0.0.1:0)/listen failed");
    }
    struct sockaddr_in bound;
    socklen_t blen = sizeof(bound);
    if (getsockname(srv, (struct sockaddr *)&bound, &blen) != 0 ||
        bound.sin_addr.s_addr != htonl(INADDR_LOOPBACK) || bound.sin_port == 0) {
        close(srv); free(expected); close(ffd); unlink(sf_path);
        return fail("getsockname on 127.0.0.1 bind mismatch");
    }

    int cli = socket(AF_INET, SOCK_STREAM, 0);
    if (cli < 0 || connect(cli, (struct sockaddr *)&bound, sizeof(bound)) != 0) {
        close(cli); close(srv); free(expected); close(ffd); unlink(sf_path);
        return fail("loopback connect failed");
    }
    struct sockaddr_in caddr;
    socklen_t clen = sizeof(caddr);
    int acc = accept4(srv, (struct sockaddr *)&caddr, &clen, SOCK_CLOEXEC);
    if (acc < 0 || clen != sizeof(caddr) || caddr.sin_family != AF_INET ||
        caddr.sin_addr.s_addr != htonl(INADDR_LOOPBACK) || caddr.sin_port == 0) {
        close(acc); close(cli); close(srv); free(expected); close(ffd); unlink(sf_path);
        return fail("accept4 failed to populate client sockaddr_in");
    }
    errno = 0;
    if (accept4(srv, NULL, NULL, 0) != -1 || errno != EAGAIN) {
        close(acc); close(cli); close(srv); free(expected); close(ffd); unlink(sf_path);
        return fail("accept4 on O_NONBLOCK listener did not return EAGAIN");
    }

    off_t sf_off = 0;
    size_t sf_sent = 0;
    while (sf_sent < SF_BYTES) {
        ssize_t n = sendfile(acc, ffd, &sf_off, SF_BYTES - sf_sent);
        if (n <= 0) {
            close(acc); close(cli); close(srv); free(expected); close(ffd); unlink(sf_path);
            return fail("sendfile() to TCP socket failed");
        }
        sf_sent += (size_t)n;
    }
    if ((size_t)sf_off != SF_BYTES) {
        close(acc); close(cli); close(srv); free(expected); close(ffd); unlink(sf_path);
        return fail("sendfile offset not updated");
    }
    shutdown(acc, SHUT_WR);

    uint8_t *got = malloc(SF_BYTES);
    if (!got) {
        close(acc); close(cli); close(srv); free(expected); close(ffd); unlink(sf_path);
        return fail("malloc got failed");
    }
    struct iovec riov = { .iov_base = got, .iov_len = SF_BYTES };
    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov = &riov;
    rmsg.msg_iovlen = 1;
    ssize_t recvd = recvmsg(cli, &rmsg, MSG_WAITALL);
    int eq = (recvd == (ssize_t)SF_BYTES && memcmp(got, expected, SF_BYTES) == 0);
    free(got);
    free(expected);
    close(acc);
    close(cli);
    close(srv);
    close(ffd);
    unlink(sf_path);
    if (!eq) return fail("sendfile -> TCP loopback integrity mismatch");

    /* 2d. Unconnected UDP sendmsg/recvmsg with msg_name / msg_namelen */
    int u1 = socket(AF_INET, SOCK_DGRAM, 0);
    int u2 = socket(AF_INET, SOCK_DGRAM, 0);
    if (u1 < 0 || u2 < 0) return fail("UDP socket create failed");
    struct sockaddr_in ua;
    memset(&ua, 0, sizeof(ua));
    ua.sin_family = AF_INET;
    ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ua.sin_port = htons(0);
    if (bind(u1, (struct sockaddr *)&ua, sizeof(ua)) != 0) {
        close(u1); close(u2); return fail("UDP bind failed");
    }
    socklen_t ualen = sizeof(ua);
    if (getsockname(u1, (struct sockaddr *)&ua, &ualen) != 0 || ua.sin_port == 0) {
        close(u1); close(u2); return fail("UDP getsockname failed");
    }
    char p1[] = "DNS_";
    char p2[] = "QUERY_V910";
    struct iovec siov[2] = { { p1, 4 }, { p2, 10 } };
    struct msghdr smsg;
    memset(&smsg, 0, sizeof(smsg));
    smsg.msg_name = &ua;
    smsg.msg_namelen = sizeof(ua);
    smsg.msg_iov = siov;
    smsg.msg_iovlen = 2;
    if (sendmsg(u2, &smsg, MSG_NOSIGNAL) != 14) {
        close(u1); close(u2); return fail("unconnected UDP sendmsg(msg_name) failed");
    }
    char rbuf[32] = {0};
    struct sockaddr_in from;
    memset(&from, 0, sizeof(from));
    struct iovec uiov = { rbuf, sizeof(rbuf) };
    struct msghdr umsg;
    memset(&umsg, 0, sizeof(umsg));
    umsg.msg_name = &from;
    umsg.msg_namelen = sizeof(from);
    umsg.msg_iov = &uiov;
    umsg.msg_iovlen = 1;
    ssize_t un = recvmsg(u1, &umsg, 0);
    close(u1);
    close(u2);
    if (un != 14 || memcmp(rbuf, "DNS_QUERY_V910", 14) != 0 ||
        from.sin_family != AF_INET || from.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
        from.sin_port == 0 || umsg.msg_namelen != sizeof(from))
        return fail("unconnected UDP recvmsg(msg_name) mismatch");

    printf("[v910_probe] PASS 2/4: sendfile->TCP, UDP msg_name, bind(127.0.0.1), sockopts OK\n");
    return 0;
}

static int test_3_pipe_pollout_and_epollet(void) {
    int pfd[2];
    if (pipe2(pfd, O_NONBLOCK) != 0) return fail("pipe2 failed");
    uint8_t chunk[6144];
    memset(chunk, 0x5A, sizeof(chunk));
    if (write(pfd[1], chunk, sizeof(chunk)) != (ssize_t)sizeof(chunk)) {
        close(pfd[0]); close(pfd[1]);
        return fail("write 6 KiB into 16 KiB pipe failed");
    }
    struct pollfd wr = { .fd = pfd[1], .events = POLLOUT, .revents = 0 };
    if (poll(&wr, 1, 0) != 1 || (wr.revents & POLLOUT) == 0) {
        close(pfd[0]); close(pfd[1]);
        return fail("pipe POLLOUT missing with 6 KiB written in 16 KiB pipe");
    }

    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) { close(pfd[0]); close(pfd[1]); return fail("epoll_create1 failed"); }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLET;
    ev.data.u64 = 0x9101ULL;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &ev) != 0) {
        close(ep); close(pfd[0]); close(pfd[1]);
        return fail("epoll_ctl ADD EPOLLET failed");
    }
    struct epoll_event out[2];
    if (epoll_wait(ep, out, 2, 0) != 1 || out[0].data.u64 != 0x9101ULL) {
        close(ep); close(pfd[0]); close(pfd[1]);
        return fail("EPOLLET initial edge did not fire");
    }
    uint8_t tmp[1024];
    if (read(pfd[0], tmp, sizeof(tmp)) != 1024) {
        close(ep); close(pfd[0]); close(pfd[1]);
        return fail("partial pipe read failed");
    }
    if (epoll_wait(ep, out, 2, 0) != 0) {
        close(ep); close(pfd[0]); close(pfd[1]);
        return fail("EPOLLET refired without new bytes");
    }
    uint8_t more[128];
    memset(more, 0xA5, sizeof(more));
    if (write(pfd[1], more, sizeof(more)) != 128) {
        close(ep); close(pfd[0]); close(pfd[1]);
        return fail("second pipe write failed");
    }
    sigset_t mask;
    sigemptyset(&mask);
    if (epoll_pwait(ep, out, 2, 0, &mask) != 1 || out[0].data.u64 != 0x9101ULL) {
        close(ep); close(pfd[0]); close(pfd[1]);
        return fail("EPOLLET failed to fire after partial read + new bytes");
    }

    int pfd2[2];
    if (pipe2(pfd2, O_NONBLOCK) != 0) {
        close(ep); close(pfd[0]); close(pfd[1]);
        return fail("pipe2 second pipe failed");
    }
    if (write(pfd2[1], "RR", 2) != 2) {
        close(pfd2[0]); close(pfd2[1]); close(ep); close(pfd[0]); close(pfd[1]);
        return fail("write second pipe failed");
    }
    ev.events = EPOLLIN;
    ev.data.u64 = 0x9101ULL;
    epoll_ctl(ep, EPOLL_CTL_MOD, pfd[0], &ev);
    ev.data.u64 = 0x9102ULL;
    epoll_ctl(ep, EPOLL_CTL_ADD, pfd2[0], &ev);
    struct epoll_event rr1, rr2;
    if (epoll_wait(ep, &rr1, 1, 0) != 1 || epoll_wait(ep, &rr2, 1, 0) != 1 ||
        rr1.data.u64 == rr2.data.u64) {
        close(pfd2[0]); close(pfd2[1]); close(ep); close(pfd[0]); close(pfd[1]);
        return fail("epoll round-robin starved high FD");
    }
    close(pfd2[0]);
    close(pfd2[1]);
    close(ep);
    close(pfd[0]);
    close(pfd[1]);

    printf("[v910_probe] PASS 3/4: Pipe POLLOUT (>4KiB), EPOLLET epoch, epoll RR+pwait OK\n");
    return 0;
}

static int test_4_monotonic_realtime_and_sysinfo(void) {
    uint64_t first = 0, prev = 0;
    for (int i = 0; i < 5000; i++) {
        struct timespec ts;
        if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
            return fail("clock_gettime(CLOCK_REALTIME) failed");
        if (ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000L)
            return fail("CLOCK_REALTIME tv_nsec out of range");
        uint64_t cur = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
        if (i == 0) first = cur;
        else if (cur < prev) return fail("CLOCK_REALTIME jumped backwards");
        prev = cur;
    }
    if (first < 1500000000000000000ULL || prev <= first)
        return fail("CLOCK_REALTIME invalid epoch or did not advance");

    uint64_t tv_prev = 0;
    for (int i = 0; i < 1000; i++) {
        struct timeval tv;
        if (gettimeofday(&tv, NULL) != 0) return fail("gettimeofday failed");
        uint64_t cur = (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
        if (i > 0 && cur < tv_prev) return fail("gettimeofday jumped backwards");
        tv_prev = cur;
    }

    struct sysinfo si;
    if (sysinfo(&si) != 0 || si.procs < 2)
        return fail("sysinfo() returned invalid process count");

    printf("[v910_probe] PASS 4/4: CLOCK_REALTIME 5000x monotonic (delta=%llu ns, procs=%u)\n",
           (unsigned long long)(prev - first), (unsigned)si.procs);
    return 0;
}

static int run_tcp_wire_test(const char *ip_str, int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return fail("tcp-wire socket failed");
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip_str, &dst.sin_addr) != 1) {
        close(fd);
        return fail("tcp-wire invalid IP");
    }
    if (connect(fd, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        close(fd);
        return fail("tcp-wire connect failed");
    }

    const size_t UP_LEN = 20 * 1024;
    uint8_t *up = malloc(UP_LEN);
    if (!up) { close(fd); return fail("tcp-wire malloc failed"); }
    for (size_t i = 0; i < UP_LEN; i++) up[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);
    size_t sent = 0;
    while (sent < UP_LEN) {
        ssize_t n = send(fd, up + sent, UP_LEN - sent, MSG_NOSIGNAL);
        if (n <= 0) { free(up); close(fd); return fail("tcp-wire upload send failed"); }
        sent += (size_t)n;
    }
    free(up);

    uint8_t buf[4096];
    uint64_t hash = 14695981039346656037ULL;
    size_t total_rx = 0;
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0) { close(fd); return fail("tcp-wire recv error"); }
        if (n == 0) break;
        hash = fnv1a_update(hash, buf, (size_t)n);
        total_rx += (size_t)n;
    }
    shutdown(fd, SHUT_WR);
    close(fd);

    if (total_rx < 65536) return fail("tcp-wire received < 64 KiB");
    printf("[v910_tcp_wire] PASS rx_bytes=%zu fnv64=%016llx\n",
           total_rx, (unsigned long long)hash);
    fflush(stdout);
    return 0;
}

int v9101_net_edges(void);

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "--tcp-wire") == 0) {
        return run_tcp_wire_test(argv[2], atoi(argv[3]));
    }
    if (v9101_net_edges() != 0) return fail("v9101 edges");
    if (test_1_af_unix() != 0) return 1;
    if (test_2_posix_sockets_and_sendfile() != 0) return 1;
    if (test_3_pipe_pollout_and_epollet() != 0) return 1;
    if (test_4_monotonic_realtime_and_sysinfo() != 0) return 1;
    printf("[v910_probe] ALL 4/4 CHECKS PASSED!\n");
    fflush(stdout);
    return 0;
}
