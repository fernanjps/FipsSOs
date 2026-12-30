#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_memfd_create
#define SYS_memfd_create 319
#endif
#ifndef SYS_fallocate
#define SYS_fallocate 285
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034
#define F_SEAL_SEAL 0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW 0x0004
#define F_SEAL_WRITE 0x0008
#endif
#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994L
#endif

static int fail(const char *msg, int detail) {
    printf("[v100_probe] FAIL: %s (detail=%d errno=%d)\n", msg, detail, errno);
    fflush(stdout);
    return 1;
}

static int k_memfd_create(const char *name, unsigned int flags) {
    return (int)syscall(SYS_memfd_create, name, (unsigned long)flags);
}

static int k_fallocate(int fd, int mode, off_t off, off_t len) {
    return (int)syscall(SYS_fallocate, (long)fd, (long)mode, (long)off, (long)len);
}

static int send_fd_seq(int sock, const void *payload, size_t plen, int fd_to_send) {
    struct iovec iov = { .iov_base = (void *)payload, .iov_len = plen };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &fd_to_send, sizeof(int));
    return (int)sendmsg(sock, &msg, 0);
}

static int recv_fd_seq(int sock, void *buf, size_t blen, int *out_fd, int flags) {
    struct iovec iov = { .iov_base = buf, .iov_len = blen };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    ssize_t n = recvmsg(sock, &msg, flags);
    if (n < 0) return -1;
    *out_fd = -1;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            memcpy(out_fd, CMSG_DATA(cm), sizeof(int));
            break;
        }
    }
    return (int)n;
}

static int test_wayland_wl_shm_and_scm_rights(void) {
    /* 1a. Negative memfd flag & unsealable checks */
    errno = 0;
    if (k_memfd_create("bad_flags", 0x100U) != -1 || errno != EINVAL) {
        return fail("memfd_create unknown flags did not return EINVAL", errno);
    }
    int noseal = k_memfd_create("noseal", MFD_CLOEXEC);
    if (noseal < 0) return fail("memfd_create(noseal) failed", noseal);
    if (fcntl(noseal, F_GET_SEALS) != F_SEAL_SEAL) {
        close(noseal);
        return fail("unsealable memfd missing F_SEAL_SEAL", 0);
    }
    errno = 0;
    if (fcntl(noseal, F_ADD_SEALS, F_SEAL_SHRINK) != -1 || errno != EPERM) {
        close(noseal);
        return fail("unsealable memfd allowed F_ADD_SEALS", errno);
    }

    /* 1b. Reject SCM_RIGHTS on non-AF_UNIX socket */
    int udp = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp < 0) {
        close(noseal);
        return fail("AF_INET socket creation failed", udp);
    }
    errno = 0;
    int rc_nonunix = send_fd_seq(udp, "x", 1, noseal);
    int err_nonunix = errno;
    close(udp);
    close(noseal);
    if (rc_nonunix != -1 || err_nonunix != EOPNOTSUPP) {
        return fail("sendmsg(SCM_RIGHTS) on AF_INET did not fail with EOPNOTSUPP", err_nonunix);
    }

    /* 1c. Wayland wl_shm / Firefox IPC flow */
    const size_t SHM_SIZE = 65536;
    const size_t WORDS = SHM_SIZE / sizeof(uint32_t);
    const char *sock_path = "/tmp/v100_wl_seq.sock";
    int mfd = -1, srv = -1, conn = -1, rc = 1;
    uint32_t *parent_map = MAP_FAILED;
    pid_t child = -1;

    mfd = k_memfd_create("wl_shm_test", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (mfd < 0) return fail("memfd_create(wl_shm_test) failed", mfd);

    char proc_fd[64], link_target[128];
    snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", mfd);
    ssize_t lsz = readlink(proc_fd, link_target, sizeof(link_target) - 1);
    if (lsz <= 0) { fail("readlink(/proc/self/fd/<memfd>) failed", (int)lsz); goto wl_cleanup; }
    link_target[lsz] = '\0';
    if (strcmp(link_target, "/memfd:wl_shm_test (deleted)") != 0) {
        printf("[v100_probe] unexpected /proc/self/fd link: '%s'\n", link_target);
        fail("/proc/self/fd/<memfd> mismatch", 0);
        goto wl_cleanup;
    }

    if (ftruncate(mfd, 32768) != 0) { fail("ftruncate(mfd, 32768) failed", errno); goto wl_cleanup; }
    if (k_fallocate(mfd, 0, 0, (off_t)SHM_SIZE) != 0) { fail("fallocate(mfd, 0, 0, 65536) failed", errno); goto wl_cleanup; }
    struct stat st;
    if (fstat(mfd, &st) != 0 || (size_t)st.st_size != SHM_SIZE) { fail("fstat(mfd) size != 65536", (int)st.st_size); goto wl_cleanup; }

    parent_map = mmap(NULL, SHM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    if (parent_map == MAP_FAILED) { fail("parent mmap(MAP_SHARED) on memfd failed", errno); goto wl_cleanup; }
    for (size_t i = 0; i < WORDS; i++) parent_map[i] = 0xAA550000U ^ (uint32_t)i;

    if (fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK) != 0 || fcntl(mfd, F_GET_SEALS) != F_SEAL_SHRINK) {
        fail("F_ADD_SEALS(F_SEAL_SHRINK) failed", errno);
        goto wl_cleanup;
    }
    errno = 0;
    if (fcntl(mfd, F_ADD_SEALS, F_SEAL_WRITE) != -1 || errno != EBUSY) {
        fail("F_ADD_SEALS(F_SEAL_WRITE) with active MAP_SHARED did not fail EBUSY", errno);
        goto wl_cleanup;
    }

    unlink(sock_path);
    srv = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (srv < 0) { fail("socket(AF_UNIX, SOCK_SEQPACKET) failed", errno); goto wl_cleanup; }
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    strcpy(sun.sun_path, sock_path);
    socklen_t sun_len = (socklen_t)(sizeof(sun.sun_family) + strlen(sock_path) + 1);
    if (bind(srv, (struct sockaddr *)&sun, sun_len) != 0 || listen(srv, 4) != 0) {
        fail("bind/listen SOCK_SEQPACKET failed", errno);
        goto wl_cleanup;
    }

    pid_t parent_pid = getpid();
    child = fork();
    if (child < 0) { fail("fork failed", errno); goto wl_cleanup; }
    if (child == 0) {
        close(srv);
        close(mfd);
        munmap(parent_map, SHM_SIZE);
        int cli = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (cli < 0) _exit(10);
        if (connect(cli, (struct sockaddr *)&sun, sun_len) != 0) _exit(11);
        struct ucred pcred;
        socklen_t pclen = sizeof(pcred);
        memset(&pcred, 0, sizeof(pcred));
        if (getsockopt(cli, SOL_SOCKET, SO_PEERCRED, &pcred, &pclen) != 0 ||
            pclen != sizeof(pcred) || pcred.pid != parent_pid || pcred.uid != 0 || pcred.gid != 0) _exit(12);
        char rxbuf[32];
        int rx_fd = -1;
        int rn = recv_fd_seq(cli, rxbuf, sizeof(rxbuf), &rx_fd, MSG_CMSG_CLOEXEC);
        if (rn != 15 || memcmp(rxbuf, "WL_SHM_FRAME_V1", 15) != 0 || rx_fd < 0) _exit(13);
        int fdflags = fcntl(rx_fd, F_GETFD);
        if (fdflags < 0 || (fdflags & FD_CLOEXEC) == 0) _exit(14);
        if (fcntl(rx_fd, F_GET_SEALS) != F_SEAL_SHRINK) _exit(15);

        uint32_t *cmap = mmap(NULL, SHM_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, rx_fd, 0);
        if (cmap == MAP_FAILED) _exit(16);
        for (size_t i = 0; i < WORDS; i++) {
            if (cmap[i] != (0xAA550000U ^ (uint32_t)i)) _exit(17);
        }
        for (size_t i = 4096; i < 8192; i++) cmap[i] = 0x55AA1234U ^ (uint32_t)i;
        if (send(cli, "CHILD_MUTATED", 13, 0) != 13) _exit(18);
        munmap(cmap, SHM_SIZE);
        close(rx_fd);
        close(cli);
        _exit(0);
    }

    conn = accept4(srv, NULL, NULL, SOCK_CLOEXEC);
    if (conn < 0) { fail("accept4 SOCK_SEQPACKET failed", errno); goto wl_cleanup; }
    struct ucred ccred;
    socklen_t cclen = sizeof(ccred);
    memset(&ccred, 0, sizeof(ccred));
    if (getsockopt(conn, SOL_SOCKET, SO_PEERCRED, &ccred, &cclen) != 0 ||
        cclen != sizeof(ccred) || ccred.pid != child || ccred.uid != 0 || ccred.gid != 0) {
        fail("parent SO_PEERCRED mismatch", (int)ccred.pid);
        goto wl_cleanup;
    }
    if (send_fd_seq(conn, "WL_SHM_FRAME_V1", 15, mfd) != 15) {
        fail("sendmsg(SCM_RIGHTS) failed", errno);
        goto wl_cleanup;
    }

    char peekbuf[32], ackbuf[32];
    ssize_t pn = recv(conn, peekbuf, sizeof(peekbuf), MSG_PEEK);
    ssize_t an = recv(conn, ackbuf, sizeof(ackbuf), 0);
    close(conn); conn = -1;
    close(srv); srv = -1;
    unlink(sock_path);

    int status = 0;
    waitpid(child, &status, 0);
    child = -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fail("child wl_shm verification failed", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        goto wl_cleanup;
    }
    if (pn != 13 || an != 13 || memcmp(peekbuf, "CHILD_MUTATED", 13) != 0 ||
        memcmp(ackbuf, "CHILD_MUTATED", 13) != 0) {
        fail("SOCK_SEQPACKET MSG_PEEK / ack mismatch", (int)an);
        goto wl_cleanup;
    }

    /* Observe child's Zero-Copy mutation live in parent's CR3 */
    for (size_t i = 4096; i < 8192; i++) {
        if (parent_map[i] != (0x55AA1234U ^ (uint32_t)i)) {
            fail("Zero-Copy mutation not visible in parent CR3", (int)i);
            goto wl_cleanup;
        }
    }

    /* F_SEAL_SHRINK blocks shrinking ftruncate */
    errno = 0;
    if (ftruncate(mfd, 4096) != -1 || errno != EPERM) {
        fail("ftruncate shrink did not fail EPERM under F_SEAL_SHRINK", errno);
        goto wl_cleanup;
    }

    /* Unmap writable MAP_SHARED -> F_SEAL_WRITE now succeeds and blocks writes/RW mmap */
    if (munmap(parent_map, SHM_SIZE) != 0) { fail("parent munmap failed", errno); goto wl_cleanup; }
    parent_map = MAP_FAILED;
    if (fcntl(mfd, F_ADD_SEALS, F_SEAL_WRITE) != 0) {
        fail("F_ADD_SEALS(F_SEAL_WRITE) failed after munmap", errno);
        goto wl_cleanup;
    }
    errno = 0;
    if (write(mfd, "Z", 1) != -1 || errno != EPERM) {
        fail("write() did not fail EPERM under F_SEAL_WRITE", errno);
        goto wl_cleanup;
    }
    errno = 0;
    if (pwrite(mfd, "Z", 1, 0) != -1 || errno != EPERM) {
        fail("pwrite() did not fail EPERM under F_SEAL_WRITE", errno);
        goto wl_cleanup;
    }
    errno = 0;
    if (mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0) != MAP_FAILED || errno != EPERM) {
        fail("mmap(PROT_WRITE|MAP_SHARED) did not fail EPERM under F_SEAL_WRITE", errno);
        goto wl_cleanup;
    }
    uint32_t *ro_map = mmap(NULL, SHM_SIZE, PROT_READ, MAP_SHARED, mfd, 0);
    if (ro_map == MAP_FAILED || ro_map[4096] != (0x55AA1234U ^ 4096U)) {
        if (ro_map != MAP_FAILED) munmap(ro_map, SHM_SIZE);
        fail("read-only mmap after F_SEAL_WRITE failed", errno);
        goto wl_cleanup;
    }
    munmap(ro_map, SHM_SIZE);
    rc = 0;

wl_cleanup:
    if (conn >= 0) close(conn);
    if (srv >= 0) { close(srv); unlink(sock_path); }
    if (child > 0) waitpid(child, NULL, 0);
    if (parent_map != MAP_FAILED) munmap(parent_map, SHM_SIZE);
    if (mfd >= 0) close(mfd);
    if (rc != 0) return 1;

    /* 1d. AF_UNIX SOCK_DGRAM bind + sendto + MSG_DONTWAIT */
    const char *dg_path = "/tmp/v100_dgram.sock";
    unlink(dg_path);
    int d_rx = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int d_tx = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (d_rx < 0 || d_tx < 0) return fail("AF_UNIX SOCK_DGRAM socket failed", errno);
    struct sockaddr_un dsun;
    memset(&dsun, 0, sizeof(dsun));
    dsun.sun_family = AF_UNIX;
    strcpy(dsun.sun_path, dg_path);
    socklen_t dlen = (socklen_t)(sizeof(dsun.sun_family) + strlen(dg_path) + 1);
    int d_ok = 0;
    if (bind(d_rx, (struct sockaddr *)&dsun, dlen) != 0) {
        fail("AF_UNIX SOCK_DGRAM bind failed", errno);
    } else {
        char dbuf[16];
        errno = 0;
        if (recv(d_rx, dbuf, sizeof(dbuf), MSG_DONTWAIT) != -1 || errno != EAGAIN) {
            fail("AF_UNIX SOCK_DGRAM MSG_DONTWAIT did not return EAGAIN", errno);
        } else if (sendto(d_tx, "DGRAM_OK", 8, 0, (struct sockaddr *)&dsun, dlen) != 8 ||
                   recvfrom(d_rx, dbuf, sizeof(dbuf), 0, NULL, NULL) != 8 ||
                   memcmp(dbuf, "DGRAM_OK", 8) != 0) {
            fail("AF_UNIX SOCK_DGRAM sendto/recvfrom mismatch", errno);
        } else {
            d_ok = 1;
        }
    }
    close(d_rx);
    close(d_tx);
    unlink(dg_path);
    if (!d_ok) return 1;

    printf("[v100_probe] PASS 1/3: memfd_create + seals + AF_UNIX SOCK_SEQPACKET/DGRAM + SCM_RIGHTS + SO_PEERCRED Zero-Copy\n");
    return 0;
}

static int test_modern_epoll_event_timer_signal(void) {
    sigset_t mask, oldmask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &mask, &oldmask) != 0) {
        return fail("sigprocmask(SIG_BLOCK, SIGUSR1) failed", errno);
    }

    int ep = epoll_create1(EPOLL_CLOEXEC);
    int efd = eventfd(0, EFD_SEMAPHORE | EFD_NONBLOCK | EFD_CLOEXEC);
    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    int sfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (ep < 0 || efd < 0 || tfd < 0 || sfd < 0) {
        return fail("epoll/eventfd/timerfd/signalfd creation failed", errno);
    }

    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.u64 = 1;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, efd, &ev) != 0) return fail("epoll_ctl ADD efd", errno);
    ev.data.u64 = 2;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, tfd, &ev) != 0) return fail("epoll_ctl ADD tfd", errno);
    ev.data.u64 = 3;
    if (epoll_ctl(ep, EPOLL_CTL_ADD, sfd, &ev) != 0) return fail("epoll_ctl ADD sfd", errno);

    struct itimerspec its;
    memset(&its, 0, sizeof(its));
    its.it_value.tv_nsec = 20L * 1000000L;    /* 20 ms */
    its.it_interval.tv_nsec = 20L * 1000000L; /* 20 ms periodic */
    if (timerfd_settime(tfd, 0, &its, NULL) != 0) {
        return fail("timerfd_settime(20ms periodic) failed", errno);
    }
    struct itimerspec cur;
    if (timerfd_gettime(tfd, &cur) != 0 || cur.it_interval.tv_nsec != 20L * 1000000L) {
        return fail("timerfd_gettime interval mismatch", (int)cur.it_interval.tv_nsec);
    }

    uint64_t add = 3;
    if (write(efd, &add, sizeof(add)) != 8) return fail("eventfd write(3) failed", errno);
    if (kill(getpid(), SIGUSR1) != 0) return fail("kill(self, SIGUSR1) failed", errno);

    int efd_reads = 0;
    uint64_t tfd_exps = 0;
    int sfd_got = 0;
    for (int iter = 0; iter < 40 && (efd_reads < 3 || tfd_exps < 2 || !sfd_got); iter++) {
        struct epoll_event out[8];
        int n = epoll_wait(ep, out, 8, 500);
        if (n < 0) return fail("epoll_wait failed", errno);
        if (n == 0) return fail("epoll_wait timed out waiting for eventfd/timerfd/signalfd", iter);
        for (int i = 0; i < n; i++) {
            if (out[i].data.u64 == 1) {
                uint64_t v = 0;
                if (read(efd, &v, sizeof(v)) == 8) {
                    if (v != 1) return fail("EFD_SEMAPHORE did not return 1", (int)v);
                    efd_reads++;
                }
            } else if (out[i].data.u64 == 2) {
                uint64_t exp = 0;
                if (read(tfd, &exp, sizeof(exp)) == 8) {
                    if (exp == 0) return fail("timerfd read returned 0 expirations", 0);
                    tfd_exps += exp;
                }
            } else if (out[i].data.u64 == 3) {
                struct signalfd_siginfo si;
                memset(&si, 0, sizeof(si));
                ssize_t sr = read(sfd, &si, sizeof(si));
                if (sr != (ssize_t)sizeof(si)) return fail("signalfd read != 128", (int)sr);
                if (si.ssi_signo != (uint32_t)SIGUSR1 || si.ssi_pid != (uint32_t)getpid()) {
                    return fail("signalfd_siginfo ssi_signo/ssi_pid mismatch", (int)si.ssi_signo);
                }
                sfd_got = 1;
            }
        }
    }

    uint64_t dummy = 0;
    errno = 0;
    if (read(efd, &dummy, sizeof(dummy)) != -1 || errno != EAGAIN) {
        return fail("drained EFD_SEMAPHORE did not return EAGAIN", errno);
    }
    struct itimerspec disarm;
    memset(&disarm, 0, sizeof(disarm));
    if (timerfd_settime(tfd, 0, &disarm, NULL) != 0) return fail("timerfd disarm failed", errno);

    close(efd);
    close(tfd);
    close(sfd);
    close(ep);
    sigprocmask(SIG_SETMASK, &oldmask, NULL);

    if (efd_reads != 3 || tfd_exps < 2 || !sfd_got) {
        return fail("epoll_wait did not collect all 3 modern FD events", efd_reads);
    }
    printf("[v100_probe] PASS 2/3: epoll_wait multiplexing eventfd2(SEM=%d) + timerfd(exp=%llu) + signalfd4(SIGUSR1)\n",
           efd_reads, (unsigned long long)tfd_exps);
    return 0;
}

static int test_dev_shm_and_tmpfs_magic(void) {
    const char *dirs[4] = { "/dev/shm", "/tmp", "/run", "/run/user/0" };
    for (int i = 0; i < 4; i++) {
        struct statfs sfs;
        if (statfs(dirs[i], &sfs) != 0 || (long)sfs.f_type != TMPFS_MAGIC) {
            return fail("statfs f_type != TMPFS_MAGIC", i);
        }
    }
    struct stat st_shm, st_run, st_ru0;
    if (stat("/dev/shm", &st_shm) != 0 || (st_shm.st_mode & 07777) != 01777) {
        return fail("/dev/shm mode != 01777", (int)(st_shm.st_mode & 07777));
    }
    if (stat("/run", &st_run) != 0 || (st_run.st_mode & 0777) != 0755) {
        return fail("/run mode != 0755", (int)(st_run.st_mode & 0777));
    }
    if (stat("/run/user/0", &st_ru0) != 0 || (st_ru0.st_mode & 0777) != 0700) {
        return fail("/run/user/0 mode != 0700", (int)(st_ru0.st_mode & 0777));
    }

    const char *shm_path = "/dev/shm/v100_shm_probe";
    unlink(shm_path);
    int fd = open(shm_path, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) return fail("open(/dev/shm/v100_shm_probe) failed", errno);
    if (ftruncate(fd, 8192) != 0) {
        close(fd);
        unlink(shm_path);
        return fail("ftruncate(/dev/shm/v100_shm_probe, 8192) failed", errno);
    }
    struct statfs ffs;
    if (fstatfs(fd, &ffs) != 0 || (long)ffs.f_type != TMPFS_MAGIC) {
        close(fd);
        unlink(shm_path);
        return fail("fstatfs(/dev/shm file) != TMPFS_MAGIC", errno);
    }
    uint32_t *pmap = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (pmap == MAP_FAILED) {
        close(fd);
        unlink(shm_path);
        return fail("mmap(MAP_SHARED) on /dev/shm file failed", errno);
    }
    pmap[0] = 0xCAFEBABEU;
    pmap[1024] = 0x11223344U;

    pid_t pid = fork();
    if (pid < 0) {
        munmap(pmap, 8192);
        close(fd);
        unlink(shm_path);
        return fail("fork for /dev/shm check failed", errno);
    }
    if (pid == 0) {
        munmap(pmap, 8192);
        close(fd);
        int cfd = open(shm_path, O_RDWR);
        if (cfd < 0) _exit(20);
        uint32_t *cmap = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, cfd, 0);
        if (cmap == MAP_FAILED) _exit(21);
        if (cmap[0] != 0xCAFEBABEU || cmap[1024] != 0x11223344U) _exit(22);
        cmap[0] = 0x1337BEEFU;
        cmap[1024] = 0x87654321U;
        munmap(cmap, 8192);
        close(cfd);
        _exit(0);
    }

    int st = 0;
    waitpid(pid, &st, 0);
    int ok = WIFEXITED(st) && WEXITSTATUS(st) == 0 &&
             pmap[0] == 0x1337BEEFU && pmap[1024] == 0x87654321U;
    munmap(pmap, 8192);
    close(fd);
    unlink(shm_path);
    if (!ok) return fail("/dev/shm cross-process MAP_SHARED coherence failed", st);

    printf("[v100_probe] PASS 3/3: /dev/shm (01777) + /run/user/0 (0700) TMPFS_MAGIC=0x01021994 + shared mmap clean\n");
    return 0;
}

#include "v1001_ipc_edges.h"

int main(void) {
    if (ipc_edges(1) != 0) return 1;
    if (test_wayland_wl_shm_and_scm_rights() != 0) return 1;
    if (test_modern_epoll_event_timer_signal() != 0) return 1;
    if (test_dev_shm_and_tmpfs_magic() != 0) return 1;
    printf("[v100_probe] ALL_PASS\n");
    fflush(stdout);
    return 0;
}
