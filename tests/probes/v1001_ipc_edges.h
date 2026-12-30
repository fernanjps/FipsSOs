/* Shared by the instrumented Linux host suite and the FipSOs Ring 3 probe. */
#define CHECK(expr) do { if (!(expr)) return fail(#expr, __LINE__); } while (0)
#define ERROR_IS(expr, err) do { errno = 0; CHECK((expr) == -1 && errno == (err)); } while (0)

static int packet_edges(int guest) {
    int a[2], b[2];
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, a) == 0);
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, b) == 0);
    struct ucred cred;
    socklen_t len = sizeof cred;
    CHECK(getsockopt(a[0], SOL_SOCKET, SO_PEERCRED, &cred, &len) == 0);
    CHECK(len == sizeof cred && cred.pid == getpid());
    if (guest) {
        ERROR_IS(send_fd_seq(a[0], "x", 1, a[0]), EINVAL);
        ERROR_IS(send_fd_seq(a[0], "x", 1, a[1]), EINVAL);
        CHECK(send_fd_seq(a[0], "x", 1, b[1]) == 1);
        ERROR_IS(send_fd_seq(b[0], "y", 1, a[1]), EINVAL);
        CHECK(recv(a[1], &len, 1, 0) == 1);
    }
    int pipefd[2];
    CHECK(pipe(pipefd) == 0);
    CHECK(send_fd_seq(a[0], "abc", 3, pipefd[1]) == 3);
    close(pipefd[1]);
    char buf[8];
    int first, second;
    CHECK(recv_fd_seq(a[1], buf, 1, &first, MSG_PEEK | MSG_CMSG_CLOEXEC) == 1);
    CHECK(first >= 0 && (fcntl(first, F_GETFD) & FD_CLOEXEC));
    CHECK(recv_fd_seq(a[1], buf, sizeof buf, &second, MSG_PEEK) == 3);
    CHECK(second >= 0 && second != first && !memcmp(buf, "abc", 3));
    close(first);
    close(second);
    struct iovec iov = { .iov_base = buf, .iov_len = 1 };
    struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1 };
    /* A nonzero length with a null control pointer cannot install the writer.
       MSG_PEEK keeps the packet alive. Consuming it must produce pipe EOF. */
    msg.msg_controllen = CMSG_SPACE(sizeof(int));
    CHECK(recvmsg(a[1], &msg, MSG_PEEK) == 1);
    CHECK((msg.msg_flags & MSG_CTRUNC) && msg.msg_controllen == 0);
    msg.msg_controllen = CMSG_SPACE(sizeof(int));
    CHECK(recvmsg(a[1], &msg, MSG_TRUNC) == 3);
    CHECK(msg.msg_controllen == 0);
    CHECK((msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) == (MSG_TRUNC | MSG_CTRUNC));
    CHECK(fcntl(pipefd[0], F_SETFL, O_NONBLOCK) == 0);
    CHECK(read(pipefd[0], buf, 1) == 0);
    close(pipefd[0]);

    union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(sizeof(int))]; } ctrl = {0};
    msg.msg_control = ctrl.bytes;
    msg.msg_controllen = sizeof ctrl.bytes;
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = SIZE_MAX;
    ERROR_IS(sendmsg(a[0], &msg, 0), EINVAL);
    CHECK(pipe(pipefd) == 0);
    CHECK(send_fd_seq(b[0], "xyz", 3, pipefd[1]) == 3);
    close(pipefd[1]);
    if (guest) {
        msg.msg_control = (void *)(uintptr_t)1;
        ERROR_IS(recvmsg(b[1], &msg, 0), EFAULT);
        CHECK(recv_fd_seq(b[1], buf, sizeof buf, &first, MSG_PEEK) == 3);
        close(first);
    }
    close(b[1]);
    CHECK(fcntl(pipefd[0], F_SETFL, O_NONBLOCK) == 0);
    CHECK(read(pipefd[0], buf, 1) == 0);
    close(pipefd[0]);
    close(b[0]);
    close(a[0]);
    close(a[1]);
    return 0;
}

static int seal_edges(int guest) {
    int fd = k_memfd_create("edges", MFD_ALLOW_SEALING);
    CHECK(fd >= 0 && k_fallocate(fd, 0, 0, 8192) == 0);
    CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW) == 0);
    ERROR_IS(ftruncate(fd, 4096), EPERM);
    ERROR_IS(ftruncate(fd, 8193), EPERM);
    ERROR_IS(k_fallocate(fd, 0, 8192, 1), EPERM);
    ERROR_IS(pwrite(fd, "x", 1, 8192), EPERM);
    CHECK(lseek(fd, 8192, SEEK_SET) == 8192);
    ERROR_IS(write(fd, "x", 1), EPERM);
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    ERROR_IS(open(path, O_RDWR | O_TRUNC), EPERM);
    int ro = open(path, O_RDONLY);
    CHECK(ro >= 0);
    ERROR_IS(k_fallocate(ro, 0, 0, 1), EBADF);
    char *map = mmap(NULL, 8192, PROT_READ, MAP_SHARED, fd, 0);
    CHECK(map != MAP_FAILED);
    CHECK(mprotect(map + 4096, 4096, PROT_READ | PROT_WRITE) == 0);
    ERROR_IS(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE), EBUSY);
    CHECK(munmap(map + 4096, 4096) == 0);
    /* Linux counts VM_MAYWRITE even on a downgraded O_RDWR mapping. */
    if (!guest) CHECK(munmap(map, 4096) == 0);
    CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == 0);
    if (!guest) map = mmap(NULL, 4096, PROT_READ, MAP_SHARED, ro, 0);
    close(ro);
    CHECK(map != MAP_FAILED);
    ERROR_IS(mprotect(map, 4096, PROT_READ | PROT_WRITE), guest ? EPERM : EACCES);
    CHECK(munmap(map, 4096) == 0);
    close(fd);
    return 0;
}

static int event_edges(void) {
    int e = eventfd(0, EFD_NONBLOCK);
    int t = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    CHECK(e >= 0 && t >= 0);
    uint64_t value = UINT64_MAX;
    ERROR_IS(write(e, &value, 8), EINVAL);
    ERROR_IS(write(e, &value, 7), EINVAL);
    ERROR_IS(read(e, &value, 7), EINVAL);
    --value;
    CHECK(write(e, &value, 8) == 8);
    value = 1;
    ERROR_IS(write(e, &value, 8), EAGAIN);
    CHECK(read(e, &value, 8) == 8 && value == UINT64_MAX - 1);
    struct itimerspec its = { .it_value.tv_nsec = 1000000000 };
    ERROR_IS(timerfd_settime(t, 0, &its, NULL), EINVAL);
    its.it_value.tv_nsec = 1;
    CHECK(timerfd_settime(t, TFD_TIMER_ABSTIME, &its, NULL) == 0);
    CHECK(read(t, &value, 8) == 8 && value == 1);
    ERROR_IS(read(t, &value, 8), EAGAIN);
    close(t);
    close(e);
    sigset_t both, one, old;
    sigemptyset(&one);
    sigaddset(&one, SIGUSR1);
    both = one;
    sigaddset(&both, SIGUSR2);
    CHECK(sigprocmask(SIG_BLOCK, &both, &old) == 0);
    int s = signalfd(-1, &one, SFD_NONBLOCK);
    CHECK(s >= 0 && kill(getpid(), SIGUSR2) == 0);
    struct signalfd_siginfo info[2];
    ERROR_IS(read(s, info, sizeof info), EAGAIN);
    CHECK(signalfd(s, &both, 0) == s && kill(getpid(), SIGUSR1) == 0);
    ERROR_IS(read(s, info, 127), EINVAL);
    CHECK(read(s, info, sizeof info) == 256);
    CHECK(info[0].ssi_signo == SIGUSR1 && info[1].ssi_signo == SIGUSR2);
    ERROR_IS(read(s, info, sizeof info), EAGAIN);
    close(s);
    CHECK(sigprocmask(SIG_SETMASK, &old, NULL) == 0);
    return 0;
}

static int fd_limit_retry(void) {
    /* Use a child so exhausting the guest's 4096 FD slots cannot perturb the harness. */
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        int sv[2], fd = eventfd(17, EFD_NONBLOCK);
        if (fd < 0 || socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv)) _exit(41);
        if (send_fd_seq(sv[0], "retry", 5, fd) != 5) _exit(42);
        for (int i = 3; i < 4096; ++i) {
            if (i != sv[0] && i != sv[1] && i != fd && dup2(fd, i) != i) _exit(43);
        }
        char buf[5];
        int received;
        if (recv_fd_seq(sv[1], buf, 1, &received, 0) != -1 || errno != EMFILE) _exit(44);
        if (close(4095) != 0 || recv_fd_seq(sv[1], buf, sizeof buf, &received, 0) != 5 ||
            memcmp(buf, "retry", 5) || received != 4095) _exit(45);
        uint64_t value;
        if (read(received, &value, sizeof value) != 8 || value != 17) _exit(46);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child);
    if (status != 0) return fail("EMFILE retry", status);
    return 0;
}

static int blocked_writer(void) {
    int counter = eventfd(0, 0), ready[2], status;
    uint64_t value = UINT64_MAX - 1;
    CHECK(counter >= 0 && write(counter, &value, 8) == 8 && pipe(ready) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(ready[0]);
        value = 1;
        if (write(ready[1], "r", 1) != 1 || write(counter, &value, 8) != 8) _exit(51);
        _exit(0);
    }
    close(ready[1]);
    char c;
    CHECK(read(ready[0], &c, 1) == 1);
    close(ready[0]);
    CHECK(read(counter, &value, 8) == 8 && value == UINT64_MAX - 1);
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    CHECK(read(counter, &value, 8) == 8 && value == 1);
    close(counter);
    return 0;
}

static int killed_receiver(void) {
    int sv[2], status;
    CHECK(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        close(sv[0]);
        char c;
        int fd;
        if (recv_fd_seq(sv[1], &c, 1, &fd, 0) != 1 || fd < 0) _exit(31);
        char *p = mmap(NULL, 4096, PROT_WRITE | PROT_READ, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) _exit(32);
        close(fd);
        p[0] = 'K';
        if (send(sv[1], "r", 1, 0) != 1) _exit(33);
        /* Leave the mapping and a second unread SCM_RIGHTS message at exit. */
        int blocked = eventfd(0, 0);
        uint64_t value;
        if (read(blocked, &value, sizeof value) < 0) _exit(35);
        _exit(34);
    }
    close(sv[1]);
    int fd = k_memfd_create("kill", MFD_ALLOW_SEALING);
    CHECK(fd >= 0 && ftruncate(fd, 4096) == 0);
    CHECK(send_fd_seq(sv[0], "f", 1, fd) == 1);
    char c;
    CHECK(recv(sv[0], &c, 1, 0) == 1 && c == 'r');
    CHECK(pread(fd, &c, 1, 0) == 1 && c == 'K');
    ERROR_IS(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE), EBUSY);
    CHECK(send_fd_seq(sv[0], "f", 1, fd) == 1);
    CHECK(kill(child, SIGKILL) == 0);
    CHECK(waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    CHECK(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE) == 0);
    close(sv[0]);
    close(fd);
    return 0;
}

static int ipc_edges(int guest) {
    if (packet_edges(guest) || seal_edges(guest) || event_edges()) return 1;
    if (blocked_writer()) return 1;
    if (guest && (killed_receiver() || fd_limit_retry())) return 1;
    puts("[v1001] PASS SCM_RIGHTS, seals, timers and signal mask updates");
    return 0;
}
#undef ERROR_IS
#undef CHECK
