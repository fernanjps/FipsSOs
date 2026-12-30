/*
 * FipSOs v8.4.1 - PTY, termios, winsize, SIGWINCH, Ctrl+C (SIGINT), POLLHUP & Alpine PTY Probe.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/epoll.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_winch_count = 0;

static void on_sigwinch(int sig) {
    (void)sig;
    g_winch_count++;
}

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static int open_pty_pair(int *master_out, int *slave_out, char *pts_path, size_t pts_sz) {
    int mfd = open("/dev/ptmx", O_RDWR);
    if (mfd < 0) {
        fprintf(stderr, "open /dev/ptmx failed errno=%d\n", errno);
        return -1;
    }
    unsigned int ptn = 999;
    if (ioctl(mfd, TIOCGPTN, &ptn) < 0) {
        fprintf(stderr, "TIOCGPTN failed errno=%d\n", errno);
        close(mfd);
        return -1;
    }
    snprintf(pts_path, pts_sz, "/dev/pts/%u", ptn);

    /* Must fail while locked */
    int locked_try = open(pts_path, O_RDWR);
    if (locked_try >= 0) {
        fprintf(stderr, "expected locked slave open to fail for %s\n", pts_path);
        close(locked_try);
        close(mfd);
        return -1;
    }

    if (errno != EIO && errno != EACCES) { close(mfd); return -1; }

    int unlock = 0;
    if (ioctl(mfd, TIOCSPTLCK, &unlock) < 0) {
        fprintf(stderr, "TIOCSPTLCK failed errno=%d\n", errno);
        close(mfd);
        return -1;
    }

    int sfd = -1;
    if (slave_out) {
        sfd = open(pts_path, O_RDWR);
        if (sfd < 0) {
            fprintf(stderr, "open %s failed errno=%d\n", pts_path, errno);
            close(mfd);
            return -1;
        }
        *slave_out = sfd;
    }
    *master_out = mfd;
    return 0;
}

static ssize_t read_until_token(int fd, char *buf, size_t cap, const char *token, int timeout_ms) {
    size_t used = 0;
    int elapsed = 0;
    buf[0] = '\0';
    while (elapsed < timeout_ms && used + 1 < cap) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, 50);
        if (rc > 0 && (pfd.revents & POLLIN)) {
            ssize_t n = read(fd, buf + used, cap - 1 - used);
            if (n > 0) {
                used += (size_t)n;
                buf[used] = '\0';
                if (token && strstr(buf, token)) return (ssize_t)used;
            } else {
                break;
            }
        } else if (rc > 0 && (pfd.revents & POLLHUP)) {
            break;
        } else {
            elapsed += 50;
        }
    }
    return (ssize_t)used;
}

static int test_canonical_and_raw(void) {
    int mfd = -1, sfd = -1;
    char pts_path[32];
    if (open_pty_pair(&mfd, &sfd, pts_path, sizeof(pts_path)) != 0) return 1;

    /* 1. Canonical mode: ECHO, Backspace (0x7F), newline delivery */
    const char *input = "abx\x7f" "c\n";
    if (write(mfd, input, strlen(input)) != (ssize_t)strlen(input)) {
        fprintf(stderr, "canonical write failed\n");
        close(sfd); close(mfd);
        return 2;
    }
    int avail = 0;
    if (ioctl(sfd, FIONREAD, &avail) < 0 || avail != 4) {
        fprintf(stderr, "FIONREAD expected 4 got %d\n", avail);
        close(sfd); close(mfd);
        return 3;
    }
    char sbuf[64];
    ssize_t sn = read(sfd, sbuf, sizeof(sbuf) - 1);
    if (sn != 4 || memcmp(sbuf, "abc\n", 4) != 0) {
        fprintf(stderr, "canonical read mismatch sn=%ld\n", (long)sn);
        close(sfd); close(mfd);
        return 4;
    }

    char mbuf[64];
    ssize_t mn = read(mfd, mbuf, sizeof(mbuf) - 1);
    if (mn <= 0) {
        fprintf(stderr, "canonical echo read failed\n");
        close(sfd); close(mfd);
        return 5;
    }
    mbuf[mn] = '\0';
    if (!strstr(mbuf, "\x08 \x08") || !strstr(mbuf, "\r\n")) {
        fprintf(stderr, "canonical echo missing ECHOE or ONLCR\n");
        close(sfd); close(mfd);
        return 6;
    }

    char line[1100];
    memset(line, 'a', sizeof(line));
    line[sizeof(line)-1] = '\n';
    if (write(mfd, "\x7f\x7f", 2) != 2 || write(mfd, line, sizeof(line)) != sizeof(line)
        || read(sfd, line, sizeof(line)) != 1024 || line[1023] != '\n') return 19;
    while (ioctl(mfd, FIONREAD, &avail) == 0 && avail > 0) {
        if (read(mfd, line, sizeof(line)) <= 0) return 19;
    }

    /* 2. Ctrl+D (VEOF) on empty line -> EOF (0) */
    char eof_ch = 0x04;
    if (write(mfd, &eof_ch, 1) != 1) {
        close(sfd); close(mfd);
        return 7;
    }
    ssize_t eof_n = read(sfd, sbuf, sizeof(sbuf));
    if (eof_n != 0) {
        fprintf(stderr, "Ctrl+D expected EOF 0 got %ld\n", (long)eof_n);
        close(sfd); close(mfd);
        return 8;
    }

    /* 3. Raw mode via TCGETS/TCSETS (!ICANON, !ECHO, VMIN=1, VTIME=0) */
    struct termios tio;
    if (ioctl(sfd, TCGETS, &tio) < 0) {
        fprintf(stderr, "TCGETS failed\n");
        close(sfd); close(mfd);
        return 9;
    }
    tio.c_lflag &= ~(unsigned int)(ICANON | ECHO);
    tio.c_cc[VMIN] = 1;
    tio.c_cc[VTIME] = 0;
    if (ioctl(sfd, TCSETS, &tio) < 0) {
        fprintf(stderr, "TCSETS raw failed\n");
        close(sfd); close(mfd);
        return 10;
    }
    struct termios check_tio;
    memset(&check_tio, 0, sizeof(check_tio));
    if (ioctl(sfd, TCGETS, &check_tio) < 0 || (check_tio.c_lflag & ICANON) != 0) {
        fprintf(stderr, "TCGETS verify raw failed\n");
        close(sfd); close(mfd);
        return 11;
    }

    char raw_ch = 'Z';
    if (write(mfd, &raw_ch, 1) != 1) {
        close(sfd); close(mfd);
        return 12;
    }
    char raw_out = 0;
    if (read(sfd, &raw_out, 1) != 1 || raw_out != 'Z') {
        fprintf(stderr, "raw read failed got 0x%02x\n", (unsigned char)raw_out);
        close(sfd); close(mfd);
        return 13;
    }
    struct pollfd mpfd = { .fd = mfd, .events = POLLIN, .revents = 0 };
    if (poll(&mpfd, 1, 20) != 0) {
        fprintf(stderr, "raw mode should not echo\n");
        close(sfd); close(mfd);
        return 14;
    }

    tio.c_cc[VMIN] = 0;
    tio.c_cc[VTIME] = 1;
    struct timespec before, after;
    if (ioctl(sfd, TCSETS, &tio) || clock_gettime(CLOCK_MONOTONIC, &before)
        || read(sfd, sbuf, sizeof(sbuf)) != 0 || clock_gettime(CLOCK_MONOTONIC, &after)) return 15;
    long elapsed = (after.tv_sec - before.tv_sec) * 1000 + (after.tv_nsec - before.tv_nsec) / 1000000;
    if (elapsed < 90 || elapsed > 2000) return 16;
    tio.c_cc[VMIN] = 3;
    if (ioctl(sfd, TCSETS, &tio) || write(mfd, "q", 1) != 1
        || read(sfd, sbuf, sizeof(sbuf)) != 1 || sbuf[0] != 'q') return 17;
    if (fcntl(sfd, F_SETFL, O_NONBLOCK) || read(sfd, sbuf, sizeof(sbuf)) != -1 || errno != EAGAIN
        || write(mfd, "x", 1) != 1 || read(sfd, sbuf, sizeof(sbuf)) != 1 || sbuf[0] != 'x') return 18;
    puts("PTY_LOCK_VTIME_NONBLOCK_OK");

    close(sfd);
    close(mfd);
    printf("[v8.4.1] PTY_CANON_RAW_OK (%s)\n", pts_path);
    return 0;
}

static int test_winsize_and_sigwinch(void) {
    int mfd = -1;
    char pts_path[32];
    if (open_pty_pair(&mfd, NULL, pts_path, sizeof(pts_path)) != 0) return 20;

    pid_t pid = fork();
    if (pid < 0) { close(mfd); return 21; }
    if (pid == 0) {
        close(mfd);
        if (setsid() < 0) _exit(22);
        int sfd = open(pts_path, O_RDWR);
        if (sfd < 0) _exit(23);
        if (ioctl(sfd, TIOCSCTTY, 0) < 0) _exit(24);
        pid_t pg = getpid();
        if (ioctl(sfd, TIOCSPGRP, &pg) < 0) _exit(25);
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_sigwinch;
        if (sigaction(SIGWINCH, &sa, NULL) < 0) _exit(26);

        const char *rdy = "RDY\n";
        if (write(sfd, rdy, 4) != 4) _exit(27);
        for (int i = 0; i < 150 && g_winch_count == 0; i++) {
            sleep_ms(20);
        }
        if (g_winch_count == 0) _exit(28);
        struct winsize ws;
        memset(&ws, 0, sizeof(ws));
        if (ioctl(sfd, TIOCGWINSZ, &ws) < 0) _exit(29);
        if (ws.ws_row != 40 || ws.ws_col != 120) _exit(30);
        char msg[64];
        int n = snprintf(msg, sizeof(msg), "WINCH_OK %ux%u\n", ws.ws_row, ws.ws_col);
        if (write(sfd, msg, (size_t)n) != n) _exit(31);
        close(sfd);
        _exit(0);
    }

    char buf[256];
    read_until_token(mfd, buf, sizeof(buf), "RDY", 3000);
    if (!strstr(buf, "RDY")) {
        fprintf(stderr, "child RDY missing\n");
        waitpid(pid, NULL, 0);
        close(mfd);
        return 32;
    }

    struct winsize ws = { .ws_row = 40, .ws_col = 120, .ws_xpixel = 0, .ws_ypixel = 0 };
    if (ioctl(mfd, TIOCSWINSZ, &ws) < 0) {
        fprintf(stderr, "TIOCSWINSZ failed\n");
        waitpid(pid, NULL, 0);
        close(mfd);
        return 33;
    }

    read_until_token(mfd, buf, sizeof(buf), "WINCH_OK 40x120", 3000);
    int st = 0;
    waitpid(pid, &st, 0);
    close(mfd);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0 || !strstr(buf, "WINCH_OK 40x120")) {
        fprintf(stderr, "SIGWINCH test failed st=0x%x buf=%s\n", st, buf);
        return 34;
    }
    printf("[v8.4.1] PTY_SIGWINCH_OK (40x120)\n");
    return 0;
}

static int test_ctrl_c_and_pollhup(void) {
    int mfd = -1;
    char pts_path[32];
    if (open_pty_pair(&mfd, NULL, pts_path, sizeof(pts_path)) != 0) return 40;

    pid_t pid = fork();
    if (pid < 0) { close(mfd); return 41; }
    if (pid == 0) {
        close(mfd);
        if (setsid() < 0) _exit(42);
        int sfd = open(pts_path, O_RDWR);
        if (sfd < 0) _exit(43);
        if (ioctl(sfd, TIOCSCTTY, 0) < 0) _exit(44);
        pid_t pg = getpid();
        if (ioctl(sfd, TIOCSPGRP, &pg) < 0) _exit(45);
        signal(SIGINT, SIG_DFL);
        const char *msg = "SLEEPING\n";
        if (write(sfd, msg, 9) != 9) _exit(46);
        sleep_ms(30000);
        _exit(99);
    }

    char buf[256];
    read_until_token(mfd, buf, sizeof(buf), "SLEEPING", 3000);
    if (!strstr(buf, "SLEEPING")) {
        fprintf(stderr, "child SLEEPING missing\n");
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        close(mfd);
        return 47;
    }

    sleep_ms(80);
    char ctrl_c = 0x03;
    if (write(mfd, &ctrl_c, 1) != 1) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        close(mfd);
        return 48;
    }

    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFSIGNALED(st) || WTERMSIG(st) != SIGINT) {
        fprintf(stderr, "Ctrl+C expected WIFSIGNALED(SIGINT) got st=0x%x\n", st);
        close(mfd);
        return 49;
    }

    struct pollfd pfd = { .fd = mfd, .events = POLLIN, .revents = 0 };
    int prc = poll(&pfd, 1, 500);
    if (prc <= 0 || (pfd.revents & POLLHUP) == 0) {
        fprintf(stderr, "expected POLLHUP on master after slave exit prc=%d rev=0x%x\n", prc, pfd.revents);
        close(mfd);
        return 50;
    }

    close(mfd);
    printf("[v8.4.1] PTY_CTRL_C_POLLHUP_OK (sig=%d, POLLHUP=1)\n", WTERMSIG(st));
    return 0;
}

static int run_alpine_pty_session(void) {
    int mfd = -1;
    char pts_path[32];
    if (open_pty_pair(&mfd, NULL, pts_path, sizeof(pts_path)) != 0) return 60;

    struct winsize ws = { .ws_row = 40, .ws_col = 120, .ws_xpixel = 0, .ws_ypixel = 0 };
    if (ioctl(mfd, TIOCSWINSZ, &ws) < 0) {
        fprintf(stderr, "alpine TIOCSWINSZ failed\n");
        close(mfd);
        return 61;
    }

    pid_t pid = fork();
    if (pid < 0) { close(mfd); return 62; }
    if (pid == 0) {
        close(mfd);
        if (setsid() < 0) _exit(63);
        int sfd = open(pts_path, O_RDWR);
        if (sfd < 0) _exit(64);
        if (ioctl(sfd, TIOCSCTTY, 0) < 0) _exit(65);
        dup2(sfd, 0);
        dup2(sfd, 1);
        dup2(sfd, 2);
        if (sfd > 2) close(sfd);
        char *argv[] = { "/bin/docker", "run", "-t", "alpine:mini", "/bin/sh", NULL };
        char *envp[] = { "PATH=/bin:/usr/bin", "TERM=xterm", NULL };
        execve("/bin/docker", argv, envp);
        _exit(127);
    }

    char buf[4096];
    sleep_ms(300);

    const char *cmd1 = "stty size; echo __SZ_\"OK\"__\n";
    if (write(mfd, cmd1, strlen(cmd1)) != (ssize_t)strlen(cmd1)) goto fail;
    read_until_token(mfd, buf, sizeof(buf), "__SZ_OK__", 15000);
    if (!strstr(buf, "40 120")) {
        fprintf(stderr, "alpine stty size mismatch: %s\n", buf);
        goto fail;
    }
    printf("[v8.4.1] ALPINE_STTY_SIZE_OK (40 120)\n");

    const char *paths = "if ( : </dev/pts/+0 ) || ( : </dev/pts/0/ ) || ( : </dev/pts/16 ); "
                        "then echo BAD; else echo __PTS_\"DENIED\"__; fi\n";
    if (write(mfd, paths, strlen(paths)) != (ssize_t)strlen(paths)) goto fail;
    read_until_token(mfd, buf, sizeof(buf), "__PTS_DENIED__", 8000);
    if (!strstr(buf, "__PTS_DENIED__")) goto fail;
    puts("ALPINE_PTS_PATHS_OK");

    const char *cmd2 = "stty -a; echo __STTY_\"OK\"__\n";
    if (write(mfd, cmd2, strlen(cmd2)) != (ssize_t)strlen(cmd2)) goto fail;
    read_until_token(mfd, buf, sizeof(buf), "__STTY_OK__", 8000);
    if (!strstr(buf, "40") || !strstr(buf, "120")) {
        fprintf(stderr, "alpine stty -a missing geometry: %s\n", buf);
        goto fail;
    }
    printf("[v8.4.1] ALPINE_STTY_A_OK\n");

    const char *cmd3 = "sleep 30 && echo __NEV\"ER\"__\n";
    if (write(mfd, cmd3, strlen(cmd3)) != (ssize_t)strlen(cmd3)) goto fail;
    sleep_ms(600);
    char ctrl_c = 0x03;
    if (write(mfd, &ctrl_c, 1) != 1) goto fail;
    sleep_ms(300);

    const char *cmd4 = "echo __CTRLC_\"OK\"__\n";
    if (write(mfd, cmd4, strlen(cmd4)) != (ssize_t)strlen(cmd4)) goto fail;
    read_until_token(mfd, buf, sizeof(buf), "__CTRLC_OK__", 8000);
    if (!strstr(buf, "__CTRLC_OK__") || strstr(buf, "__NEVER__")) {
        fprintf(stderr, "alpine Ctrl+C recovery failed: %s\n", buf);
        goto fail;
    }
    printf("[v8.4.1] ALPINE_CTRL_C_OK\n");

    const char *cmd5 = "exit 0\n";
    if (write(mfd, cmd5, strlen(cmd5)) != (ssize_t)strlen(cmd5)) goto fail;
    read_until_token(mfd, buf, sizeof(buf), NULL, 2000);

    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) { close(mfd); return 71; }
    close(mfd);
    printf("V84_ALPINE_PTY_PASS (status=0x%x)\n", st);
    return 0;

fail:
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    close(mfd);
    return 70;
}

static int test_epoll_and_hangup(void) {
    int master, slave;
    char path[32];
    if (open_pty_pair(&master, &slave, path, sizeof(path))) return 90;
    const char *invalid[] = { "/dev/pts/+0", "/dev/pts/00", "/dev/pts/16",
                              "/dev/pts/0 ", "/dev/pts/0/", "/dev/pts/0/../0" };
    for (size_t i = 0; i < sizeof(invalid)/sizeof(invalid[0]); ++i) {
        if (open(invalid[i], O_RDWR) >= 0) return 91;
    }
    int eq = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = master };
    if (eq < 0 || epoll_ctl(eq, EPOLL_CTL_ADD, master, &ev)) return 92;
    pid_t child = fork();
    if (child < 0) return 93;
    if (!child) {
        close(master);
        close(eq);
        if (setsid() < 0 || ioctl(slave, TIOCSCTTY, 0)) _exit(94);
        if (kill(0, 0) || kill(-getpgrp(), 0)) _exit(94);
        sleep_ms(100);
        if (write(slave, "R", 1) != 1) _exit(95);
        sleep_ms(2000);
        _exit(96);
    }
    close(slave);
    int ready = epoll_wait(eq, &ev, 1, 1200);
    char byte;
    int ok = ready == 1 && ev.data.fd == master && (ev.events & EPOLLIN)
             && read(master, &byte, 1) == 1 && byte == 'R';
    if (kill(-child, 0) != -1) ok = 0;
    close(master);
    close(eq);
    int status;
    if (waitpid(child, &status, 0) != child || !ok || !WIFSIGNALED(status)
        || WTERMSIG(status) != SIGHUP) return 97;
    puts("PTY_EPOLL_SIGHUP_OK");
    return 0;
}

static int test_slot_reclamation(void) {
    int master[16], slave[16];
    char path[32];
    for (int i = 0; i < 16; ++i) {
        if (open_pty_pair(&master[i], &slave[i], path, sizeof(path))) return 80;
    }
    pid_t child = fork();
    if (child < 0) return 81;
    if (!child) {
        for (;;) sleep_ms(500);
    }
    for (int i = 0; i < 16; ++i) { close(master[i]); close(slave[i]); }
    int full = open("/dev/ptmx", O_RDWR);
    int held = full == -1 && errno == ENOSPC;
    if (full >= 0) close(full);
    int status;
    if (kill(child, SIGKILL) || waitpid(child, &status, 0) != child || !WIFSIGNALED(status)
        || WTERMSIG(status) != SIGKILL || !held) return 82;
    for (int i = 0; i < 16; ++i) {
        if (open_pty_pair(&master[i], &slave[i], path, sizeof(path))) return 83;
    }
    for (int i = 0; i < 16; ++i) close(master[i]);
    if (open("/dev/ptmx", O_RDWR) >= 0 || errno != ENOSPC) return 84;
    for (int i = 0; i < 16; ++i) {
        struct pollfd p = { .fd = slave[i], .events = POLLIN };
        char byte;
        struct timespec now = {0};
        if (ppoll(&p, 1, &now, NULL) != 1 || !(p.revents & POLLHUP)
            || read(slave[i], &byte, 1) != 0) return 85;
        close(slave[i]);
    }
    puts("PTY_SIGKILL_16_SLOTS_OK");
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--alpine") == 0) {
        return run_alpine_pty_session();
    }
    int rc = test_canonical_and_raw();
    if (rc != 0) return rc;
    rc = test_epoll_and_hangup();
    if (rc != 0) return rc;
    rc = test_slot_reclamation();
    if (rc != 0) return rc;
    rc = test_winsize_and_sigwinch();
    if (rc != 0) return rc;
    rc = test_ctrl_c_and_pollhup();
    if (rc != 0) return rc;
    printf("V84_PTY_PROBE_ALL_PASS\n");
    return 0;
}
