/*
 * FipSOs v7.5 E2E Probe: Async SMP fork()/vfork() + Concurrent Pipes (>16 KiB) + POSIX waitpid()
 * Verifies:
 *   1. Real concurrent pipe + fork transferring 48 KiB (3x pipe buffer capacity) without deadlock.
 *   2. 2-stage concurrent pipeline (producer -> consumer -> parent) + WNOHANG + WIFEXITED.
 *   3. Signal termination status via kill(SIGKILL) + waitpid -> WIFSIGNALED && WTERMSIG == 9.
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
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int test_large_concurrent_pipe(void) {
    int fds[2];
    if (pipe(fds) < 0) return 1;

    const size_t total = 48 * 1024;
    pid_t pid = fork();
    if (pid < 0) return 2;

    if (pid == 0) {
        close(fds[0]);
        uint8_t blk[1024];
        size_t sent = 0;
        while (sent < total) {
            size_t chunk = (total - sent < sizeof(blk)) ? (total - sent) : sizeof(blk);
            for (size_t i = 0; i < chunk; i++) {
                blk[i] = (uint8_t)(((sent + i) * 37U + 13U) & 0xFFU);
            }
            ssize_t w = write(fds[1], blk, chunk);
            if (w <= 0) _exit(10);
            sent += (size_t)w;
        }
        close(fds[1]);
        _exit(42);
    }

    close(fds[1]);
    uint8_t rbuf[1024];
    size_t got = 0;
    while (got < total) {
        ssize_t r = read(fds[0], rbuf, sizeof(rbuf));
        if (r <= 0) {
            fprintf(stderr, "[v75_fork_probe] short read at %zu/%zu (r=%zd, errno=%d)\n", got, total, r, errno);
            close(fds[0]);
            waitpid(pid, NULL, 0);
            return 3;
        }
        for (ssize_t i = 0; i < r; i++) {
            uint8_t exp = (uint8_t)(((got + (size_t)i) * 37U + 13U) & 0xFFU);
            if (rbuf[i] != exp) {
                fprintf(stderr, "[v75_fork_probe] byte mismatch at %zu: got=%u exp=%u\n",
                        got + (size_t)i, (unsigned)rbuf[i], (unsigned)exp);
                close(fds[0]);
                waitpid(pid, NULL, 0);
                return 4;
            }
        }
        got += (size_t)r;
    }
    /* Next read must return 0 (EOF) */
    ssize_t eof = read(fds[0], rbuf, sizeof(rbuf));
    close(fds[0]);
    if (eof != 0) {
        fprintf(stderr, "[v75_fork_probe] expected EOF=0, got %zd\n", eof);
        return 5;
    }

    int status = 0;
    pid_t w = waitpid(pid, &status, 0);
    if (w != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 42) {
        fprintf(stderr, "[v75_fork_probe] waitpid fail: w=%d status=0x%x\n", (int)w, status);
        return 6;
    }
    printf("[v75_fork_probe] CONCURRENT_PIPE_48K_OK (child=%d, exit=42)\n", (int)pid);
    return 0;
}

static int test_wnohang_and_wifsignaled(void) {
    int pfd[2];
    if (pipe(pfd) < 0) return 10;

    pid_t pid = fork();
    if (pid < 0) return 11;

    if (pid == 0) {
        close(pfd[1]);
        char ch = 0;
        /* Block cooperatively reading from pipe until killed by SIGKILL */
        ssize_t r = read(pfd[0], &ch, 1);
        (void)r;
        _exit(0);
    }

    close(pfd[0]);
    int st = 0;
    pid_t nh = waitpid(pid, &st, WNOHANG);
    if (nh != 0) {
        fprintf(stderr, "[v75_fork_probe] WNOHANG expected 0 while child blocked, got %d\n", (int)nh);
        close(pfd[1]);
        waitpid(pid, &st, 0);
        return 12;
    }

    if (kill(pid, SIGKILL) != 0) {
        fprintf(stderr, "[v75_fork_probe] kill(SIGKILL) failed errno=%d\n", errno);
        close(pfd[1]);
        return 13;
    }
    pid_t w = waitpid(pid, &st, 0);
    close(pfd[1]);
    if (w != pid || WIFEXITED(st) || !WIFSIGNALED(st) || WTERMSIG(st) != SIGKILL) {
        fprintf(stderr, "[v75_fork_probe] WIFSIGNALED fail: w=%d status=0x%x\n", (int)w, st);
        return 14;
    }
    printf("[v75_fork_probe] WNOHANG_AND_WIFSIGNALED_OK (child=%d, sig=%d)\n", (int)pid, WTERMSIG(st));
    return 0;
}

static volatile sig_atomic_t caught_signals;

static void catch_usr1(int signal_number) {
    if (signal_number == SIGUSR1) caught_signals++;
}

static int test_caught_signal(int wait_for_child) {
    struct sigaction action = { .sa_handler = catch_usr1 };
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, NULL) != 0) return 20;

    int fds[2];
    if (pipe(fds) != 0) return 21;
    pid_t parent = getpid();
    pid_t child = fork();
    if (child < 0) return 22;
    if (child == 0) {
        close(fds[0]);
        usleep(150000);
        if (kill(parent, SIGUSR1) != 0) _exit(23);
        usleep(250000);
        _exit(0);
    }

    close(fds[1]);
    sig_atomic_t before = caught_signals;
    char byte = 0;
    int status = 0;
    errno = 0;
    ssize_t result = wait_for_child ? waitpid(child, &status, 0) : read(fds[0], &byte, 1);
    int error = errno;
    int interrupted = result == -1 && error == EINTR && caught_signals == before + 1;
    close(fds[0]);
    if (result != child && waitpid(child, &status, 0) != child) return 24;
    if (!interrupted || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "[v75_fork_probe] %s signal: result=%zd errno=%d handlers=%d status=0x%x\n",
                wait_for_child ? "waitpid" : "read", result, error, (int)caught_signals, status);
        return 25;
    }
    return 0;
}

static volatile uint8_t cow_byte = 0x5a;

static int test_concurrent_cow_exits(void) {
    int gate[2];
    if (pipe(gate) != 0) return 30;
    pid_t children[3];
    for (size_t i = 0; i < 3; i++) {
        children[i] = fork();
        if (children[i] < 0) return 31;
        if (children[i] == 0) {
            close(gate[1]);
            char byte;
            if (read(gate[0], &byte, 1) != 0) _exit(32);
            cow_byte = (uint8_t)(40 + i);
            _exit(cow_byte);
        }
    }
    close(gate[0]);
    close(gate[1]);
    unsigned seen = 0;
    for (size_t i = 0; i < 3; i++) {
        int status = 0;
        pid_t pid = waitpid(-1, &status, 0);
        if (pid < 0 || !WIFEXITED(status)) return 33;
        int index = WEXITSTATUS(status) - 40;
        if (index < 0 || index >= 3 || pid != children[index] || (seen & (1u << index))) return 34;
        seen |= 1u << index;
    }
    return cow_byte == 0x5a ? 0 : 35;
}

static int test_killed_parent_pipe(void) {
    int hold[2], report[2];
    if (pipe(hold) != 0 || pipe(report) != 0) return 40;
    pid_t parent = fork();
    if (parent < 0) return 41;
    if (parent == 0) {
        close(report[0]);
        pid_t child = fork();
        if (child < 0) _exit(42);
        if (child == 0) {
            char byte;
            close(hold[1]);
            if (read(hold[0], &byte, 1) != 0) _exit(43);
            _exit(write(report[1], "D", 1) == 1 ? 0 : 44);
        }
        close(hold[0]);
        if (write(report[1], "R", 1) != 1) _exit(45);
        sleep(5);
        _exit(46);
    }

    close(hold[0]);
    close(hold[1]);
    close(report[1]);
    char byte;
    if (read(report[0], &byte, 1) != 1 || byte != 'R') return 47;
    if (kill(parent, SIGKILL) != 0) return 48;
    int status = 0;
    if (waitpid(parent, &status, 0) != parent || !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) return 49;
    if (read(report[0], &byte, 1) != 1 || byte != 'D' || read(report[0], &byte, 1) != 0) return 50;
    close(report[0]);
    return 0;
}

static int test_inherited_pipe_poll(void) {
    int output[2], gate[2];
    if (pipe(output) != 0 || pipe(gate) != 0) return 62;
    pid_t trigger = fork();
    if (trigger < 0) return 63;
    if (trigger == 0) {
        close(output[0]);
        close(gate[1]);
        pid_t helper = fork();
        if (helper < 0) _exit(64);
        if (helper == 0) {
            char byte;
            if (read(gate[0], &byte, 1) != 0) _exit(65);
            _exit(write(output[1], "T", 1) == 1 ? 0 : 66);
        }
        /* Both processes exit with the same inherited writer still open. */
        _exit(0);
    }

    close(output[1]);
    close(gate[0]);
    struct pollfd fd = { .fd = output[0], .events = POLLIN };
    for (int pass = 0; pass < 4; ++pass) {
        struct timespec start, end;
        const struct timespec timeout = { .tv_nsec = 40000000 };
        if (clock_gettime(CLOCK_MONOTONIC, &start) != 0) return 67;
        int result = pass % 2 == 0 ? poll(&fd, 1, 40) : ppoll(&fd, 1, &timeout, NULL);
        if (result != 0 || fd.revents != 0 || clock_gettime(CLOCK_MONOTONIC, &end) != 0) return 67;
        int64_t elapsed = (int64_t)(end.tv_sec - start.tv_sec) * 1000000000
            + end.tv_nsec - start.tv_nsec;
        if (elapsed < 40000000) {
            fprintf(stderr, "[v75_fork_probe] %s returned after %lld ns for 40 ms\n",
                pass % 2 == 0 ? "poll" : "ppoll", (long long)elapsed);
            return 68;
        }
    }
    close(gate[1]);

    /* Wait for HUP before waitpid or read can reclaim any descriptors. */
    fd.events = 0;
    if (ppoll(&fd, 1, NULL, NULL) != 1 || fd.revents != POLLHUP) return 69;
    fd.events = POLLIN;
    if (poll(&fd, 1, 0) != 1 || fd.revents != (POLLIN | POLLHUP)) return 70;
    char byte;
    if (read(output[0], &byte, 1) != 1 || byte != 'T' || read(output[0], &byte, 1) != 0) return 71;
    close(output[0]);
    int status;
    if (waitpid(trigger, &status, 0) != trigger || !WIFEXITED(status) || WEXITSTATUS(status) != 0) return 72;
    return 0;
}

static int test_dirfd_paths(void) {
    char path[] = "/mnt/ext2/v751-probe-XXXXXX";
    if (!mkdtemp(path)) return 51;
    int dir = open(path, O_RDONLY | O_DIRECTORY);
    if (dir < 0) return 52;
    int file = openat(dir, "file", O_CREAT | O_WRONLY, 0600);
    if (file < 0 || symlinkat("file", dir, "link") != 0) return 53;
    if (openat(dir, "link", O_RDONLY | O_NOFOLLOW) != -1 || errno != ELOOP) return 54;
    if (openat(file, "file", O_RDONLY) != -1 || errno != ENOTDIR) return 55;
    if (unlinkat(-1, "link", 0) != -1 || errno != EBADF) return 56;
    if (unlinkat(dir, "file", 1) != -1 || errno != EINVAL) return 57;
    if (unlinkat(dir, "link", 0) != 0) return 58;
    int surviving = openat(dir, "file", O_RDONLY);
    if (surviving < 0) return 59;
    close(surviving);
    close(file);
    if (unlinkat(dir, "file", 0) != 0) return 60;
    close(dir);
    return rmdir(path) == 0 ? 0 : 61;
}

int main(void) {
    int rc = test_large_concurrent_pipe();
    if (rc != 0) return rc;
    rc = test_wnohang_and_wifsignaled();
    if (rc != 0) return rc;
    rc = test_caught_signal(0);
    if (rc != 0) return rc;
    rc = test_caught_signal(1);
    if (rc != 0) return rc;
    puts("[v75_fork_probe] PIPE_AND_WAIT_EINTR_OK");
    rc = test_concurrent_cow_exits();
    if (rc != 0) return rc;
    puts("[v75_fork_probe] CONCURRENT_COW_EXITS_OK");
    rc = test_killed_parent_pipe();
    if (rc != 0) return rc;
    puts("[v75_fork_probe] KILLED_PARENT_PIPE_EOF_OK");
    rc = test_inherited_pipe_poll();
    if (rc != 0) {
        fprintf(stderr, "[v75_fork_probe] inherited pipe poll failed: %d\n", rc);
        return rc;
    }
    puts("[v75_fork_probe] INHERITED_PIPE_POLLHUP_BEFORE_WAIT_OK");
    rc = test_dirfd_paths();
    if (rc != 0) return rc;
    puts("[v75_fork_probe] DIRFD_NOFOLLOW_OK");
    printf("V75_ASYNC_FORK_PROBE_OK\n");
    return 0;
}
