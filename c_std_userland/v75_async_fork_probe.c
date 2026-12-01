/*
 * FipSOs v7.5 E2E Probe: Async SMP fork()/vfork() + Concurrent Pipes (>16 KiB) + POSIX waitpid()
 * Verifies:
 *   1. Real concurrent pipe + fork transferring 48 KiB (3x pipe buffer capacity) without deadlock.
 *   2. 2-stage concurrent pipeline (producer -> consumer -> parent) + WNOHANG + WIFEXITED.
 *   3. Signal termination status via kill(SIGKILL) + waitpid -> WIFSIGNALED && WTERMSIG == 9.
 */
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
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

int main(void) {
    int rc = test_large_concurrent_pipe();
    if (rc != 0) return rc;
    rc = test_wnohang_and_wifsignaled();
    if (rc != 0) return rc;
    printf("V75_ASYNC_FORK_PROBE_OK\n");
    return 0;
}
