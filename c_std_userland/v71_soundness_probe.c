/*
 * FipSOs v7.1 - Capability Authority (SYS_FIPS_CAP=501 across fork/execve),
 * AF_UNIX socketpair/shutdown/sendmsg/recvmsg/poll, and RDRAND/ChaCha20 getrandom Probe.
 */
#define _GNU_SOURCE
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define SYS_SENDMSG     46L
#define SYS_RECVMSG     47L
#define SYS_SHUTDOWN    48L
#define SYS_SOCKETPAIR  53L
#define SYS_WAIT4       61L
#define SYS_GETRANDOM  318L
#define SYS_FIPS_CAP   501L

#define FIPS_CAP_CREATE_VMO   1UL
#define FIPS_CAP_READ_VMO     2UL
#define FIPS_CAP_WRITE_VMO    3UL
#define FIPS_CAP_DUPLICATE    4UL
#define FIPS_CAP_CHAN_CREATE  5UL
#define FIPS_CAP_CHAN_SEND    6UL
#define FIPS_CAP_CHAN_RECV    7UL
#define FIPS_CAP_CLOSE        8UL
#define FIPS_CAP_COUNT        9UL

#define RIGHT_READ       (1UL << 0)
#define RIGHT_WRITE      (1UL << 1)
#define RIGHT_EXECUTE    (1UL << 2)
#define RIGHT_MAP        (1UL << 3)
#define RIGHT_TRANSFER   (1UL << 4)
#define RIGHT_DUPLICATE  (1UL << 5)

#define EBADF_NEG      (-9L)
#define EACCES_NEG     (-13L)
#define EINVAL_NEG     (-22L)
#define EPIPE_NEG      (-32L)
#define ENOTSOCK_NEG   (-88L)
#define EOPNOTSUPP_NEG (-95L)

extern long syscall(long number, ...);

static long raw_sys4(long n, long a0, long a1, long a2, long a3) {
    long ret;
    register long r10 __asm__("r10") = a3;
    __asm__ volatile(
        "syscall"
        : "=a"(ret)
        : "a"(n), "D"(a0), "S"(a1), "d"(a2), "r"(r10)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static long cap_call(uint64_t cmd, uint64_t a1, uint64_t a2, uint64_t a3) {
    return raw_sys4(SYS_FIPS_CAP, (long)cmd, (long)a1, (long)a2, (long)a3);
}

static int run_exec_child(uint64_t h_ok, uint64_t h_drop) {
    char buf[32];
    memset(buf, 0, sizeof(buf));
    long n = cap_call(FIPS_CAP_READ_VMO, h_ok, (uint64_t)(uintptr_t)buf, 20);
    if (n != 20 || memcmp(buf, "FipSOs-v7.1-EXEC-CAP", 20) != 0) {
        printf("[V71_EXEC_CHILD] bad inherited READ n=%ld buf=%.19s\n", n, buf);
        return 11;
    }
    long w = cap_call(FIPS_CAP_WRITE_VMO, h_ok, (uint64_t)(uintptr_t)"FAIL!", 5);
    if (w != EACCES_NEG) {
        printf("[V71_EXEC_CHILD] expected -EACCES on attenuated handle, got %ld\n", w);
        return 12;
    }
    long dropped = cap_call(FIPS_CAP_READ_VMO, h_drop, (uint64_t)(uintptr_t)buf, 6);
    if (dropped != EBADF_NEG) {
        printf("[V71_EXEC_CHILD] non-TRANSFER handle leaked across exec! got %ld\n", dropped);
        return 13;
    }
    printf("[V71_CAP_CHILD] PASS h_ok=%lu (READ-only kept) h_drop=%lu (stripped on exec)\n",
           (unsigned long)h_ok, (unsigned long)h_drop);
    return 0;
}

static int test_caps_and_exec(void) {
    const char *seed = "FipSOs-v7.1-CAP-SEED";
    long h_src = cap_call(FIPS_CAP_CREATE_VMO, 4096,
                          RIGHT_READ | RIGHT_WRITE | RIGHT_TRANSFER | RIGHT_DUPLICATE,
                          (uint64_t)(uintptr_t)seed);
    if (h_src <= 0) return 1;

    long h_ro = cap_call(FIPS_CAP_DUPLICATE, (uint64_t)h_src, RIGHT_READ, 0);
    if (h_ro <= 0) return 2;
    if (cap_call(FIPS_CAP_WRITE_VMO, (uint64_t)h_ro, (uint64_t)(uintptr_t)"XXXX", 4) != EACCES_NEG)
        return 3;
    if (cap_call(FIPS_CAP_DUPLICATE, (uint64_t)h_ro, RIGHT_WRITE, 0) != EACCES_NEG)
        return 4;

    char rbuf[32];
    memset(rbuf, 0, sizeof(rbuf));
    if (cap_call(FIPS_CAP_READ_VMO, (uint64_t)h_ro, (uint64_t)(uintptr_t)rbuf, 20) != 20) return 5;
    if (memcmp(rbuf, seed, 20) != 0) return 6;

    uint32_t pair[2] = {0, 0};
    if (cap_call(FIPS_CAP_CHAN_CREATE, (uint64_t)(uintptr_t)pair, 0, 0) != 0) return 7;

    long h_xfer_src = cap_call(FIPS_CAP_CREATE_VMO, 4096,
                               RIGHT_READ | RIGHT_WRITE | RIGHT_TRANSFER | RIGHT_DUPLICATE,
                               (uint64_t)(uintptr_t)"FipSOs-v7.1-EXEC-CAP");
    long h_drop = cap_call(FIPS_CAP_CREATE_VMO, 4096, RIGHT_READ | RIGHT_DUPLICATE,
                           (uint64_t)(uintptr_t)"DROPME");
    long h_nodup = cap_call(FIPS_CAP_CREATE_VMO, 4096, RIGHT_READ | RIGHT_TRANSFER,
                            (uint64_t)(uintptr_t)"NODUP!");
    if (h_xfer_src <= 0 || h_drop <= 0 || h_nodup <= 0) return 8;

    /* Attenuate over Channel to READ | TRANSFER | DUPLICATE (drop WRITE; L0-33 requires DUPLICATE across fork). */
    if (cap_call(FIPS_CAP_CHAN_SEND, pair[0], (uint64_t)h_xfer_src,
                 RIGHT_READ | RIGHT_TRANSFER | RIGHT_DUPLICATE) != 0)
        return 9;
    if (cap_call(FIPS_CAP_READ_VMO, (uint64_t)h_xfer_src, (uint64_t)(uintptr_t)rbuf, 4) != EBADF_NEG)
        return 10;

    uint32_t h_ok = 0;
    if (cap_call(FIPS_CAP_CHAN_RECV, pair[1], (uint64_t)(uintptr_t)&h_ok, 0) <= 0 || h_ok == 0)
        return 11;

    int pid = fork();
    if (pid < 0) return 12;
    if (pid == 0) {
        char fbuf[8];
        if (cap_call(FIPS_CAP_READ_VMO, (uint64_t)h_nodup, (uint64_t)(uintptr_t)fbuf, 6) != EBADF_NEG) {
            _exit(14);
        }
        char s_ok[24], s_drop[24];
        snprintf(s_ok, sizeof(s_ok), "%u", h_ok);
        snprintf(s_drop, sizeof(s_drop), "%ld", h_drop);
        char *argv[] = {"/bin/v71_soundness_probe", "--exec-child", s_ok, s_drop, NULL};
        char *envp[] = {"PATH=/bin", NULL};
        /* FipSOs execve replaces the forked child in-place. */
        long ex = execve("/bin/v71_soundness_probe", argv, envp);
        _exit(ex < 0 ? 99 : (int)(ex & 0xFF));
    }

    int status = -1;
    long w = raw_sys4(SYS_WAIT4, pid, (long)(uintptr_t)&status, 0, 0);
    if (w != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("[V71_CAP] child failed w=%ld status=%#x\n", w, status);
        return 13;
    }

    cap_call(FIPS_CAP_CLOSE, (uint64_t)h_src, 0, 0);
    cap_call(FIPS_CAP_CLOSE, (uint64_t)h_ro, 0, 0);
    cap_call(FIPS_CAP_CLOSE, (uint64_t)h_drop, 0, 0);
    cap_call(FIPS_CAP_CLOSE, (uint64_t)h_nodup, 0, 0);
    cap_call(FIPS_CAP_CLOSE, (uint64_t)h_ok, 0, 0);
    cap_call(FIPS_CAP_CLOSE, pair[0], 0, 0);
    cap_call(FIPS_CAP_CLOSE, pair[1], 0, 0);
    return 0;
}

static int test_af_unix(void) {
    int sv[2] = {-1, -1};
    if (raw_sys4(SYS_SOCKETPAIR, AF_UNIX, SOCK_STREAM, 0, (long)(uintptr_t)sv) != 0)
        return 21;

    char p1[] = "FIP_";
    char p2[] = "UNIX_";
    char p3[] = "IPC";
    struct iovec siov[3] = {{p1, 4}, {p2, 5}, {p3, 3}};
    char ctrl[16];
    memset(ctrl, 0x11, sizeof(ctrl));

    struct msghdr bad_msg;
    memset(&bad_msg, 0, sizeof(bad_msg));
    bad_msg.msg_iov = siov;
    bad_msg.msg_iovlen = 3;
    bad_msg.msg_control = ctrl;
    bad_msg.msg_controllen = sizeof(ctrl);
    /* Since v10.0 AF_UNIX supports SCM_RIGHTS; malformed cmsghdr bytes must fail with -EINVAL. */
    if (raw_sys4(SYS_SENDMSG, sv[0], (long)(uintptr_t)&bad_msg, 0, 0) != EINVAL_NEG)
        return 22;

    bad_msg.msg_control = NULL;
    bad_msg.msg_controllen = 0;
    long sent = raw_sys4(SYS_SENDMSG, sv[0], (long)(uintptr_t)&bad_msg, 0, 0);
    if (sent != 12) return 23;

    struct pollfd pfd = {sv[1], POLLIN, 0};
    if (poll(&pfd, 1, 100) != 1 || (pfd.revents & POLLIN) == 0) return 24;

    char r1[5] = {0}, r2[6] = {0}, r3[8] = {0};
    struct iovec riov[3] = {{r1, 4}, {r2, 5}, {r3, 7}};
    struct msghdr rmsg;
    memset(&rmsg, 0, sizeof(rmsg));
    rmsg.msg_iov = riov;
    rmsg.msg_iovlen = 3;
    rmsg.msg_controllen = 123;
    rmsg.msg_flags = 456;
    long recvd = raw_sys4(SYS_RECVMSG, sv[1], (long)(uintptr_t)&rmsg, 0, 0);
    if (recvd != 12 || rmsg.msg_controllen != 0 || rmsg.msg_flags != 0) return 25;
    if (memcmp(r1, "FIP_", 4) != 0 || memcmp(r2, "UNIX_", 5) != 0 || memcmp(r3, "IPC", 3) != 0)
        return 26;

    if (raw_sys4(SYS_SHUTDOWN, 0, 0, 0, 0) != ENOTSOCK_NEG) return 27;
    if (raw_sys4(SYS_SHUTDOWN, sv[0], SHUT_WR, 0, 0) != 0) return 28;
    if (raw_sys4(SYS_RECVMSG, sv[1], (long)(uintptr_t)&rmsg, 0, 0) != 0) return 29;
    if (raw_sys4(SYS_SENDMSG, sv[0], (long)(uintptr_t)&bad_msg, 0, 0) != EPIPE_NEG) return 30;
    close(sv[0]);
    close(sv[1]);

    int dsv[2] = {-1, -1};
    if (raw_sys4(SYS_SOCKETPAIR, AF_UNIX, SOCK_DGRAM, 0, (long)(uintptr_t)dsv) != 0) return 31;
    if (write(dsv[0], "DGRAM_OK", 8) != 8) return 32;
    char dbuf[16] = {0};
    if (read(dsv[1], dbuf, sizeof(dbuf)) != 8 || memcmp(dbuf, "DGRAM_OK", 8) != 0) return 33;
    close(dsv[0]);
    close(dsv[1]);
    return 0;
}

static int test_getrandom(void) {
    uint8_t r1[64], r2[64];
    memset(r1, 0, sizeof(r1));
    memset(r2, 0, sizeof(r2));
    if (raw_sys4(SYS_GETRANDOM, (long)(uintptr_t)r1, 16, 0x80, 0) != EINVAL_NEG) return 41;
    if (raw_sys4(SYS_GETRANDOM, (long)(uintptr_t)r1, sizeof(r1), 0, 0) != 64) return 42;
    if (raw_sys4(SYS_GETRANDOM, (long)(uintptr_t)r2, sizeof(r2), 1, 0) != 64) return 43;
    int nz = 0;
    for (size_t i = 0; i < sizeof(r1); i++) {
        if (r1[i] != 0) nz++;
    }
    if (nz < 8 || memcmp(r1, r2, sizeof(r1)) == 0) return 44;
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 4 && strcmp(argv[1], "--exec-child") == 0) {
        return run_exec_child(strtoul(argv[2], NULL, 10), strtoul(argv[3], NULL, 10));
    }
    int rc;
    if ((rc = test_caps_and_exec()) != 0) {
        printf("[V71_SOUNDNESS_PROBE] FAIL caps rc=%d\n", rc);
        return rc;
    }
    if ((rc = test_af_unix()) != 0) {
        printf("[V71_SOUNDNESS_PROBE] FAIL af_unix rc=%d\n", rc);
        return rc;
    }
    if ((rc = test_getrandom()) != 0) {
        printf("[V71_SOUNDNESS_PROBE] FAIL getrandom rc=%d\n", rc);
        return rc;
    }
    printf("V71_SOUNDNESS_PROBE_OK\n");
    return 0;
}
