/*
 * FipSOs v8.6.1 Probe:
 *  1) 4 SMP CLONE_THREAD workers with independent FS_BASE, futex mutex/timeout,
 *     and deterministic clear_child_tid join.
 *  2) Concurrent SOCK_NONBLOCK / fcntl(O_NONBLOCK) TCP sockets multiplexed with poll(),
 *     verifying EINPROGRESS, SO_ERROR == 0, EAGAIN on recv, shutdown(SHUT_WR), and ECONNREFUSED.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define FUTEX_WAIT_PRIVATE 128UL
#define FUTEX_WAKE_PRIVATE 129UL

#define CLONE_VM             0x00000100UL
#define CLONE_FS             0x00000200UL
#define CLONE_FILES          0x00000400UL
#define CLONE_SIGHAND        0x00000800UL
#define CLONE_THREAD         0x00010000UL
#define CLONE_SETTLS         0x00080000UL
#define CLONE_PARENT_SETTID  0x00100000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL
#define CLONE_CHILD_SETTID   0x01000000UL

#define NUM_WORKERS 4
#define STACK_BYTES (64 * 1024)
#define LOCK_ITERS  4000

extern long __v86_spawn_thread(
    unsigned long flags, void *stack_top, int *ptid, int *ctid,
    unsigned long tls, int (*fn)(void *), void *arg);

__asm__(
".global __v86_spawn_thread\n"
"__v86_spawn_thread:\n"
"    mov 8(%rsp), %rax\n"
"    and $-16, %rsi\n"
"    sub $16, %rsi\n"
"    mov %r9, 0(%rsi)\n"
"    mov %rax, 8(%rsi)\n"
"    mov %rcx, %r10\n"
"    mov $56, %rax\n"
"    syscall\n"
"    test %rax, %rax\n"
"    jnz 1f\n"
"    xor %rbp, %rbp\n"
"    pop %rax\n"
"    pop %rdi\n"
"    call *%rax\n"
"    mov %eax, %edi\n"
"    mov $60, %eax\n"
"    syscall\n"
"    hlt\n"
"1:\n"
"    ret\n"
);

static uint64_t read_fs_qword(size_t offset) {
    uint64_t val = 0;
    if (offset == 0) {
        __asm__ volatile("mov %%fs:0, %0" : "=r"(val));
    } else {
        __asm__ volatile("mov %%fs:8, %0" : "=r"(val));
    }
    return val;
}

static long g_leader_pid = 0;
static long g_leader_tid = 0;
static volatile int g_ptid[NUM_WORKERS];
static volatile int g_ctid[NUM_WORKERS];
static uint64_t g_tls[NUM_WORKERS][4] __attribute__((aligned(64)));
static volatile int g_worker_ok[NUM_WORKERS];
static volatile uint32_t g_lock = 0;
static volatile long g_shared_counter = 0;

static void futex_lock(volatile uint32_t *m) {
    uint32_t c = 0;
    if (__atomic_compare_exchange_n(m, &c, 1U, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return;
    }
    if (c != 2U) {
        c = __atomic_exchange_n(m, 2U, __ATOMIC_ACQUIRE);
    }
    while (c != 0U) {
        syscall(SYS_futex, m, FUTEX_WAIT_PRIVATE, 2U, 0UL, 0UL, 0U);
        c = __atomic_exchange_n(m, 2U, __ATOMIC_ACQUIRE);
    }
}

static void futex_unlock(volatile uint32_t *m) {
    if (__atomic_fetch_sub(m, 1U, __ATOMIC_RELEASE) != 1U) {
        __atomic_store_n(m, 0U, __ATOMIC_RELEASE);
        syscall(SYS_futex, m, FUTEX_WAKE_PRIVATE, 1U, 0UL, 0UL, 0U);
    }
}

static int worker_entry(void *arg) {
    int id = (int)(intptr_t)arg;
    long pid = getpid();
    long tid = syscall(SYS_gettid);
    uint64_t expected_magic = 0x5638360000000000ULL | (uint64_t)(id + 1);
    int ok = (pid == g_leader_pid && tid > 0 && tid != g_leader_tid);

    for (int i = 0; i < LOCK_ITERS; i++) {
        if ((i & 255) == 0) {
            if (read_fs_qword(0) != expected_magic || read_fs_qword(8) != (uint64_t)id) {
                ok = 0;
            }
            syscall(SYS_sched_yield);
        }
        futex_lock(&g_lock);
        g_shared_counter++;
        futex_unlock(&g_lock);
    }
    if (read_fs_qword(0) != expected_magic || read_fs_qword(8) != (uint64_t)id) {
        ok = 0;
    }
    g_worker_ok[id] = ok;
    return 0;
}

static int test_threads_and_futex(void) {
    g_leader_pid = getpid();
    g_leader_tid = syscall(SYS_gettid);
    g_shared_counter = 0;
    g_lock = 0;

    /* 1. Verify FUTEX_WAIT_PRIVATE monotonic timeout -> -ETIMEDOUT */
    uint32_t dummy = 42;
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 30 * 1000 * 1000 };
    errno = 0;
    long trc = syscall(SYS_futex, &dummy, FUTEX_WAIT_PRIVATE, 42U, &ts, 0UL, 0U);
    if (!(trc == -1 && errno == ETIMEDOUT)) {
        printf("FAIL: futex timeout rc=%ld errno=%d\n", trc, errno);
        return -1;
    }

    ts.tv_nsec = 1000000000;
    if (syscall(SYS_futex, &dummy, FUTEX_WAIT_PRIVATE, 42U, &ts, 0UL, 0U) != -1 || errno != EINVAL ||
        syscall(SYS_futex, (char *)&dummy + 1, FUTEX_WAIT_PRIVATE, 42U, NULL, 0UL, 0U) != -1 || errno != EINVAL ||
        syscall(SYS_futex, UINT64_MAX - 3u, FUTEX_WAKE_PRIVATE, 1U, NULL, 0UL, 0U) != -1 || errno != EFAULT) {
        printf("FAIL: futex accepted invalid address or timeout\n");
        return -1;
    }

    void *stacks[NUM_WORKERS];
    unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                          CLONE_THREAD | CLONE_SETTLS | CLONE_PARENT_SETTID |
                          CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;

    for (int i = 0; i < NUM_WORKERS; i++) {
        stacks[i] = mmap(NULL, STACK_BYTES, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (stacks[i] == MAP_FAILED) {
            printf("FAIL: mmap stack %d\n", i);
            return -1;
        }
        g_tls[i][0] = 0x5638360000000000ULL | (uint64_t)(i + 1);
        g_tls[i][1] = (uint64_t)i;
        g_ptid[i] = 0;
        g_ctid[i] = 0;
        g_worker_ok[i] = 0;
    }

    for (int i = 0; i < NUM_WORKERS; i++) {
        void *top = (char *)stacks[i] + STACK_BYTES;
        long tid = __v86_spawn_thread(flags, top, (int *)&g_ptid[i], (int *)&g_ctid[i],
                                      (unsigned long)&g_tls[i][0], worker_entry, (void *)(intptr_t)i);
        if (tid <= 0) {
            printf("FAIL: clone worker %d rc=%ld\n", i, tid);
            return -1;
        }
    }

    /* Deterministic clear_child_tid join via FUTEX_WAIT_PRIVATE */
    for (int i = 0; i < NUM_WORKERS; i++) {
        int val;
        while ((val = __atomic_load_n(&g_ctid[i], __ATOMIC_ACQUIRE)) != 0) {
            struct timespec jts = { .tv_sec = 0, .tv_nsec = 50 * 1000 * 1000 };
            syscall(SYS_futex, &g_ctid[i], FUTEX_WAIT_PRIVATE, (uint32_t)val, &jts, 0UL, 0U);
        }
    }

    for (int i = 0; i < NUM_WORKERS; i++) {
        munmap(stacks[i], STACK_BYTES);
    }

    int all_ok = 1;
    for (int i = 0; i < NUM_WORKERS; i++) {
        if (!g_worker_ok[i] || g_ptid[i] <= 0) all_ok = 0;
    }
    long expected = (long)NUM_WORKERS * LOCK_ITERS;
    if (!all_ok || g_shared_counter != expected) {
        printf("FAIL: threads ok=%d counter=%ld expected=%ld\n", all_ok, g_shared_counter, expected);
        return -1;
    }

    /* Verify getrandom(2) produces non-zero entropy */
    uint8_t rnd[32];
    memset(rnd, 0, sizeof(rnd));
    long gr = syscall(SYS_getrandom, rnd, sizeof(rnd), 0UL);
    uint8_t acc = 0;
    for (size_t i = 0; i < sizeof(rnd); i++) acc |= rnd[i];
    uint8_t second[sizeof(rnd)];
    if (gr != 32 || acc == 0 || syscall(SYS_getrandom, second, sizeof(second), 1UL) != 32 ||
        memcmp(rnd, second, sizeof(rnd)) == 0 ||
        syscall(SYS_getrandom, UINT64_MAX - 1u, 16u, 0UL) != -1 || errno != EFAULT) {
        printf("FAIL: getrandom rc=%ld acc=%u\n", gr, acc);
        return -1;
    }

    printf("V86_THREADS_FUTEX_FSBASE_OK (workers=%d sum=%ld)\n", NUM_WORKERS, g_shared_counter);
    return 0;
}

static uint32_t exit_ready;
static uint32_t exit_gate;
static uint32_t exit_wait;
static uint32_t exit_cpus;

static void record_exit_cpu(void) {
    unsigned cpu = 32;
    (void)syscall(SYS_getcpu, &cpu, NULL, NULL);
    if (cpu < 32) __atomic_fetch_or(&exit_cpus, 1u << cpu, __ATOMIC_RELAXED);
}

static int exit_worker(void *arg) {
    uintptr_t mode = (uintptr_t)arg;
    record_exit_cpu();
    __atomic_add_fetch(&exit_ready, 1u, __ATOMIC_RELEASE);
    if (mode == 2) {
        syscall(SYS_futex, &exit_wait, FUTEX_WAIT_PRIVATE, 0U, NULL, 0UL, 0U);
        return 99;
    }
    while (__atomic_load_n(&exit_gate, __ATOMIC_ACQUIRE) == 0) {
        record_exit_cpu();
        syscall(SYS_sched_yield);
    }
    if (mode == 1) syscall(SYS_exit_group, 23);
    return 0;
}

static int test_exit_races(void) {
    for (int group = 0; group <= 1; group++) {
        for (int round = 0; round < 4; round++) {
            pid_t pid = fork();
            if (pid < 0) return -1;
            if (pid == 0) {
                unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
                int worker_count = group ? 2 : 1;
                exit_ready = exit_gate = exit_wait = exit_cpus = 0;
                for (int i = 0; i < worker_count; i++) {
                    void *stk = mmap(NULL, STACK_BYTES, PROT_READ | PROT_WRITE,
                                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
                    if (stk == MAP_FAILED ||
                        __v86_spawn_thread(flags, (char *)stk + STACK_BYTES, NULL, NULL,
                                           0, exit_worker, (void *)(uintptr_t)(group ? i + 1 : 0)) <= 0) {
                        _exit(90);
                    }
                }
                do {
                    record_exit_cpu();
                    syscall(SYS_sched_yield);
                } while (__atomic_load_n(&exit_ready, __ATOMIC_ACQUIRE) != (unsigned)worker_count ||
                         __atomic_load_n(&exit_cpus, __ATOMIC_RELAXED) != 3u);
                __atomic_store_n(&exit_gate, 1u, __ATOMIC_RELEASE);
                if (!group) syscall(SYS_exit, 0);
                for (;;) syscall(SYS_sched_yield);
            }

            int status;
            if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
                WEXITSTATUS(status) != (group ? 23 : 0)) {
                printf("FAIL: SMP exit group=%d round=%d\n", group, round);
                return -1;
            }
        }
    }
    printf("V861_SMP_EXIT_RACES_OK\n");
    return 0;
}

static int connect_to(int fd, const char *host, uint16_t port) {
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) return -1;
    return connect(fd, (struct sockaddr *)&sa, sizeof(sa));
}

static int start_nb_connect(const char *host, uint16_t port, int via_fcntl, int *saw_inprogress) {
    int fd = socket(AF_INET, via_fcntl ? SOCK_STREAM : (SOCK_STREAM | SOCK_NONBLOCK), 0);
    if (fd < 0) return -1;
    if (via_fcntl) {
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
            close(fd);
            return -1;
        }
    }
    errno = 0;
    int rc = connect_to(fd, host, port);
    if (rc == 0) {
        return fd;
    }
    if (errno == EINPROGRESS) {
        *saw_inprogress = 1;
        return fd;
    }
    close(fd);
    return -1;
}

static int test_close_synsent(const char *host, uint16_t p_closed) {
    int epfd = epoll_create1(0);
    if (epfd < 0) return -1;
    for (int i = 0; i < 12; i++) {
        int pending = 0;
        int fd = start_nb_connect(host, p_closed, 0, &pending);
        struct epoll_event ev = { .events = EPOLLOUT, .data.fd = fd };
        if (fd < 0 || !pending || connect_to(fd, host, p_closed) != -1 || errno != EALREADY ||
            epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) != 0 || close(fd) != 0 ||
            epoll_wait(epfd, &ev, 1, 0) != 0) {
            printf("FAIL: repeated connect, close or epoll cleanup in SynSent (errno=%d)\n", errno);
            close(epfd);
            return -1;
        }
    }
    close(epfd);
    printf("V861_TCP_CLOSE_SYNSENT_OK\n");

    return 0;
}

static int test_nonblock_tcp(const char *host, uint16_t p1, uint16_t p2, uint16_t p_closed) {
    int inprog1 = 0, inprog2 = 0, inprog3 = 0;
    int fd1 = start_nb_connect(host, p1, 0, &inprog1);
    int fd2 = start_nb_connect(host, p2, 1, &inprog2);
    int fd3 = start_nb_connect(host, p_closed, 0, &inprog3);
    if (fd1 < 0 || fd2 < 0 || fd3 < 0) {
        printf("FAIL: start_nb_connect fd1=%d fd2=%d fd3=%d\n", fd1, fd2, fd3);
        if (fd1 >= 0) close(fd1);
        if (fd2 >= 0) close(fd2);
        if (fd3 >= 0) close(fd3);
        return -1;
    }

    int done[3] = {0, 0, 0};
    int so_err[3] = {-1, -1, -1};
    int fds[3] = {fd1, fd2, fd3};
    int closed_ok = 0;

    for (int iter = 0; iter < 150 && (!done[0] || !done[1] || !done[2]); iter++) {
        struct pollfd pfds[3];
        for (int i = 0; i < 3; i++) {
            pfds[i].fd = done[i] ? -1 : fds[i];
            pfds[i].events = POLLOUT;
            pfds[i].revents = 0;
        }
        int pr = poll(pfds, 3, 50);
        if (pr < 0) {
            printf("FAIL: poll err=%d\n", errno);
            break;
        }
        for (int i = 0; i < 3; i++) {
            if (!done[i] && pfds[i].revents != 0) {
                int err = 0;
                socklen_t elen = sizeof(err);
                if (getsockopt(fds[i], SOL_SOCKET, SO_ERROR, &err, &elen) == 0) {
                    so_err[i] = err;
                }
                done[i] = 1;
                if (i == 2 && so_err[i] == ECONNREFUSED) {
                    elen = sizeof(err);
                    closed_ok = getsockopt(fd3, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err == 0;
                }
            }
        }
    }

    close(fd3);
    if (!done[0] || !done[1] || !done[2] || so_err[0] != 0 || so_err[1] != 0 || !closed_ok) {
        printf("FAIL: nb_connect done=%d,%d,%d err=%d,%d,%d closed_ok=%d\n",
               done[0], done[1], done[2], so_err[0], so_err[1], so_err[2], closed_ok);
        close(fd1);
        close(fd2);
        return -1;
    }

    if (connect_to(fd1, host, p1) != -1 || errno != EISCONN) {
        printf("FAIL: repeated connect on established socket (errno=%d)\n", errno);
        close(fd1); close(fd2);
        return -1;
    }
    printf("V861_TCP_SO_ERROR_CLEARED_OK\n");

    /* Exchange HTTP-like probe on both open non-blocking sockets & verify EAGAIN + shutdown(SHUT_WR) */
    const char *req = "GET /ping HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n";
    int open_fds[2] = {fd1, fd2};
    int replies_ok = 0;
    for (int i = 0; i < 2; i++) {
        char tmp[64];
        errno = 0;
        ssize_t pre = recv(open_fds[i], tmp, sizeof(tmp), 0);
        if (!(pre < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) {
            printf("FAIL: expected EAGAIN on idle nb socket %d (rc=%zd errno=%d)\n", i, pre, errno);
            close(fd1); close(fd2);
            return -1;
        }
        if (send(open_fds[i], req, strlen(req), 0) != (ssize_t)strlen(req)) {
            printf("FAIL: send on nb socket %d\n", i);
            close(fd1); close(fd2);
            return -1;
        }
        (void)shutdown(open_fds[i], SHUT_WR);
    }

    int got[2] = {0, 0};
    for (int iter = 0; iter < 150 && (!got[0] || !got[1]); iter++) {
        struct pollfd pfds[2];
        for (int i = 0; i < 2; i++) {
            pfds[i].fd = got[i] ? -1 : open_fds[i];
            pfds[i].events = POLLIN;
            pfds[i].revents = 0;
        }
        int pr = poll(pfds, 2, 50);
        if (pr <= 0) continue;
        for (int i = 0; i < 2; i++) {
            if (!got[i] && (pfds[i].revents & (POLLIN | POLLHUP))) {
                char rx[256];
                ssize_t r = recv(open_fds[i], rx, sizeof(rx) - 1, 0);
                if (r > 0) {
                    rx[r] = '\0';
                    if (strstr(rx, "PONG") != NULL) {
                        replies_ok++;
                    }
                    got[i] = 1;
                }
            }
        }
    }

    close(fd1);
    close(fd2);
    if (replies_ok != 2 || !(inprog1 || inprog2 || inprog3)) {
        printf("FAIL: replies_ok=%d inprog=%d,%d,%d\n", replies_ok, inprog1, inprog2, inprog3);
        return -1;
    }
    printf("V86_NONBLOCK_TCP_POLL_OK (inprog=%d,%d,%d closed_err=%d)\n",
           inprog1, inprog2, inprog3, so_err[2]);
    return 0;
}

int main(int argc, char **argv) {
    const char *host = NULL;
    uint16_t p1 = 0, p2 = 0, p_closed = 0;
    int synsent_only = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--synsent") == 0) synsent_only = 1;
        else if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) host = argv[++i];
        else if (strcmp(argv[i], "--port1") == 0 && i + 1 < argc) p1 = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--port2") == 0 && i + 1 < argc) p2 = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--closed") == 0 && i + 1 < argc) p_closed = (uint16_t)atoi(argv[++i]);
    }

    if (synsent_only) return host && p_closed && test_close_synsent(host, p_closed) == 0 ? 0 : 2;
    if (test_threads_and_futex() != 0 || test_exit_races() != 0) return 1;
    if (host && p1 && p2 && p_closed) {
        if (test_nonblock_tcp(host, p1, p2, p_closed) != 0) return 2;
    }
    printf("V86_PROBE_ALL_PASS\n");
    return 0;
}
