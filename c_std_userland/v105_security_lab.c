/* FipSOs v10.13.1. Run with test_v105_security_lab.py for the wire stimulus in E. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#define REQUIRE(cond) do { if (!(cond)) { \
    printf("V105 FAIL line=%d errno=%d %s\n", __LINE__, errno, #cond); \
    fflush(stdout); return 1; } } while (0)
#define FAILS(call, err) ((call) == -1 && errno == (err))
#define UPPER UINT64_C(0xffffffff80000000)
#define REPORT "/proc/fipsos/security"

static int child(int (*run)(void), int expected_signal) {
    fflush(stdout);
    pid_t p = fork();
    REQUIRE(p >= 0);
    if (!p) _exit(run());
    int status = -1;
    REQUIRE(waitpid(p, &status, 0) == p);
    if (expected_signal) {
        REQUIRE(WIFSIGNALED(status) && WTERMSIG(status) == expected_signal);
    } else {
        REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    REQUIRE(FAILS(waitpid(p, &status, WNOHANG), ECHILD));
    return 0;
}

static void *page(int prot) {
    return mmap(NULL, 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
}

static int wx(void) {
    const int rwx = PROT_READ | PROT_WRITE | PROT_EXEC;
    REQUIRE(page(rwx) == MAP_FAILED && errno == EACCES);
    unsigned char *mem = page(PROT_READ | PROT_WRITE);
    REQUIRE(mem != MAP_FAILED);
    REQUIRE(FAILS(mprotect(mem, 4096, rwx), EACCES));
    mem[0] = 42;
    REQUIRE(munmap(mem, 4096) == 0);
    return 0;
}

static int text_write(void) {
    volatile unsigned char *text = (volatile unsigned char *)(uintptr_t)&wx;
    *text = *text;
    return 2;
}

static int nx(void) {
    unsigned char *mem = page(PROT_READ | PROT_WRITE);
    REQUIRE(mem != MAP_FAILED);
    mem[0] = 0xc3; /* RET. Reaching the return below would violate NX. */
    ((void (*)(void))mem)();
    return 3;
}

static int pointers(void) {
    int fd = open(REPORT, O_RDONLY);
    REQUIRE(fd >= 0);
    REQUIRE(FAILS(syscall(SYS_read, fd, UPPER, 1), EFAULT));
    REQUIRE(FAILS(syscall(SYS_write, STDOUT_FILENO, UPPER, 1), EFAULT));
    REQUIRE(FAILS(syscall(SYS_stat, REPORT, UPPER), EFAULT));
    REQUIRE(FAILS(syscall(SYS_uname, UPPER), EFAULT));
    REQUIRE(close(fd) == 0);
    return 0;
}

static int filter(uint32_t verdict) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ, SYS_getpid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, verdict),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog p = {.len = 4, .filter = code};
    REQUIRE(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    REQUIRE(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p) == 0);
    return 0;
}

static volatile sig_atomic_t invalid_rip, handled;

static void inspect_context(int sig, siginfo_t *info, void *ctx) {
    greg_t *g = ((ucontext_t *)ctx)->uc_mcontext.gregs;
    if (sig != SIGSYS || info->si_syscall != SYS_getpid ||
        (g[REG_CSGSFS] & 0xffff) != 0x23 || (g[REG_EFL] & 0x27200) != 0x200)
        _exit(93);
    g[REG_CSGSFS] = 8;
    g[REG_EFL] = 0x27000;
    if (invalid_rip) g[REG_RIP] = (greg_t)UPPER;
    g[REG_RAX] = 105;
    ++handled;
}

static int sanitized(void) {
    struct sigaction sa = {.sa_sigaction = inspect_context, .sa_flags = SA_SIGINFO};
    REQUIRE(sigaction(SIGSYS, &sa, NULL) == 0);
    REQUIRE(filter(SECCOMP_RET_TRAP) == 0);
    REQUIRE(syscall(SYS_getpid) == 105);
    REQUIRE(syscall(SYS_getpid) == 105 && handled == 2);
    return 0;
}

static int bad_context(void) {
    invalid_rip = 1;
    return sanitized();
}

static int denied(void) {
    struct sock_filter bad[] = {BPF_STMT(BPF_JMP | BPF_JA, 9)};
    struct sock_fprog p = {.len = 1, .filter = bad};
    REQUIRE(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    REQUIRE(FAILS(syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &p), EINVAL));
    REQUIRE(filter(SECCOMP_RET_ERRNO | EPERM) == 0);
    REQUIRE(FAILS(syscall(SYS_getpid), EPERM));
    return 0;
}

static int killed(void) {
    REQUIRE(filter(SECCOMP_RET_KILL_PROCESS) == 0);
    (void)syscall(SYS_getpid);
    return 4;
}

static int map_once(const char *path) {
    for (int i = 0; i < 2; i++) {
        int fd = open(path, O_WRONLY);
        REQUIRE(fd >= 0);
        ssize_t n = write(fd, "0 0 1\n", 6);
        REQUIRE(i ? n == -1 && errno == EPERM : n == 6);
        REQUIRE(close(fd) == 0);
    }
    return 0;
}

static int confined(void) {
    int root = open("/", O_RDONLY | O_DIRECTORY);
    REQUIRE(root >= 0);
    REQUIRE(unshare(CLONE_NEWUSER | CLONE_NEWNET) == 0);
    REQUIRE(map_once("/proc/self/uid_map") == 0);
    REQUIRE(map_once("/proc/self/gid_map") == 0);
    struct __user_cap_header_struct hdr = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct data[2] = {0};
    data[0].effective = 1U << CAP_SYS_ADMIN;
    REQUIRE(FAILS(syscall(SYS_capset, &hdr, data), EPERM));
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(sock >= 0);
    struct sockaddr_in dst = {.sin_family = AF_INET, .sin_port = htons(80),
                              .sin_addr.s_addr = htonl(0xc0000201U)};
    REQUIRE(FAILS(connect(sock, (void *)&dst, sizeof(dst)), ENETUNREACH));
    REQUIRE(close(sock) == 0);
    REQUIRE(chroot("/tmp") == 0);
    REQUIRE(FAILS(openat(root, "bin/v105_security_lab.elf", O_RDONLY), EACCES));
    REQUIRE(FAILS(openat(AT_FDCWD, "../../bin/v105_security_lab.elf", O_RDONLY), ENOENT));
    REQUIRE(close(root) == 0);
    return 0;
}

static int exhaust_fds(void) {
    int last = -1;
    for (int i = 0; i < 4096; ++i) {
        int fd = dup(STDOUT_FILENO);
        if (fd == -1) {
            REQUIRE(errno == EMFILE && last == 4095);
            REQUIRE(close(last) == 0);
            REQUIRE(dup(STDOUT_FILENO) == last);
            REQUIRE(FAILS(dup(STDOUT_FILENO), EMFILE));
            return 0; /* exit must release the entire table */
        }
        last = fd;
    }
    return 5;
}

static int burst(void) {
    pid_t children[8];
    for (int i = 0; i < 8; ++i) {
        children[i] = fork();
        REQUIRE(children[i] >= 0);
        if (!children[i]) _exit(50 + i);
    }
    for (int i = 7; i >= 0; --i) {
        int status;
        REQUIRE(waitpid(children[i], &status, 0) == children[i]);
        REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 50 + i);
    }
    REQUIRE(FAILS(waitpid(-1, NULL, WNOHANG), ECHILD));
    return 0;
}

static const char *const names[] = {"SECCOMP", "SIGRETURN_ABI", "ISOLATION", "MEMORY_ABI", "FIREWALL"};
static char report[8192];
static uint64_t baseline[5], first_seq;

static int snapshot(void) {
    int fd = open(REPORT, O_RDONLY);
    REQUIRE(fd >= 0);
    size_t used = 0;
    while (used < sizeof(report) - 1) {
        ssize_t n = read(fd, report + used, sizeof(report) - 1 - used);
        REQUIRE(n >= 0);
        if (!n) break;
        used += (size_t)n;
    }
    report[used] = 0;
    REQUIRE(close(fd) == 0 && used >= 3 && !strcmp(report + used - 2, "}\n"));
    return 0;
}

static uint64_t value(const char *name) {
    char key[48];
    snprintf(key, sizeof(key), "\"%s\":", name);
    const char *p = strstr(report, key);
    if (!p) return UINT64_MAX;
    return strtoull(p + strlen(key), NULL, 10);
}

static int telemetry(void) {
    puts("V105 READY WIRE");
    fflush(stdout);
    for (int i = 0; i < 200; ++i) {
        REQUIRE(snapshot() == 0);
        if (value("FIREWALL") > baseline[4]) break;
        usleep(50000);
    }
    uint64_t total = 0;
    const uint64_t minimum[] = {3, 3, 5, 8, 1};
    for (int i = 0; i < 5; ++i) {
        uint64_t n = value(names[i]);
        REQUIRE(n != UINT64_MAX && n >= baseline[i] + minimum[i]);
        total += n;
    }
    REQUIRE(value("seq") == total && total > first_seq);
    const char *actions[] = {"MMAP_WX","MPROTECT_WX","READ_ONLY","NX","EFAULT","SANITIZED",
        "REJECT","VERIFY","ERRNO","KILL_PROCESS","UID_MAP","GID_MAP","CAPSET","NEWNET","OPENAT","RULE_DROP"};
    const char *events = strstr(report, "\"events\":[");
    REQUIRE(events != NULL);
    for (size_t i = 0; i < sizeof(actions)/sizeof(actions[0]); ++i) {
        char token[48];
        snprintf(token, sizeof(token), "\"action\":\"%s\"", actions[i]);
        const char *event = strstr(events, token);
        if (!event) printf("missing %s\n", actions[i]);
        REQUIRE(event != NULL);
    }
    return 0;
}

int main(void) {
    pid_t self = getpid();
    REQUIRE(snapshot() == 0);
    first_seq = value("seq");
    REQUIRE(first_seq != UINT64_MAX);
    for (int i = 0; i < 5; ++i) {
        baseline[i] = value(names[i]);
        REQUIRE(baseline[i] != UINT64_MAX);
    }
    REQUIRE(child(wx, 0) == 0 && child(text_write, SIGSEGV) == 0 && child(nx, SIGSEGV) == 0);
    puts("V105 A PASS WX RO NX");
    REQUIRE(child(pointers, 0) == 0 && child(sanitized, 0) == 0 && child(bad_context, SIGSEGV) == 0);
    puts("V105 B PASS EFAULT SIGRETURN");
    REQUIRE(child(denied, 0) == 0 && child(killed, SIGSYS) == 0 && child(confined, 0) == 0);
    puts("V105 C PASS SECCOMP CHROOT MAPS CAPS NEWNET");
    REQUIRE(child(exhaust_fds, 0) == 0 && child(burst, 0) == 0);
    int fd = dup(STDOUT_FILENO);
    REQUIRE(fd >= 0 && fd < 4095 && close(fd) == 0);
    puts("V105 D PASS EMFILE REAP");
    REQUIRE(child(telemetry, 0) == 0);
    REQUIRE(getpid() == self && FAILS(waitpid(-1, NULL, WNOHANG), ECHILD));
    puts("V105 E PASS AUDIT");
    puts("V105_SECURITY_LAB_OK");
    return 0;
}
