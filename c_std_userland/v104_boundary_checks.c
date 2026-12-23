/* Isolated negative tests for the v10.4.1 Ring 3 probe. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <stdatomic.h>
#include <time.h>
#include <linux/membarrier.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#define REQUIRE(test) do { if (!(test)) { \
    printf("V104_SECCOMP_PROBE FAIL boundary=%d errno=%d (%s)\n", __LINE__, errno, #test); \
    fflush(stdout); return 1; } } while (0)

static int install(struct sock_filter *code, unsigned short length) {
    struct sock_fprog prog = {.len = length, .filter = code};
    return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
}

int v104_check_exec(void) {
    REQUIRE(syscall(SYS_membarrier, MEMBARRIER_CMD_PRIVATE_EXPEDITED_SYNC_CORE, 0, 0) == -1
            && errno == EPERM);
    REQUIRE(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    REQUIRE(prctl(PR_SET_NO_NEW_PRIVS, 0, 0, 0, 0) == -1 && errno == EINVAL);
    REQUIRE(prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == SECCOMP_MODE_FILTER);
    struct sock_filter allow[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)};
    REQUIRE(install(allow, 1) == 0);
    REQUIRE(syscall(SYS_getuid) == -1 && errno == EPERM);
    REQUIRE(syscall(SYS_getgid) == -1 && errno == EACCES);
    return 0;
}

enum fault_case { DIV_ZERO, MOD_ZERO, BAD_IP, BAD_SP, BAD_FP, STACK_RO, STACK_GONE, BLOCKED };
static volatile sig_atomic_t scenario;

static void invalid_context(int sig, siginfo_t *info, void *ptr) {
    if (sig != SIGSYS || info->si_syscall != SYS_getpid) _exit(80);
    ucontext_t *uc = ptr;
    if (scenario == BAD_IP) uc->uc_mcontext.gregs[REG_RIP] = (greg_t)UINT64_C(0xffffffff80000000);
    else if (scenario == BAD_SP) uc->uc_mcontext.gregs[REG_RSP] = (greg_t)UINT64_C(0x800000000000);
    else if (scenario == BAD_FP) uc->uc_mcontext.fpregs->mxcsr = UINT32_MAX;
    else _exit(81);
}

static int negative_child(enum fault_case which) {
    scenario = which;
    REQUIRE(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    if (which <= MOD_ZERO) {
        unsigned short op = which == DIV_ZERO ? BPF_DIV : BPF_MOD;
        struct sock_filter code[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ, SYS_getpid, 0, 2),
            BPF_STMT(BPF_LDX | BPF_IMM, 0),
            BPF_STMT(BPF_ALU | op | BPF_X, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
        };
        REQUIRE(install(code, 5) == 0);
    } else {
        struct sigaction sa = {.sa_flags = SA_SIGINFO, .sa_sigaction = invalid_context};
        if (which == STACK_RO || which == STACK_GONE) {
            size_t len = 65536;
            void *mem = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            REQUIRE(mem != MAP_FAILED);
            stack_t ss = {.ss_sp = mem, .ss_size = len};
            REQUIRE(sigaltstack(&ss, NULL) == 0);
            sa.sa_flags |= SA_ONSTACK;
            if (which == STACK_RO) REQUIRE(mprotect(mem, len, PROT_READ) == 0);
            else REQUIRE(munmap(mem, len) == 0);
        }
        REQUIRE(sigaction(SIGSYS, &sa, NULL) == 0);
        if (which == BLOCKED) {
            sigset_t mask;
            sigemptyset(&mask);
            sigaddset(&mask, SIGSYS);
            REQUIRE(sigprocmask(SIG_BLOCK, &mask, NULL) == 0);
        }
        struct sock_filter code[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ, SYS_getpid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
        };
        REQUIRE(install(code, 4) == 0);
    }
    (void)syscall(SYS_getpid);
    return 82;
}

/* Changing the disposition after publication cannot revoke a WNOWAIT status.
 * The subsequent wait4 forces a fresh cleanup sweep on the old implementation. */
static int check_published_child(void) {
    struct sigaction old, ignore = {.sa_handler = SIG_IGN};
    pid_t pid = fork();
    REQUIRE(pid >= 0);
    if (!pid) _exit(37);
    siginfo_t info = {0};
    REQUIRE(waitid(P_PID, pid, &info, WEXITED | WNOWAIT) == 0 && info.si_pid == pid);
    REQUIRE(sigaction(SIGCHLD, &ignore, &old) == 0);
    int status;
    REQUIRE(waitpid(pid, &status, WNOHANG) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 37);
    REQUIRE(waitpid(pid, NULL, WNOHANG) == -1 && errno == ECHILD);
    REQUIRE(sigaction(SIGCHLD, &old, NULL) == 0);
    return 0;
}

/* The child's copy must retain the original TID. Keep it alive while the
 * parent clears the word on exit, forcing a genuine private page copy. */
static _Alignas(4096) _Atomic int clear_tid[1024];
static _Atomic int exit_allowed;
static _Alignas(16) unsigned char exit_stack[16384];

static int clear_worker(void *unused) {
    (void)unused;
    while (!atomic_load(&exit_allowed)) sched_yield();
    return 0;
}

static int check_clear_tid_cow(void) {
    int gate[2];
    REQUIRE(pipe(gate) == 0);
    int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
              | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    int tid = clone(clear_worker, exit_stack + sizeof(exit_stack), flags, NULL,
                    &clear_tid[0], NULL, &clear_tid[0]);
    REQUIRE(tid > 0 && atomic_load(clear_tid) == tid);
    pid_t child = (pid_t)syscall(SYS_fork);
    REQUIRE(child >= 0);
    if (!child) {
        close(gate[1]);
        char byte;
        _exit(read(gate[0], &byte, 1) == 1 && atomic_load(clear_tid) == tid ? 0 : 1);
    }
    close(gate[0]);
    atomic_store(&exit_allowed, 1);
    struct timespec limit = {.tv_sec = 5};
    long rc = syscall(SYS_futex, clear_tid, FUTEX_WAIT, tid, &limit, NULL, 0);
    REQUIRE((rc == 0 || (rc == -1 && errno == EAGAIN)) && atomic_load(clear_tid) == 0);
    REQUIRE(write(gate[1], "x", 1) == 1);
    close(gate[1]);
    int status;
    REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    return 0;
}

int v104_check_boundaries(void) {
    REQUIRE(check_clear_tid_cow() == 0);
    REQUIRE(check_published_child() == 0);
    stack_t invalid = {.ss_sp = (void *)UINT64_C(0x7ffffffff000), .ss_size = 65536};
    REQUIRE(sigaltstack(&invalid, NULL) < 0 && errno == EFAULT);
    for (int i = DIV_ZERO; i <= BLOCKED; ++i) {
        int pipefd[2];
        REQUIRE(pipe2(pipefd, O_NONBLOCK) == 0);
        pid_t pid = fork();
        REQUIRE(pid >= 0);
        if (!pid) _exit(negative_child(i));
        close(pipefd[1]);
        int status;
        REQUIRE(waitpid(pid, &status, 0) == pid);
        int expected = i <= MOD_ZERO || i == BLOCKED ? SIGSYS : SIGSEGV;
        REQUIRE(WIFSIGNALED(status) && WTERMSIG(status) == expected);
        char byte;
        REQUIRE(read(pipefd[0], &byte, 1) == 0); /* No inherited writer after fatal exit. */
        close(pipefd[0]);
    }
    return 0;
}

int v104_check_network(void) {
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_port = htons(17641),
                                .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in remote = local;
    remote.sin_addr.s_addr = htonl(0xc0000201U); /* TEST-NET-1 */
    int inherited = socket(AF_INET, SOCK_DGRAM, 0);
    REQUIRE(inherited >= 0);
    REQUIRE(connect(inherited, (void *)&remote, sizeof(remote)) == 0);
    int host_tcp = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(host_tcp >= 0 && bind(host_tcp, (void *)&local, sizeof(local)) == 0);
    REQUIRE(listen(host_tcp, 1) == 0);
    int host = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    REQUIRE(host >= 0 && bind(host, (void *)&local, sizeof(local)) == 0);
    REQUIRE(unshare(CLONE_NEWNET) == 0);
    REQUIRE(write(inherited, "x", 1) == -1 && errno == ENETUNREACH);
    REQUIRE(send(inherited, "x", 1, 0) == -1 && errno == ENETUNREACH);
    close(inherited);
    int udp = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    int tcp = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(udp >= 0 && tcp >= 0);
    REQUIRE(connect(tcp, (void *)&remote, sizeof(remote)) < 0 && errno == ENETUNREACH);
    REQUIRE(connect(tcp, (void *)&local, sizeof(local)) < 0 && errno == ECONNREFUSED);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    REQUIRE(listener >= 0 && bind(listener, (void *)&local, sizeof(local)) == 0);
    REQUIRE(listen(listener, 1) == 0);
    REQUIRE(connect(tcp, (void *)&local, sizeof(local)) == 0);
    int peer = accept(listener, NULL, NULL);
    REQUIRE(peer >= 0 && write(tcp, "b", 1) == 1);
    char byte;
    REQUIRE(read(peer, &byte, 1) == 1 && byte == 'b');
    close(peer);
    close(listener);
    close(host_tcp);
    REQUIRE(connect(udp, (void *)&remote, sizeof(remote)) < 0 && errno == ENETUNREACH);
    REQUIRE(sendto(udp, "x", 1, 0, (void *)&remote, sizeof(remote)) < 0 && errno == ENETUNREACH);
    struct iovec iov = {.iov_base = "x", .iov_len = 1};
    struct msghdr msg = {.msg_name = &remote, .msg_namelen = sizeof(remote),
                         .msg_iov = &iov, .msg_iovlen = 1};
    REQUIRE(sendmsg(udp, &msg, 0) < 0 && errno == ENETUNREACH);
    REQUIRE(bind(udp, (void *)&local, sizeof(local)) == 0);
    REQUIRE(sendto(udp, "a", 1, 0, (void *)&local, sizeof(local)) == 1);
    REQUIRE(read(udp, &byte, 1) == 1 && byte == 'a');
    close(host);
    close(udp);
    close(tcp);
    return 0;
}

int v104_check_chroot(void) {
    int root = open("/", O_DIRECTORY | O_RDONLY);
    REQUIRE(root >= 0);
    REQUIRE(unshare(CLONE_NEWUSER) == 0);
    int map = open("/proc/self/uid_map", O_WRONLY);
    REQUIRE(map >= 0);
    const char ids[] = "7 0 1\n";
    REQUIRE(pwrite(map, ids, 6, 1) < 0 && (errno == EINVAL || errno == ESPIPE));
    /* The child and parent share a single write-once user namespace. */
    pid_t child = fork();
    REQUIRE(child >= 0);
    if (!child) _exit(write(map, ids, 6) == 6 ? 0 : 1);
    int status;
    REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    close(map);
    map = open("/proc/self/uid_map", O_WRONLY);
    REQUIRE(map >= 0 && write(map, ids, 6) == -1 && errno == EPERM);
    close(map);
    uid_t u, e, s;
    REQUIRE(getresuid(&u, &e, &s) == 0 && u == 7 && e == getuid() && s == 7);
    gid_t g, eg, sg;
    REQUIRE(getresgid(&g, &eg, &sg) == 0 && g == 65534 && eg == getgid() && sg == 65534);
    REQUIRE(prctl(PR_CAPBSET_DROP, CAP_SYS_ADMIN, 0, 0, 0) == 0);
    REQUIRE(prctl(PR_CAPBSET_READ, CAP_SYS_ADMIN, 0, 0, 0) == 0);
    struct __user_cap_header_struct hdr = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct data[2] = {0};
    data[0].permitted = 1U << CAP_SYS_ADMIN;
    REQUIRE(syscall(SYS_capset, &hdr, data) == -1 && errno == EPERM);
    REQUIRE(chroot("/tmp") == 0);
    REQUIRE(open("../../bin/v104_seccomp_probe.elf", O_RDONLY) < 0);
    REQUIRE(openat(root, "bin/v104_seccomp_probe.elf", O_RDONLY) < 0 && errno == EACCES);
    REQUIRE(fchdir(root) < 0 && errno == EACCES);
    REQUIRE(openat(root, "/bin/v104_seccomp_probe.elf", O_RDONLY) < 0);
    close(root);
    return 0;
}
