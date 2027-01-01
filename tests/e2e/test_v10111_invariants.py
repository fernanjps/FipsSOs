"""Release SMP regression on disposable disks. Only one QEMU instance is started."""
from pathlib import Path
import re
import tempfile

from test_v109_interactive_shell import submit

from test_v106_baremetal_readiness import (
    add_linux_partition, assert_quarantine_zero, base, boot, cli, digest, no_internal_writes, usb,
)

SERIAL = f"{base.BUILD_DIR}/v10121_invariants_serial.log"
CHECK = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { printf("FAIL line=%d errno=%d %s\n", __LINE__, errno, #x); \
    fflush(stdout); return 1; } } while (0)
#define RO(x) CHECK((x) == -1 && errno == EROFS)
static volatile sig_atomic_t seen;
static unsigned char bytes[16384];
static void mark(int n) { seen = n; }

static int interrupted(int writing) {
    int p[2], ack[2], status;
    CHECK(pipe(p) == 0 && pipe2(ack, O_NONBLOCK) == 0);
    if (writing) CHECK(write(p[1], bytes, sizeof bytes) == sizeof bytes);
    pid_t parent = getpid();
    pid_t kid = fork();
    CHECK(kid >= 0);
    if (!kid) {
        char token;
        for (int i = 0; i < 100; ++i) {
            if (read(ack[0], &token, 1) == 1) _exit(0);
            if (kill(parent, SIGUSR1)) _exit(2);
            usleep(10000);
        }
        _exit(3);
    }
    ssize_t rc = writing ? write(p[1], "x", 1) : read(p[0], bytes, 1);
    CHECK(rc == -1 && errno == EINTR && seen == SIGUSR1);
    CHECK(write(ack[1], "y", 1) == 1);
    do { rc = waitpid(kid, &status, 0); } while (rc == -1 && errno == EINTR);
    CHECK(rc == kid && status == 0);
    CHECK(!close(ack[0]) && !close(ack[1]) && !close(p[0]) && !close(p[1]));
    return 0;
}

static _Alignas(16) unsigned char stack[65536];
static _Atomic int ready, done, tid, trace_verified;
static int worker(void *ptr) {
    atomic_store(&ready, 1);
    while (!atomic_load(&done)) sched_yield();
    if (ptr && syscall(SYS_getpid) == -1 && errno == ENOSYS) atomic_store(&trace_verified, 1);
    return 0;
}

static int shared_vm(void) {
    unsigned char *p = mmap(NULL, 12288, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED);
    p[0] = 37;
    int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
              | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
    CHECK(clone(worker, stack + sizeof stack, flags, NULL, &tid, NULL, &tid) >= 0);
    while (!atomic_load(&ready)) sched_yield();
    for (int i = 0; i < 16; ++i) {
        CHECK(!mprotect(p + 4096, 4096, PROT_NONE));
        CHECK(!mprotect(p, 12288, PROT_READ|PROT_EXEC));
        CHECK(!mprotect(p, 12288, PROT_READ|PROT_WRITE));
        CHECK(p[0] == 37);
        p[8192] = (unsigned char)i;
    }
    atomic_store(&done, 1);
    while (atomic_load(&tid)) sched_yield();
    CHECK(!munmap(p, 12288));
    return 0;
}

typedef struct {
    int epfd;
    int crasher;
    _Atomic int *ready;
    unsigned char *shared;
} CrashArg;

static int crash_worker(void *raw) {
    CrashArg *a = raw;
    atomic_fetch_add(a->ready, 1);
    if (a->crasher) {
        while (atomic_load(a->ready) < 6) sched_yield();
        *(volatile unsigned long *)0 = 0x20UL;
        _exit(99);
    }
    struct epoll_event evs[4];
    for (int i = 0; i < 4000; ++i) {
        a->shared[(i * 64) & 0xFFFF] = (unsigned char)i;
        (void)epoll_wait(a->epfd, evs, 4, 1);
        sched_yield();
    }
    return 0;
}

static void run_crashing_child(int hold_pipe_w, int hold_sock) {
    unsigned char *shared = mmap(NULL, 65536, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    unsigned char *stacks = mmap(NULL, 6 * 16384, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED || stacks == MAP_FAILED) _exit(10);
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR2);
    int sfd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    int epfd = epoll_create1(EPOLL_CLOEXEC);
    int ip[2];
    if (sfd < 0 || epfd < 0 || pipe(ip) < 0) _exit(11);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = sfd };
    (void)epoll_ctl(epfd, EPOLL_CTL_ADD, sfd, &ev);
    ev.data.fd = ip[0];
    (void)epoll_ctl(epfd, EPOLL_CTL_ADD, ip[0], &ev);
    (void)hold_pipe_w;
    (void)hold_sock;
    static _Atomic int grp_ready;
    static CrashArg args[6];
    atomic_store(&grp_ready, 0);
    int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
    for (int t = 0; t < 6; ++t) {
        args[t] = (CrashArg){ .epfd = epfd, .crasher = (t == 5), .ready = &grp_ready, .shared = shared };
        if (clone(crash_worker, stacks + (t + 1) * 16384, flags, &args[t]) < 0) _exit(12);
    }
    struct epoll_event evs[4];
    for (;;) {
        (void)epoll_wait(epfd, evs, 4, 2);
        sched_yield();
    }
}

static int smp_sigsegv_stress(void) {
    for (int round = 0; round < 2; ++round) {
        pid_t kids[4];
        int pipes[4][2], socks[4][2];
        for (int i = 0; i < 4; ++i) {
            CHECK(pipe(pipes[i]) == 0);
            CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, socks[i]) == 0);
            pid_t pid = fork();
            CHECK(pid >= 0);
            if (!pid) {
                for (int j = 0; j <= i; ++j) {
                    close(pipes[j][0]);
                    close(socks[j][0]);
                }
                run_crashing_child(pipes[i][1], socks[i][1]);
                _exit(98);
            }
            close(pipes[i][1]);
            close(socks[i][1]);
            kids[i] = pid;
        }
        for (int i = 0; i < 4; ++i) {
            char b = 0;
            ssize_t r;
            do { r = read(pipes[i][0], &b, 1); } while (r == -1 && errno == EINTR);
            CHECK(r == 0);
            do { r = read(socks[i][0], &b, 1); } while (r == -1 && errno == EINTR);
            CHECK(r == 0);
            close(pipes[i][0]);
            close(socks[i][0]);
            int st = 0;
            pid_t w;
            do { w = waitpid(kids[i], &st, 0); } while (w == -1 && errno == EINTR);
            CHECK(w == kids[i] && WIFSIGNALED(st) && WTERMSIG(st) == SIGSEGV);
        }
    }
    return 0;
}

static int pty_check(void) {
    CHECK(setsid() >= 0);
    CHECK(signal(SIGHUP, SIG_IGN) != SIG_ERR);
    CHECK(open("/dev/tty", O_WRONLY) == -1 && errno == ENXIO);
    int master = open("/dev/ptmx", O_RDWR | O_NOCTTY), unlock = 0;
    unsigned int index;
    char path[40];
    CHECK(master >= 0 && ioctl(master, TIOCGPTN, &index) == 0);
    CHECK(!ioctl(master, TIOCSPTLCK, &unlock));
    snprintf(path, sizeof path, "/dev/pts/%u", index);
    int slave = open(path, O_RDWR | O_NOCTTY);
    CHECK(slave >= 0 && ioctl(slave, TIOCSCTTY, 0) == 0);
    int tty = open("/dev/tty", O_WRONLY);
    CHECK(tty >= 0 && write(tty, "t", 1) == 1);
    CHECK(!close(tty) && !close(slave) && !close(master));
    return 0;
}

// Keep every worker live to force the scheduler above 255 even if other
// tasks exit. A single futex bucket must accommodate the entire cohort.
enum { HIGH_WORKERS = 264, STACK_BYTES = 16384 };
static _Atomic int parked, gate;
static int park_worker(void *unused) {
    (void)unused;
    atomic_fetch_add(&parked, 1);
    for (;;) {
        if (syscall(SYS_futex, &gate, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0) < 0
                && errno != EINTR) _exit(95);
    }
}

static int high_slots(void) {
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        unsigned char *base = mmap(NULL, HIGH_WORKERS * STACK_BYTES, PROT_READ | PROT_WRITE,
                                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base == MAP_FAILED) _exit(93);
        int last = 0, flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
        for (int i = 1; i <= HIGH_WORKERS; ++i) {
            last = clone(park_worker, base + i * STACK_BYTES, flags, NULL);
            if (last < 0) _exit(94);
        }
        while (atomic_load(&parked) != HIGH_WORKERS) sched_yield();
        syscall(SYS_tgkill, getpid(), last, SIGKILL);
        _exit(96);
    }
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    return 0;
}

static int exec_worker(void *arg) {
    (void)arg;
    execl("/mnt/ext2/livecheck", "livecheck", "exec-child", (char *)NULL);
    _exit(91);
}

static int worker_exec_wait(void) {
    int p[2], status;
    CHECK(!pipe2(p, O_CLOEXEC));
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
        if (clone(exec_worker, stack + sizeof stack, flags, NULL) < 0) _exit(92);
        for (;;) sched_yield();
    }
    CHECK(!close(p[1]));
    char byte;
    CHECK(read(p[0], &byte, 1) == 0);
    CHECK(!close(p[0]));
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 37);
    CHECK(waitpid(child, &status, WNOHANG) == -1 && errno == ECHILD);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "exec-child")) return 37;
    const char *src = "/mnt/ext2/origin", *dst = "/mnt/ext2/new";
    CHECK(open(src, O_CREAT | O_TRUNC, 0644) == -1 && errno == EACCES);
    RO(open("/mnt//ext2/./origin", O_WRONLY | O_CREAT | O_TRUNC, 0644));
    RO(rename(src, dst));
    RO(link(src, dst));
    RO(symlink(src, dst));
    CHECK(!symlink(src, "/tmp/live-link"));
    RO(open("/tmp/live-link", O_WRONLY | O_TRUNC));
    CHECK(!unlink("/tmp/live-link"));
    int fd = open(src, O_RDONLY);
    CHECK(fd >= 0);
    RO(fchmod(fd, 0600));
    RO(fchown(fd, 0, 0));
    RO(futimens(fd, NULL));
    CHECK(!close(fd));
    const char *devs[] = {"/dev/sda", "/dev/nvme0n1"};
    for (size_t i = 0; i < 2; ++i) {
        RO(open(devs[i], O_RDWR));
        fd = open(devs[i], O_RDONLY);
        CHECK(fd >= 0);
        CHECK(ioctl(fd, 0x1261, 0) == -1 && errno == EBADF);
        CHECK(ioctl(fd, 0x125f, 0) == -1 && errno == EBADF);
        CHECK(!close(fd));
    }
    puts("LIVE_PATHS_OK");
    struct sigaction sa = { .sa_handler = mark };
    sigemptyset(&sa.sa_mask);
    CHECK(!sigaction(SIGPIPE, &sa, NULL) && !sigaction(SIGUSR1, &sa, NULL));
    int p[2];
    CHECK(!pipe(p) && dup2(p[0], 40) == 40 && !close(p[0]));
    CHECK(write(p[1], bytes, sizeof bytes) == sizeof bytes);
    CHECK(!close(40));
    CHECK(write(p[1], "x", 1) == -1 && errno == EPIPE && seen == SIGPIPE);
    CHECK(!close(p[1]));
    CHECK(!interrupted(0) && !interrupted(1));
    puts("PIPE_SIGNALS_OK");
    CHECK(!shared_vm());
    puts("WX_SMP_OK");
    CHECK(!high_slots());
    puts("HIGH_SLOTS_FUTEX_OK");
    CHECK(!worker_exec_wait());
    puts("WORKER_EXEC_WAIT_OK");
    CHECK(!smp_sigsegv_stress());
    puts("SMP_SIGSEGV_STRESS_OK");
    const char *host_audio[] = {
        "/dev/audio",
        "/mnt/ext2/containers/alpine_firefox-rootfs/dev/audio",
    };
    for (size_t i = 0; i < 2; ++i) {
        fd = open(host_audio[i], O_RDWR | O_NOCTTY);
        CHECK(fd >= 0);
        unsigned char dsp_st[32];
        int irc = ioctl(fd, 0xC0105010UL, dsp_st);
        CHECK(irc == 0 || errno == ENODEV);
        CHECK(!close(fd));
    }
    CHECK(open("/mnt/ext2/containers/alpine_firefox-rootfs/dev/audio/../etc/passwd", O_CREAT | O_WRONLY, 0644) == -1
          && (errno == EROFS || errno == ENOENT || errno == ENOTDIR));
    RO(open("/mnt/ext2/containers/alpine_firefox-rootfs/dev/audio-extra", O_CREAT | O_WRONLY, 0644));
    CHECK(!symlink("/dev//./audio", "/tmp/audio-link"));
    CHECK(open("/tmp/audio-link", O_WRONLY | O_NOFOLLOW) == -1 && errno == ELOOP);
    CHECK(open("/tmp/audio-link/", O_RDONLY) == -1 && errno == ENOTDIR);
    CHECK(open("/dev/audio/.", O_RDONLY) == -1 && errno == ENOTDIR);
    CHECK(open("/dev/audio/sub", O_WRONLY | O_CREAT, 0644) == -1 && errno == ENOTDIR);
    CHECK(!symlink("/mnt/ext2/origin", "/tmp/audio-disk-link"));
    RO(open("/tmp/audio-disk-link", O_TRUNC | O_WRONLY));
    CHECK(!unlink("/tmp/audio-disk-link"));
    const char *leaves[] = {"/dev//./audio", host_audio[1], "/tmp/audio-link"};
    for (size_t i = 0; i < 3; i++) {
        fd = open(leaves[i], O_WRONLY | O_CREAT | O_TRUNC, 0644);
        CHECK(fd >= 0 && !close(fd));
        CHECK(open(leaves[i], O_CREAT | O_EXCL | O_WRONLY, 0644) == -1 && errno == EEXIST);
        CHECK(open(leaves[i], O_DIRECTORY | O_RDONLY) == -1 && errno == ENOTDIR);
    }
    CHECK(!unlink("/tmp/audio-link"));
    RO(unlink("/dev/audio"));
    RO(rename("/dev/audio", "/dev/moved-audio"));
    RO(unlink(host_audio[1]));
    RO(rename(host_audio[1], dst));
    RO(rename(src, host_audio[1]));
    RO(open("/mnt/ext2/containers//dev/audio", O_CREAT | O_WRONLY, 0644));
    RO(open("/mnt/ext2/containers/.bad/dev/audio", O_TRUNC | O_WRONLY));
    puts("AUDIO_LIVE_RO_OK");
    CHECK(!unshare(CLONE_NEWUSER | CLONE_NEWUTS));
    CHECK(!sethostname("inner", 5));
    CHECK(!unshare(CLONE_NEWUSER));
    CHECK(sethostname("again", 5) == -1 && errno == EPERM);
    CHECK(!unshare(CLONE_NEWUTS) && !sethostname("nested", 6));
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getpid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog filter = { .len = 4, .filter = code };
    CHECK(!prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
    int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
              | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
    for (int i = 0; i < 2; ++i) {
        atomic_store(&ready, 0);
        atomic_store(&done, 0);
        atomic_store(&trace_verified, 0);
        CHECK(clone(worker, stack + sizeof stack, flags, bytes, &tid, NULL, &tid) >= 0);
        while (!atomic_load(&ready)) sched_yield();
        if (!i) CHECK(!syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &filter));
        atomic_store(&done, 1);
        while (atomic_load(&tid)) sched_yield();
        CHECK(atomic_load(&trace_verified));
    }
    CHECK(syscall(SYS_getpid) == -1 && errno == ENOSYS);
    puts("TSYNC_INHERIT_OK");
    CHECK(!chroot("/mnt/ext2"));
    int status;
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) _exit(pty_check());
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    const char *ram[] = {"/dev/null", "/dev//zero", "/dev/urandom", "/dev/audio", "/proc/self/comm"};
    for (size_t i = 0; i < sizeof ram / sizeof *ram; ++i) {
        fd = open(ram[i], O_WRONLY | O_NOCTTY);
        if (fd < 0) printf("RAM path failed %s\n", ram[i]);
        CHECK(fd >= 0);
        if (i < 3) CHECK(write(fd, "x", 1) == 1);
        CHECK(!close(fd));
    }
    RO(open("/dev/null-extra", O_CREAT | O_WRONLY, 0644));
    RO(open("/dev/audio-extra", O_CREAT | O_WRONLY, 0644));
    CHECK(open("/dev/null/../etc/passwd", O_CREAT | O_WRONLY, 0644) == -1);
    CHECK(open("/dev/audio/../etc/passwd", O_CREAT | O_WRONLY, 0644) == -1);
    CHECK(open("/proc/self/../../root/x", O_CREAT | O_WRONLY, 0644) == -1);
    puts("RAM_OVERLAYS_OK");
    puts("V10111_INVARIANTS_OK");
    return 0;
}
"""


def exercise(q):
    assert base.wait_for_serial("fipsos:/#", timeout=90)[0]
    assert "BOOT_MODE=LIVE" in base.read_serial()
    cli.run_cli_cmd(q, "uname -a", "10.19.0-FipSOs")
    assert len(re.findall(r"processor\s*:", cli.run_cli_cmd(q, "cat /proc/cpuinfo"))) == 4
    submit(q, ["echo /bin/fips_f", ("tab",), ("tab",)], "/bin/fips_firefox")
    submit(q, ["echo /bin/fips_f", ("tab",), ("tab",), ("tab",)], "/bin/fips_fetch.elf")
    assert_quarantine_zero(q, "boot")
    start = cli.parse_used_frames(q)
    log = cli.run_cli_cmd(q, "/mnt/ext2/livecheck")
    for marker in (
        "LIVE_PATHS_OK",
        "PIPE_SIGNALS_OK",
        "WX_SMP_OK",
        "HIGH_SLOTS_FUTEX_OK",
        "WORKER_EXEC_WAIT_OK",
        "SMP_SIGSEGV_STRESS_OK",
        "AUDIO_LIVE_RO_OK",
        "TSYNC_INHERIT_OK",
        "RAM_OVERLAYS_OK",
        "V10111_INVARIANTS_OK",
    ):
        assert marker in log, log[-1400:]
        print("[PASS]", marker)
    audit = cli.run_cli_cmd(q, "/bin/fips_sec_audit")
    assert "Live RO Policy : ACTIVE" in audit and "W^X Enforcement : STRICT" in audit, audit[-1000:]
    assert "crash table unavailable" not in audit
    crashes_out = cli.run_cli_cmd(q, "/bin/fips_sec_audit --crashes", "Process Crash Diagnostics")
    m_tot = re.search(r"total=(\d+)", crashes_out)
    assert m_tot and int(m_tot.group(1)) >= 8 and "PF_UNMAPPED" in crashes_out, crashes_out[-800:]
    no_internal_writes(q)
    assert_quarantine_zero(q, "final")
    delta = cli.parse_used_frames(q) - start
    assert delta == 0, delta
    print("[PASS] fips_sec_audit, UsedFr delta = +0, QuarantinedFr = 0, TlbTimeouts = 0")


def main():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        sata, nvme = tmp / "sata.img", tmp / "nvme.img"
        for disk in (sata, nvme):
            usb.create_fat32_usb_image(disk, b"live-ro\n")
        add_linux_partition(nvme, tmp, "internal", CHECK)
        hashes = {p: digest(p) for p in (sata, nvme)}
        port = usb.pick_free_port()
        cmd = [
            "qemu-system-x86_64", "-M", "q35", "-cpu", "max", "-smp", "4", "-m", "512M",
            "-display", "none", "-no-reboot", "-boot", "d", "-cdrom", base.ISO_PATH,
            "-serial", "file:" + SERIAL, "-qmp", f"tcp:127.0.0.1:{port},server,nowait",
            "-nic", "none", "-drive", f"id=a,file={sata},format=raw,if=none",
            "-device", "ide-hd,drive=a,bus=ide.0", "-drive", f"id=b,file={nvme},format=raw,if=none",
            "-device", "nvme,serial=invariants,drive=b",
        ]
        try:
            boot(cmd, port, SERIAL, exercise)
        finally:
            for path, sha in hashes.items():
                assert digest(path) == sha, path
                print("[PASS] SHA-256 unchanged", path.name, sha)


if __name__ == "__main__":
    main()
