"""Release SMP regression on disposable disks. Only one QEMU instance is started."""
from pathlib import Path
import re
import tempfile

from test_v109_interactive_shell import submit

from test_v106_baremetal_readiness import (
    add_linux_partition, assert_quarantine_zero, base, boot, cli, digest, no_internal_writes, usb,
)

SERIAL = "build/v10111_invariants_serial.log"
CHECK = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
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

int main(void) {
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
    const char *ram[] = {"/dev/null", "/dev//zero", "/dev/urandom", "/proc/self/comm"};
    for (size_t i = 0; i < sizeof ram / sizeof *ram; ++i) {
        fd = open(ram[i], O_WRONLY | O_NOCTTY);
        if (fd < 0) printf("RAM path failed %s\n", ram[i]);
        CHECK(fd >= 0);
        if (i < 3) CHECK(write(fd, "x", 1) == 1);
        CHECK(!close(fd));
    }
    RO(open("/dev/null-extra", O_CREAT | O_WRONLY, 0644));
    CHECK(open("/dev/null/../etc/passwd", O_CREAT | O_WRONLY, 0644) == -1);
    CHECK(open("/proc/self/../../root/x", O_CREAT | O_WRONLY, 0644) == -1);
    puts("RAM_OVERLAYS_OK");
    puts("V10111_INVARIANTS_OK");
    return 0;
}
"""


def exercise(q):
    assert base.wait_for_serial("fipsos:/#", timeout=90)[0]
    assert "BOOT_MODE=LIVE" in base.read_serial()
    cli.run_cli_cmd(q, "uname -a", "10.11.1-FipSOs")
    assert len(re.findall(r"processor\s*:", cli.run_cli_cmd(q, "cat /proc/cpuinfo"))) == 4
    submit(q, ["echo /bin/fips_f", ("tab",), ("tab",)], "/bin/fips_firefox")
    submit(q, ["echo /bin/fips_f", ("tab",), ("tab",), ("tab",)], "/bin/fips_fetch.elf")
    assert_quarantine_zero(q, "boot")
    start = cli.parse_used_frames(q)
    log = cli.run_cli_cmd(q, "/mnt/ext2/livecheck")
    for marker in ("LIVE_PATHS_OK", "PIPE_SIGNALS_OK", "WX_SMP_OK", "TSYNC_INHERIT_OK", "RAM_OVERLAYS_OK", "V10111_INVARIANTS_OK"):
        assert marker in log, log[-1400:]
        print("[PASS]", marker)
    audit = cli.run_cli_cmd(q, "/bin/fips_sec_audit")
    assert "Live RO Policy : ACTIVE" in audit and "W^X Enforcement : STRICT" in audit, audit[-1000:]
    assert "crash table unavailable" not in audit
    cli.run_cli_cmd(q, "/bin/fips_sec_audit --crashes", "Process Crash Diagnostics")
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
