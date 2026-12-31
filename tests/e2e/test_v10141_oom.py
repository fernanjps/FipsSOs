"""Reserve-floor regression in a separate, disposable Live guest (no Firefox disk)."""
import re

from test_v1014_shmem_stress import (
    assert_quarantine_zero, base, cli, no_internal_writes, run_guest,
)

PROBE = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <signal.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

enum { PAGE = 4096, PAGES = 65536 };

int main(void) {
    unsigned char *src = mmap(NULL, PAGE*4, PROT_READ | PROT_WRITE,
                              MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    unsigned char *dst = mmap(NULL, PAGE*6, PROT_READ | PROT_WRITE,
                              MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (src == MAP_FAILED || dst == MAP_FAILED) return 1;
    src[PAGE] = 42;
    dst[0] = dst[PAGE*5] = 99;
    if (mremap(src, PAGE*4, PAGE*6, MREMAP_MAYMOVE | MREMAP_FIXED, dst) != dst
        || dst[PAGE] != 42 || dst[0] || dst[PAGE*5] || munmap(dst, PAGE*6)) return 2;
    puts("SPARSE_MOVE_OK");
    fflush(stdout);

    volatile int *out = mmap(NULL, PAGE, PROT_READ | PROT_WRITE,
                             MAP_ANONYMOUS | MAP_SHARED, -1, 0);
    if (out == MAP_FAILED) return 3;
    pid_t child = fork();
    if (child < 0) return 4;
    if (!child) {
        unsigned char *p = mmap(NULL, PAGE*PAGES, PROT_READ | PROT_WRITE,
                                MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        if (p == MAP_FAILED) _exit(5);
        // Force TLS/errno writable before consuming the final user frame.
        errno = EAGAIN;
        out[0] = errno;
        for (int i = 0; i < PAGES; ++i) {
            unsigned char *word = p + (size_t)i * PAGE;
            if (syscall(SYS_uname, word) == 0) continue;
            out[0] = i;
            out[1] = errno;
            if (syscall(SYS_futex, word, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0) == -1)
                out[2] = errno;
            if (mprotect(word, PAGE, PROT_READ | PROT_EXEC) == -1) out[3] = errno;
            out[4] = 1;
            *(volatile unsigned char *)word = 1; /* real not-present Ring 3 #PF */
            _exit(6);
        }
        _exit(7);
    }
    int status;
    if (waitpid(child, &status, 0) != child) return 8;
    printf("OOM pages=%d uaccess=%d futex=%d mprotect=%d reached_pf=%d status=%d\n",
           out[0], out[1], out[2], out[3], out[4], status);
    if (out[0] < 1024 || out[1] != EFAULT || out[2] != EFAULT || out[3] != ENOMEM
        || !out[4] || !WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) return 9;
    if (munmap((void *)out, PAGE)) return 10;
    puts("OOM_RECOVERY_OK");
    return 0;
}
"""


def exercise(q):
    assert base.wait_for_serial("fipsos:/#", timeout=90)[0]
    cli.run_cli_cmd(q, "uname -a", "10.18.0-FipSOs")
    assert "BOOT_MODE=LIVE" in base.read_serial()
    assert len(re.findall(r"processor\s*:", cli.run_cli_cmd(q, "cat /proc/cpuinfo"))) == 4
    start = cli.parse_used_frames(q)
    log = cli.run_cli_cmd(q, "/mnt/ext2/livecheck", "OOM_RECOVERY_OK", timeout=180)
    assert "SPARSE_MOVE_OK" in log and "Kernel intacto" in log
    print(next(line for line in log.splitlines() if line.startswith("OOM pages=")))
    sec = cli.run_cli_cmd(q, "/bin/fips_sec_audit --json")
    assert "0xffff" not in sec.lower()
    count = int(re.search(r'"OOM_RESERVE":(\d+)', sec)[1])
    assert count >= 3, count
    assert_quarantine_zero(q, "after OOM")
    no_internal_writes(q)
    end = cli.parse_used_frames(q)
    assert end == start, (start, end)
    print(f"[PASS] sparse mremap, uaccess/futex EFAULT, RX ENOMEM, #PF SIGSEGV, "
          f"OOM_RESERVE={count}, UsedFr {start}->{end} delta=+0, QuarantinedFr=TlbTimeouts=0")


if __name__ == "__main__":
    run_guest(PROBE, f"{base.BUILD_DIR}/v10141_oom_serial.log", exercise, "256M")
