/*
 * FipSOs v7.0 - CLI Performance Profiler (/bin/perf)
 * Usage:
 *   perf stat <cmd> [args...]
 *   perf top
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define FIPSOS_IOCTL_PERF_SNAPSHOT 0xC0105308ULL

struct perf_snapshot {
    uint64_t syscalls;
    uint64_t context_switches;
    uint64_t page_faults;
    uint64_t cow_faults;
    uint64_t tlb_shootdowns;
    uint64_t irq_total;
    uint64_t block_cache_hits;
    uint64_t block_cache_misses;
    uint64_t page_cache_hits;
    uint64_t page_cache_misses;
    uint64_t tsc_cycles;
    uint64_t hpet_ns;
    uint32_t pmu_version;
    uint32_t pmu_fixed_ctrs;
    uint64_t pmu_inst_retired;
    uint64_t pmu_cpu_cycles;
};

_Static_assert(sizeof(struct perf_snapshot) == 120, "perf_snapshot ABI must be 120 bytes");

static int read_perf_snapshot(struct perf_snapshot *out) {
    memset(out, 0, sizeof(*out));
    int fd = open("/dev/fipsos_ctl", O_RDONLY);
    if (fd < 0) return -1;
    int rc = ioctl(fd, FIPSOS_IOCTL_PERF_SNAPSHOT, out);
    int saved = errno;
    close(fd);
    errno = saved;
    return rc;
}

static int run_perf_top(void) {
    struct perf_snapshot s;
    if (read_perf_snapshot(&s) != 0) {
        fprintf(stderr, "perf top: FIPSOS_IOCTL_PERF_SNAPSHOT failed (errno=%d)\n", errno);
        return 1;
    }
    printf("FipSOs v10.12.0 perf top (PMU v%u, fixed=%u)\n", s.pmu_version, s.pmu_fixed_ctrs);
    printf("  syscalls:          %llu\n", (unsigned long long)s.syscalls);
    printf("  context_switches:  %llu\n", (unsigned long long)s.context_switches);
    printf("  page_faults:       %llu\n", (unsigned long long)s.page_faults);
    printf("  cow_faults:        %llu\n", (unsigned long long)s.cow_faults);
    printf("  tlb_shootdowns:    %llu\n", (unsigned long long)s.tlb_shootdowns);
    printf("  irq_total:         %llu\n", (unsigned long long)s.irq_total);
    printf("  block_cache_hits:  %llu  misses: %llu\n",
           (unsigned long long)s.block_cache_hits, (unsigned long long)s.block_cache_misses);
    printf("  page_cache_hits:   %llu  misses: %llu\n",
           (unsigned long long)s.page_cache_hits, (unsigned long long)s.page_cache_misses);
    printf("  tsc_cycles:        %llu\n", (unsigned long long)s.tsc_cycles);
    printf("  hpet_ns:           %llu\n", (unsigned long long)s.hpet_ns);
    if (s.pmu_inst_retired || s.pmu_cpu_cycles) {
        printf("  pmu_inst_retired:  %llu  pmu_cpu_cycles: %llu\n",
               (unsigned long long)s.pmu_inst_retired, (unsigned long long)s.pmu_cpu_cycles);
    }

    int pfd = open("/proc/perf", O_RDONLY);
    if (pfd >= 0) {
        char buf[1536];
        ssize_t n = read(pfd, buf, sizeof(buf) - 1);
        close(pfd);
        if (n > 0) {
            buf[n] = '\0';
            printf("--- /proc/perf ---\n%s", buf);
        }
    }
    return 0;
}

static int run_perf_stat(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "Usage: perf stat <cmd> [args...]\n");
        return 1;
    }
    struct perf_snapshot before, after;
    if (read_perf_snapshot(&before) != 0) {
        fprintf(stderr, "perf stat: ioctl snapshot before failed (errno=%d)\n", errno);
        return 1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "perf stat: fork failed (errno=%d)\n", errno);
        return 1;
    }
    if (pid == 0) {
        extern char **environ;
        int rc = execve(argv[0], argv, environ);
        if (rc >= 0) _exit(rc);
        _exit(127);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) break;
    }

    if (read_perf_snapshot(&after) != 0) {
        fprintf(stderr, "perf stat: ioctl snapshot after failed\n");
        return 1;
    }

    uint64_t d_ns = (after.hpet_ns >= before.hpet_ns) ? (after.hpet_ns - before.hpet_ns) : 0;
    uint64_t d_ms = d_ns / 1000000ULL;
    uint64_t d_tsc = (after.tsc_cycles >= before.tsc_cycles) ? (after.tsc_cycles - before.tsc_cycles) : 0;
    uint64_t d_sys = (after.syscalls >= before.syscalls) ? (after.syscalls - before.syscalls) : 0;
    uint64_t d_cs = (after.context_switches >= before.context_switches) ? (after.context_switches - before.context_switches) : 0;
    uint64_t d_pf = (after.page_faults >= before.page_faults) ? (after.page_faults - before.page_faults) : 0;
    uint64_t d_cow = (after.cow_faults >= before.cow_faults) ? (after.cow_faults - before.cow_faults) : 0;
    uint64_t d_tlb = (after.tlb_shootdowns >= before.tlb_shootdowns) ? (after.tlb_shootdowns - before.tlb_shootdowns) : 0;
    uint64_t d_irq = (after.irq_total >= before.irq_total) ? (after.irq_total - before.irq_total) : 0;
    uint64_t d_bh = (after.block_cache_hits >= before.block_cache_hits) ? (after.block_cache_hits - before.block_cache_hits) : 0;
    uint64_t d_bm = (after.block_cache_misses >= before.block_cache_misses) ? (after.block_cache_misses - before.block_cache_misses) : 0;
    uint64_t d_ph = (after.page_cache_hits >= before.page_cache_hits) ? (after.page_cache_hits - before.page_cache_hits) : 0;
    uint64_t d_pm = (after.page_cache_misses >= before.page_cache_misses) ? (after.page_cache_misses - before.page_cache_misses) : 0;

    printf("\n Performance counter stats for '%s':\n", argv[0]);
    printf("   %12llu.%03llu ms   task-clock (HPET/TSC)\n",
           (unsigned long long)d_ms, (unsigned long long)((d_ns / 1000ULL) % 1000ULL));
    printf("   %16llu      tsc-cycles\n", (unsigned long long)d_tsc);
    printf("   %16llu      syscalls\n", (unsigned long long)d_sys);
    printf("   %16llu      context-switches\n", (unsigned long long)d_cs);
    printf("   %16llu      page-faults\n", (unsigned long long)d_pf);
    printf("   %16llu      cow-faults\n", (unsigned long long)d_cow);
    printf("   %16llu      tlb-shootdowns\n", (unsigned long long)d_tlb);
    printf("   %16llu      hw-interrupts\n", (unsigned long long)d_irq);
    printf("   %16llu      block-cache-hits (miss=%llu)\n",
           (unsigned long long)d_bh, (unsigned long long)d_bm);
    printf("   %16llu      page-cache-hits  (miss=%llu)\n",
           (unsigned long long)d_ph, (unsigned long long)d_pm);
    printf("   [perf_stat] pmu_v=%u fixed=%u cmd=%s exit=%d\n",
           after.pmu_version, after.pmu_fixed_ctrs, argv[0], WIFEXITED(status) ? WEXITSTATUS(status) : -1);

    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "top") == 0) {
        return run_perf_top();
    }
    if (strcmp(argv[1], "stat") == 0) {
        return run_perf_stat(argc - 2, argv + 2);
    }
    fprintf(stderr, "Usage: perf stat <cmd> [args...] | perf top\n");
    return 1;
}
