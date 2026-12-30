/*
 * FipSOs v6.6 - Ring 3 Virtual Memory Verification Probe (/bin/vm_cow_probe)
 * Verifies Zero-Copy CoW fork(), atomic refcounts, 192 KiB demand stack growth,
 * MAP_FIXED + MAP_PRIVATE file-backed mmap(), and SMP TLB shootdown IPIs.
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    long mem_free_kb;
    long cow_faults;
    long cow_promotions;
    long cow_copies;
    long demand_stack_kb;
    long tlb_shootdowns;
} MemInfoVals;

static long parse_mem_field(const char *buf, const char *key) {
    const char *p = strstr(buf, key);
    if (!p) return -1;
    p += strlen(key);
    while (*p == ' ' || *p == '\t') p++;
    return strtol(p, NULL, 10);
}

static MemInfoVals read_meminfo(void) {
    MemInfoVals v = {-1, 0, 0, 0, 0, 0};
    char buf[1024];
    int fd = open("/proc/meminfo", O_RDONLY);
    if (fd < 0) return v;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return v;
    buf[n] = '\0';
    v.mem_free_kb = parse_mem_field(buf, "MemFree:");
    v.cow_faults = parse_mem_field(buf, "CoWFaults:");
    v.cow_promotions = parse_mem_field(buf, "CoWPromotions:");
    v.cow_copies = parse_mem_field(buf, "CoWCopies:");
    v.demand_stack_kb = parse_mem_field(buf, "DemandStackKb:");
    v.tlb_shootdowns = parse_mem_field(buf, "TlbShootdowns:");
    return v;
}

__attribute__((noinline)) static int exercise_192k_demand_stack(void) {
    volatile uint8_t big_stack[196608];
    for (size_t off = 0; off < sizeof(big_stack); off += 4096) {
        big_stack[off] = (uint8_t)(((off >> 12) ^ 0xA5U) & 0xFFU);
    }
    for (size_t off = 0; off < sizeof(big_stack); off += 4096) {
        if (big_stack[off] != (uint8_t)(((off >> 12) ^ 0xA5U) & 0xFFU)) {
            return 0;
        }
    }
    return 1;
}

int main(void) {
    const size_t kNumPages = 512;
    const size_t kMapBytes = kNumPages * 4096;

    /* 1. CoW Zero-Copy fork() over 2 MiB anonymous region */
    uint8_t *buf = (uint8_t *)mmap(NULL, kMapBytes, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) {
        printf("[vm_cow_probe] mmap 2M FAIL\n");
        return 1;
    }
    for (size_t p = 0; p < kNumPages; p++) {
        buf[p * 4096] = (uint8_t)((p * 7U + 3U) & 0xFFU);
    }

    MemInfoVals pre_fork = read_meminfo();
    pid_t pid = fork();
    if (pid < 0) {
        printf("[vm_cow_probe] fork FAIL\n");
        munmap(buf, kMapBytes);
        return 2;
    }

    if (pid == 0) {
        MemInfoVals in_child = read_meminfo();
        long fork_delta = pre_fork.mem_free_kb - in_child.mem_free_kb;

        /* Mutate 6 scattered pages -> triggers real CoW page faults */
        const size_t targets[6] = {0, 17, 64, 199, 333, 511};
        for (int i = 0; i < 6; i++) {
            buf[targets[i] * 4096] = (uint8_t)(0xE0U + (unsigned)i);
        }

        /* Verify untouched pages still hold parent pattern & mutated ones updated */
        int child_ok = 1;
        for (size_t p = 0; p < kNumPages; p++) {
            uint8_t expected = (uint8_t)((p * 7U + 3U) & 0xFFU);
            for (int i = 0; i < 6; i++) {
                if (p == targets[i]) {
                    expected = (uint8_t)(0xE0U + (unsigned)i);
                    break;
                }
            }
            if (buf[p * 4096] != expected) {
                child_ok = 0;
                break;
            }
        }

        int dfd = open("/tmp/cow_delta.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (dfd >= 0) {
            char line[64];
            int len = snprintf(line, sizeof(line), "%ld %d\n", fork_delta, child_ok);
            if (len > 0) {
                ssize_t w = write(dfd, line, (size_t)len);
                (void)w;
            }
            close(dfd);
        }
        _exit(child_ok ? 0 : 10);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("[vm_cow_probe] waitpid FAIL (status=0x%x)\n", status);
        munmap(buf, kMapBytes);
        return 3;
    }

    long fork_delta_kb = 99999;
    int child_ok = 0;
    {
        int dfd = open("/tmp/cow_delta.txt", O_RDONLY);
        if (dfd >= 0) {
            char line[64];
            ssize_t nr = read(dfd, line, sizeof(line) - 1);
            close(dfd);
            if (nr > 0) {
                line[nr] = '\0';
                sscanf(line, "%ld %d", &fork_delta_kb, &child_ok);
            }
        }
    }

    /* Verify parent memory remained 100% isolated from child CoW writes */
    int parent_intact = 1;
    for (size_t p = 0; p < kNumPages; p++) {
        if (buf[p * 4096] != (uint8_t)((p * 7U + 3U) & 0xFFU)) {
            parent_intact = 0;
            break;
        }
    }

    /* Exercise mprotect + CoW promotion on parent page then unmap 2 MiB */
    int mp_ro = mprotect(buf, 4096, PROT_READ);
    int mp_rw = mprotect(buf, 4096, PROT_READ | PROT_WRITE);
    buf[0] = 0x77;
    munmap(buf, kMapBytes);

    /* 2. Demand stack growth beyond initial 16 KiB -> 192 KiB */
    MemInfoVals pre_stk = read_meminfo();
    int stack_rw_ok = exercise_192k_demand_stack();
    MemInfoVals post_stk = read_meminfo();
    long stack_delta_kb = post_stk.demand_stack_kb - pre_stk.demand_stack_kb;
    int stack_ok = (stack_rw_ok == 1) && (stack_delta_kb >= 176);

    /* 3. MAP_FIXED (0x55000000) + MAP_PRIVATE file-backed mmap (/etc/motd.txt) */
    int map_fixed_priv_ok = 0;
    int mfd = open("/etc/motd.txt", O_RDONLY);
    if (mfd >= 0) {
        void *req = (void *)(uintptr_t)0x55000000ULL;
        char *fmap = (char *)mmap(req, 4096, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_FIXED, mfd, 0);
        close(mfd);
        if (fmap == (char *)req && strncmp(fmap, "[MOTD] Bienvenido a FipSOs v", 28) == 0) {
            memcpy(fmap, "COW_OK", 6);
            char verify_orig[16];
            memset(verify_orig, 0, sizeof(verify_orig));
            int vfd = open("/etc/motd.txt", O_RDONLY);
            if (vfd >= 0) {
                ssize_t nr = read(vfd, verify_orig, 6);
                close(vfd);
                if (nr == 6 && memcmp(verify_orig, "[MOTD]", 6) == 0 && memcmp(fmap, "COW_OK", 6) == 0) {
                    map_fixed_priv_ok = 1;
                }
            }
        }
        if (fmap != MAP_FAILED) munmap(fmap, 4096);
    }

    MemInfoVals end_info = read_meminfo();
    long cow_delta_faults = end_info.cow_faults - pre_fork.cow_faults;
    int pass = (fork_delta_kb >= 0 && fork_delta_kb < 256) && child_ok && parent_intact &&
               (mp_ro == 0 && mp_rw == 0) && stack_ok && map_fixed_priv_ok &&
               (cow_delta_faults >= 6) && (end_info.tlb_shootdowns > 0);

    printf("[vm_cow_probe] COW_FORK_DELTA_KB=%ld PARENT_INTACT=%d STACK_192K_OK=%d MAP_FIXED_PRIV_OK=%d COW_FAULTS=%ld TLB_IPI=%ld %s\n",
           fork_delta_kb, parent_intact, stack_ok ? 1 : 0, map_fixed_priv_ok,
           cow_delta_faults, end_info.tlb_shootdowns, pass ? "PASS" : "FAIL");
    return pass ? 0 : 4;
}
