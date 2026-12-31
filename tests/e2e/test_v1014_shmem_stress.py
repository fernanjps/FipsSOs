"""FipSOs v10.17.1 Real QEMU SMP HD Shmem + SCM_RIGHTS + madvise Stress Suite (Live RO, -smp 4).

Launches 3 concurrent Ring 3 processes (Broker/Parent + WebRender/Content + Media/YCbCr Decoder)
executing 2,100+ cycles of 512 KiB - 2 MiB memfd_create and /dev/shm IPC shared buffers
(>2.5 GiB cumulative Shmem churn inside 512 MiB RAM) with ftruncate, mmap(MAP_SHARED),
full-page pixel writes, AF_UNIX SCM_RIGHTS transfer, receiver mmap/verification, concurrent
munmap+close (both orders), statfs("/dev/shm") validation, and Scudo-style demand-zero +
madvise(MADV_DONTNEED | MADV_FREE) frame reclamation.

Asserts 0 -ENOMEM/-ENOSPC/-EMFILE errors, UsedFr delta = +0, QuarantinedFr = 0, TlbTimeouts = 0,
0 internal SATA/NVMe disk writes (QMP + SHA-256), and healthy /bin/fips_sec_audit telemetry.
"""
from pathlib import Path
import re
import tempfile

from test_v106_baremetal_readiness import (
    add_linux_partition,
    assert_quarantine_zero,
    base,
    boot,
    cli,
    digest,
    no_internal_writes,
    usb,
)

SERIAL = f"{base.BUILD_DIR}/v10161_shmem_stress_serial.log"

STRESS_C = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <sys/resource.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_memfd_create
#define SYS_memfd_create 319
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#define MFD_ALLOW_SEALING 0x0002U
#endif
#ifndef MADV_FREE
#define MADV_FREE 8
#endif
#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994L
#endif

#define PRODUCER_CYCLES 1050
#define TOTAL_CYCLES    (PRODUCER_CYCLES * 2)

typedef struct {
    uint32_t producer_id;
    uint32_t seq;
    uint32_t size;
    uint32_t seed;
    uint32_t close_before_unmap;
} ShmHdr;

static long parse_memfree_kib(void) {
    int fd = open("/proc/meminfo", O_RDONLY);
    if (fd < 0) return -1;
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    const char *p = strstr(buf, "MemFree:");
    if (!p) return -1;
    p += 8;
    while (*p == ' ' || *p == '\t') p++;
    return strtol(p, NULL, 10);
}

static int send_shm_fd(int sock, const ShmHdr *hdr, int fd) {
    struct iovec iov = { .iov_base = (void *)hdr, .iov_len = sizeof(*hdr) };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &fd, sizeof(int));
    return (sendmsg(sock, &msg, 0) == (ssize_t)sizeof(*hdr)) ? 0 : -1;
}

static int recv_shm_fd(int sock, ShmHdr *hdr, int *out_fd) {
    struct iovec iov = { .iov_base = hdr, .iov_len = sizeof(*hdr) };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.buf;
    msg.msg_controllen = sizeof(ctrl.buf);

    ssize_t n = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);
    if (n != (ssize_t)sizeof(*hdr)) return -1;
    *out_fd = -1;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
            memcpy(out_fd, CMSG_DATA(cm), sizeof(int));
            break;
        }
    }
    return (*out_fd >= 0) ? 0 : -1;
}

static int run_producer(uint32_t producer_id, int sock) {
    static const uint32_t kSizes[4] = {
        512U * 1024U,
        1024U * 1024U,
        1536U * 1024U,
        2048U * 1024U,
    };
    uintptr_t min_va = UINTPTR_MAX;
    uintptr_t max_va = 0;
    uint32_t memfd_cnt = 0, devshm_cnt = 0;
    uint64_t total_bytes = 0;
    pid_t mypid = getpid();

    for (uint32_t i = 0; i < PRODUCER_CYCLES; i++) {
        uint32_t sz = kSizes[(i + producer_id) & 3U];
        int use_memfd = ((i + producer_id) & 1U) == 0;
        int fd = -1;
        if (use_memfd) {
            char name[48];
            snprintf(name, sizeof(name), "mozilla-ipc-%u-%u", producer_id, i);
            fd = (int)syscall(SYS_memfd_create, name, (unsigned long)(MFD_CLOEXEC | MFD_ALLOW_SEALING));
            if (fd < 0) {
                printf("PRODUCER_%u_FAIL memfd_create i=%u errno=%d\n", producer_id, i, errno);
                return 10;
            }
            memfd_cnt++;
        } else {
            char path[80];
            snprintf(path, sizeof(path), "/dev/shm/org.mozilla.ipc.%d.%u.%u", (int)mypid, producer_id, i);
            fd = open(path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
            if (fd < 0) {
                printf("PRODUCER_%u_FAIL open_devshm i=%u errno=%d\n", producer_id, i, errno);
                return 11;
            }
            if (unlink(path) != 0) {
                close(fd);
                printf("PRODUCER_%u_FAIL unlink i=%u errno=%d\n", producer_id, i, errno);
                return 12;
            }
            devshm_cnt++;
        }

        if (ftruncate(fd, (off_t)sz) != 0) {
            int e = errno;
            close(fd);
            printf("PRODUCER_%u_FAIL ftruncate i=%u sz=%u errno=%d\n", producer_id, i, sz, e);
            return 13;
        }

        uint32_t *buf = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (buf == MAP_FAILED) {
            int e = errno;
            close(fd);
            printf("PRODUCER_%u_FAIL mmap i=%u sz=%u errno=%d\n", producer_id, i, sz, e);
            return 14;
        }
        uintptr_t va = (uintptr_t)buf;
        if (va < min_va) min_va = va;
        if (va + sz > max_va) max_va = va + sz;

        uint32_t seed = 0x9E3779B9U ^ (producer_id << 24) ^ (i * 0x45D9F3BU);
        uint32_t pages = sz / 4096U;
        for (uint32_t p = 0; p < pages; p++) {
            uint32_t off = p * 1024U;
            buf[off] = seed ^ p;
            buf[off + 1023U] = (seed + p) ^ 0xA55A1014U;
        }

        ShmHdr hdr = {
            .producer_id = producer_id,
            .seq = i,
            .size = sz,
            .seed = seed,
            .close_before_unmap = (i & 1U),
        };
        if (send_shm_fd(sock, &hdr, fd) != 0) {
            int e = errno;
            munmap(buf, sz);
            close(fd);
            printf("PRODUCER_%u_FAIL sendmsg i=%u errno=%d\n", producer_id, i, e);
            return 15;
        }

        uint32_t ack = 0;
        if (recv(sock, &ack, sizeof(ack), 0) != (ssize_t)sizeof(ack) || ack != (seed ^ 0x5A5A5A5AU)) {
            munmap(buf, sz);
            close(fd);
            printf("PRODUCER_%u_FAIL ack i=%u ack=0x%x errno=%d\n", producer_id, i, ack, errno);
            return 16;
        }
        if (buf[1] != (seed ^ 0x1014BEEFU)) {
            munmap(buf, sz);
            close(fd);
            printf("PRODUCER_%u_FAIL peer_write_invisible i=%u\n", producer_id, i);
            return 17;
        }

        if (hdr.close_before_unmap) {
            if (close(fd) != 0 || munmap(buf, sz) != 0) return 18;
        } else {
            if (munmap(buf, sz) != 0 || close(fd) != 0) return 19;
        }
        total_bytes += sz;
    }

    uint64_t span_mib = (max_va > min_va) ? ((uint64_t)(max_va - min_va) / (1024ULL * 1024ULL)) : 0;
    printf("PRODUCER_%u_OK cycles=%u memfd=%u devshm=%u mib=%llu va_span_mib=%llu\n",
           producer_id, PRODUCER_CYCLES, memfd_cnt, devshm_cnt,
           (unsigned long long)(total_bytes / (1024ULL * 1024ULL)),
           (unsigned long long)span_mib);
    fflush(stdout);
    return 0;
}

static int verify_statfs_and_madvise_reclaim(long *out_reclaimed_kib) {
    struct statfs s_shm, s_tmp;
    if (statfs("/dev/shm", &s_shm) != 0 || (long)s_shm.f_type != TMPFS_MAGIC
        || s_shm.f_bavail == 0 || s_shm.f_bavail > s_shm.f_bfree) {
        printf("STATFS_SHM_FAIL errno=%d type=0x%lx bfree=%lu bavail=%lu\n",
               errno, (unsigned long)s_shm.f_type, (unsigned long)s_shm.f_bfree, (unsigned long)s_shm.f_bavail);
        return 1;
    }
    if (statfs("/tmp", &s_tmp) != 0 || (long)s_tmp.f_type != TMPFS_MAGIC || s_tmp.f_bavail == 0) {
        printf("STATFS_TMP_FAIL errno=%d type=0x%lx\n", errno, (unsigned long)s_tmp.f_type);
        return 1;
    }

    /* Scudo-style 32 MiB PROT_NONE -> RW upgrade commits 0 eager frames, faults 16 MiB,
     * then reclaims 100% of those physical frames via MADV_DONTNEED + MADV_FREE. */
    const size_t RES_BYTES = 32U * 1024U * 1024U;
    const size_t TOUCH_BYTES = 16U * 1024U * 1024U;
    long free0 = parse_memfree_kib();
    unsigned char *arena = mmap(NULL, RES_BYTES, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (arena == MAP_FAILED) return 2;
    if (mprotect(arena, RES_BYTES, PROT_READ | PROT_WRITE) != 0) {
        munmap(arena, RES_BYTES);
        return 3;
    }
    long free_after_prot = parse_memfree_kib();
    if (free0 - free_after_prot > 256) {
        printf("DEMAND_ZERO_FAIL eager_commit_kib=%ld\n", free0 - free_after_prot);
        munmap(arena, RES_BYTES);
        return 4;
    }

    for (size_t off = 0; off < TOUCH_BYTES; off += 4096U) {
        arena[off] = (unsigned char)((off >> 12) ^ 0x5AU);
        arena[off + 4095U] = 0xC3U;
    }
    long free_touched = parse_memfree_kib();
    long used_kib = free_after_prot - free_touched;
    if (used_kib < 15000) {
        printf("DEMAND_ZERO_TOUCH_FAIL used_kib=%ld\n", used_kib);
        munmap(arena, RES_BYTES);
        return 5;
    }

    /* Reclaim first 8 MiB with MADV_DONTNEED and second 8 MiB with MADV_FREE. */
    if (madvise(arena, 8U * 1024U * 1024U, MADV_DONTNEED) != 0) {
        munmap(arena, RES_BYTES);
        return 6;
    }
    if (madvise(arena + 8U * 1024U * 1024U, 8U * 1024U * 1024U, MADV_FREE) != 0) {
        munmap(arena, RES_BYTES);
        return 7;
    }
    long free_reclaimed = parse_memfree_kib();
    long reclaimed_kib = free_reclaimed - free_touched;
    if (reclaimed_kib < 15500) {
        printf("MADVISE_RECLAIM_FAIL reclaimed_kib=%ld (touched=%ld after=%ld)\n",
               reclaimed_kib, free_touched, free_reclaimed);
        munmap(arena, RES_BYTES);
        return 8;
    }

    /* Reading back after MADV_DONTNEED/MADV_FREE must demand-zero fresh zero pages. */
    for (size_t off = 0; off < TOUCH_BYTES; off += 65536U) {
        if (arena[off] != 0 || arena[off + 4095U] != 0) {
            printf("MADVISE_ZERO_FAIL off=%zu val=0x%x\n", off, arena[off]);
            munmap(arena, RES_BYTES);
            return 9;
        }
    }
    if (munmap(arena, RES_BYTES) != 0) return 10;
    *out_reclaimed_kib = reclaimed_kib;
    printf("MADVISE_DEMAND_ZERO_OK eager_kib=%ld touched_kib=%ld reclaimed_kib=%ld devshm_avail_mib=%lu\n",
           free0 - free_after_prot, used_kib, reclaimed_kib,
           (unsigned long)((s_shm.f_bavail * (unsigned long)s_shm.f_bsize) / (1024UL * 1024UL)));
    fflush(stdout);
    return 0;
}

#define CHECK(expr) do { if (!(expr)) { \
    printf("VM_EDGE_FAIL line=%d errno=%d %s\n", __LINE__, errno, #expr); \
    fflush(stdout); return 1; } } while (0)

static atomic_int ready;
static volatile unsigned char *arena;
static void *touch(void *arg) {
    uintptr_t index = (uintptr_t)arg;
    atomic_fetch_add(&ready, 1);
    while (atomic_load(&ready) != 2) sched_yield();
    for (int i = 0; i < 64; ++i) arena[i * 4096 + index] = (unsigned char)(index + 41);
    return NULL;
}

static int vm_edges(void) {
    const size_t pg = 4096;
    unsigned char *base = mmap(NULL, 68 * pg, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(base != MAP_FAILED);
    arena = base;
    pthread_t worker;
    CHECK(!pthread_create(&worker, NULL, touch, (void *)1));
    touch(NULL);
    CHECK(!pthread_join(worker, NULL));
    for (int i = 0; i < 64; ++i)
        CHECK(arena[i * pg] == 41 && arena[i * pg + 1] == 42);
    CHECK(syscall(SYS_futex, base + 64 * pg, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0) == 0);
    CHECK(syscall(SYS_futex, base + 65 * pg, FUTEX_WAIT_PRIVATE, 1, NULL, NULL, 0) == -1
          && errno == EAGAIN);
    pid_t kid = fork();
    CHECK(kid >= 0);
    if (kid == 0) {
        if (base[0] != 41 || madvise(base, pg, MADV_DONTNEED) || base[0] || base[66 * pg]) _exit(2);
        base[66 * pg] = 37;
        _exit(0);
    }
    int status;
    CHECK(waitpid(kid, &status, 0) == kid && WIFEXITED(status) && !WEXITSTATUS(status));
    CHECK(base[0] == 41);
    CHECK(!mprotect(base + 66 * pg, pg, PROT_NONE));
    CHECK(!mprotect(base + 66 * pg, pg, PROT_READ | PROT_EXEC));
    CHECK(!mprotect(base + 67 * pg, pg, PROT_READ | PROT_EXEC));
    CHECK(!base[66 * pg] && !base[67 * pg]);
    CHECK(!mprotect(base, pg, PROT_READ | PROT_EXEC));
    CHECK(!madvise(base, pg, MADV_DONTNEED) && base[0] == 41);
    CHECK(!munmap(base + 2 * pg, pg));
    CHECK(madvise(base + pg, 3 * pg, MADV_FREE) == -1 && errno == ENOMEM);
    CHECK(base[pg] == 41 && base[3 * pg] == 41);
    CHECK(!munmap(base, 68 * pg));

    for (int kind = 0; kind < 2; ++kind) {
        int fd = kind ? open("/dev/shm/edge", O_CREAT | O_RDWR | O_TRUNC, 0600)
                      : (int)syscall(SYS_memfd_create, "edge", 0);
        CHECK(fd >= 0 && !ftruncate(fd, 2 * pg));
        unsigned char *shared = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        CHECK(shared != MAP_FAILED);
        shared[1] = 11;
        shared[pg + 7] = 13;
        unsigned char *priv = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
        CHECK(priv != MAP_FAILED);
        priv[1] = 21;
        CHECK(!madvise(priv, 2 * pg, MADV_DONTNEED) && priv[1] == 21);
        CHECK(!madvise(shared, 2 * pg, MADV_FREE) && shared[1] == 11);
        CHECK(!ftruncate(fd, 31) && !ftruncate(fd, 2 * pg));
        CHECK(shared[1] == 11 && shared[pg + 7] == 0);
        CHECK(pwrite(fd, "Z", 1, pg + 7) == 1 && shared[pg + 7] == 'Z');
        CHECK(!munmap(priv, 2 * pg) && !munmap(shared, 2 * pg) && !close(fd));
        if (kind) CHECK(!unlink("/dev/shm/edge"));
    }
    struct rlimit rl;
    CHECK(!getrlimit(RLIMIT_NOFILE, &rl) && rl.rlim_cur == 4096 && rl.rlim_max == 4096);
    static struct pollfd fds[4097];
    for (int i = 0; i < 4097; i++) fds[i].fd = -1;
    CHECK(poll(fds, 4096, 0) == 0);
    CHECK(poll(fds, 4097, 0) == -1 && errno == EINVAL);
    puts("SMP_VM_EDGES_OK");
    fflush(stdout);
    return 0;
}

int main(void) {
    if (vm_edges()) return 1;
    long reclaimed_kib = 0;
    if (verify_statfs_and_madvise_reclaim(&reclaimed_kib) != 0) return 1;

    int sp[2][2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp[0]) != 0) return 2;
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp[1]) != 0) return 3;

    pid_t kids[2];
    for (int p = 0; p < 2; p++) {
        fflush(stdout);
        kids[p] = fork();
        if (kids[p] < 0) return 4;
        if (kids[p] == 0) {
            close(sp[0][0]);
            close(sp[1][0]);
            close(sp[1 - p][1]);
            int rc = run_producer((uint32_t)p, sp[p][1]);
            close(sp[p][1]);
            _exit(rc);
        }
        close(sp[p][1]);
    }

    /* Broker/Parent services both producers in lockstep round-robin across 2,100 HD Shmem buffers. */
    uintptr_t p_min_va = UINTPTR_MAX, p_max_va = 0;
    uint32_t done_cnt[2] = { 0, 0 };
    uint64_t total_bytes = 0;
    uint32_t total_done = 0;

    while (total_done < TOTAL_CYCLES) {
        for (int p = 0; p < 2; p++) {
            if (done_cnt[p] >= PRODUCER_CYCLES) continue;
            ShmHdr hdr;
            int rfd = -1;
            if (recv_shm_fd(sp[p][0], &hdr, &rfd) != 0) {
                printf("BROKER_FAIL recvmsg p=%d done=%u errno=%d\n", p, done_cnt[p], errno);
                return 20;
            }
            uint32_t *map = mmap(NULL, hdr.size, PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
            if (map == MAP_FAILED) {
                int e = errno;
                close(rfd);
                printf("BROKER_FAIL mmap p=%d seq=%u sz=%u errno=%d\n", p, hdr.seq, hdr.size, e);
                return 21;
            }
            uintptr_t va = (uintptr_t)map;
            if (va < p_min_va) p_min_va = va;
            if (va + hdr.size > p_max_va) p_max_va = va + hdr.size;

            uint32_t pages = hdr.size / 4096U;
            for (uint32_t pg = 0; pg < pages; pg++) {
                uint32_t off = pg * 1024U;
                if (map[off] != (hdr.seed ^ pg) || map[off + 1023U] != ((hdr.seed + pg) ^ 0xA55A1014U)) {
                    munmap(map, hdr.size);
                    close(rfd);
                    printf("BROKER_FAIL data_corrupt p=%d seq=%u pg=%u\n", p, hdr.seq, pg);
                    return 22;
                }
            }
            map[1] = hdr.seed ^ 0x1014BEEFU;
            uint32_t ack = hdr.seed ^ 0x5A5A5A5AU;
            if (send(sp[p][0], &ack, sizeof(ack), 0) != (ssize_t)sizeof(ack)) {
                munmap(map, hdr.size);
                close(rfd);
                printf("BROKER_FAIL send_ack p=%d seq=%u errno=%d\n", p, hdr.seq, errno);
                return 23;
            }
            if ((hdr.seq & 1U) == 0) {
                if (close(rfd) != 0 || munmap(map, hdr.size) != 0) return 24;
            } else {
                if (munmap(map, hdr.size) != 0 || close(rfd) != 0) return 25;
            }
            done_cnt[p]++;
            total_done++;
            total_bytes += hdr.size;
        }
    }

    close(sp[0][0]);
    close(sp[1][0]);

    for (int p = 0; p < 2; p++) {
        int st = 0;
        if (waitpid(kids[p], &st, 0) != kids[p] || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            printf("BROKER_FAIL child_%d status=0x%x\n", p, st);
            return 26 + p;
        }
    }

    uint64_t broker_span_mib = (p_max_va > p_min_va) ? ((uint64_t)(p_max_va - p_min_va) / (1024ULL * 1024ULL)) : 0;
    printf("SHMEM_STRESS_OK cycles=%u total_mib=%llu broker_va_span_mib=%llu madvise_reclaimed_kib=%ld errors=0\n",
           total_done,
           (unsigned long long)(total_bytes / (1024ULL * 1024ULL)),
           (unsigned long long)broker_span_mib,
           reclaimed_kib);
    fflush(stdout);
    return 0;
}
"""


def exercise(q):
    assert base.wait_for_serial("fipsos:/#", timeout=90)[0]
    assert "BOOT_MODE=LIVE" in base.read_serial()
    cli.run_cli_cmd(q, "uname -a", "10.17.1-FipSOs")
    assert len(re.findall(r"processor\s*:", cli.run_cli_cmd(q, "cat /proc/cpuinfo"))) == 4
    assert_quarantine_zero(q, "boot")

    start_used = cli.parse_used_frames(q)
    log = cli.run_cli_cmd(q, "/mnt/ext2/livecheck", "SHMEM_STRESS_OK", timeout=240.0)
    for marker in (
        "SMP_VM_EDGES_OK",
        "MADVISE_DEMAND_ZERO_OK",
        "PRODUCER_0_OK",
        "PRODUCER_1_OK",
        "SHMEM_STRESS_OK",
    ):
        assert marker in log, log[-1600:]
        print("[PASS]", marker)
    for line in log.splitlines():
        if any(k in line for k in ("MADVISE_DEMAND_ZERO_OK", "PRODUCER_0_OK", "PRODUCER_1_OK", "SHMEM_STRESS_OK")):
            print("  ", line.strip())

    m_span = re.search(r"broker_va_span_mib=(\d+)", log)
    assert m_span and int(m_span.group(1)) <= 16, f"VA drift in broker: {log[-800:]}"

    audit = cli.run_cli_cmd(q, "/bin/fips_sec_audit")
    assert "Live RO Policy : ACTIVE" in audit and "W^X Enforcement : STRICT" in audit, audit[-1000:]
    assert "Alloc Failures : total=0 (VA=0 VMA=0 SHM_TBL=0 OOM=0 NOFILE=0)" in audit, audit[-1000:]
    audit_json = cli.run_cli_cmd(q, "/bin/fips_sec_audit --json")
    assert '"alloc_fail":{"total":0,' in audit_json, audit_json[-1000:]

    no_internal_writes(q)
    assert_quarantine_zero(q, "final")
    end_used = cli.parse_used_frames(q)
    delta = end_used - start_used
    assert delta == 0, f"UsedFr leak: start={start_used} end={end_used} delta={delta:+d}"
    print(f"[PASS] fips_sec_audit alloc_fail=0, UsedFr={start_used}->{end_used} (delta=+0), QuarantinedFr=0, TlbTimeouts=0")


def run_guest(source, serial, check, ram="512M", *, devices=()):
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        sata, nvme = tmp / "sata.img", tmp / "nvme.img"
        for disk in (sata, nvme):
            usb.create_fat32_usb_image(disk, b"live-ro-shmem\n")
        add_linux_partition(nvme, tmp, "internal", source)
        hashes = {p: digest(p) for p in (sata, nvme)}
        port = usb.pick_free_port()
        cmd = [
            "qemu-system-x86_64", "-M", "q35", "-cpu", "max", "-smp", "4", "-m", ram,
            "-display", "none", "-no-reboot", "-boot", "d", "-cdrom", base.ISO_PATH,
            "-serial", "file:" + serial, "-qmp", f"tcp:127.0.0.1:{port},server,nowait",
            "-nic", "none", *devices,
            "-drive", f"id=a,file={sata},format=raw,if=none",
            "-device", "ide-hd,drive=a,bus=ide.0",
            "-drive", f"id=b,file={nvme},format=raw,if=none",
            "-device", "nvme,serial=shmemstress,drive=b",
        ]
        try:
            boot(cmd, port, serial, check)
        finally:
            for path, sha in hashes.items():
                assert digest(path) == sha, path
                print("[PASS] SHA-256 unchanged", path.name, sha)


def main():
    run_guest(STRESS_C, SERIAL, exercise)


if __name__ == "__main__":
    main()
