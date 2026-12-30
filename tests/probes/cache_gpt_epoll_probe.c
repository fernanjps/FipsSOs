/*
 * FipSOs v6.9 - LRU/Writeback Block Cache, UEFI GPT (/dev/nvme0n1p1 + /mnt/nvme0),
 * fsync/sync, and epoll (EPOLLET + EPOLLONESHOT) / poll / select Probe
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
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

_Static_assert(sizeof(struct epoll_event) == 12, "x86_64 epoll_event must be 12 bytes");

extern long syscall(long number, ...);

#define BLKGETSIZE64 0x80081272ULL
#define BLKSSZGET    0x1268ULL
#define SYS_SYNC     162L

#define CLONE_VM      0x00000100UL
#define CLONE_FS      0x00000200UL
#define CLONE_FILES   0x00000400UL
#define CLONE_SIGHAND 0x00000800UL
#define CLONE_THREAD  0x00010000UL

extern long __fipsos_v69_spawn(
    unsigned long flags,
    void *stack_top,
    int *ptid,
    int *ctid,
    unsigned long tls,
    int (*fn)(void *),
    void *arg
);

__asm__(
".global __fipsos_v69_spawn\n"
"__fipsos_v69_spawn:\n"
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

static int read_whole(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t tot = 0;
    while (tot + 1 < cap) {
        ssize_t n = read(fd, buf + tot, cap - 1 - tot);
        if (n <= 0) break;
        tot += (size_t)n;
    }
    buf[tot] = '\0';
    close(fd);
    return (int)tot;
}

static long read_proc_metric(const char *key) {
    char buf[2048];
    if (read_whole("/proc/meminfo", buf, sizeof(buf)) <= 0) return -1;
    const char *p = strstr(buf, key);
    if (!p) return -1;
    p += strlen(key);
    while (*p == ' ' || *p == ':') p++;
    return strtol(p, NULL, 10);
}

static int test_gpt_nvme_partitions(void) {
    int raw_fd = open("/dev/nvme0n1", O_RDONLY);
    if (raw_fd < 0) return 0;
    char hdr[16];
    memset(hdr, 0, sizeof(hdr));
    if (lseek(raw_fd, 512, SEEK_SET) != 512 || read(raw_fd, hdr, 8) != 8) {
        close(raw_fd);
        return 0;
    }
    close(raw_fd);
    if (memcmp(hdr, "EFI PART", 8) != 0) return 0;

    int part_fd = open("/dev/nvme0n1p1", O_RDONLY);
    if (part_fd < 0) return 0;
    uint64_t psz = 0;
    uint32_t ssz = 0;
    int io_ok = (ioctl(part_fd, BLKGETSIZE64, &psz) == 0)
        && (ioctl(part_fd, BLKSSZGET, &ssz) == 0);
    close(part_fd);
    if (!io_ok || ssz != 512 || psz < 8ULL * 1024 * 1024) return 0;

    char pbuf[1024], mbuf[1024];
    if (read_whole("/proc/partitions", pbuf, sizeof(pbuf)) <= 0) return 0;
    if (read_whole("/proc/mounts", mbuf, sizeof(mbuf)) <= 0) return 0;
    if (!strstr(pbuf, "nvme0n1p1") || !strstr(mbuf, "/mnt/nvme0")) return 0;

    printf("[cache_gpt_epoll_probe] GPT=/dev/nvme0n1p1 (%llu MiB) OK\n",
           (unsigned long long)(psz / (1024ULL * 1024ULL)));
    return 1;
}

static int test_nvme_fat32_and_cache(int *out_nvme_fs, int *out_cache_lru, int *out_wb_sync) {
    char t1[128], t2[128];
    if (read_whole("/mnt/fat0/fipsos.txt", t1, sizeof(t1)) <= 0) return -1;
    if (read_whole("/mnt/nvme0/nvme_ready.txt", t2, sizeof(t2)) <= 0) return -1;
    if (!strstr(t2, "NVMe GPT FAT32")) return -1;

    /* 16 KiB deterministic cache-hit & fsync test */
    uint8_t *wbuf = (uint8_t *)malloc(16384);
    uint8_t *rbuf = (uint8_t *)malloc(16384);
    if (!wbuf || !rbuf) {
        free(wbuf);
        free(rbuf);
        return -1;
    }
    for (size_t i = 0; i < 16384; ++i) {
        wbuf[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
    }
    int fd = open("/mnt/nvme0/v69_cache_test.bin", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (fd < 0) {
        free(wbuf);
        free(rbuf);
        return -1;
    }
    size_t wtot = 0;
    while (wtot < 16384) {
        ssize_t n = write(fd, wbuf + wtot, 16384 - wtot);
        if (n <= 0) break;
        wtot += (size_t)n;
    }
    int fs_ok = (wtot == 16384 && fsync(fd) == 0);
    close(fd);
    if (!fs_ok) {
        free(wbuf);
        free(rbuf);
        return -1;
    }

    long hits_before = read_proc_metric("BlockCacheHits:");
    int reads_ok = 1;
    for (int pass = 0; pass < 3; ++pass) {
        int rfd = open("/mnt/nvme0/v69_cache_test.bin", O_RDONLY);
        if (rfd < 0) { reads_ok = 0; break; }
        size_t rtot = 0;
        while (rtot < 16384) {
            ssize_t n = read(rfd, rbuf + rtot, 16384 - rtot);
            if (n <= 0) break;
            rtot += (size_t)n;
        }
        close(rfd);
        if (rtot != 16384 || memcmp(wbuf, rbuf, 16384) != 0) {
            reads_ok = 0;
            break;
        }
    }
    long hits_after = read_proc_metric("BlockCacheHits:");
    free(wbuf);
    free(rbuf);
    if (reads_ok && hits_before >= 0 && hits_after > hits_before) {
        *out_cache_lru = 1;
    }

    /* Dirty writeback + SYS_sync flush verification */
    int dfd = open("/mnt/nvme0/v69_dirty.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (dfd >= 0) {
        const char msg[] = "DIRTY_WRITEBACK_V69\n";
        if (write(dfd, msg, sizeof(msg) - 1) == (ssize_t)(sizeof(msg) - 1)) {
            close(dfd);
            long dirty_before = read_proc_metric("BlockCacheDirty:");
            long wb_before = read_proc_metric("BlockCacheWb:");
            syscall(SYS_SYNC);
            long dirty_after = read_proc_metric("BlockCacheDirty:");
            long wb_after = read_proc_metric("BlockCacheWb:");
            char chk[64];
            if (dirty_before > 0 && dirty_after == 0 && wb_after > wb_before
                && read_whole("/mnt/nvme0/v69_dirty.txt", chk, sizeof(chk)) > 0
                && strcmp(chk, msg) == 0) {
                *out_wb_sync = 1;
            }
        } else {
            close(dfd);
        }
    }

    /* Directory / file / unlink / rmdir lifecycle on /mnt/nvme0 */
    if (mkdir("/mnt/nvme0/sub_v69", 0755) == 0) {
        int sfd = open("/mnt/nvme0/sub_v69/f1.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
        if (sfd >= 0) {
            ssize_t nw = write(sfd, "NVME_SUB_OK", 11);
            close(sfd);
            char sb[32];
            if (nw == 11 && read_whole("/mnt/nvme0/sub_v69/f1.txt", sb, sizeof(sb)) == 11
                && strcmp(sb, "NVME_SUB_OK") == 0
                && unlink("/mnt/nvme0/sub_v69/f1.txt") == 0
                && rmdir("/mnt/nvme0/sub_v69") == 0) {
                *out_nvme_fs = 1;
            }
        }
    }
    return 0;
}

static volatile int g_writer_done = 0;

static int delayed_pipe_writer(void *arg) {
    int wfd = (int)(uintptr_t)arg;
    struct timespec ts = { 0, 35 * 1000 * 1000L };
    nanosleep(&ts, NULL);
    ssize_t nw = write(wfd, "EPOLL_PIPE_OK", 13);
    g_writer_done = (nw == 13) ? 1 : -1;
    return 0;
}

static void test_epoll_poll_select(
    int *out_et,
    int *out_oneshot,
    int *out_hup,
    int *out_udp_sel
) {
    int pfd[2];
    if (pipe(pfd) != 0) return;

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) { close(pfd[0]); close(pfd[1]); return; }

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLET;
    ev.data.u64 = 0xCAFE6901ULL;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, pfd[0], &ev) != 0) goto out_pipe;

    struct epoll_event out_ev;
    if (epoll_wait(epfd, &out_ev, 1, 0) != 0) goto out_pipe;

    void *stack = mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) goto out_pipe;
    g_writer_done = 0;
    long tid = __fipsos_v69_spawn(
        CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD,
        (char *)stack + 65536,
        NULL,
        NULL,
        0,
        delayed_pipe_writer,
        (void *)(uintptr_t)pfd[1]
    );
    if (tid > 0) {
        int n = epoll_wait(epfd, &out_ev, 1, 2500);
        int edge_recheck = epoll_wait(epfd, &out_ev, 1, 0);
        char pbuf[32];
        memset(pbuf, 0, sizeof(pbuf));
        ssize_t nr = read(pfd[0], pbuf, sizeof(pbuf) - 1);
        for (int i = 0; i < 200 && g_writer_done == 0; ++i) {
            struct timespec ts = { 0, 1000000L };
            nanosleep(&ts, NULL);
        }
        if (n == 1 && (out_ev.events & EPOLLIN) && out_ev.data.u64 == 0xCAFE6901ULL
            && edge_recheck == 0 && nr == 13 && strcmp(pbuf, "EPOLL_PIPE_OK") == 0) {
            *out_et = 1;
        }
    }

    ev.events = EPOLLIN | EPOLLONESHOT;
    ev.data.u64 = 0x00001234ULL;
    if (epoll_ctl(epfd, EPOLL_CTL_MOD, pfd[0], &ev) == 0 && write(pfd[1], "AB", 2) == 2) {
        int n1 = epoll_wait(epfd, &out_ev, 1, 200);
        int n2 = epoll_wait(epfd, &out_ev, 1, 0);
        char ab[4];
        if (n1 == 1 && n2 == 0 && out_ev.data.u64 == 0x00001234ULL && read(pfd[0], ab, 2) == 2) {
            *out_oneshot = 1;
        }
    }

out_pipe:
    close(pfd[1]);
    struct pollfd pf = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
    if (poll(&pf, 1, 200) == 1 && (pf.revents & POLLHUP) != 0) {
        *out_hup = 1;
    }
    close(pfd[0]);
    close(epfd);

    int srv = socket(AF_INET, SOCK_DGRAM, 0);
    int cli = socket(AF_INET, SOCK_DGRAM, 0);
    if (srv >= 0 && cli >= 0) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(19690);
        inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
        int ep2 = epoll_create1(0);
        struct epoll_event uev = { .events = EPOLLIN, .data = { .u64 = (uint64_t)srv } };
        if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0
            && ep2 >= 0
            && epoll_ctl(ep2, EPOLL_CTL_ADD, srv, &uev) == 0
            && epoll_wait(ep2, &out_ev, 1, 0) == 0) {
            if (sendto(cli, "UDP_EPOLL_OK", 12, 0, (struct sockaddr *)&sa, sizeof(sa)) == 12) {
                int en = epoll_wait(ep2, &out_ev, 1, 500);
                fd_set rfds;
                FD_ZERO(&rfds);
                FD_SET(srv, &rfds);
                struct timeval tv = { 0, 100000 };
                int sn = select(srv + 1, &rfds, NULL, NULL, &tv);
                char ubuf[32];
                memset(ubuf, 0, sizeof(ubuf));
                ssize_t ur = recvfrom(srv, ubuf, sizeof(ubuf) - 1, 0, NULL, NULL);
                if (en == 1 && (out_ev.events & EPOLLIN) && sn >= 1 && FD_ISSET(srv, &rfds)
                    && ur == 12 && strcmp(ubuf, "UDP_EPOLL_OK") == 0) {
                    *out_udp_sel = 1;
                }
            }
        }
        if (ep2 >= 0) close(ep2);
    }
    if (srv >= 0) close(srv);
    if (cli >= 0) close(cli);
}

int main(void) {
    int gpt_ok = test_gpt_nvme_partitions();
    int nvme_fs_ok = 0, cache_lru_ok = 0, wb_sync_ok = 0;
    test_nvme_fat32_and_cache(&nvme_fs_ok, &cache_lru_ok, &wb_sync_ok);

    int ep_et = 0, ep_one = 0, poll_hup = 0, ep_udp_sel = 0;
    test_epoll_poll_select(&ep_et, &ep_one, &poll_hup, &ep_udp_sel);

    int all_ok = gpt_ok && nvme_fs_ok && cache_lru_ok && wb_sync_ok
        && ep_et && ep_one && poll_hup && ep_udp_sel;

    printf(
        "[cache_gpt_epoll_probe] GPT_OK=%d NVME_FS_OK=%d CACHE_LRU_OK=%d "
        "WRITEBACK_SYNC_OK=%d EPOLL_PIPE_ET_OK=%d EPOLL_ONESHOT_OK=%d "
        "POLL_HUP_OK=%d EPOLL_UDP_SELECT_OK=%d %s\n",
        gpt_ok, nvme_fs_ok, cache_lru_ok, wb_sync_ok,
        ep_et, ep_one, poll_hup, ep_udp_sel,
        all_ok ? "PASS" : "FAIL"
    );
    return all_ok ? 0 : 1;
}
