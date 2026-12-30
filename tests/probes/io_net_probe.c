/*
 * FipSOs v6.8 - Multi-Disk Block I/O (/dev/sda + /dev/nvme0n1),
 * Loopback UDP/TCP (127.0.0.1), and Live RFC 1035 Wire DNS Probe (/bin/io_net_probe)
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#define BLKGETSIZE64 0x80081272UL
#define BLKSSZGET    0x1268UL

#define SYS_FUTEX 202L
#define FUTEX_WAIT 0UL

#define CLONE_VM             0x00000100UL
#define CLONE_FS             0x00000200UL
#define CLONE_FILES          0x00000400UL
#define CLONE_SIGHAND        0x00000800UL
#define CLONE_THREAD         0x00010000UL
#define CLONE_CHILD_CLEARTID 0x00200000UL
#define CLONE_CHILD_SETTID   0x01000000UL

extern long syscall(long number, ...);
extern long __fipsos_spawn_net_thread(
    unsigned long flags,
    void *stack_top,
    int *ptid,
    int *ctid,
    unsigned long tls,
    int (*fn)(void *),
    void *arg
);

__asm__(
".global __fipsos_spawn_net_thread\n"
"__fipsos_spawn_net_thread:\n"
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

static int check_block_dev(const char *path, const char *magic) {
    int fd = open(path, O_RDWR);
    if (fd < 0) return 0;
    uint64_t sz = 0;
    uint32_t bsz = 0;
    if (ioctl(fd, BLKGETSIZE64, &sz) != 0 || ioctl(fd, BLKSSZGET, &bsz) != 0) {
        close(fd);
        return 0;
    }
    if (bsz != 512 || sz < 65536ULL) {
        close(fd);
        return 0;
    }
    off_t test_off = (off_t)(sz - 4096ULL);
    uint8_t orig[512], pat[512], verify[512];
    if (lseek(fd, test_off, SEEK_SET) != test_off || read(fd, orig, 512) != 512) {
        close(fd);
        return 0;
    }
    memset(pat, 0xA5, 512);
    size_t mlen = strlen(magic);
    memcpy(pat, magic, mlen < 64 ? mlen : 64);

    if (lseek(fd, test_off, SEEK_SET) != test_off || write(fd, pat, 512) != 512) {
        close(fd);
        return 0;
    }
    memset(verify, 0, 512);
    int ok = (lseek(fd, test_off, SEEK_SET) == test_off && read(fd, verify, 512) == 512
              && memcmp(pat, verify, 512) == 0);
    if (lseek(fd, test_off, SEEK_SET) == test_off) {
        if (write(fd, orig, 512) < 0) {}
    }
    close(fd);
    return ok;
}

static int check_partitions_contains(const char *name) {
    int fd = open("/proc/partitions", O_RDONLY);
    if (fd < 0) return 0;
    char buf[1024];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    return strstr(buf, name) != NULL;
}

static int test_udp_loopback(void) {
    int srv = socket(AF_INET, SOCK_DGRAM, 0);
    int cli = socket(AF_INET, SOCK_DGRAM, 0);
    if (srv < 0 || cli < 0) return 0;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(45678);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(srv); close(cli); return 0;
    }
    const char *msg = "V68_UDP_PING";
    if (sendto(cli, msg, 12, 0, (struct sockaddr *)&sa, sizeof(sa)) != 12) {
        close(srv); close(cli); return 0;
    }
    char rbuf[64];
    struct sockaddr_in from;
    socklen_t flen = sizeof(from);
    ssize_t n = recvfrom(srv, rbuf, sizeof(rbuf), 0, (struct sockaddr *)&from, &flen);
    if (n != 12 || memcmp(rbuf, msg, 12) != 0) {
        close(srv); close(cli); return 0;
    }
    const char *pong = "V68_UDP_PONG";
    if (sendto(srv, pong, 12, 0, (struct sockaddr *)&from, flen) != 12) {
        close(srv); close(cli); return 0;
    }
    flen = sizeof(from);
    n = recvfrom(cli, rbuf, sizeof(rbuf), 0, (struct sockaddr *)&from, &flen);
    close(srv);
    close(cli);
    return (n == 12 && memcmp(rbuf, pong, 12) == 0);
}

static volatile int g_tcp_srv_fd = -1;
static volatile int g_tcp_srv_ok = 0;

static int tcp_server_worker(void *arg) {
    (void)arg;
    int cfd = accept(g_tcp_srv_fd, NULL, NULL);
    if (cfd < 0) return 1;
    char buf[64];
    ssize_t n = recv(cfd, buf, sizeof(buf), 0);
    if (n == 10 && memcmp(buf, "TCP_LO_SYN", 10) == 0) {
        if (send(cfd, "TCP_LO_ACK", 10, 0) == 10) {
            g_tcp_srv_ok = 1;
        }
    }
    close(cfd);
    return 0;
}

static int test_tcp_loopback(void) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(45679);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(srv, 4) != 0) {
        close(srv); return 0;
    }
    g_tcp_srv_fd = srv;
    void *stk = mmap(NULL, 64 * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stk == MAP_FAILED) { close(srv); return 0; }
    int ptid = 0, ctid = 0;
    unsigned long flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD
        | CLONE_CHILD_CLEARTID | CLONE_CHILD_SETTID;
    long tid = __fipsos_spawn_net_thread(flags, (char *)stk + 64 * 1024, &ptid, &ctid, 0, tcp_server_worker, NULL);
    if (tid <= 0) {
        munmap(stk, 64 * 1024); close(srv); return 0;
    }

    int cli = socket(AF_INET, SOCK_STREAM, 0);
    int ok = 0;
    if (cli >= 0 && connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
        struct sockaddr_in local_sa;
        socklen_t lsz = sizeof(local_sa);
        int addr_ok = (getsockname(cli, (struct sockaddr *)&local_sa, &lsz) == 0
                       && local_sa.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
        if (addr_ok && send(cli, "TCP_LO_SYN", 10, 0) == 10) {
            char buf[64];
            ssize_t n = recv(cli, buf, sizeof(buf), 0);
            if (n == 10 && memcmp(buf, "TCP_LO_ACK", 10) == 0) {
                ok = 1;
            }
        }
        close(cli);
    }
    while (ctid != 0) {
        syscall(SYS_FUTEX, &ctid, FUTEX_WAIT, ctid, 0UL, 0UL, 0U);
    }
    close(srv);
    munmap(stk, 64 * 1024);
    return ok && g_tcp_srv_ok;
}

static int skip_dns_name(const uint8_t *pkt, int plen, int off) {
    int hops = 0;
    while (off < plen) {
        uint8_t len = pkt[off];
        if ((len & 0xC0) == 0xC0) return (off + 2 <= plen) ? off + 2 : -1;
        if (len == 0) return off + 1;
        if (len > 63 || off + 1 + len > plen || ++hops > 64) return -1;
        off += 1 + len;
    }
    return -1;
}

static int test_dns_wire(const char *dns_ip_str, uint16_t dns_port, uint8_t out_ip[4]) {
    uint8_t q[32] = {
        0x68, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        6, 'f', 'i', 'p', 's', 'o', 's', 4, 't', 'e', 's', 't', 0,
        0x00, 0x01, 0x00, 0x01
    };
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 0;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_port = htons(dns_port);
    dst.sin_addr.s_addr = inet_addr(dns_ip_str);

    uint8_t rx[512];
    int ok = 0;
    for (int attempt = 0; attempt < 2 && !ok; ++attempt) {
        if (sendto(s, q, 29, 0, (struct sockaddr *)&dst, sizeof(dst)) != 29) break;
        ssize_t n = recvfrom(s, rx, sizeof(rx), 0, NULL, NULL);
        if (n < 12) continue;
        if (rx[0] != 0x68 || rx[1] != 0x01 || (rx[2] & 0x80) == 0 || (rx[3] & 0x0F) != 0) continue;
        int qd = (rx[4] << 8) | rx[5];
        int an = (rx[6] << 8) | rx[7];
        int off = 12;
        for (int i = 0; i < qd && off >= 0; ++i) {
            off = skip_dns_name(rx, (int)n, off);
            if (off >= 0 && off + 4 <= (int)n) off += 4; else off = -1;
        }
        for (int i = 0; i < an && off >= 0; ++i) {
            off = skip_dns_name(rx, (int)n, off);
            if (off < 0 || off + 10 > (int)n) break;
            uint16_t rtype = (uint16_t)((rx[off] << 8) | rx[off + 1]);
            uint16_t rcls  = (uint16_t)((rx[off + 2] << 8) | rx[off + 3]);
            uint16_t rdlen = (uint16_t)((rx[off + 8] << 8) | rx[off + 9]);
            off += 10;
            if (off + rdlen > (int)n) break;
            if (rtype == 1 && rcls == 1 && rdlen == 4) {
                memcpy(out_ip, rx + off, 4);
                ok = 1;
                break;
            }
            off += rdlen;
        }
    }
    close(s);
    return ok;
}

int main(int argc, char **argv) {
    const char *dns_ip = (argc > 1 && argv[1][0]) ? argv[1] : "10.0.2.3";
    uint16_t dns_port = (argc > 2) ? (uint16_t)atoi(argv[2]) : 53;

    int sata_ok = check_block_dev("/dev/sda", "FIPSOS_V68_SATA_OK") && check_partitions_contains("sda");
    int nvme_ok = check_block_dev("/dev/nvme0n1", "FIPSOS_V68_NVME_OK") && check_partitions_contains("nvme0n1");
    int udp_lo_ok = test_udp_loopback();
    int tcp_lo_ok = test_tcp_loopback();
    uint8_t ip[4] = {0, 0, 0, 0};
    int dns_ok = test_dns_wire(dns_ip, dns_port, ip);

    printf(
        "[io_net_probe] SATA_OK=%d NVME_OK=%d UDP_LO_OK=%d TCP_LO_OK=%d DNS_WIRE_OK=%d RESOLVED=%u.%u.%u.%u %s\n",
        sata_ok, nvme_ok, udp_lo_ok, tcp_lo_ok, dns_ok,
        ip[0], ip[1], ip[2], ip[3],
        (sata_ok && nvme_ok && udp_lo_ok && tcp_lo_ok && dns_ok) ? "PASS" : "FAIL"
    );
    return (sata_ok && nvme_ok && udp_lo_ok && tcp_lo_ok && dns_ok) ? 0 : 1;
}
