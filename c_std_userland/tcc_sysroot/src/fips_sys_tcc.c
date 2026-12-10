/*
 * FipSOs v9.3.1 - fips_sys_tcc.c
 * Minimal `fips_sys.h` implementation for native `tcc_sysroot` (`libfips_sdk.a`).
 */

#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

extern long __fips_syscall(long num, long a1, long a2, long a3, long a4, long a5, long a6);

#define SYS_MMAP      9
#define SYS_MUNMAP    11
#define SYS_NANOSLEEP 35
#define SYS_CLOCK_GT  228
#define SYS_GETRANDOM 318

uint64_t fips_monotonic_ms(void) {
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if (__fips_syscall(SYS_CLOCK_GT, 1L, (long)&ts, 0, 0, 0, 0) < 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

void fips_sleep_ms(uint32_t ms) {
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)(ms % 1000U) * 1000000L;
    (void)__fips_syscall(SYS_NANOSLEEP, (long)&req, 0, 0, 0, 0, 0);
}

ssize_t fips_getrandom(void *buf, size_t len) {
    if (!buf && len > 0U) return -1;
    long r = __fips_syscall(SYS_GETRANDOM, (long)buf, (long)len, 0, 0, 0, 0);
    if (r < 0) {
        errno = (int)(-r);
        return -1;
    }
    return (ssize_t)r;
}

int fips_read_file(const char *path, uint8_t *buf, size_t cap, size_t *out_len) {
    if (!path || !buf || !out_len) return -1;
    int fd = open(path, O_RDONLY, 0);
    if (fd < 0) return -1;
    size_t total = 0U;
    while (total < cap) {
        ssize_t n = read(fd, buf + total, cap - total);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    *out_len = total;
    return 0;
}

int fips_write_file(const char *path, const uint8_t *buf, size_t len) {
    if (!path || (!buf && len > 0U)) return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

int fips_tcp_connect_ipv4(const char *ip_str, uint16_t port, uint32_t timeout_ms) {
    (void)ip_str;
    (void)port;
    (void)timeout_ms;
    errno = ENOSYS;
    return -1;
}

int fips_poll_fd(int fd, short events, int timeout_ms) {
    (void)fd;
    (void)events;
    (void)timeout_ms;
    errno = ENOSYS;
    return -1;
}

void *fips_mmap_anon(size_t len, int writable) {
    if (len == 0U) return NULL;
    int prot = writable ? 3 : 1; /* PROT_READ | PROT_WRITE */
    long r = __fips_syscall(SYS_MMAP, 0, (long)len, prot, 0x22L, -1L, 0);
    if (r < 0 && r > -4096) {
        errno = (int)(-r);
        return NULL;
    }
    return (void *)r;
}

int fips_munmap(void *ptr, size_t len) {
    if (!ptr || len == 0U) return -1;
    long r = __fips_syscall(SYS_MUNMAP, (long)ptr, (long)len, 0, 0, 0, 0);
    if (r < 0) {
        errno = (int)(-r);
        return -1;
    }
    return 0;
}

int fips_path_join(char *dst, size_t cap, const char *dir, const char *leaf) {
    if (!dst || cap == 0U || !dir || !leaf) return -1;
    size_t dlen = strlen(dir);
    size_t llen = strlen(leaf);
    int need_slash = (dlen > 0U && dir[dlen - 1U] != '/') ? 1 : 0;
    if (dlen + (size_t)need_slash + llen + 1U > cap) return -1;
    memcpy(dst, dir, dlen);
    size_t pos = dlen;
    if (need_slash) dst[pos++] = '/';
    memcpy(dst + pos, leaf, llen);
    dst[pos + llen] = '\0';
    return 0;
}
