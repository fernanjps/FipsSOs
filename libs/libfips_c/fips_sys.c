#define _GNU_SOURCE
#include "fips_sys.h"
#include "fips_str.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef SYS_getrandom
#define SYS_getrandom 318L
#endif

uint64_t fips_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

void fips_sleep_ms(uint32_t ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    (void)nanosleep(&ts, NULL);
}

ssize_t fips_getrandom(void *buf, size_t len) {
    if (!buf && len > 0) return -1;
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        long r = syscall(SYS_getrandom, p + done, len - done, 0L);
        if (r < 0) {
            if (errno == EINTR) continue;
            return done > 0 ? (ssize_t)done : -1;
        }
        if (r == 0) break;
        done += (size_t)r;
    }
    return (ssize_t)done;
}

int fips_read_file(const char *path, uint8_t *buf, size_t cap, size_t *out_len) {
    if (!path || !buf || !out_len) return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t total = 0;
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
    if (!path || (!buf && len > 0)) return -1;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, buf + done, len - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (w == 0) {
            close(fd);
            return -1;
        }
        done += (size_t)w;
    }
    close(fd);
    return 0;
}

int fips_poll_fd(int fd, short events, int timeout_ms) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = events;
    pfd.revents = 0;
    for (;;) {
        int rc = poll(&pfd, 1, timeout_ms);
        if (rc < 0 && errno == EINTR) continue;
        return rc < 0 ? -1 : (rc == 0 ? 0 : (int)pfd.revents);
    }
}

int fips_tcp_connect_ipv4(const char *ip_str, uint16_t port, uint32_t timeout_ms) {
    if (!ip_str || port == 0) return -1;
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, ip_str, &sa.sin_addr) != 1) {
        errno = EINVAL;
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;

    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc < 0) {
        if (errno != EINPROGRESS) {
            close(fd);
            return -1;
        }
        int timeout = timeout_ms > INT_MAX ? INT_MAX : (int)timeout_ms;
        int rev = fips_poll_fd(fd, POLLOUT, timeout ? timeout : 5000);
        if (rev <= 0 || (rev & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err != 0) {
                errno = so_err;
            } else if (rev == 0) {
                errno = ETIMEDOUT;
            }
            close(fd);
            return -1;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            errno = so_err ? so_err : EIO;
            close(fd);
            return -1;
        }
    }

    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

void *fips_mmap_anon(size_t len, int writable) {
    if (len == 0) return NULL;
    int prot = PROT_READ | (writable ? PROT_WRITE : 0);
    void *p = mmap(NULL, len, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return (p == MAP_FAILED) ? NULL : p;
}

int fips_munmap(void *ptr, size_t len) {
    if (!ptr || len == 0) return -1;
    return munmap(ptr, len);
}

int fips_path_join(char *dst, size_t cap, const char *dir, const char *leaf) {
    if (!dst || cap == 0 || !dir || !leaf) return -1;
    fips_buf_t b;
    fips_buf_init(&b, dst, cap);
    fips_buf_append_cstr(&b, dir);
    if (b.len > 0 && dst[b.len - 1] != '/' && leaf[0] != '/') {
        fips_buf_append_char(&b, '/');
    } else if (b.len > 0 && dst[b.len - 1] == '/' && leaf[0] == '/') {
        leaf++;
    }
    fips_buf_append_cstr(&b, leaf);
    return b.overflow ? -1 : 0;
}
