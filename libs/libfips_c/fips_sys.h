#ifndef FIPS_SYS_H
#define FIPS_SYS_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

uint64_t fips_monotonic_ms(void);
void fips_sleep_ms(uint32_t ms);
ssize_t fips_getrandom(void *buf, size_t len);
int fips_read_file(const char *path, uint8_t *buf, size_t cap, size_t *out_len);
int fips_write_file(const char *path, const uint8_t *buf, size_t len);
int fips_tcp_connect_ipv4(const char *ip_str, uint16_t port, uint32_t timeout_ms);
int fips_poll_fd(int fd, short events, int timeout_ms);
void *fips_mmap_anon(size_t len, int writable);
int fips_munmap(void *ptr, size_t len);
int fips_path_join(char *dst, size_t cap, const char *dir, const char *leaf);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_SYS_H */
