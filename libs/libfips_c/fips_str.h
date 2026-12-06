#ifndef FIPS_STR_H
#define FIPS_STR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int overflow;
} fips_buf_t;

size_t fips_strlcpy(char *dst, const char *src, size_t cap);
size_t fips_strlcat(char *dst, const char *src, size_t cap);
int fips_streq_nocase(const char *a, const char *b);

void fips_buf_init(fips_buf_t *b, char *storage, size_t cap);
int fips_buf_append(fips_buf_t *b, const void *src, size_t len);
int fips_buf_append_cstr(fips_buf_t *b, const char *s);
int fips_buf_append_char(fips_buf_t *b, char c);
int fips_buf_append_u64(fips_buf_t *b, uint64_t val);

int fips_parse_u64(const char *s, size_t len, unsigned base, uint64_t *out);
int fips_parse_i64(const char *s, size_t len, int64_t *out);
int fips_parse_hex_u32(const char *s, size_t len, uint32_t *out);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_STR_H */
