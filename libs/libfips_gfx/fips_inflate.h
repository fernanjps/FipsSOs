#ifndef FIPS_INFLATE_H
#define FIPS_INFLATE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FIPS_INFLATE_OK          0
#define FIPS_INFLATE_ERR_ARG    -1
#define FIPS_INFLATE_ERR_HEADER -2
#define FIPS_INFLATE_ERR_DATA   -3
#define FIPS_INFLATE_ERR_OVER   -4
#define FIPS_INFLATE_ERR_ADLER  -5

int fips_deflate_inflate(const uint8_t *src, size_t src_len,
                         uint8_t *dst, size_t dst_cap, size_t *out_len);
int fips_deflate_inflate_member(const uint8_t *src, size_t src_len,
                               uint8_t *dst, size_t dst_cap, size_t *out_len, size_t *consumed);

int fips_zlib_inflate(const uint8_t *src, size_t src_len,
                      uint8_t *dst, size_t dst_cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_INFLATE_H */
