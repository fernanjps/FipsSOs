#ifndef FIPS_HTTP_GZIP_H
#define FIPS_HTTP_GZIP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef int (*fips_gzip_out_fn)(const uint8_t *chunk, size_t len, void *ctx);

typedef struct {
    uint8_t *comp_buf;
    size_t comp_len;
    size_t comp_cap;
    size_t max_out_bytes;
    fips_gzip_out_fn out_sink;
    void *out_ctx;
    int overflowed;
} fips_http_gzip_ctx_t;

int fips_gzip_decompress(const uint8_t *src, size_t src_len,
                         uint8_t *dst, size_t dst_cap, size_t *out_len);

void fips_http_gzip_init(fips_http_gzip_ctx_t *ctx, size_t max_out_bytes,
                         fips_gzip_out_fn out_sink, void *out_ctx);
int fips_http_gzip_sink_cb(const uint8_t *chunk, size_t len, void *vctx);
int fips_http_gzip_finish(fips_http_gzip_ctx_t *ctx);
void fips_http_gzip_free(fips_http_gzip_ctx_t *ctx);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_HTTP_GZIP_H */
