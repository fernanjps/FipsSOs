#include "fips_http_gzip.h"
#include "fips_inflate.h"

#include <stdlib.h>
#include <string.h>

#define FIPS_GZIP_MAX_COMP (1024U * 1024U)
#define FIPS_GZIP_DEFAULT_OUT (2U * 1024U * 1024U)

static uint32_t gzip_crc32(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            uint32_t mask = (uint32_t)(-(int32_t)(crc & 1U));
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    return ~crc;
}

static uint32_t get_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t get_le16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static int gzip_member(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap,
                       size_t *out_len, size_t *consumed) {
    if (src_len < 18U) return FIPS_INFLATE_ERR_DATA;
    if (src[0] != 0x1FU || src[1] != 0x8BU || src[2] != 8U) return FIPS_INFLATE_ERR_HEADER;
    uint8_t flg = src[3];
    if ((flg & 0xE0U) != 0U) return FIPS_INFLATE_ERR_HEADER;

    size_t pos = 10U;
    size_t trailer = src_len - 8U;
    if (flg & 0x04U) { /* FEXTRA */
        if (pos + 2U > trailer) return FIPS_INFLATE_ERR_HEADER;
        uint16_t xlen = get_le16(src + pos);
        pos += 2U;
        if (xlen > trailer - pos) return FIPS_INFLATE_ERR_HEADER;
        pos += xlen;
    }
    if (flg & 0x08U) { /* FNAME */
        while (pos < trailer && src[pos] != 0) pos++;
        if (pos >= trailer) return FIPS_INFLATE_ERR_HEADER;
        pos++;
    }
    if (flg & 0x10U) { /* FCOMMENT */
        while (pos < trailer && src[pos] != 0) pos++;
        if (pos >= trailer) return FIPS_INFLATE_ERR_HEADER;
        pos++;
    }
    if (flg & 0x02U) { /* FHCRC */
        if (pos + 2U > trailer) return FIPS_INFLATE_ERR_HEADER;
        uint16_t hcrc = get_le16(src + pos);
        if ((uint16_t)(gzip_crc32(src, pos) & 0xFFFFU) != hcrc) return FIPS_INFLATE_ERR_HEADER;
        pos += 2U;
    }
    if (pos >= trailer) return FIPS_INFLATE_ERR_DATA;

    size_t dec_len, deflate_len;
    int rc = fips_deflate_inflate_member(src + pos, trailer - pos, dst, dst_cap, &dec_len, &deflate_len);
    if (rc != FIPS_INFLATE_OK) return rc;

    trailer = pos + deflate_len;
    uint32_t exp_crc = get_le32(src + trailer);
    uint32_t exp_isize = get_le32(src + trailer + 4U);
    if (gzip_crc32(dst, dec_len) != exp_crc) return FIPS_INFLATE_ERR_ADLER;
    if ((uint32_t)(dec_len & 0xFFFFFFFFU) != exp_isize) return FIPS_INFLATE_ERR_DATA;
    *out_len = dec_len;
    *consumed = trailer + 8U;
    return FIPS_INFLATE_OK;
}

int fips_gzip_decompress(const uint8_t *src, size_t src_len,
                         uint8_t *dst, size_t dst_cap, size_t *out_len) {
    if (!src || !dst || !out_len || src_len == 0) return FIPS_INFLATE_ERR_ARG;
    size_t pos = 0, total = 0;
    while (pos < src_len) {
        size_t len, consumed;
        int rc = gzip_member(src + pos, src_len - pos, dst + total, dst_cap - total, &len, &consumed);
        if (rc != FIPS_INFLATE_OK) return rc;
        pos += consumed;
        total += len;
    }
    *out_len = total;
    return FIPS_INFLATE_OK;
}

void fips_http_gzip_init(fips_http_gzip_ctx_t *ctx, size_t max_out_bytes,
                         fips_gzip_out_fn out_sink, void *out_ctx) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->max_out_bytes = max_out_bytes ? max_out_bytes : FIPS_GZIP_DEFAULT_OUT;
    ctx->out_sink = out_sink;
    ctx->out_ctx = out_ctx;
}

int fips_http_gzip_sink_cb(const uint8_t *chunk, size_t len, void *vctx) {
    fips_http_gzip_ctx_t *ctx = (fips_http_gzip_ctx_t *)vctx;
    if (!ctx || ctx->overflowed || (!chunk && len)) return -1;
    if (len == 0) return 0;
    if (len > FIPS_GZIP_MAX_COMP - ctx->comp_len) {
        ctx->overflowed = 1;
        return -1;
    }
    size_t needed = ctx->comp_len + len;
    if (needed > ctx->comp_cap) {
        size_t new_cap = ctx->comp_cap ? ctx->comp_cap : 4096U;
        while (new_cap < needed) new_cap *= 2U;
        if (new_cap > FIPS_GZIP_MAX_COMP) new_cap = FIPS_GZIP_MAX_COMP;
        uint8_t *nb = realloc(ctx->comp_buf, new_cap);
        if (!nb) return -1;
        ctx->comp_buf = nb;
        ctx->comp_cap = new_cap;
    }
    memcpy(ctx->comp_buf + ctx->comp_len, chunk, len);
    ctx->comp_len += len;
    return 0;
}

int fips_http_gzip_finish(fips_http_gzip_ctx_t *ctx) {
    if (!ctx || ctx->overflowed || ctx->comp_len == 0) return -1;
    uint8_t *out = malloc(ctx->max_out_bytes);
    if (!out) return -1;
    size_t out_len = 0;
    int rc = fips_gzip_decompress(ctx->comp_buf, ctx->comp_len, out, ctx->max_out_bytes, &out_len);
    if (rc == 0 && ctx->out_sink && out_len > 0) {
        if (ctx->out_sink(out, out_len, ctx->out_ctx) != 0) rc = -1;
    } else if (rc == FIPS_INFLATE_ERR_OVER) {
        ctx->overflowed = 1;
    }
    free(out);
    return (rc == 0) ? 0 : -1;
}

void fips_http_gzip_free(fips_http_gzip_ctx_t *ctx) {
    if (!ctx) return;
    free(ctx->comp_buf);
    ctx->comp_buf = NULL;
    ctx->comp_len = 0;
    ctx->comp_cap = 0;
}
