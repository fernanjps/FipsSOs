#include "sha256_hkdf.h"

#include <errno.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_getrandom
#define SYS_getrandom 318
#endif

static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static inline uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = load_be32(block + (size_t)i * 4u);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void fips_sha256_init(fips_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->total_bits = 0;
    ctx->buf_len = 0;
}

void fips_sha256_update(fips_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    ctx->total_bits += (uint64_t)len * 8u;
    if (ctx->buf_len > 0) {
        size_t need = 64u - ctx->buf_len;
        if (len < need) {
            memcpy(ctx->buf + ctx->buf_len, data, len);
            ctx->buf_len += len;
            return;
        }
        memcpy(ctx->buf + ctx->buf_len, data, need);
        sha256_compress(ctx->state, ctx->buf);
        data += need;
        len -= need;
        ctx->buf_len = 0;
    }
    while (len >= 64u) {
        sha256_compress(ctx->state, data);
        data += 64u;
        len -= 64u;
    }
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

void fips_sha256_final(fips_sha256_ctx_t *ctx, uint8_t out[FIPS_SHA256_DIGEST_SIZE]) {
    uint64_t bits = ctx->total_bits;
    uint8_t pad = 0x80u;
    fips_sha256_update(ctx, &pad, 1);
    while (ctx->buf_len != 56u) {
        uint8_t z = 0u;
        fips_sha256_update(ctx, &z, 1);
    }
    uint8_t len_be[8];
    for (int i = 0; i < 8; i++) {
        len_be[i] = (uint8_t)(bits >> (56 - i * 8));
    }
    memcpy(ctx->buf + 56u, len_be, 8u);
    sha256_compress(ctx->state, ctx->buf);
    for (int i = 0; i < 8; i++) {
        store_be32(out + (size_t)i * 4u, ctx->state[i]);
    }
}

void fips_sha256(const uint8_t *data, size_t len, uint8_t out[FIPS_SHA256_DIGEST_SIZE]) {
    fips_sha256_ctx_t ctx;
    fips_sha256_init(&ctx);
    if (len > 0) {
        fips_sha256_update(&ctx, data, len);
    }
    fips_sha256_final(&ctx, out);
    fips_zeroize(&ctx, sizeof(ctx));
}

void fips_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *msg, size_t msg_len,
                      uint8_t out[FIPS_SHA256_DIGEST_SIZE]) {
    uint8_t kblock[64];
    memset(kblock, 0, sizeof(kblock));
    if (key_len > 64u) {
        fips_sha256(key, key_len, kblock);
    } else if (key_len > 0) {
        memcpy(kblock, key, key_len);
    }

    uint8_t ipad[64], opad[64];
    for (size_t i = 0; i < 64u; i++) {
        ipad[i] = kblock[i] ^ 0x36u;
        opad[i] = kblock[i] ^ 0x5cu;
    }

    uint8_t inner[32];
    fips_sha256_ctx_t ctx;
    fips_sha256_init(&ctx);
    fips_sha256_update(&ctx, ipad, 64u);
    if (msg_len > 0) {
        fips_sha256_update(&ctx, msg, msg_len);
    }
    fips_sha256_final(&ctx, inner);

    fips_sha256_init(&ctx);
    fips_sha256_update(&ctx, opad, 64u);
    fips_sha256_update(&ctx, inner, 32u);
    fips_zeroize(kblock, sizeof(kblock));
    fips_zeroize(ipad, sizeof(ipad));
    fips_zeroize(opad, sizeof(opad));
    fips_zeroize(inner, sizeof(inner));
    fips_sha256_final(&ctx, out);
    fips_zeroize(&ctx, sizeof(ctx));
}

void fips_hkdf_extract(const uint8_t *salt, size_t salt_len,
                       const uint8_t *ikm, size_t ikm_len,
                       uint8_t prk[FIPS_SHA256_DIGEST_SIZE]) {
    static const uint8_t zero_salt[32] = {0};
    if (!salt || salt_len == 0) {
        salt = zero_salt;
        salt_len = 32u;
    }
    fips_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
}

int fips_hkdf_expand(const uint8_t prk[FIPS_SHA256_DIGEST_SIZE],
                     const uint8_t *info, size_t info_len,
                     uint8_t *okm, size_t okm_len) {
    if (okm_len == 0 || okm_len > 255u * 32u || info_len > 512u) {
        return -1;
    }
    uint8_t t[32];
    size_t t_len = 0;
    size_t pos = 0;
    uint8_t ctr = 1;
    uint8_t buf[32 + 512 + 1];

    while (pos < okm_len) {
        memcpy(buf, t, t_len);
        if (info_len > 0) {
            memcpy(buf + t_len, info, info_len);
        }
        buf[t_len + info_len] = ctr++;
        fips_hmac_sha256(prk, 32u, buf, t_len + info_len + 1u, t);
        t_len = 32u;
        size_t take = (okm_len - pos < 32u) ? (okm_len - pos) : 32u;
        memcpy(okm + pos, t, take);
        pos += take;
    }
    fips_zeroize(t, sizeof(t));
    fips_zeroize(buf, sizeof(buf));
    return 0;
}

int fips_hkdf_expand_label(const uint8_t secret[FIPS_SHA256_DIGEST_SIZE],
                           const char *label,
                           const uint8_t *context, size_t context_len,
                           uint8_t *out, size_t out_len) {
    size_t lbl_len = strlen(label);
    size_t full_lbl_len = 6u + lbl_len; /* "tls13 " + label */
    if (full_lbl_len > 255u || context_len > 255u || out_len > 65535u) {
        return -1;
    }
    uint8_t info[2 + 1 + 255 + 1 + 255];
    size_t p = 0;
    info[p++] = (uint8_t)(out_len >> 8);
    info[p++] = (uint8_t)(out_len & 0xffu);
    info[p++] = (uint8_t)full_lbl_len;
    memcpy(info + p, "tls13 ", 6u);
    p += 6u;
    memcpy(info + p, label, lbl_len);
    p += lbl_len;
    info[p++] = (uint8_t)context_len;
    if (context_len > 0) {
        memcpy(info + p, context, context_len);
        p += context_len;
    }
    return fips_hkdf_expand(secret, info, p, out, out_len);
}

int fips_derive_secret(const uint8_t secret[FIPS_SHA256_DIGEST_SIZE],
                       const char *label,
                       const uint8_t transcript_hash[FIPS_SHA256_DIGEST_SIZE],
                       uint8_t out[FIPS_SHA256_DIGEST_SIZE]) {
    return fips_hkdf_expand_label(secret, label, transcript_hash, 32u, out, 32u);
}

void fips_zeroize(void *ptr, size_t len) {
    volatile uint8_t *p = ptr;
    while (len-- != 0) *p++ = 0;
}

int fips_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (int)diff;
}

int fips_tls_getrandom(uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        long r = syscall(SYS_getrandom, buf + off, len - off, 0);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return -1;
        }
        off += (size_t)r;
    }
    return 0;
}
