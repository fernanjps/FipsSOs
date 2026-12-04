#include "chacha20_poly1305.h"
#include "sha256_hkdf.h"

#include <string.h>

static inline uint32_t load_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void store_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline void store_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)(v >> (i * 8));
    }
}

static inline uint32_t rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u - n));
}

static inline void qr(uint32_t s[16], int a, int b, int c, int d) {
    s[a] += s[b]; s[d] ^= s[a]; s[d] = rotl32(s[d], 16);
    s[c] += s[d]; s[b] ^= s[c]; s[b] = rotl32(s[b], 12);
    s[a] += s[b]; s[d] ^= s[a]; s[d] = rotl32(s[d], 8);
    s[c] += s[d]; s[b] ^= s[c]; s[b] = rotl32(s[b], 7);
}

static void chacha20_block(const uint8_t key[32], const uint8_t nonce[12],
                           uint32_t counter, uint8_t out[64]) {
    uint32_t st[16] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
        load_le32(key + 0),  load_le32(key + 4),  load_le32(key + 8),  load_le32(key + 12),
        load_le32(key + 16), load_le32(key + 20), load_le32(key + 24), load_le32(key + 28),
        counter, load_le32(nonce + 0), load_le32(nonce + 4), load_le32(nonce + 8)
    };
    uint32_t w[16];
    memcpy(w, st, sizeof(w));
    for (int i = 0; i < 10; i++) {
        qr(w, 0, 4, 8, 12);  qr(w, 1, 5, 9, 13);
        qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15);
        qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12);
        qr(w, 2, 7, 8, 13);  qr(w, 3, 4, 9, 14);
    }
    for (int i = 0; i < 16; i++) {
        store_le32(out + (size_t)i * 4u, w[i] + st[i]);
    }
    fips_zeroize(w, sizeof(w));
    fips_zeroize(st, sizeof(st));
}

void fips_chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                       uint32_t counter, const uint8_t *in, uint8_t *out, size_t len) {
    uint8_t block[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(key, nonce, counter++, block);
        size_t n = (len - off < 64u) ? (len - off) : 64u;
        for (size_t i = 0; i < n; i++) {
            out[off + i] = in[off + i] ^ block[i];
        }
        off += n;
    }
    fips_zeroize(block, sizeof(block));
}

/* Poly1305-Donna 26-bit limb implementation (RFC 8439, constant-time, pure C11). */
typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t buf[16];
    size_t leftover;
} poly1305_ctx_t;

static void poly1305_init(poly1305_ctx_t *st, const uint8_t key[32]) {
    st->r[0] = (load_le32(key + 0)) & 0x3ffffffu;
    st->r[1] = (load_le32(key + 3) >> 2) & 0x3ffff03u;
    st->r[2] = (load_le32(key + 6) >> 4) & 0x3ffc0ffu;
    st->r[3] = (load_le32(key + 9) >> 6) & 0x3f03fffu;
    st->r[4] = (load_le32(key + 12) >> 8) & 0x00fffffu;
    memset(st->h, 0, sizeof(st->h));
    st->pad[0] = load_le32(key + 16);
    st->pad[1] = load_le32(key + 20);
    st->pad[2] = load_le32(key + 24);
    st->pad[3] = load_le32(key + 28);
    st->leftover = 0;
}

static void poly1305_block(poly1305_ctx_t *st, const uint8_t m[16], uint32_t hibit) {
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;

    uint32_t h0 = st->h[0] + (load_le32(m + 0) & 0x3ffffffu);
    uint32_t h1 = st->h[1] + ((load_le32(m + 3) >> 2) & 0x3ffffffu);
    uint32_t h2 = st->h[2] + ((load_le32(m + 6) >> 4) & 0x3ffffffu);
    uint32_t h3 = st->h[3] + ((load_le32(m + 9) >> 6) & 0x3ffffffu);
    uint32_t h4 = st->h[4] + ((load_le32(m + 12) >> 8) | hibit);

    uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

    uint32_t c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu;
    d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu;
    d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu;
    d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu;
    d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu;
    h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu; h1 += c;

    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void poly1305_update(poly1305_ctx_t *st, const uint8_t *m, size_t len) {
    if (st->leftover > 0) {
        size_t want = 16u - st->leftover;
        if (len < want) {
            memcpy(st->buf + st->leftover, m, len);
            st->leftover += len;
            return;
        }
        memcpy(st->buf + st->leftover, m, want);
        poly1305_block(st, st->buf, 1u << 24);
        m += want;
        len -= want;
        st->leftover = 0;
    }
    while (len >= 16u) {
        poly1305_block(st, m, 1u << 24);
        m += 16u;
        len -= 16u;
    }
    if (len > 0) {
        memcpy(st->buf, m, len);
        st->leftover = len;
    }
}

static void poly1305_final(poly1305_ctx_t *st, uint8_t mac[16]) {
    if (st->leftover > 0) {
        st->buf[st->leftover] = 1u;
        for (size_t i = st->leftover + 1u; i < 16u; i++) {
            st->buf[i] = 0u;
        }
        poly1305_block(st, st->buf, 0u);
    }

    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c = h1 >> 26; h1 &= 0x3ffffffu;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
    h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += c;

    uint32_t g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffu;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffu;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffu;
    uint32_t g4 = h4 + c - (1u << 26);

    uint32_t mask = (g4 >> 31) - 1u;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

    uint64_t f;
    h0 = (h0) | (h1 << 26);
    h1 = (h1 >> 6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);

    f = (uint64_t)h0 + st->pad[0]; h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;

    store_le32(mac + 0, h0);
    store_le32(mac + 4, h1);
    store_le32(mac + 8, h2);
    store_le32(mac + 12, h3);
}

static void poly1305_aead_tag(const uint8_t key[32], const uint8_t nonce[12],
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *ct, size_t ct_len,
                              uint8_t tag[16]) {
    static const uint8_t zeros[16] = {0};
    uint8_t otk[64];
    chacha20_block(key, nonce, 0u, otk);

    poly1305_ctx_t pst;
    poly1305_init(&pst, otk);
    if (aad_len > 0) {
        poly1305_update(&pst, aad, aad_len);
        if ((aad_len & 15u) != 0) {
            poly1305_update(&pst, zeros, 16u - (aad_len & 15u));
        }
    }
    if (ct_len > 0) {
        poly1305_update(&pst, ct, ct_len);
        if ((ct_len & 15u) != 0) {
            poly1305_update(&pst, zeros, 16u - (ct_len & 15u));
        }
    }
    uint8_t lens[16];
    store_le64(lens, (uint64_t)aad_len);
    store_le64(lens + 8, (uint64_t)ct_len);
    poly1305_update(&pst, lens, 16u);
    poly1305_final(&pst, tag);
    fips_zeroize(&pst, sizeof(pst));
    fips_zeroize(otk, sizeof(otk));
}

void fips_aead_chacha20_poly1305_seal(
    const uint8_t key[32], const uint8_t nonce[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *pt, size_t pt_len,
    uint8_t *ct, uint8_t tag[16]) {
    if (pt_len > 0) {
        fips_chacha20_xor(key, nonce, 1u, pt, ct, pt_len);
    }
    poly1305_aead_tag(key, nonce, aad, aad_len, ct, pt_len, tag);
}

int fips_aead_chacha20_poly1305_open(
    const uint8_t key[32], const uint8_t nonce[12],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t tag[16], uint8_t *pt) {
    uint8_t expected[16];
    poly1305_aead_tag(key, nonce, aad, aad_len, ct, ct_len, expected);
    int mismatch = fips_ct_memcmp(expected, tag, sizeof(expected));
    fips_zeroize(expected, sizeof(expected));
    if (mismatch != 0) {
        return -1;
    }
    if (ct_len > 0) {
        fips_chacha20_xor(key, nonce, 1u, ct, pt, ct_len);
    }
    return 0;
}
