#include "aes_gcm.h"
#include "sha256_hkdf.h"

#include <string.h>

static const uint8_t RCON[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ (((x >> 7) & 1u) * 0x1bu));
}

static uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t product = 0;
    for (unsigned bit = 0; bit < 8; bit++) {
        product ^= (uint8_t)(a & (0u - (b & 1u)));
        a = xtime(a);
        b >>= 1;
    }
    return product;
}

static uint8_t gf_square(uint8_t x) {
    /* x^(2i) modulo the AES polynomial for each input bit i. */
    static const uint8_t basis[8] = {0x01, 0x04, 0x10, 0x40, 0x1b, 0x6c, 0xab, 0x9a};
    uint8_t square = 0;
    for (unsigned bit = 0; bit < 8; bit++) {
        square ^= (uint8_t)(basis[bit] & (0u - ((x >> bit) & 1u)));
    }
    return square;
}

static uint8_t aes_sub_byte(uint8_t x) {
    /* Inversion as x^254 in GF(2^8), then the FIPS 197 affine transform. */
    uint8_t x2 = gf_square(x);
    uint8_t x3 = gf_mul(x2, x);
    uint8_t x12 = gf_square(gf_square(x3));
    uint8_t x15 = gf_mul(x12, x3);
    uint8_t x240 = gf_square(gf_square(gf_square(gf_square(x15))));
    uint8_t inv = gf_mul(gf_mul(x240, x12), x2);
    uint32_t rotate = ((uint32_t)inv << 8) | inv;
    return (uint8_t)(inv ^ (rotate >> 7) ^ (rotate >> 6) ^ (rotate >> 5) ^ (rotate >> 4) ^ 0x63u);
}

static void aes128_expand_key(const uint8_t key[16], uint8_t rk[176]) {
    memcpy(rk, key, 16u);
    for (unsigned i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, rk + (i - 1u) * 4u, 4u);
        if ((i & 3u) == 0u) {
            uint8_t tmp = t[0];
            t[0] = (uint8_t)(aes_sub_byte(t[1]) ^ RCON[i >> 2]);
            t[1] = aes_sub_byte(t[2]);
            t[2] = aes_sub_byte(t[3]);
            t[3] = aes_sub_byte(tmp);
        }
        for (unsigned j = 0; j < 4; j++) {
            rk[i * 4u + j] = (uint8_t)(rk[(i - 4u) * 4u + j] ^ t[j]);
        }
    }
}

static void aes_add_round_key(uint8_t s[16], const uint8_t *rk) {
    for (unsigned i = 0; i < 16; i++) s[i] ^= rk[i];
}

static void aes_sub_shift(uint8_t s[16]) {
    uint8_t t[16];
    for (unsigned i = 0; i < 16; i++) t[i] = aes_sub_byte(s[i]);
    s[0]  = t[0];  s[1]  = t[5];  s[2]  = t[10]; s[3]  = t[15];
    s[4]  = t[4];  s[5]  = t[9];  s[6]  = t[14]; s[7]  = t[3];
    s[8]  = t[8];  s[9]  = t[13]; s[10] = t[2];  s[11] = t[7];
    s[12] = t[12]; s[13] = t[1];  s[14] = t[6];  s[15] = t[11];
}

static void aes_mix_columns(uint8_t s[16]) {
    for (unsigned c = 0; c < 4; c++) {
        uint8_t *col = s + c * 4u;
        uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
        uint8_t all = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
        col[0] = (uint8_t)(a0 ^ all ^ xtime((uint8_t)(a0 ^ a1)));
        col[1] = (uint8_t)(a1 ^ all ^ xtime((uint8_t)(a1 ^ a2)));
        col[2] = (uint8_t)(a2 ^ all ^ xtime((uint8_t)(a2 ^ a3)));
        col[3] = (uint8_t)(a3 ^ all ^ xtime((uint8_t)(a3 ^ a0)));
    }
}

static void aes128_encrypt_block(const uint8_t rk[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16];
    memcpy(s, in, 16u);
    aes_add_round_key(s, rk);
    for (unsigned r = 1; r < 10; r++) {
        aes_sub_shift(s);
        aes_mix_columns(s);
        aes_add_round_key(s, rk + r * 16u);
    }
    aes_sub_shift(s);
    aes_add_round_key(s, rk + 160u);
    memcpy(out, s, 16u);
    fips_zeroize(s, sizeof(s));
}

static void ghash_mul(const uint8_t x[16], const uint8_t y[16], uint8_t out[16]) {
    uint8_t z[16] = {0};
    uint8_t v[16];
    memcpy(v, y, 16u);
    for (unsigned i = 0; i < 16; i++) {
        for (unsigned bit = 0; bit < 8; bit++) {
            uint8_t xi = (uint8_t)((x[i] >> (7u - bit)) & 1u);
            uint8_t mask = (uint8_t)(0u - xi);
            for (unsigned k = 0; k < 16; k++) z[k] ^= (uint8_t)(v[k] & mask);

            uint8_t lsb = (uint8_t)(v[15] & 1u);
            for (unsigned k = 15; k > 0; k--) {
                v[k] = (uint8_t)((v[k] >> 1) | ((v[k - 1] & 1u) << 7));
            }
            v[0] >>= 1;
            v[0] ^= (uint8_t)(lsb * 0xe1u);
        }
    }
    memcpy(out, z, 16u);
}

static void ghash_update(const uint8_t h[16], uint8_t acc[16], const uint8_t *data, size_t len) {
    size_t off = 0;
    while (len - off >= 16u) {
        for (unsigned i = 0; i < 16; i++) acc[i] ^= data[off + i];
        ghash_mul(acc, h, acc);
        off += 16u;
    }
    if (off < len) {
        size_t rem = len - off;
        for (size_t i = 0; i < rem; i++) acc[i] ^= data[off + i];
        ghash_mul(acc, h, acc);
    }
}

static void put_be64(uint8_t out[8], uint64_t v) {
    for (unsigned i = 0; i < 8; i++) {
        out[7u - i] = (uint8_t)((v >> (i * 8u)) & 0xffu);
    }
}

static void inc_be32(uint8_t ctr[16]) {
    for (int i = 15; i >= 12; i--) {
        if (++ctr[i] != 0) break;
    }
}

static void gctr(const uint8_t rk[176], const uint8_t icb[16],
                 const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t cb[16], ks[16];
    memcpy(cb, icb, 16u);
    size_t off = 0;
    while (off < len) {
        aes128_encrypt_block(rk, cb, ks);
        size_t chunk = (len - off > 16u) ? 16u : (len - off);
        for (size_t i = 0; i < chunk; i++) {
            out[off + i] = (uint8_t)(in[off + i] ^ ks[i]);
        }
        inc_be32(cb);
        off += chunk;
    }
    fips_zeroize(cb, sizeof(cb));
    fips_zeroize(ks, sizeof(ks));
}

static void gcm_compute_tag(const uint8_t rk[176], const uint8_t j0[16],
                            const uint8_t *aad, size_t aad_len,
                            const uint8_t *ct, size_t ct_len, uint8_t tag[16]) {
    uint8_t h[16] = {0}, s[16] = {0}, len_blk[16], ek0[16];
    aes128_encrypt_block(rk, h, h);
    ghash_update(h, s, aad, aad_len);
    ghash_update(h, s, ct, ct_len);
    put_be64(len_blk, (uint64_t)aad_len * 8u);
    put_be64(len_blk + 8, (uint64_t)ct_len * 8u);
    ghash_update(h, s, len_blk, 16u);
    aes128_encrypt_block(rk, j0, ek0);
    for (unsigned i = 0; i < 16; i++) tag[i] = (uint8_t)(s[i] ^ ek0[i]);
    fips_zeroize(h, sizeof(h));
    fips_zeroize(s, sizeof(s));
    fips_zeroize(ek0, sizeof(ek0));
}

static int gcm_valid_lengths(size_t aad_len, size_t text_len) {
    /* SP 800-38D §5.2.1.1 limits AAD to 2^64-1 bits and plaintext to 2^39-256 bits. */
    return aad_len <= UINT64_MAX / 8u && text_len <= (UINT64_C(1) << 36) - 32u;
}

int fips_aead_aes128_gcm_seal(const uint8_t key[16], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *ct, uint8_t tag[16]) {
    if (!key || !nonce || !tag || (aad_len && !aad) || (pt_len && (!pt || !ct)) ||
        !gcm_valid_lengths(aad_len, pt_len)) return -1;
    uint8_t rk[176], j0[16], icb[16];
    aes128_expand_key(key, rk);
    memcpy(j0, nonce, 12u);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    memcpy(icb, j0, 16u);
    inc_be32(icb);
    if (pt_len > 0) gctr(rk, icb, pt, pt_len, ct);
    gcm_compute_tag(rk, j0, aad, aad_len, ct, pt_len, tag);
    fips_zeroize(rk, sizeof(rk));
    fips_zeroize(j0, sizeof(j0));
    fips_zeroize(icb, sizeof(icb));
    return 0;
}

int fips_aead_aes128_gcm_open(const uint8_t key[16], const uint8_t nonce[12],
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *ct, size_t ct_len,
                              const uint8_t tag[16], uint8_t *pt) {
    if (!key || !nonce || !tag || (aad_len && !aad) || (ct_len && (!ct || !pt)) ||
        !gcm_valid_lengths(aad_len, ct_len)) return -1;
    uint8_t rk[176], j0[16], icb[16], expected[16];
    aes128_expand_key(key, rk);
    memcpy(j0, nonce, 12u);
    j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    gcm_compute_tag(rk, j0, aad, aad_len, ct, ct_len, expected);
    if (fips_ct_memcmp(expected, tag, 16u) != 0) {
        fips_zeroize(rk, sizeof(rk));
        fips_zeroize(j0, sizeof(j0));
        fips_zeroize(expected, sizeof(expected));
        return -1;
    }
    memcpy(icb, j0, 16u);
    inc_be32(icb);
    if (ct_len > 0) gctr(rk, icb, ct, ct_len, pt);
    fips_zeroize(rk, sizeof(rk));
    fips_zeroize(j0, sizeof(j0));
    fips_zeroize(icb, sizeof(icb));
    fips_zeroize(expected, sizeof(expected));
    return 0;
}
