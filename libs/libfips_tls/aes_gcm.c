#include "aes_gcm.h"
#include "sha256_hkdf.h"

#include <string.h>

static const uint8_t AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t RCON[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ (((x >> 7) & 1u) * 0x1bu));
}

static void aes128_expand_key(const uint8_t key[16], uint8_t rk[176]) {
    memcpy(rk, key, 16u);
    for (unsigned i = 4; i < 44; i++) {
        uint8_t t[4];
        memcpy(t, rk + (i - 1u) * 4u, 4u);
        if ((i & 3u) == 0u) {
            uint8_t tmp = t[0];
            t[0] = (uint8_t)(AES_SBOX[t[1]] ^ RCON[i >> 2]);
            t[1] = AES_SBOX[t[2]];
            t[2] = AES_SBOX[t[3]];
            t[3] = AES_SBOX[tmp];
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
    for (unsigned i = 0; i < 16; i++) t[i] = AES_SBOX[s[i]];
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
    while (off + 16u <= len) {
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

void fips_aead_aes128_gcm_seal(const uint8_t key[16], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *ct, uint8_t tag[16]) {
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
}

int fips_aead_aes128_gcm_open(const uint8_t key[16], const uint8_t nonce[12],
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *ct, size_t ct_len,
                              const uint8_t tag[16], uint8_t *pt) {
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
