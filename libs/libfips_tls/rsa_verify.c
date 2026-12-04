#include "rsa_verify.h"
#include "sha256_hkdf.h"

#include <string.h>

#define RSA_MAX_LIMBS (FIPS_RSA_MAX_BYTES / 4)

static void be_to_limbs(const uint8_t *be, size_t len, uint32_t *out, size_t limbs) {
    memset(out, 0, limbs * sizeof(uint32_t));
    for (size_t i = 0; i < len; i++) {
        size_t pos = len - 1u - i;
        out[i / 4u] |= (uint32_t)be[pos] << ((i % 4u) * 8u);
    }
}

static void limbs_to_be(const uint32_t *in, uint8_t *be, size_t len) {
    for (size_t i = 0; i < len; i++) {
        size_t pos = len - 1u - i;
        be[pos] = (uint8_t)(in[i / 4u] >> ((i % 4u) * 8u));
    }
}

static int cmp_limbs(const uint32_t *a, const uint32_t *b, size_t k) {
    for (size_t i = k; i > 0; i--) {
        if (a[i - 1u] != b[i - 1u]) {
            return (a[i - 1u] > b[i - 1u]) ? 1 : -1;
        }
    }
    return 0;
}

static void sub_limbs(uint32_t *a, const uint32_t *b, size_t k) {
    uint64_t borrow = 0;
    for (size_t i = 0; i < k; i++) {
        uint64_t diff = (uint64_t)a[i] - (uint64_t)b[i] - borrow;
        a[i] = (uint32_t)diff;
        borrow = (diff >> 63) & 1u;
    }
}

static uint32_t mont_n0inv(uint32_t n0) {
    uint32_t inv = 1u;
    for (int i = 0; i < 5; i++) {
        inv *= 2u - n0 * inv;
    }
    return (uint32_t)(0u - inv);
}

static void mont_mul(uint32_t *out, const uint32_t *a, const uint32_t *b,
                     const uint32_t *n, size_t k, uint32_t n0inv) {
    uint32_t t[RSA_MAX_LIMBS + 2];
    memset(t, 0, (k + 2u) * sizeof(uint32_t));

    for (size_t i = 0; i < k; i++) {
        uint64_t carry = 0;
        uint64_t ai = a[i];
        for (size_t j = 0; j < k; j++) {
            uint64_t v = (uint64_t)t[j] + ai * b[j] + carry;
            t[j] = (uint32_t)v;
            carry = v >> 32;
        }
        uint64_t hi = (uint64_t)t[k] + carry;
        t[k] = (uint32_t)hi;
        t[k + 1] = (uint32_t)((uint64_t)t[k + 1] + (hi >> 32));

        uint32_t u = t[0] * n0inv;
        carry = 0;
        for (size_t j = 0; j < k; j++) {
            uint64_t v = (uint64_t)t[j] + (uint64_t)u * n[j] + carry;
            t[j] = (uint32_t)v;
            carry = v >> 32;
        }
        hi = (uint64_t)t[k] + carry;
        t[k] = (uint32_t)hi;
        t[k + 1] = (uint32_t)((uint64_t)t[k + 1] + (hi >> 32));

        for (size_t j = 0; j <= k; j++) {
            t[j] = t[j + 1];
        }
        t[k + 1] = 0;
    }

    if (t[k] != 0 || cmp_limbs(t, n, k) >= 0) {
        sub_limbs(t, n, k);
    }
    memcpy(out, t, k * sizeof(uint32_t));
}

static void compute_r2(uint32_t *r2, const uint32_t *n, size_t k) {
    memset(r2, 0, k * sizeof(uint32_t));
    r2[0] = 1u;
    size_t bits = 2u * 32u * k;
    for (size_t i = 0; i < bits; i++) {
        uint32_t carry = 0;
        for (size_t j = 0; j < k; j++) {
            uint32_t next = r2[j] >> 31;
            r2[j] = (r2[j] << 1) | carry;
            carry = next;
        }
        if (carry || cmp_limbs(r2, n, k) >= 0) {
            sub_limbs(r2, n, k);
        }
    }
}

static int rsa_pub_op(const fips_rsa_pub_t *pub, const uint8_t *sig, size_t sig_len,
                      uint8_t *em_out) {
    if (!pub || pub->n_len < 128u || pub->n_len > FIPS_RSA_MAX_BYTES ||
        pub->e_len == 0 || pub->e_len > sizeof(pub->e) || sig_len != pub->n_len) {
        return -1;
    }
    if (pub->n[0] == 0 || pub->e[0] == 0 ||
        (pub->e_len == 1u && pub->e[0] < 3u) || !(pub->e[pub->e_len - 1u] & 1u)) return -1;
    if ((pub->n[pub->n_len - 1u] & 1u) == 0) {
        return -1; /* Modulus must be odd */
    }
    size_t k = (pub->n_len + 3u) / 4u;
    uint32_t n[RSA_MAX_LIMBS], s[RSA_MAX_LIMBS], r2[RSA_MAX_LIMBS];
    uint32_t base[RSA_MAX_LIMBS], acc[RSA_MAX_LIMBS], one[RSA_MAX_LIMBS], tmp[RSA_MAX_LIMBS];

    be_to_limbs(pub->n, pub->n_len, n, k);
    be_to_limbs(sig, sig_len, s, k);
    if (cmp_limbs(s, n, k) >= 0) {
        return -1;
    }

    uint32_t n0inv = mont_n0inv(n[0]);
    compute_r2(r2, n, k);
    memset(one, 0, k * sizeof(uint32_t));
    one[0] = 1u;

    mont_mul(base, s, r2, n, k, n0inv);
    mont_mul(acc, one, r2, n, k, n0inv);

    for (size_t byte_i = 0; byte_i < pub->e_len; byte_i++) {
        uint8_t eb = pub->e[byte_i];
        for (int bit = 7; bit >= 0; bit--) {
            mont_mul(tmp, acc, acc, n, k, n0inv);
            memcpy(acc, tmp, k * sizeof(uint32_t));
            if ((eb >> bit) & 1u) {
                mont_mul(tmp, acc, base, n, k, n0inv);
                memcpy(acc, tmp, k * sizeof(uint32_t));
            }
        }
    }

    mont_mul(tmp, acc, one, n, k, n0inv);
    limbs_to_be(tmp, em_out, pub->n_len);
    return 0;
}

static void mgf1_sha256_xor(const uint8_t seed[32], uint8_t *buf, size_t len) {
    uint8_t inp[36];
    memcpy(inp, seed, 32u);
    uint32_t ctr = 0;
    size_t off = 0;
    while (off < len) {
        inp[32] = (uint8_t)(ctr >> 24);
        inp[33] = (uint8_t)(ctr >> 16);
        inp[34] = (uint8_t)(ctr >> 8);
        inp[35] = (uint8_t)ctr;
        uint8_t h[32];
        fips_sha256(inp, 36u, h);
        size_t n = (len - off < 32u) ? (len - off) : 32u;
        for (size_t i = 0; i < n; i++) {
            buf[off + i] ^= h[i];
        }
        off += n;
        ctr++;
    }
}

static size_t rsa_mod_bits(const fips_rsa_pub_t *pub) {
    size_t i = 0;
    while (i < pub->n_len && pub->n[i] == 0) i++;
    if (i == pub->n_len) return 0;
    uint8_t top = pub->n[i];
    size_t bits = (pub->n_len - i - 1u) * 8u;
    while (top > 0) {
        bits++;
        top >>= 1;
    }
    return bits;
}

int fips_rsa_verify_pss_sha256(const fips_rsa_pub_t *pub,
                               const uint8_t digest[32],
                               const uint8_t *sig, size_t sig_len) {
    uint8_t em[FIPS_RSA_MAX_BYTES];
    if (rsa_pub_op(pub, sig, sig_len, em) != 0) {
        return -1;
    }
    size_t mod_bits = rsa_mod_bits(pub);
    if (mod_bits < 512u) {
        return -1;
    }
    size_t em_bits = mod_bits - 1u;
    size_t em_len = (em_bits + 7u) / 8u;
    if (em_len < 66u || em_len > pub->n_len) {
        return -1;
    }
    const uint8_t *em_p = em + (pub->n_len - em_len);
    for (size_t i = 0; i < pub->n_len - em_len; i++) {
        if (em[i] != 0) return -1;
    }
    if (em_p[em_len - 1u] != 0xbcu) {
        return -1;
    }

    size_t db_len = em_len - 33u;
    uint8_t db[FIPS_RSA_MAX_BYTES];
    memcpy(db, em_p, db_len);
    const uint8_t *h = em_p + db_len;

    unsigned top_zero_bits = (unsigned)(8u * em_len - em_bits);
    if (top_zero_bits > 0) {
        uint8_t top_mask = (uint8_t)(0xffu << (8u - top_zero_bits));
        if ((db[0] & top_mask) != 0) {
            return -1;
        }
    }

    mgf1_sha256_xor(h, db, db_len);
    if (top_zero_bits > 0) {
        db[0] &= (uint8_t)(0xffu >> top_zero_bits);
    }

    size_t ps_len = db_len - 32u - 1u;
    for (size_t i = 0; i < ps_len; i++) {
        if (db[i] != 0x00u) return -1;
    }
    if (db[ps_len] != 0x01u) {
        return -1;
    }

    uint8_t m_prime[8 + 32 + 32];
    memset(m_prime, 0, 8u);
    memcpy(m_prime + 8u, digest, 32u);
    memcpy(m_prime + 40u, db + ps_len + 1u, 32u);
    uint8_t h_prime[32];
    fips_sha256(m_prime, sizeof(m_prime), h_prime);
    return fips_ct_memcmp(h, h_prime, 32u) == 0 ? 0 : -1;
}

int fips_rsa_verify_pkcs1_sha256(const fips_rsa_pub_t *pub,
                                 const uint8_t digest[32],
                                 const uint8_t *sig, size_t sig_len) {
    static const uint8_t SHA256_DER_PREFIX[19] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86,
        0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
        0x00, 0x04, 0x20
    };
    uint8_t em[FIPS_RSA_MAX_BYTES];
    if (rsa_pub_op(pub, sig, sig_len, em) != 0) {
        return -1;
    }
    size_t t_len = sizeof(SHA256_DER_PREFIX) + 32u;
    if (pub->n_len < t_len + 11u) {
        return -1;
    }
    if (em[0] != 0x00u || em[1] != 0x01u) {
        return -1;
    }
    size_t ps_end = pub->n_len - t_len - 1u;
    for (size_t i = 2u; i < ps_end; i++) {
        if (em[i] != 0xffu) return -1;
    }
    if (em[ps_end] != 0x00u) {
        return -1;
    }
    if (fips_ct_memcmp(em + ps_end + 1u, SHA256_DER_PREFIX, sizeof(SHA256_DER_PREFIX)) != 0) {
        return -1;
    }
    return fips_ct_memcmp(em + ps_end + 1u + sizeof(SHA256_DER_PREFIX), digest, 32u) == 0 ? 0 : -1;
}
