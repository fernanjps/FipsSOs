#ifndef FIPS_TLS_SHA256_HKDF_H
#define FIPS_TLS_SHA256_HKDF_H

#include <stddef.h>
#include <stdint.h>

#define FIPS_SHA256_DIGEST_SIZE 32
#define FIPS_SHA256_BLOCK_SIZE  64

typedef struct {
    uint32_t state[8];
    uint64_t total_bits;
    uint8_t buf[FIPS_SHA256_BLOCK_SIZE];
    size_t buf_len;
} fips_sha256_ctx_t;

void fips_sha256_init(fips_sha256_ctx_t *ctx);
void fips_sha256_update(fips_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void fips_sha256_final(fips_sha256_ctx_t *ctx, uint8_t out[FIPS_SHA256_DIGEST_SIZE]);
void fips_sha256(const uint8_t *data, size_t len, uint8_t out[FIPS_SHA256_DIGEST_SIZE]);

void fips_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *msg, size_t msg_len,
                      uint8_t out[FIPS_SHA256_DIGEST_SIZE]);

void fips_hkdf_extract(const uint8_t *salt, size_t salt_len,
                       const uint8_t *ikm, size_t ikm_len,
                       uint8_t prk[FIPS_SHA256_DIGEST_SIZE]);

int fips_hkdf_expand(const uint8_t prk[FIPS_SHA256_DIGEST_SIZE],
                     const uint8_t *info, size_t info_len,
                     uint8_t *okm, size_t okm_len);

/* RFC 8446 Section 7.1: HKDF-Expand-Label(Secret, Label, Context, Length) */
int fips_hkdf_expand_label(const uint8_t secret[FIPS_SHA256_DIGEST_SIZE],
                           const char *label,
                           const uint8_t *context, size_t context_len,
                           uint8_t *out, size_t out_len);

/* RFC 8446 Section 7.1: Derive-Secret(Secret, Label, Transcript-Hash) */
int fips_derive_secret(const uint8_t secret[FIPS_SHA256_DIGEST_SIZE],
                       const char *label,
                       const uint8_t transcript_hash[FIPS_SHA256_DIGEST_SIZE],
                       uint8_t out[FIPS_SHA256_DIGEST_SIZE]);

/* Constant-time byte comparison: returns 0 if equal, non-zero otherwise. */
void fips_zeroize(void *ptr, size_t len);
int fips_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);

/* Fill buffer with cryptographically secure random bytes via getrandom(2). */
int fips_tls_getrandom(uint8_t *buf, size_t len);

#endif
