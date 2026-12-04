#ifndef FIPS_TLS_CHACHA20_POLY1305_H
#define FIPS_TLS_CHACHA20_POLY1305_H

#include <stddef.h>
#include <stdint.h>

#define FIPS_CHACHA20_KEY_SIZE   32
#define FIPS_CHACHA20_NONCE_SIZE 12
#define FIPS_POLY1305_TAG_SIZE   16

void fips_chacha20_xor(const uint8_t key[FIPS_CHACHA20_KEY_SIZE],
                       const uint8_t nonce[FIPS_CHACHA20_NONCE_SIZE],
                       uint32_t counter,
                       const uint8_t *in, uint8_t *out, size_t len);

/* RFC 8439 AEAD_CHACHA20_POLY1305: encrypts `pt` into `ct` and writes 16-byte `tag`. */
void fips_aead_chacha20_poly1305_seal(
    const uint8_t key[FIPS_CHACHA20_KEY_SIZE],
    const uint8_t nonce[FIPS_CHACHA20_NONCE_SIZE],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *pt, size_t pt_len,
    uint8_t *ct, uint8_t tag[FIPS_POLY1305_TAG_SIZE]);

/* RFC 8439 AEAD_CHACHA20_POLY1305: verifies `tag` in constant time; returns 0 on success. */
int fips_aead_chacha20_poly1305_open(
    const uint8_t key[FIPS_CHACHA20_KEY_SIZE],
    const uint8_t nonce[FIPS_CHACHA20_NONCE_SIZE],
    const uint8_t *aad, size_t aad_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t tag[FIPS_POLY1305_TAG_SIZE],
    uint8_t *pt);

#endif
