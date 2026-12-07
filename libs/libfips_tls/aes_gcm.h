#ifndef FIPS_TLS_AES_GCM_H
#define FIPS_TLS_AES_GCM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return 0 on success or -1 on invalid input. Input and output may be the same buffer. */
int fips_aead_aes128_gcm_seal(const uint8_t key[16], const uint8_t nonce[12],
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *ct, uint8_t tag[16]);

int fips_aead_aes128_gcm_open(const uint8_t key[16], const uint8_t nonce[12],
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *ct, size_t ct_len,
                              const uint8_t tag[16], uint8_t *pt);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_TLS_AES_GCM_H */
