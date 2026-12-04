#ifndef FIPS_TLS_RSA_VERIFY_H
#define FIPS_TLS_RSA_VERIFY_H

#include <stddef.h>
#include <stdint.h>

#define FIPS_RSA_MAX_BYTES 512 /* Up to 4096-bit RSA moduli */

typedef struct {
    uint8_t n[FIPS_RSA_MAX_BYTES];
    size_t n_len;
    uint8_t e[16];
    size_t e_len;
} fips_rsa_pub_t;

/* Verify RSASSA-PSS with SHA-256 and MGF1-SHA256 (salt length = 32). Returns 0 if valid. */
int fips_rsa_verify_pss_sha256(const fips_rsa_pub_t *pub,
                               const uint8_t digest[32],
                               const uint8_t *sig, size_t sig_len);

/* Verify RSASSA-PKCS1-v1_5 with SHA-256. Returns 0 if valid. */
int fips_rsa_verify_pkcs1_sha256(const fips_rsa_pub_t *pub,
                                 const uint8_t digest[32],
                                 const uint8_t *sig, size_t sig_len);

#endif
