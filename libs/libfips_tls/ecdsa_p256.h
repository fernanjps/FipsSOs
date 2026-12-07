#ifndef FIPS_TLS_ECDSA_P256_H
#define FIPS_TLS_ECDSA_P256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t x[32];
    uint8_t y[32];
} fips_ecdsa_p256_pub_t;

int fips_ecdsa_p256_parse_point(const uint8_t *sec1, size_t len, fips_ecdsa_p256_pub_t *out);

int fips_ecdsa_p256_verify_der(const fips_ecdsa_p256_pub_t *pub,
                               const uint8_t digest[32],
                               const uint8_t *der_sig, size_t der_len);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_TLS_ECDSA_P256_H */
