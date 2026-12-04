#ifndef FIPS_TLS_X25519_H
#define FIPS_TLS_X25519_H

#include <stdint.h>

#define FIPS_X25519_KEY_SIZE 32

/* RFC 7748 X25519 Diffie-Hellman scalar multiplication (constant-time).
 * Returns 0 on success, -1 if the resulting shared secret is all-zero. */
int fips_x25519(uint8_t out[FIPS_X25519_KEY_SIZE],
                const uint8_t scalar[FIPS_X25519_KEY_SIZE],
                const uint8_t point[FIPS_X25519_KEY_SIZE]);

/* Derives public key from 32-byte secret key using base point u = 9. */
int fips_x25519_base(uint8_t pub[FIPS_X25519_KEY_SIZE],
                     const uint8_t priv[FIPS_X25519_KEY_SIZE]);

#endif
