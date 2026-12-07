#ifndef FIPS_TLS13_RECORD_H
#define FIPS_TLS13_RECORD_H

#include <stddef.h>
#include <stdint.h>

#define FIPS_TLS_CT_CCS        20
#define FIPS_TLS_CT_ALERT      21
#define FIPS_TLS_CT_HANDSHAKE  22
#define FIPS_TLS_CT_APPDATA    23

#define FIPS_TLS_MAX_PLAINTEXT 16384
#define FIPS_TLS_MAX_RECORD    (FIPS_TLS_MAX_PLAINTEXT + 256)

#define FIPS_TLS_CS_AES_128_GCM_SHA256       0x1301u
#define FIPS_TLS_CS_CHACHA20_POLY1305_SHA256 0x1303u

typedef struct {
    uint8_t key[32];
    uint8_t iv[12];
    uint64_t seq;
    uint16_t cipher_suite;
    int active;
    int allow_ccs;
} fips_tls_cipher_t;

int fips_tls_set_traffic_keys(fips_tls_cipher_t *c, const uint8_t secret[32]);

int fips_tls_send_plain_record(int fd, uint8_t content_type, uint16_t legacy_ver,
                               const uint8_t *data, size_t len);

int fips_tls_send_enc_record(int fd, fips_tls_cipher_t *tx, uint8_t inner_ct,
                             const uint8_t *data, size_t len);

/* Reads one TLS record (plaintext or decrypted if rx->active).
 * Transparently skips middlebox ChangeCipherSpec records.
 * Returns payload length >= 0, or -1 on error / EOF. */
int fips_tls_recv_record(int fd, fips_tls_cipher_t *rx, uint8_t *out_ct,
                         uint8_t *out_buf, size_t out_cap);

#endif
