#ifndef FIPS_TLS13_CLIENT_H
#define FIPS_TLS13_CLIENT_H

#include "sha256_hkdf.h"
#include "tls13_record.h"
#include "x509_verify.h"

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define FIPS_TLS_OK               0
#define FIPS_TLS_ERR_IO          -1
#define FIPS_TLS_ERR_PROTO       -2
#define FIPS_TLS_ERR_CERT        -3
#define FIPS_TLS_ERR_VERIFY      -4
#define FIPS_TLS_ERR_CRYPTO      -5

typedef struct {
    int fd;
    int established;
    int eof;
    int last_err;
    fips_tls_cipher_t tx;
    fips_tls_cipher_t rx;
    fips_sha256_ctx_t transcript;
    uint8_t app_buf[FIPS_TLS_MAX_RECORD];
    size_t app_pos;
    size_t app_len;
    size_t ticket_remaining;
    size_t ticket_header_len;
    uint8_t ticket_header[4];
} fips_tls_conn_t;

/* Performs full RFC 8446 TLS 1.3 client handshake over connected TCP socket `fd`.
 * If `insecure == 0`, loads `ca_path` (or `/etc/ssl/certs/ca-bundle.pem` if NULL)
 * and verifies server certificate chain, validity, hostname/IP, and CertificateVerify. */
int fips_tls_connect(fips_tls_conn_t *conn, int fd, const char *hostname,
                     const char *ca_path, int insecure);

/* Writes plaintext bytes over an established TLS 1.3 connection. */
ssize_t fips_tls_write(fips_tls_conn_t *conn, const void *buf, size_t len);

/* Reads decrypted plaintext bytes; returns 0 on authenticated close_notify, <0 on error. */
ssize_t fips_tls_read(fips_tls_conn_t *conn, void *buf, size_t len);

/* Sends close_notify alert and wipes cryptographic state. */
void fips_tls_close(fips_tls_conn_t *conn);

#endif
