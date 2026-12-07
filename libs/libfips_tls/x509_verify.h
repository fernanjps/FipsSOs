#ifndef FIPS_TLS_X509_VERIFY_H
#define FIPS_TLS_X509_VERIFY_H

#include "ecdsa_p256.h"
#include "rsa_verify.h"
#include <stddef.h>
#include <stdint.h>

#define FIPS_X509_MAX_SANS      16
#define FIPS_X509_MAX_DNS_LEN   254
#define FIPS_X509_MAX_CA_CERTS  24
#define FIPS_X509_MAX_DER_LEN   4096
#define FIPS_X509_MAX_CHAIN     4

typedef enum {
    FIPS_SIG_UNKNOWN = 0,
    FIPS_SIG_RSA_PKCS1_SHA256 = 1,
    FIPS_SIG_RSA_PSS_SHA256 = 2,
    FIPS_SIG_ECDSA_SHA256 = 3
} fips_x509_sig_alg_t;

typedef enum {
    FIPS_KEY_NONE = 0,
    FIPS_KEY_RSA = 1,
    FIPS_KEY_EC_P256 = 2
} fips_x509_key_type_t;

typedef struct {
    const uint8_t *tbs_der;
    size_t tbs_len;
    const uint8_t *issuer_der;
    size_t issuer_len;
    const uint8_t *subject_der;
    size_t subject_len;
    const uint8_t *sig_bytes;
    size_t sig_len;
    fips_x509_sig_alg_t sig_alg;
    fips_x509_key_type_t key_type;
    fips_rsa_pub_t pub;
    fips_ecdsa_p256_pub_t ec_pub;
    int64_t not_before;
    int64_t not_after;
    char san_dns[FIPS_X509_MAX_SANS][FIPS_X509_MAX_DNS_LEN];
    size_t san_dns_count;
    uint8_t san_ip4[FIPS_X509_MAX_SANS][4];
    size_t san_ip4_count;
    int has_san;
    int has_constraints;
    int is_ca;
    int path_len;
    int has_key_usage;
    uint8_t key_usage;
    int has_eku;
    int server_auth;
} fips_x509_cert_t;

typedef struct {
    uint8_t der_buf[FIPS_X509_MAX_CA_CERTS][FIPS_X509_MAX_DER_LEN];
    size_t der_len[FIPS_X509_MAX_CA_CERTS];
    fips_x509_cert_t certs[FIPS_X509_MAX_CA_CERTS];
    size_t count;
} fips_ca_store_t;

int fips_x509_parse(const uint8_t *der, size_t len, fips_x509_cert_t *out);
int fips_ca_store_load_pem_file(fips_ca_store_t *store, const char *path);
int fips_ca_store_append_pem_file(fips_ca_store_t *store, const char *path);
int fips_x509_verify_sig(const fips_x509_cert_t *child, const fips_x509_cert_t *issuer);
int fips_x509_match_host(const fips_x509_cert_t *cert, const char *hostname);
int fips_x509_verify_chain(const fips_x509_cert_t *chain, size_t chain_len,
                           const fips_ca_store_t *ca_store, const char *hostname,
                           int64_t now_epoch);

#endif
