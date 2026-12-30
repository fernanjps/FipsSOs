#include "chacha20_poly1305.h"
#include "tls13_record.h"
#include "x25519.h"
#include "x509_verify.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void decode_hex(const char *hex, uint8_t *buf, size_t len) {
    assert(strlen(hex) == len * 2u);
    for (size_t i = 0; i < len; i++) {
        unsigned byte;
        assert(sscanf(hex + i * 2u, "%2x", &byte) == 1);
        buf[i] = (uint8_t)byte;
    }
}

static void test_primitives(void) {
    uint8_t scalar[32], public_key[32], out[32], point[32] = {0};
    decode_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", scalar, 32);
    decode_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", public_key, 32);
    assert(fips_x25519_base(out, scalar) == 0 && memcmp(out, public_key, 32) == 0);
    assert(fips_x25519(out, scalar, point) != 0);
    point[0] = 1;
    assert(fips_x25519(out, scalar, point) != 0);

    uint8_t key[32] = {0}, nonce[12] = {0}, tag[16], ct[32];
    fips_aead_chacha20_poly1305_seal(key, nonce, NULL, 0, public_key, 32, ct, tag);
    assert(fips_aead_chacha20_poly1305_open(key, nonce, NULL, 0, ct, 32, tag, out) == 0);
    assert(memcmp(out, public_key, sizeof(out)) == 0);
    tag[15] ^= 1u;
    memset(out, 0, sizeof(out));
    assert(fips_aead_chacha20_poly1305_open(key, nonce, NULL, 0, ct, 32, tag, out) != 0);
    assert(memcmp(out, key, sizeof(out)) == 0);
}

static void test_records(void) {
    int fd[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
    uint8_t secret[32] = {0}, ct;
    fips_tls_cipher_t tx = {0}, rx = {0};
    assert(fips_tls_set_traffic_keys(&tx, secret) == 0);
    assert(fips_tls_set_traffic_keys(&rx, secret) == 0);
    static uint8_t plaintext[FIPS_TLS_MAX_PLAINTEXT], out[FIPS_TLS_MAX_PLAINTEXT];
    memset(plaintext, 'a', sizeof(plaintext));
    assert(fips_tls_send_enc_record(fd[0], &tx, FIPS_TLS_CT_APPDATA, plaintext, sizeof(plaintext)) == 0);
    assert(fips_tls_recv_record(fd[1], &rx, &ct, out, sizeof(out)) == FIPS_TLS_MAX_PLAINTEXT);
    assert(ct == FIPS_TLS_CT_APPDATA && memcmp(plaintext, out, sizeof(out)) == 0);
    tx.seq = UINT64_MAX;
    assert(fips_tls_send_enc_record(fd[0], &tx, FIPS_TLS_CT_APPDATA, plaintext, 1) != 0);
    assert(tx.seq == UINT64_MAX);
    const uint8_t oversized[5] = {FIPS_TLS_CT_APPDATA, 3, 3, 0x41, 0x01};
    assert(write(fd[0], oversized, sizeof(oversized)) == (ssize_t)sizeof(oversized));
    assert(fips_tls_recv_record(fd[1], &rx, &ct, out, sizeof(out)) < 0);
    rx.seq = UINT64_MAX;
    const uint8_t next_record[5] = {FIPS_TLS_CT_APPDATA, 3, 3, 0, 17};
    assert(write(fd[0], next_record, sizeof(next_record)) == (ssize_t)sizeof(next_record));
    assert(fips_tls_recv_record(fd[1], &rx, &ct, out, sizeof(out)) < 0);
    assert(rx.seq == UINT64_MAX);
    close(fd[0]);
    close(fd[1]);
}

static size_t load_der(const char *path, uint8_t *der, size_t cap) {
    FILE *file = fopen(path, "rb");
    assert(file);
    size_t len = fread(der, 1, cap, file);
    assert(feof(file) && len != 0);
    assert(fclose(file) == 0);
    return len;
}

static void test_certificates(const char *ca, const char *good, const char *wrong) {
    static fips_ca_store_t store;
    static uint8_t leaf[FIPS_X509_MAX_DER_LEN + 1], mismatch[FIPS_X509_MAX_DER_LEN + 1];
    fips_x509_cert_t cert;
    assert(fips_ca_store_load_pem_file(&store, ca) == 0);
    size_t len = load_der(good, leaf, sizeof(leaf));
    for (size_t i = 0; i < len; i++) assert(fips_x509_parse(leaf, i, &cert) != 0);
    assert(fips_x509_parse(leaf, sizeof(leaf), &cert) != 0);
    assert(fips_x509_parse(leaf, len, &cert) == 0);
    int64_t now = (int64_t)time(NULL);
    assert(fips_x509_verify_chain(&cert, 1, &store, "LOCALHOST", now) == 0);
    assert(fips_x509_verify_chain(&cert, 1, &store, "127.0.0.1", now) == 0);
    assert(fips_x509_verify_chain(&cert, 1, &store, "127.0.0.1", 0) != 0);
    len = load_der(wrong, mismatch, sizeof(mismatch));
    assert(fips_x509_parse(mismatch, len, &cert) == 0);
    assert(fips_x509_verify_chain(&cert, 1, &store, "other.invalid", now) == 0);
    assert(fips_x509_verify_chain(&cert, 1, &store, "192.0.2.7", now) == 0);
    assert(fips_x509_verify_chain(&cert, 1, &store, "localhost", now) != 0);
    assert(fips_x509_verify_chain(&cert, 1, &store, "10.0.2.2", now) != 0);
}

int main(int argc, char **argv) {
    assert(argc == 4);
    test_primitives();
    test_records();
    test_certificates(argv[1], argv[2], argv[3]);
    puts("[PASS] UBSan X25519, Poly1305 tag, TLS record limits and DNS/IPv4 SAN");
    return 0;
}
