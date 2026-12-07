#include "tls13_record.h"
#include "aes_gcm.h"
#include "chacha20_poly1305.h"
#include "sha256_hkdf.h"

#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0x4000
#endif

static int write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static int read_exact(int fd, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(fd, buf + off, len - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

static void build_nonce(const uint8_t iv[12], uint64_t seq, uint8_t nonce[12]) {
    memcpy(nonce, iv, 12u);
    for (int i = 0; i < 8; i++) {
        nonce[11 - i] ^= (uint8_t)(seq >> (i * 8));
    }
}

static int traffic_limit_reached(const fips_tls_cipher_t *cipher) {
    /* RFC 8446 §5.5 limits AES-GCM records per key. This client does not rekey. */
    return cipher->seq == UINT64_MAX ||
        (cipher->cipher_suite == FIPS_TLS_CS_AES_128_GCM_SHA256 && cipher->seq >= (UINT64_C(1) << 24));
}

int fips_tls_set_traffic_keys(fips_tls_cipher_t *c, const uint8_t secret[32]) {
    size_t key_len = (c->cipher_suite == FIPS_TLS_CS_AES_128_GCM_SHA256) ? 16u : 32u;
    memset(c->key, 0, sizeof(c->key));
    if (fips_hkdf_expand_label(secret, "key", NULL, 0, c->key, key_len) != 0) return -1;
    if (fips_hkdf_expand_label(secret, "iv", NULL, 0, c->iv, 12u) != 0) return -1;
    c->seq = 0;
    c->active = 1;
    return 0;
}

int fips_tls_send_plain_record(int fd, uint8_t content_type, uint16_t legacy_ver,
                               const uint8_t *data, size_t len) {
    if (len > FIPS_TLS_MAX_PLAINTEXT) return -1;
    uint8_t hdr[5];
    hdr[0] = content_type;
    hdr[1] = (uint8_t)(legacy_ver >> 8);
    hdr[2] = (uint8_t)(legacy_ver & 0xffu);
    hdr[3] = (uint8_t)(len >> 8);
    hdr[4] = (uint8_t)(len & 0xffu);
    if (write_all(fd, hdr, 5u) != 0) return -1;
    if (len > 0 && write_all(fd, data, len) != 0) return -1;
    return 0;
}

int fips_tls_send_enc_record(int fd, fips_tls_cipher_t *tx, uint8_t inner_ct,
                             const uint8_t *data, size_t len) {
    if (!tx->active || len > FIPS_TLS_MAX_PLAINTEXT || traffic_limit_reached(tx)) return -1;
    size_t inner_len = len + 1u;
    size_t enc_len = inner_len + 16u;
    uint8_t *record = malloc(5u + enc_len);
    if (!record) return -1;
    uint8_t *body = record + 5;
    record[0] = FIPS_TLS_CT_APPDATA;
    record[1] = 0x03u;
    record[2] = 0x03u;
    record[3] = (uint8_t)(enc_len >> 8);
    record[4] = (uint8_t)enc_len;
    if (len != 0) memcpy(body, data, len);
    body[len] = inner_ct;

    uint8_t nonce[12];
    build_nonce(tx->iv, tx->seq++, nonce);
    if (tx->cipher_suite == FIPS_TLS_CS_AES_128_GCM_SHA256) {
        if (fips_aead_aes128_gcm_seal(tx->key, nonce, record, 5u, body, inner_len,
                                     body, body + inner_len) != 0) {
            fips_zeroize(nonce, sizeof(nonce));
            fips_zeroize(body, inner_len);
            free(record);
            return -1;
        }
    } else {
        fips_aead_chacha20_poly1305_seal(tx->key, nonce, record, 5u, body, inner_len,
                                        body, body + inner_len);
    }
    fips_zeroize(nonce, sizeof(nonce));
    int rc = write_all(fd, record, 5u + enc_len);
    free(record);
    return rc;
}

int fips_tls_recv_record(int fd, fips_tls_cipher_t *rx, uint8_t *out_ct,
                         uint8_t *out_buf, size_t out_cap) {
    for (;;) {
        uint8_t hdr[5];
        if (read_exact(fd, hdr, sizeof(hdr)) != 0) return -1;
        uint8_t ct = hdr[0];
        size_t rlen = ((size_t)hdr[3] << 8) | hdr[4];
        if (hdr[1] != 3u || hdr[2] != 3u) return -1;

        /* RFC 8446 permits this compatibility record before the peer's Finished. */
        if (ct == FIPS_TLS_CT_CCS && rx->allow_ccs && rlen == 1u) {
            uint8_t ccs;
            if (read_exact(fd, &ccs, 1u) != 0 || ccs != 1u) return -1;
            continue;
        }
        if (!rx->active) {
            if ((ct != FIPS_TLS_CT_HANDSHAKE && ct != FIPS_TLS_CT_ALERT) ||
                rlen == 0 || rlen > FIPS_TLS_MAX_PLAINTEXT || rlen > out_cap ||
                read_exact(fd, out_buf, rlen) != 0) return -1;
            *out_ct = ct;
            return (int)rlen;
        }

        if (ct != FIPS_TLS_CT_APPDATA || rlen < 17u || rlen > FIPS_TLS_MAX_RECORD ||
            traffic_limit_reached(rx)) return -1;
        uint8_t *raw = malloc(rlen);
        if (!raw) return -1;
        size_t inner_len = rlen - 16u;
        int rc = -1;
        if (read_exact(fd, raw, rlen) == 0) {
            uint8_t nonce[12];
            build_nonce(rx->iv, rx->seq++, nonce);
            int open_rc = (rx->cipher_suite == FIPS_TLS_CS_AES_128_GCM_SHA256)
                ? fips_aead_aes128_gcm_open(rx->key, nonce, hdr, sizeof(hdr),
                                            raw, inner_len, raw + inner_len, raw)
                : fips_aead_chacha20_poly1305_open(rx->key, nonce, hdr, sizeof(hdr),
                                                   raw, inner_len, raw + inner_len, raw);
            if (open_rc == 0) {
                while (inner_len > 0 && raw[inner_len - 1u] == 0) inner_len--;
                if (inner_len > 0) {
                    ct = raw[--inner_len];
                    if (inner_len <= FIPS_TLS_MAX_PLAINTEXT && inner_len <= out_cap &&
                        (ct == FIPS_TLS_CT_APPDATA ||
                         (ct == FIPS_TLS_CT_ALERT && inner_len == 2u) ||
                         (ct == FIPS_TLS_CT_HANDSHAKE && inner_len != 0))) {
                        memcpy(out_buf, raw, inner_len);
                        *out_ct = ct;
                        rc = (int)inner_len;
                    }
                }
            }
            fips_zeroize(nonce, sizeof(nonce));
        }
        fips_zeroize(raw, rlen);
        free(raw);
        return rc;
    }
}
