#include "tls13_record.h"
#include "chacha20_poly1305.h"
#include "sha256_hkdf.h"

#include <errno.h>
#include <string.h>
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

int fips_tls_set_traffic_keys(fips_tls_cipher_t *c, const uint8_t secret[32]) {
    if (fips_hkdf_expand_label(secret, "key", NULL, 0, c->key, 32u) != 0) return -1;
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
    if (!tx->active || len > FIPS_TLS_MAX_PLAINTEXT) return -1;
    static uint8_t pt[FIPS_TLS_MAX_PLAINTEXT + 1];
    static uint8_t ct[FIPS_TLS_MAX_PLAINTEXT + 1 + 16];
    if (len > 0) {
        memcpy(pt, data, len);
    }
    pt[len] = inner_ct;
    size_t inner_len = len + 1u;
    size_t enc_len = inner_len + 16u;

    uint8_t hdr[5];
    hdr[0] = FIPS_TLS_CT_APPDATA;
    hdr[1] = 0x03u;
    hdr[2] = 0x03u;
    hdr[3] = (uint8_t)(enc_len >> 8);
    hdr[4] = (uint8_t)(enc_len & 0xffu);

    uint8_t nonce[12];
    build_nonce(tx->iv, tx->seq, nonce);
    tx->seq++;

    fips_aead_chacha20_poly1305_seal(tx->key, nonce, hdr, 5u, pt, inner_len, ct, ct + inner_len);
    if (write_all(fd, hdr, 5u) != 0) return -1;
    if (write_all(fd, ct, enc_len) != 0) return -1;
    return 0;
}

int fips_tls_recv_record(int fd, fips_tls_cipher_t *rx, uint8_t *out_ct,
                         uint8_t *out_buf, size_t out_cap) {
    static uint8_t raw[FIPS_TLS_MAX_RECORD + 256];
    for (;;) {
        uint8_t hdr[5];
        if (read_exact(fd, hdr, 5u) != 0) return -1;
        uint8_t ct = hdr[0];
        size_t rlen = ((size_t)hdr[3] << 8) | hdr[4];
        if (rlen > sizeof(raw)) return -1;
        if (rlen > 0 && read_exact(fd, raw, rlen) != 0) return -1;

        /* RFC 8446 Section 5: ignore middlebox ChangeCipherSpec records. */
        if (ct == FIPS_TLS_CT_CCS && rlen == 1u && raw[0] == 0x01u) {
            continue;
        }

        if (!rx->active) {
            if (rlen > out_cap) return -1;
            if (rlen > 0) memcpy(out_buf, raw, rlen);
            *out_ct = ct;
            return (int)rlen;
        }

        if (ct == FIPS_TLS_CT_ALERT && rlen == 2u) {
            *out_ct = FIPS_TLS_CT_ALERT;
            if (out_cap < 2u) return -1;
            out_buf[0] = raw[0];
            out_buf[1] = raw[1];
            return 2;
        }

        if (ct != FIPS_TLS_CT_APPDATA || rlen < 17u) return -1;
        size_t inner_len = rlen - 16u;
        if (inner_len > out_cap) return -1;

        uint8_t nonce[12];
        build_nonce(rx->iv, rx->seq, nonce);
        rx->seq++;

        if (fips_aead_chacha20_poly1305_open(rx->key, nonce, hdr, 5u,
                                             raw, inner_len, raw + inner_len, out_buf) != 0) {
            return -1;
        }
        /* Strip trailing zero padding to find TLSInnerPlaintext content type. */
        while (inner_len > 0 && out_buf[inner_len - 1u] == 0) {
            inner_len--;
        }
        if (inner_len == 0) return -1;
        *out_ct = out_buf[inner_len - 1u];
        return (int)(inner_len - 1u);
    }
}
