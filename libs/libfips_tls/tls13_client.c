#include "tls13_client.h"
#include "rsa_verify.h"
#include "x25519.h"

#include <string.h>
#include <time.h>

#define HS_CLIENT_HELLO         1
#define HS_SERVER_HELLO         2
#define HS_NEW_SESSION_TICKET   4
#define HS_ENCRYPTED_EXTENSIONS 8
#define HS_CERTIFICATE         11
#define HS_CERTIFICATE_VERIFY  15
#define HS_FINISHED            20

#define CS_CHACHA20_POLY1305_SHA256 0x1303u
#define GROUP_X25519                0x001du
#define SIG_RSA_PSS_RSAE_SHA256     0x0804u
#define SIG_RSA_PKCS1_SHA256        0x0401u

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static void put_be24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 16) & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)(v & 0xffu);
}

static uint16_t get_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t get_be24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}

static int is_ipv4_literal(const char *s) {
    int dots = 0, digits = 0;
    for (const char *p = s; *p; p++) {
        if (*p == '.') { if (digits == 0) return 0; dots++; digits = 0; }
        else if (*p >= '0' && *p <= '9') { digits++; }
        else return 0;
    }
    return dots == 3 && digits > 0;
}

static void transcript_snapshot(const fips_sha256_ctx_t *t, uint8_t out[32]) {
    fips_sha256_ctx_t copy = *t;
    fips_sha256_final(&copy, out);
}

static int send_client_hello(fips_tls_conn_t *conn, const char *hostname,
                             const uint8_t client_pub[32]) {
    uint8_t msg[512];
    size_t p = 4; /* Reserve 4-byte handshake header */

    put_be16(msg + p, 0x0303u); p += 2; /* legacy_version */
    if (fips_tls_getrandom(msg + p, 32u) != 0) return FIPS_TLS_ERR_CRYPTO;
    p += 32;
    msg[p++] = 32u; /* legacy_session_id length */
    if (fips_tls_getrandom(msg + p, 32u) != 0) return FIPS_TLS_ERR_CRYPTO;
    p += 32;

    put_be16(msg + p, 2u); p += 2; /* cipher_suites len */
    put_be16(msg + p, CS_CHACHA20_POLY1305_SHA256); p += 2;
    msg[p++] = 1u; msg[p++] = 0u; /* legacy_compression_methods = {0} */

    size_t ext_len_pos = p;
    p += 2; /* Reserve extensions length */

    /* SNI extension (DNS names only per RFC 6066) */
    if (hostname && hostname[0] && !is_ipv4_literal(hostname)) {
        size_t hlen = strlen(hostname);
        if (hlen < 200u) {
            put_be16(msg + p, 0x0000u); p += 2;
            put_be16(msg + p, (uint16_t)(hlen + 5u)); p += 2;
            put_be16(msg + p, (uint16_t)(hlen + 3u)); p += 2;
            msg[p++] = 0u;
            put_be16(msg + p, (uint16_t)hlen); p += 2;
            memcpy(msg + p, hostname, hlen); p += hlen;
        }
    }

    /* supported_versions (0x002B): TLS 1.3 (0x0304) */
    put_be16(msg + p, 0x002bu); p += 2;
    put_be16(msg + p, 3u); p += 2;
    msg[p++] = 2u;
    put_be16(msg + p, 0x0304u); p += 2;

    /* supported_groups (0x000A): X25519 */
    put_be16(msg + p, 0x000au); p += 2;
    put_be16(msg + p, 4u); p += 2;
    put_be16(msg + p, 2u); p += 2;
    put_be16(msg + p, GROUP_X25519); p += 2;

    /* signature_algorithms (0x000D): RSA-PSS-SHA256, RSA-PKCS1-SHA256 */
    put_be16(msg + p, 0x000du); p += 2;
    put_be16(msg + p, 6u); p += 2;
    put_be16(msg + p, 4u); p += 2;
    put_be16(msg + p, SIG_RSA_PSS_RSAE_SHA256); p += 2;
    put_be16(msg + p, SIG_RSA_PKCS1_SHA256); p += 2;

    /* key_share (0x0033): X25519 client public key */
    put_be16(msg + p, 0x0033u); p += 2;
    put_be16(msg + p, 38u); p += 2;
    put_be16(msg + p, 36u); p += 2;
    put_be16(msg + p, GROUP_X25519); p += 2;
    put_be16(msg + p, 32u); p += 2;
    memcpy(msg + p, client_pub, 32u); p += 32;

    put_be16(msg + ext_len_pos, (uint16_t)(p - ext_len_pos - 2u));
    msg[0] = HS_CLIENT_HELLO;
    put_be24(msg + 1, (uint32_t)(p - 4u));

    fips_sha256_update(&conn->transcript, msg, p);
    if (fips_tls_send_plain_record(conn->fd, FIPS_TLS_CT_HANDSHAKE, 0x0301u, msg, p) != 0) {
        return FIPS_TLS_ERR_IO;
    }
    return FIPS_TLS_OK;
}

typedef struct {
    uint8_t buf[FIPS_TLS_MAX_RECORD * 2];
    size_t len;
    size_t pos;
} hs_stream_t;

static int hs_next_msg(fips_tls_conn_t *conn, hs_stream_t *hs,
                       uint8_t *msg_type, const uint8_t **raw_msg, size_t *raw_len) {
    for (;;) {
        if (hs->len - hs->pos >= 4u) {
            size_t body_len = get_be24(hs->buf + hs->pos + 1u);
            size_t total = 4u + body_len;
            if (total > sizeof(hs->buf)) return FIPS_TLS_ERR_PROTO;
            if (hs->len - hs->pos >= total) {
                *msg_type = hs->buf[hs->pos];
                *raw_msg = hs->buf + hs->pos;
                *raw_len = total;
                hs->pos += total;
                return FIPS_TLS_OK;
            }
        }
        if (hs->pos > 0) {
            size_t rem = hs->len - hs->pos;
            if (rem > 0) memmove(hs->buf, hs->buf + hs->pos, rem);
            hs->len = rem;
            hs->pos = 0;
        }
        uint8_t ct = 0;
        int n = fips_tls_recv_record(conn->fd, &conn->rx, &ct,
                                     hs->buf + hs->len, sizeof(hs->buf) - hs->len);
        if (n < 0) return FIPS_TLS_ERR_IO;
        if (ct == FIPS_TLS_CT_ALERT) return FIPS_TLS_ERR_PROTO;
        if (ct != FIPS_TLS_CT_HANDSHAKE) return FIPS_TLS_ERR_PROTO;
        hs->len += (size_t)n;
    }
}

static int parse_server_hello(const uint8_t *msg, size_t len, uint8_t server_pub[32]) {
    static const uint8_t HRR_MAGIC[32] = {
        0xcf,0x21,0xad,0x74,0xe5,0x9a,0x61,0x11,0xbe,0x1d,0x8c,0x02,0x1e,0x65,0xb8,0x91,
        0xc2,0xa2,0x11,0x16,0x7a,0xbb,0x8c,0x5e,0x07,0x9e,0x09,0xe2,0xc8,0xa8,0x33,0x9c
    };
    if (len < 44u || msg[0] != HS_SERVER_HELLO) return FIPS_TLS_ERR_PROTO;
    const uint8_t *p = msg + 4;
    const uint8_t *end = msg + len;
    if (get_be16(p) != 0x0303u) return FIPS_TLS_ERR_PROTO;
    p += 2;
    if (memcmp(p, HRR_MAGIC, 32u) == 0) return FIPS_TLS_ERR_PROTO;
    p += 32;
    if (p >= end) return FIPS_TLS_ERR_PROTO;
    size_t sid_len = *p++;
    if (p + sid_len + 3u > end) return FIPS_TLS_ERR_PROTO;
    p += sid_len;
    if (get_be16(p) != CS_CHACHA20_POLY1305_SHA256) return FIPS_TLS_ERR_PROTO;
    p += 2;
    if (*p++ != 0u) return FIPS_TLS_ERR_PROTO;
    if (p + 2u > end) return FIPS_TLS_ERR_PROTO;
    size_t ext_len = get_be16(p); p += 2;
    if (p + ext_len != end) return FIPS_TLS_ERR_PROTO;

    int got_ver = 0, got_ks = 0;
    while (p + 4u <= end) {
        uint16_t etype = get_be16(p);
        size_t elen = get_be16(p + 2);
        p += 4;
        if (p + elen > end) return FIPS_TLS_ERR_PROTO;
        if (etype == 0x002bu && elen == 2u && get_be16(p) == 0x0304u) {
            got_ver = 1;
        } else if (etype == 0x0033u && elen == 36u &&
                   get_be16(p) == GROUP_X25519 && get_be16(p + 2) == 32u) {
            memcpy(server_pub, p + 4, 32u);
            got_ks = 1;
        }
        p += elen;
    }
    return (got_ver && got_ks) ? FIPS_TLS_OK : FIPS_TLS_ERR_PROTO;
}

static int process_certificate_msg(const uint8_t *msg, size_t len, const char *hostname,
                                   const char *ca_path, int insecure, fips_rsa_pub_t *leaf_pub) {
    if (len < 8u || msg[0] != HS_CERTIFICATE) return FIPS_TLS_ERR_PROTO;
    const uint8_t *p = msg + 4;
    const uint8_t *end = msg + len;
    size_t ctx_len = *p++;
    if (p + ctx_len + 3u > end) return FIPS_TLS_ERR_PROTO;
    p += ctx_len;
    size_t list_len = get_be24(p); p += 3;
    if (p + list_len != end || list_len == 0) return FIPS_TLS_ERR_PROTO;

    static fips_x509_cert_t chain[4];
    size_t chain_len = 0;
    while (p < end && chain_len < 4u) {
        if (p + 3u > end) return FIPS_TLS_ERR_PROTO;
        size_t clen = get_be24(p); p += 3;
        if (p + clen + 2u > end) return FIPS_TLS_ERR_PROTO;
        if (fips_x509_parse(p, clen, &chain[chain_len]) != 0) return FIPS_TLS_ERR_CERT;
        chain_len++;
        p += clen;
        size_t ext_len = get_be16(p); p += 2;
        if (p + ext_len > end) return FIPS_TLS_ERR_PROTO;
        p += ext_len;
    }
    if (chain_len == 0) return FIPS_TLS_ERR_CERT;
    *leaf_pub = chain[0].pub;

    if (!insecure) {
        static fips_ca_store_t ca_store;
        const char *bundle = (ca_path && ca_path[0]) ? ca_path : "/etc/ssl/certs/ca-bundle.pem";
        if (fips_ca_store_load_pem_file(&ca_store, bundle) != 0) return FIPS_TLS_ERR_CERT;
        int64_t now_ep = (int64_t)time(NULL);
        if (fips_x509_verify_chain(chain, chain_len, &ca_store, hostname, now_ep) != 0) {
            return FIPS_TLS_ERR_CERT;
        }
    }
    return FIPS_TLS_OK;
}

static int verify_cert_verify_msg(const uint8_t *msg, size_t len,
                                  const uint8_t th_cert[32], const fips_rsa_pub_t *leaf_pub) {
    if (len < 8u || msg[0] != HS_CERTIFICATE_VERIFY) return FIPS_TLS_ERR_PROTO;
    uint16_t scheme = get_be16(msg + 4);
    size_t sig_len = get_be16(msg + 6);
    if (8u + sig_len != len || scheme != SIG_RSA_PSS_RSAE_SHA256) return FIPS_TLS_ERR_VERIFY;

    static const char LABEL[] = "TLS 1.3, server CertificateVerify";
    uint8_t content[64 + 34 + 32];
    memset(content, 0x20, 64u);
    memcpy(content + 64u, LABEL, 34u); /* includes trailing NUL */
    memcpy(content + 98u, th_cert, 32u);

    uint8_t digest[32];
    fips_sha256(content, sizeof(content), digest);
    if (fips_rsa_verify_pss_sha256(leaf_pub, digest, msg + 8, sig_len) != 0) {
        return FIPS_TLS_ERR_VERIFY;
    }
    return FIPS_TLS_OK;
}

int fips_tls_connect(fips_tls_conn_t *conn, int fd, const char *hostname,
                     const char *ca_path, int insecure) {
    memset(conn, 0, sizeof(*conn));
    conn->fd = fd;
    fips_sha256_init(&conn->transcript);

    uint8_t client_priv[32], client_pub[32], server_pub[32], shared[32];
    if (fips_tls_getrandom(client_priv, 32u) != 0) return FIPS_TLS_ERR_CRYPTO;
    if (fips_x25519_base(client_pub, client_priv) != 0) return FIPS_TLS_ERR_CRYPTO;

    int rc = send_client_hello(conn, hostname, client_pub);
    if (rc != FIPS_TLS_OK) return rc;

    static hs_stream_t hs;
    memset(&hs, 0, sizeof(hs));

    uint8_t mtype = 0;
    const uint8_t *msg = NULL;
    size_t mlen = 0;
    rc = hs_next_msg(conn, &hs, &mtype, &msg, &mlen);
    if (rc != FIPS_TLS_OK) return rc;
    rc = parse_server_hello(msg, mlen, server_pub);
    if (rc != FIPS_TLS_OK) return rc;
    fips_sha256_update(&conn->transcript, msg, mlen);

    if (fips_x25519(shared, client_priv, server_pub) != 0) return FIPS_TLS_ERR_CRYPTO;
    memset(client_priv, 0, sizeof(client_priv));

    /* RFC 8446 Section 7.1 Handshake Key Schedule */
    uint8_t zeros[32] = {0}, empty_hash[32], early_sec[32], derived[32], hs_sec[32];
    uint8_t th_sh[32], c_hs_sec[32], s_hs_sec[32];
    fips_sha256(NULL, 0, empty_hash);
    fips_hkdf_extract(zeros, 32u, zeros, 32u, early_sec);
    fips_derive_secret(early_sec, "derived", empty_hash, derived);
    fips_hkdf_extract(derived, 32u, shared, 32u, hs_sec);
    memset(shared, 0, sizeof(shared));

    transcript_snapshot(&conn->transcript, th_sh);
    fips_derive_secret(hs_sec, "c hs traffic", th_sh, c_hs_sec);
    fips_derive_secret(hs_sec, "s hs traffic", th_sh, s_hs_sec);
    fips_tls_set_traffic_keys(&conn->tx, c_hs_sec);
    fips_tls_set_traffic_keys(&conn->rx, s_hs_sec);

    /* EncryptedExtensions */
    rc = hs_next_msg(conn, &hs, &mtype, &msg, &mlen);
    if (rc != FIPS_TLS_OK || mtype != HS_ENCRYPTED_EXTENSIONS) return FIPS_TLS_ERR_PROTO;
    fips_sha256_update(&conn->transcript, msg, mlen);

    /* Certificate */
    rc = hs_next_msg(conn, &hs, &mtype, &msg, &mlen);
    if (rc != FIPS_TLS_OK || mtype != HS_CERTIFICATE) return FIPS_TLS_ERR_PROTO;
    fips_rsa_pub_t leaf_pub;
    rc = process_certificate_msg(msg, mlen, hostname, ca_path, insecure, &leaf_pub);
    if (rc != FIPS_TLS_OK) return rc;
    fips_sha256_update(&conn->transcript, msg, mlen);

    /* CertificateVerify */
    uint8_t th_cert[32];
    transcript_snapshot(&conn->transcript, th_cert);
    rc = hs_next_msg(conn, &hs, &mtype, &msg, &mlen);
    if (rc != FIPS_TLS_OK || mtype != HS_CERTIFICATE_VERIFY) return FIPS_TLS_ERR_PROTO;
    rc = verify_cert_verify_msg(msg, mlen, th_cert, &leaf_pub);
    if (rc != FIPS_TLS_OK) return rc;
    fips_sha256_update(&conn->transcript, msg, mlen);

    /* Server Finished */
    uint8_t th_cv[32], s_fin_key[32], exp_fin[32];
    transcript_snapshot(&conn->transcript, th_cv);
    rc = hs_next_msg(conn, &hs, &mtype, &msg, &mlen);
    if (rc != FIPS_TLS_OK || mtype != HS_FINISHED || mlen != 36u) return FIPS_TLS_ERR_PROTO;
    fips_hkdf_expand_label(s_hs_sec, "finished", NULL, 0, s_fin_key, 32u);
    fips_hmac_sha256(s_fin_key, 32u, th_cv, 32u, exp_fin);
    if (fips_ct_memcmp(exp_fin, msg + 4, 32u) != 0) return FIPS_TLS_ERR_VERIFY;
    fips_sha256_update(&conn->transcript, msg, mlen);

    /* Application Key Schedule + Client Finished */
    uint8_t th_sf[32], derived2[32], master_sec[32], c_app_sec[32], s_app_sec[32];
    transcript_snapshot(&conn->transcript, th_sf);
    fips_derive_secret(hs_sec, "derived", empty_hash, derived2);
    fips_hkdf_extract(derived2, 32u, zeros, 32u, master_sec);
    fips_derive_secret(master_sec, "c ap traffic", th_sf, c_app_sec);
    fips_derive_secret(master_sec, "s ap traffic", th_sf, s_app_sec);

    uint8_t c_fin_key[32], c_fin_msg[36];
    fips_hkdf_expand_label(c_hs_sec, "finished", NULL, 0, c_fin_key, 32u);
    c_fin_msg[0] = HS_FINISHED;
    put_be24(c_fin_msg + 1, 32u);
    fips_hmac_sha256(c_fin_key, 32u, th_sf, 32u, c_fin_msg + 4);
    if (fips_tls_send_enc_record(conn->fd, &conn->tx, FIPS_TLS_CT_HANDSHAKE, c_fin_msg, 36u) != 0) {
        return FIPS_TLS_ERR_IO;
    }

    fips_tls_set_traffic_keys(&conn->tx, c_app_sec);
    fips_tls_set_traffic_keys(&conn->rx, s_app_sec);
    conn->established = 1;
    return FIPS_TLS_OK;
}

ssize_t fips_tls_write(fips_tls_conn_t *conn, const void *buf, size_t len) {
    if (!conn || !conn->established) return -1;
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = (len - sent > FIPS_TLS_MAX_PLAINTEXT) ? FIPS_TLS_MAX_PLAINTEXT : (len - sent);
        if (fips_tls_send_enc_record(conn->fd, &conn->tx, FIPS_TLS_CT_APPDATA, p + sent, chunk) != 0) {
            return (sent > 0) ? (ssize_t)sent : -1;
        }
        sent += chunk;
    }
    return (ssize_t)sent;
}

ssize_t fips_tls_read(fips_tls_conn_t *conn, void *buf, size_t len) {
    if (!conn || !conn->established) return -1;
    if (conn->app_pos < conn->app_len) {
        size_t avail = conn->app_len - conn->app_pos;
        size_t take = (len < avail) ? len : avail;
        memcpy(buf, conn->app_buf + conn->app_pos, take);
        conn->app_pos += take;
        return (ssize_t)take;
    }
    if (conn->eof) return 0;

    for (;;) {
        uint8_t ct = 0;
        int n = fips_tls_recv_record(conn->fd, &conn->rx, &ct, conn->app_buf, sizeof(conn->app_buf));
        if (n < 0) {
            conn->eof = 1;
            return 0;
        }
        if (ct == FIPS_TLS_CT_HANDSHAKE) {
            continue; /* Post-handshake NewSessionTicket / KeyUpdate */
        }
        if (ct == FIPS_TLS_CT_ALERT) {
            conn->eof = 1;
            if (n >= 2 && conn->app_buf[1] == 0u) return 0; /* close_notify */
            return -1;
        }
        if (ct == FIPS_TLS_CT_APPDATA) {
            if (n == 0) continue;
            conn->app_pos = 0;
            conn->app_len = (size_t)n;
            size_t take = (len < conn->app_len) ? len : conn->app_len;
            memcpy(buf, conn->app_buf, take);
            conn->app_pos = take;
            return (ssize_t)take;
        }
    }
}

void fips_tls_close(fips_tls_conn_t *conn) {
    if (!conn) return;
    if (conn->established) {
        uint8_t alert[2] = {1u, 0u}; /* warning, close_notify */
        (void)fips_tls_send_enc_record(conn->fd, &conn->tx, FIPS_TLS_CT_ALERT, alert, 2u);
    }
    memset(conn, 0, sizeof(*conn));
}
