#include "tls13_client.h"
#include "rsa_verify.h"
#include "x25519.h"

#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <time.h>

#define HS_CLIENT_HELLO         1
#define HS_SERVER_HELLO         2
#define HS_NEW_SESSION_TICKET   4
#define HS_ENCRYPTED_EXTENSIONS 8
#define HS_CERTIFICATE         11
#define HS_CERTIFICATE_VERIFY  15
#define HS_FINISHED            20

#define CS_AES_128_GCM_SHA256       0x1301u
#define CS_CHACHA20_POLY1305_SHA256 0x1303u
#define GROUP_X25519                0x001du
#define SIG_ECDSA_SECP256R1_SHA256  0x0403u
#define SIG_RSA_PSS_RSAE_SHA256     0x0804u
#define SIG_RSA_PKCS1_SHA256        0x0401u

typedef struct {
    fips_x509_key_type_t type;
    fips_rsa_pub_t rsa;
    fips_ecdsa_p256_pub_t ec;
} leaf_key_t;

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

static void transcript_snapshot(const fips_sha256_ctx_t *t, uint8_t out[32]) {
    fips_sha256_ctx_t copy = *t;
    fips_sha256_final(&copy, out);
}

static int send_client_hello(fips_tls_conn_t *conn, const char *hostname,
                             const uint8_t client_pub[32], uint8_t session_id[32]) {
    uint8_t msg[512];
    size_t p = 4; /* Reserve 4-byte handshake header */

    put_be16(msg + p, 0x0303u); p += 2; /* legacy_version */
    if (fips_tls_getrandom(msg + p, 32u) != 0) return FIPS_TLS_ERR_CRYPTO;
    p += 32;
    msg[p++] = 32u; /* legacy_session_id length */
    if (fips_tls_getrandom(session_id, 32u) != 0) return FIPS_TLS_ERR_CRYPTO;
    memcpy(msg + p, session_id, 32u); p += 32;

    put_be16(msg + p, 4u); p += 2; /* cipher_suites len */
    put_be16(msg + p, CS_AES_128_GCM_SHA256); p += 2;
    put_be16(msg + p, CS_CHACHA20_POLY1305_SHA256); p += 2;
    msg[p++] = 1u; msg[p++] = 0u; /* legacy_compression_methods = {0} */

    size_t ext_len_pos = p;
    p += 2; /* Reserve extensions length */

    /* SNI extension (DNS names only per RFC 6066) */
    uint8_t ip4[4];
    if (hostname && hostname[0] && inet_pton(AF_INET, hostname, ip4) != 1) {
        size_t hlen = strlen(hostname);
        if (hlen <= 253u) {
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

    /* signature_algorithms (0x000D): ECDSA-P256-SHA256, RSA-PSS-SHA256, RSA-PKCS1-SHA256 */
    put_be16(msg + p, 0x000du); p += 2;
    put_be16(msg + p, 8u); p += 2;
    put_be16(msg + p, 6u); p += 2;
    put_be16(msg + p, SIG_ECDSA_SECP256R1_SHA256); p += 2;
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
        if (ct != FIPS_TLS_CT_HANDSHAKE || n == 0) return FIPS_TLS_ERR_PROTO;
        hs->len += (size_t)n;
    }
}

static int parse_server_hello(const uint8_t *msg, size_t len, const uint8_t session_id[32],
                              uint8_t server_pub[32], uint16_t *chosen_cipher) {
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
    if (sid_len != 32u || (size_t)(end - p) < sid_len + 5u ||
        memcmp(p, session_id, sid_len) != 0) return FIPS_TLS_ERR_PROTO;
    p += sid_len;
    uint16_t cs = get_be16(p);
    if (cs != CS_AES_128_GCM_SHA256 && cs != CS_CHACHA20_POLY1305_SHA256) return FIPS_TLS_ERR_PROTO;
    *chosen_cipher = cs;
    p += 2;
    if (*p++ != 0u) return FIPS_TLS_ERR_PROTO;
    size_t ext_len = get_be16(p); p += 2;
    if (ext_len != (size_t)(end - p)) return FIPS_TLS_ERR_PROTO;

    int got_ver = 0, got_ks = 0;
    while (p < end) {
        if ((size_t)(end - p) < 4u) return FIPS_TLS_ERR_PROTO;
        uint16_t etype = get_be16(p);
        size_t elen = get_be16(p + 2);
        p += 4;
        if (elen > (size_t)(end - p)) return FIPS_TLS_ERR_PROTO;
        if (!got_ver && etype == 0x002bu && elen == 2u && get_be16(p) == 0x0304u) {
            got_ver = 1;
        } else if (!got_ks && etype == 0x0033u && elen == 36u &&
                   get_be16(p) == GROUP_X25519 && get_be16(p + 2) == 32u) {
            memcpy(server_pub, p + 4, 32u);
            got_ks = 1;
        } else {
            return FIPS_TLS_ERR_PROTO;
        }
        p += elen;
    }
    return (got_ver && got_ks) ? FIPS_TLS_OK : FIPS_TLS_ERR_PROTO;
}

static int process_certificate_msg(const uint8_t *msg, size_t len, const char *hostname,
                                   const char *ca_path, int insecure, leaf_key_t *leaf_key) {
    if (len < 8u || msg[0] != HS_CERTIFICATE) return FIPS_TLS_ERR_PROTO;
    const uint8_t *p = msg + 4;
    const uint8_t *end = msg + len;
    if (*p++ != 0) return FIPS_TLS_ERR_PROTO;
    size_t list_len = get_be24(p); p += 3;
    if (list_len != (size_t)(end - p) || list_len == 0) return FIPS_TLS_ERR_PROTO;

    const size_t chain_cap = FIPS_X509_MAX_CHAIN;
    fips_x509_cert_t *chain = calloc(chain_cap, sizeof(*chain));
    if (!chain) return FIPS_TLS_ERR_IO;
    int rc = FIPS_TLS_ERR_CERT;
    size_t chain_len = 0;
    while (p < end) {
        if (chain_len == chain_cap || (size_t)(end - p) < 3u) goto done;
        size_t clen = get_be24(p); p += 3;
        if ((size_t)(end - p) < clen + 2u ||
            fips_x509_parse(p, clen, &chain[chain_len]) != 0) goto done;
        chain_len++;
        p += clen;
        size_t ext_len = get_be16(p); p += 2;
        /* The ClientHello offers no certificate-entry extensions. */
        if (ext_len != 0) goto done;
    }

    if (!insecure) {
        fips_ca_store_t *ca_store = malloc(sizeof(*ca_store));
        if (!ca_store) goto done;
        memset(ca_store, 0, sizeof(*ca_store));
        if (ca_path && ca_path[0]) {
            (void)fips_ca_store_append_pem_file(ca_store, ca_path);
        } else {
            (void)fips_ca_store_append_pem_file(ca_store, "/etc/ssl/certs/ca-bundle.pem");
            (void)fips_ca_store_append_pem_file(ca_store, "/mnt/fat0/ca.pem");
        }
        struct timespec now;
        int verified = ca_store->count > 0 &&
            clock_gettime(CLOCK_REALTIME, &now) == 0 &&
            fips_x509_verify_chain(chain, chain_len, ca_store, hostname, (int64_t)now.tv_sec) == 0;
        free(ca_store);
        if (!verified) goto done;
    }
    leaf_key->type = chain[0].key_type;
    leaf_key->rsa = chain[0].pub;
    leaf_key->ec = chain[0].ec_pub;
    rc = FIPS_TLS_OK;
done:
    free(chain);
    return rc;
}

static int verify_cert_verify_msg(const uint8_t *msg, size_t len,
                                  const uint8_t th_cert[32], const leaf_key_t *leaf_key) {
    if (len < 8u || msg[0] != HS_CERTIFICATE_VERIFY) return FIPS_TLS_ERR_PROTO;
    uint16_t scheme = get_be16(msg + 4);
    size_t sig_len = get_be16(msg + 6);
    if (8u + sig_len != len) return FIPS_TLS_ERR_VERIFY;

    static const char LABEL[] = "TLS 1.3, server CertificateVerify";
    uint8_t content[64 + sizeof(LABEL) + 32];
    memset(content, 0x20, 64u);
    memcpy(content + 64u, LABEL, sizeof(LABEL)); /* includes trailing NUL */
    memcpy(content + 64u + sizeof(LABEL), th_cert, 32u);

    uint8_t digest[32];
    fips_sha256(content, sizeof(content), digest);
    if (scheme == SIG_ECDSA_SECP256R1_SHA256 && leaf_key->type == FIPS_KEY_EC_P256) {
        if (fips_ecdsa_p256_verify_der(&leaf_key->ec, digest, msg + 8, sig_len) == 0) {
            return FIPS_TLS_OK;
        }
    } else if (scheme == SIG_RSA_PSS_RSAE_SHA256 && leaf_key->type == FIPS_KEY_RSA) {
        if (fips_rsa_verify_pss_sha256(&leaf_key->rsa, digest, msg + 8, sig_len) == 0) {
            return FIPS_TLS_OK;
        }
    }
    return FIPS_TLS_ERR_VERIFY;
}

int fips_tls_connect(fips_tls_conn_t *conn, int fd, const char *hostname,
                     const char *ca_path, int insecure) {
    memset(conn, 0, sizeof(*conn));
    conn->fd = fd;
    fips_sha256_init(&conn->transcript);

    conn->rx.allow_ccs = 1;
    struct {
        uint8_t client_priv[32], shared[32], early_sec[32], derived[32], hs_sec[32];
        uint8_t c_hs_sec[32], s_hs_sec[32], s_fin_key[32], exp_fin[32];
        uint8_t derived2[32], master_sec[32], c_app_sec[32], s_app_sec[32];
        uint8_t c_fin_key[32], c_fin_msg[36];
    } keys;
    uint8_t client_pub[32], server_pub[32], session_id[32];
    hs_stream_t *hs = calloc(1, sizeof(*hs));
    if (!hs) {
        fips_zeroize(conn, sizeof(*conn));
        return FIPS_TLS_ERR_IO;
    }
    int rc = FIPS_TLS_ERR_CRYPTO;
    if (fips_tls_getrandom(keys.client_priv, sizeof(keys.client_priv)) != 0) goto done;
    if (fips_x25519_base(client_pub, keys.client_priv) != 0) goto done;

    rc = send_client_hello(conn, hostname, client_pub, session_id);
    if (rc != FIPS_TLS_OK) goto done;

    uint8_t mtype = 0;
    const uint8_t *msg = NULL;
    size_t mlen = 0;
    uint16_t chosen_cipher = 0;
    rc = hs_next_msg(conn, hs, &mtype, &msg, &mlen);
    if (rc != FIPS_TLS_OK) goto done;
    rc = parse_server_hello(msg, mlen, session_id, server_pub, &chosen_cipher);
    if (rc != FIPS_TLS_OK) goto done;
    if (hs->pos != hs->len) { rc = FIPS_TLS_ERR_PROTO; goto done; }
    fips_sha256_update(&conn->transcript, msg, mlen);
    conn->tx.cipher_suite = chosen_cipher;
    conn->rx.cipher_suite = chosen_cipher;

    if (fips_x25519(keys.shared, keys.client_priv, server_pub) != 0) { rc = FIPS_TLS_ERR_CRYPTO; goto done; }
    fips_zeroize(keys.client_priv, sizeof(keys.client_priv));

    /* RFC 8446 Section 7.1 Handshake Key Schedule */
    uint8_t zeros[32] = {0}, empty_hash[32], th_sh[32];
    fips_sha256(NULL, 0, empty_hash);
    fips_hkdf_extract(zeros, 32u, zeros, 32u, keys.early_sec);
    fips_derive_secret(keys.early_sec, "derived", empty_hash, keys.derived);
    fips_hkdf_extract(keys.derived, 32u, keys.shared, 32u, keys.hs_sec);
    fips_zeroize(keys.shared, sizeof(keys.shared));

    transcript_snapshot(&conn->transcript, th_sh);
    fips_derive_secret(keys.hs_sec, "c hs traffic", th_sh, keys.c_hs_sec);
    fips_derive_secret(keys.hs_sec, "s hs traffic", th_sh, keys.s_hs_sec);
    fips_tls_set_traffic_keys(&conn->tx, keys.c_hs_sec);
    fips_tls_set_traffic_keys(&conn->rx, keys.s_hs_sec);

    /* EncryptedExtensions */
    rc = hs_next_msg(conn, hs, &mtype, &msg, &mlen);
    if (rc != FIPS_TLS_OK || mtype != HS_ENCRYPTED_EXTENSIONS) { rc = FIPS_TLS_ERR_PROTO; goto done; }
    fips_sha256_update(&conn->transcript, msg, mlen);

    /* Certificate */
    rc = hs_next_msg(conn, hs, &mtype, &msg, &mlen);
    if (rc != FIPS_TLS_OK || mtype != HS_CERTIFICATE) { rc = FIPS_TLS_ERR_PROTO; goto done; }
    leaf_key_t leaf_key;
    memset(&leaf_key, 0, sizeof(leaf_key));
    rc = process_certificate_msg(msg, mlen, hostname, ca_path, insecure, &leaf_key);
    if (rc != FIPS_TLS_OK) goto done;
    fips_sha256_update(&conn->transcript, msg, mlen);

    /* CertificateVerify */
    uint8_t th_cert[32];
    transcript_snapshot(&conn->transcript, th_cert);
    rc = hs_next_msg(conn, hs, &mtype, &msg, &mlen);
    if (rc != FIPS_TLS_OK || mtype != HS_CERTIFICATE_VERIFY) { rc = FIPS_TLS_ERR_PROTO; goto done; }
    rc = verify_cert_verify_msg(msg, mlen, th_cert, &leaf_key);
    if (rc != FIPS_TLS_OK) goto done;
    fips_sha256_update(&conn->transcript, msg, mlen);

    /* Server Finished */
    uint8_t th_cv[32];
    transcript_snapshot(&conn->transcript, th_cv);
    rc = hs_next_msg(conn, hs, &mtype, &msg, &mlen);
    if (rc != FIPS_TLS_OK || mtype != HS_FINISHED || mlen != 36u) { rc = FIPS_TLS_ERR_PROTO; goto done; }
    fips_hkdf_expand_label(keys.s_hs_sec, "finished", NULL, 0, keys.s_fin_key, 32u);
    fips_hmac_sha256(keys.s_fin_key, 32u, th_cv, 32u, keys.exp_fin);
    if (hs->pos != hs->len) { rc = FIPS_TLS_ERR_PROTO; goto done; }
    if (fips_ct_memcmp(keys.exp_fin, msg + 4, 32u) != 0) { rc = FIPS_TLS_ERR_VERIFY; goto done; }
    fips_sha256_update(&conn->transcript, msg, mlen);

    /* Application Key Schedule + Client Finished */
    uint8_t th_sf[32];
    transcript_snapshot(&conn->transcript, th_sf);
    fips_derive_secret(keys.hs_sec, "derived", empty_hash, keys.derived2);
    fips_hkdf_extract(keys.derived2, 32u, zeros, 32u, keys.master_sec);
    fips_derive_secret(keys.master_sec, "c ap traffic", th_sf, keys.c_app_sec);
    fips_derive_secret(keys.master_sec, "s ap traffic", th_sf, keys.s_app_sec);

    fips_hkdf_expand_label(keys.c_hs_sec, "finished", NULL, 0, keys.c_fin_key, 32u);
    keys.c_fin_msg[0] = HS_FINISHED;
    put_be24(keys.c_fin_msg + 1, 32u);
    fips_hmac_sha256(keys.c_fin_key, 32u, th_sf, 32u, keys.c_fin_msg + 4);
    if (fips_tls_send_enc_record(conn->fd, &conn->tx, FIPS_TLS_CT_HANDSHAKE, keys.c_fin_msg, 36u) != 0) {
        rc = FIPS_TLS_ERR_IO;
        goto done;
    }

    fips_tls_set_traffic_keys(&conn->tx, keys.c_app_sec);
    fips_tls_set_traffic_keys(&conn->rx, keys.s_app_sec);
    conn->rx.allow_ccs = 0;
    conn->established = 1;
    rc = FIPS_TLS_OK;
done:
    fips_zeroize(&keys, sizeof(keys));
    fips_zeroize(hs, sizeof(*hs));
    free(hs);
    if (rc != FIPS_TLS_OK) fips_zeroize(conn, sizeof(*conn));
    return rc;
}

ssize_t fips_tls_write(fips_tls_conn_t *conn, const void *buf, size_t len) {
    if (!conn || !conn->established) return -1;
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = (len - sent > FIPS_TLS_MAX_PLAINTEXT) ? FIPS_TLS_MAX_PLAINTEXT : (len - sent);
        if (fips_tls_send_enc_record(conn->fd, &conn->tx, FIPS_TLS_CT_APPDATA, p + sent, chunk) != 0) {
            fips_zeroize(conn, sizeof(*conn));
            return -1;
        }
        sent += chunk;
    }
    return (ssize_t)sent;
}

ssize_t fips_tls_read(fips_tls_conn_t *conn, void *buf, size_t len) {
    if (!conn || conn->last_err) return -1;
    if (conn->eof || len == 0) return 0;
    if (!conn->established) return -1;
    if (conn->app_pos < conn->app_len) {
        size_t avail = conn->app_len - conn->app_pos;
        size_t take = (len < avail) ? len : avail;
        memcpy(buf, conn->app_buf + conn->app_pos, take);
        conn->app_pos += take;
        return (ssize_t)take;
    }

    for (;;) {
        uint8_t ct = 0;
        int n = fips_tls_recv_record(conn->fd, &conn->rx, &ct, conn->app_buf, sizeof(conn->app_buf));
        if (n < 0) break;
        if (ct == FIPS_TLS_CT_HANDSHAKE) {
            size_t pos = 0;
            while (pos < (size_t)n) {
                if (conn->ticket_remaining == 0) {
                    while (pos < (size_t)n && conn->ticket_header_len < 4u) {
                        conn->ticket_header[conn->ticket_header_len++] = conn->app_buf[pos++];
                    }
                    if (conn->ticket_header[0] != HS_NEW_SESSION_TICKET) goto failed;
                    if (conn->ticket_header_len < 4u) break;
                    conn->ticket_header_len = 0;
                    conn->ticket_remaining = get_be24(conn->ticket_header + 1);
                    if (conn->ticket_remaining < 14u) goto failed;
                }
                size_t take = (size_t)n - pos;
                if (take > conn->ticket_remaining) take = conn->ticket_remaining;
                conn->ticket_remaining -= take;
                pos += take;
            }
            continue;
        }
        if (conn->ticket_header_len != 0 || conn->ticket_remaining != 0) break;
        if (ct == FIPS_TLS_CT_ALERT) {
            if (n != 2 || conn->app_buf[1] != 0u) break;
            fips_tls_close(conn);
            conn->eof = 1;
            return 0;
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
failed:
    fips_zeroize(conn, sizeof(*conn));
    conn->last_err = 1;
    return -1;
}

void fips_tls_close(fips_tls_conn_t *conn) {
    if (!conn) return;
    if (conn->established) {
        uint8_t alert[2] = {1u, 0u}; /* warning, close_notify */
        (void)fips_tls_send_enc_record(conn->fd, &conn->tx, FIPS_TLS_CT_ALERT, alert, 2u);
    }
    fips_zeroize(conn, sizeof(*conn));
}
