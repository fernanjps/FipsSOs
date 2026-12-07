#include "x509_verify.h"
#include "sha256_hkdf.h"

#include <ctype.h>
#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    const uint8_t *p;
    size_t rem;
} der_cur_t;

static int der_next(der_cur_t *c, uint8_t *tag, const uint8_t **val, size_t *vlen,
                    const uint8_t **raw_start, size_t *raw_len) {
    if (c->rem < 2u) return -1;
    const uint8_t *start = c->p;
    *tag = c->p[0];
    if ((*tag & 0x1fu) == 0x1fu || *tag == 0) return -1;
    uint8_t lb = c->p[1];
    c->p += 2;
    c->rem -= 2;
    size_t len = 0;
    if ((lb & 0x80u) == 0) {
        len = lb;
    } else {
        size_t nbytes = lb & 0x7fu;
        if (nbytes == 0 || nbytes > 4u || c->rem < nbytes || c->p[0] == 0) return -1;
        for (size_t i = 0; i < nbytes; i++) {
            len = (len << 8) | c->p[i];
        }
        if (len < 128u) return -1;
        c->p += nbytes;
        c->rem -= nbytes;
    }
    if (len > c->rem) return -1;
    *val = c->p;
    *vlen = len;
    c->p += len;
    c->rem -= len;
    if (raw_start) *raw_start = start;
    if (raw_len) *raw_len = (size_t)(c->p - start);
    return 0;
}

static int der_expect(der_cur_t *c, uint8_t expect_tag, const uint8_t **val, size_t *vlen) {
    uint8_t tag = 0;
    if (der_next(c, &tag, val, vlen, NULL, NULL) != 0 || tag != expect_tag) return -1;
    return 0;
}

static int oid_eq(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    return alen == blen && memcmp(a, b, alen) == 0;
}

static int consume_null(der_cur_t *c) {
    const uint8_t *value;
    size_t len;
    return der_expect(c, 0x05u, &value, &len) == 0 && len == 0 && c->rem == 0 ? 0 : -1;
}

static int positive_int(der_cur_t *c, const uint8_t **v, size_t *len) {
    if (der_expect(c, 0x02u, v, len) != 0 || *len == 0 || ((*v)[0] & 0x80u)) return -1;
    if (*len > 1u && (*v)[0] == 0) {
        if (((*v)[1] & 0x80u) == 0) return -1;
        (*v)++;
        (*len)--;
    }
    return 0;
}

static fips_x509_sig_alg_t parse_sig_alg(const uint8_t *seq, size_t len) {
    static const uint8_t OID_RSA_PKCS1_SHA256[] = {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b};
    static const uint8_t OID_RSA_PSS[]          = {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0a};
    static const uint8_t OID_ECDSA_SHA256[]     = {0x2a,0x86,0x48,0xce,0x3d,0x04,0x03,0x02};
    der_cur_t c = {seq, len};
    const uint8_t *oid = NULL;
    size_t olen = 0;
    if (der_expect(&c, 0x06u, &oid, &olen) != 0) return FIPS_SIG_UNKNOWN;
    if (oid_eq(oid, olen, OID_ECDSA_SHA256, sizeof(OID_ECDSA_SHA256)) && c.rem == 0) {
        return FIPS_SIG_ECDSA_SHA256;
    }
    if (oid_eq(oid, olen, OID_RSA_PKCS1_SHA256, sizeof(OID_RSA_PKCS1_SHA256))) {
        if (c.rem == 0 || consume_null(&c) == 0) return FIPS_SIG_RSA_PKCS1_SHA256;
    }
    if (oid_eq(oid, olen, OID_RSA_PSS, sizeof(OID_RSA_PSS))) {
        /* SHA-256, MGF1-SHA256, saltLength=32, default trailerField=1. */
        static const uint8_t params[] = {
            0x30,0x34,0xa0,0x0f,0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,
            0xa1,0x1c,0x30,0x1a,0x06,0x09,0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x08,
            0x30,0x0d,0x06,0x09,0x60,0x86,0x48,0x01,0x65,0x03,0x04,0x02,0x01,0x05,0x00,
            0xa2,0x03,0x02,0x01,0x20,
        };
        if (oid_eq(c.p, c.rem, params, sizeof(params))) return FIPS_SIG_RSA_PSS_SHA256;
    }
    return FIPS_SIG_UNKNOWN;
}

static int parse_2d(const uint8_t *p) {
    if (p[0] < '0' || p[0] > '9' || p[1] < '0' || p[1] > '9') return -1;
    return (p[0] - '0') * 10 + (p[1] - '0');
}

static int64_t parse_asn1_time(uint8_t tag, const uint8_t *p, size_t len) {
    int yr, mo, dy, hr, mn, sc;
    if (tag == 0x17u && len == 13u && p[len - 1u] == 'Z') {
        int y2 = parse_2d(p);
        if (y2 < 0) return -1;
        yr = (y2 >= 50) ? (1900 + y2) : (2000 + y2);
        p += 2;
    } else if (tag == 0x18u && len == 15u && p[len - 1u] == 'Z') {
        int c2 = parse_2d(p), y2 = parse_2d(p + 2);
        if (c2 < 0 || y2 < 0) return -1;
        yr = c2 * 100 + y2;
        p += 4;
    } else {
        return -1;
    }
    mo = parse_2d(p); dy = parse_2d(p + 2); hr = parse_2d(p + 4);
    mn = parse_2d(p + 6); sc = parse_2d(p + 8);
    if (mo < 1 || mo > 12 || dy < 1 || dy > 31 || hr < 0 || hr > 23 || mn < 0 || mn > 59 || sc < 0 || sc > 60) {
        return -1;
    }
    static const int mdays[12] = {0,31,59,90,120,151,181,212,243,273,304,334};
    int64_t y = yr - 1970;
    int64_t leaps = (yr - 1969) / 4 - (yr - 1901) / 100 + (yr - 1601) / 400;
    int is_leap = (yr % 4 == 0 && (yr % 100 != 0 || yr % 400 == 0));
    static const int month_len[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    if (dy > month_len[mo - 1] + (mo == 2 && is_leap)) return -1;
    int64_t days = y * 365 + leaps + mdays[mo - 1] + (dy - 1) + ((mo > 2 && is_leap) ? 1 : 0);
    return days * 86400 + hr * 3600 + mn * 60 + sc;
}

static int parse_spki(const uint8_t *spki, size_t len, fips_x509_cert_t *out) {
    static const uint8_t OID_RSA_ENC[]    = {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01};
    static const uint8_t OID_EC_PUB[]     = {0x2a,0x86,0x48,0xce,0x3d,0x02,0x01};
    static const uint8_t OID_PRIME256V1[] = {0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07};
    der_cur_t c = {spki, len};
    const uint8_t *alg_v = NULL, *bs_v = NULL;
    size_t alg_l = 0, bs_l = 0;
    if (der_expect(&c, 0x30u, &alg_v, &alg_l) != 0) return -1;
    der_cur_t ac = {alg_v, alg_l};
    const uint8_t *oid = NULL; size_t olen = 0;
    if (der_expect(&ac, 0x06u, &oid, &olen) != 0) return -1;
    if (der_expect(&c, 0x03u, &bs_v, &bs_l) != 0 || bs_l < 2u || bs_v[0] != 0 || c.rem != 0) return -1;

    if (oid_eq(oid, olen, OID_EC_PUB, sizeof(OID_EC_PUB))) {
        const uint8_t *curve = NULL; size_t clen = 0;
        if (der_expect(&ac, 0x06u, &curve, &clen) != 0 || ac.rem != 0 ||
            !oid_eq(curve, clen, OID_PRIME256V1, sizeof(OID_PRIME256V1))) return -1;
        if (fips_ecdsa_p256_parse_point(bs_v + 1, bs_l - 1, &out->ec_pub) != 0) return -1;
        out->key_type = FIPS_KEY_EC_P256;
        return 0;
    }
    if (!oid_eq(oid, olen, OID_RSA_ENC, sizeof(OID_RSA_ENC)) || consume_null(&ac) != 0) return -1;
    der_cur_t kc = {bs_v + 1, bs_l - 1};
    const uint8_t *rseq = NULL, *nv = NULL, *ev = NULL;
    size_t rseq_l = 0, nl = 0, el = 0;
    if (der_expect(&kc, 0x30u, &rseq, &rseq_l) != 0 || kc.rem != 0) return -1;
    der_cur_t rc = {rseq, rseq_l};
    if (positive_int(&rc, &nv, &nl) != 0 || positive_int(&rc, &ev, &el) != 0 ||
        rc.rem != 0 || nl < 256u || nl > FIPS_RSA_MAX_BYTES || el > sizeof(out->pub.e)) return -1;
    memcpy(out->pub.n, nv, nl);
    out->pub.n_len = nl;
    memcpy(out->pub.e, ev, el);
    out->pub.e_len = el;
    out->key_type = FIPS_KEY_RSA;
    return 0;
}

static int dns_name_valid(const uint8_t *name, size_t len, int allow_wildcard) {
    if (len == 0 || len >= FIPS_X509_MAX_DNS_LEN) return 0;
    if (allow_wildcard && len > 2 && name[0] == '*' && name[1] == '.') {
        name += 2;
        len -= 2;
    }
    size_t label = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = name[i];
        if (c == '.') {
            if (label == 0 || name[i - 1u] == '-') return 0;
            label = 0;
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || (c == '-' && label != 0))) return 0;
        if (++label > 63u) return 0;
    }
    return label != 0 && name[len - 1u] != '-';
}

static int parse_san(der_cur_t names, fips_x509_cert_t *out) {
    if (out->has_san || names.rem == 0) return -1;
    out->has_san = 1;
    while (names.rem > 0) {
        uint8_t tag;
        const uint8_t *v;
        size_t len;
        if (der_next(&names, &tag, &v, &len, NULL, NULL) != 0 || len == 0) return -1;
        switch (tag) {
        case 0x82: {
            if (out->san_dns_count == FIPS_X509_MAX_SANS || !dns_name_valid(v, len, 1)) return -1;
            char *name = out->san_dns[out->san_dns_count++];
            memcpy(name, v, len);
            name[len] = '\0';
            break;
        }
        case 0x87:
            if (len == 16u) break; /* IPv6 identity is outside this client profile. */
            if (len != 4u || out->san_ip4_count == FIPS_X509_MAX_SANS) return -1;
            memcpy(out->san_ip4[out->san_ip4_count++], v, 4u);
            break;
        case 0xa0: case 0x81: case 0xa3: case 0xa4: case 0xa5: case 0x86: case 0x88:
            break;
        default:
            return -1;
        }
    }
    return 0;
}

static int parse_basic_constraints(der_cur_t c, fips_x509_cert_t *out) {
    const uint8_t *v;
    size_t len;
    if (out->has_constraints) return -1;
    out->has_constraints = 1;
    if (c.rem == 0) return 0;
    if (der_expect(&c, 0x01u, &v, &len) != 0 || len != 1u || v[0] != 0xffu) return -1;
    out->is_ca = 1;
    if (c.rem == 0) return 0;
    if (positive_int(&c, &v, &len) != 0 || c.rem != 0 || len > 1u) return -1;
    out->path_len = v[0];
    return 0;
}

static int parse_key_usage(der_cur_t c, fips_x509_cert_t *out) {
    const uint8_t *v;
    size_t len;
    if (out->has_key_usage || der_expect(&c, 0x03u, &v, &len) != 0 || c.rem != 0 ||
        len < 2u || len > 3u || v[0] > 7u || (v[len - 1u] & ((1u << v[0]) - 1u))) return -1;
    out->has_key_usage = 1;
    out->key_usage = v[1];
    return 0;
}

static int parse_extended_key_usage(der_cur_t c, fips_x509_cert_t *out) {
    static const uint8_t server_auth[] = {0x2b,0x06,0x01,0x05,0x05,0x07,0x03,0x01};
    if (out->has_eku || c.rem == 0) return -1;
    out->has_eku = 1;
    while (c.rem > 0) {
        const uint8_t *v;
        size_t len;
        if (der_expect(&c, 0x06u, &v, &len) != 0 || len == 0) return -1;
        if (oid_eq(v, len, server_auth, sizeof(server_auth))) out->server_auth = 1;
    }
    return 0;
}

static int parse_extensions(const uint8_t *ext_wrap, size_t len, fips_x509_cert_t *out) {
    der_cur_t outer = {ext_wrap, len};
    const uint8_t *exts;
    size_t exts_len;
    if (der_expect(&outer, 0x30u, &exts, &exts_len) != 0 || outer.rem != 0 || exts_len == 0) return -1;
    der_cur_t ec = {exts, exts_len};
    while (ec.rem > 0) {
        const uint8_t *ext, *oid, *val;
        size_t ext_len, oid_len, val_len;
        if (der_expect(&ec, 0x30u, &ext, &ext_len) != 0) return -1;
        der_cur_t xc = {ext, ext_len};
        if (der_expect(&xc, 0x06u, &oid, &oid_len) != 0 || oid_len == 0) return -1;
        int critical = xc.rem > 0 && xc.p[0] == 0x01u;
        if (critical && (der_expect(&xc, 0x01u, &val, &val_len) != 0 ||
                         val_len != 1u || val[0] != 0xffu)) return -1;
        if (der_expect(&xc, 0x04u, &val, &val_len) != 0 || xc.rem != 0) return -1;
        unsigned id = oid_len == 3u && oid[0] == 0x55u && oid[1] == 0x1du ? oid[2] : 0;
        der_cur_t wrapped = {val, val_len};
        if (id == 0x0fu) {
            if (parse_key_usage(wrapped, out) != 0) return -1;
        } else if (id == 0x11u || id == 0x13u || id == 0x25u) {
            const uint8_t *seq;
            size_t seq_len;
            if (der_expect(&wrapped, 0x30u, &seq, &seq_len) != 0 || wrapped.rem != 0) return -1;
            der_cur_t c = {seq, seq_len};
            int rc = id == 0x11u ? parse_san(c, out) : id == 0x13u ?
                parse_basic_constraints(c, out) : parse_extended_key_usage(c, out);
            if (rc != 0) return -1;
        } else if (critical || id == 0x1eu) {
            /* Reject unsupported critical extensions and all name constraints. */
            return -1;
        }
    }
    return 0;
}

int fips_x509_parse(const uint8_t *der, size_t len, fips_x509_cert_t *out) {
    if (!der || !out || len > FIPS_X509_MAX_DER_LEN) return -1;
    memset(out, 0, sizeof(*out));
    out->path_len = -1;
    der_cur_t root = {der, len};
    const uint8_t *cert_v = NULL; size_t cert_l = 0;
    if (der_expect(&root, 0x30u, &cert_v, &cert_l) != 0 || root.rem != 0) return -1;

    der_cur_t cc = {cert_v, cert_l};
    uint8_t tag = 0;
    const uint8_t *tbs_v = NULL, *alg_v = NULL, *sig_v = NULL;
    size_t tbs_l = 0, alg_l = 0, sig_l = 0;
    if (der_next(&cc, &tag, &tbs_v, &tbs_l, &out->tbs_der, &out->tbs_len) != 0 || tag != 0x30u) return -1;
    if (der_expect(&cc, 0x30u, &alg_v, &alg_l) != 0) return -1;
    if (der_expect(&cc, 0x03u, &sig_v, &sig_l) != 0 || sig_l < 2u || sig_l - 1u > FIPS_RSA_MAX_BYTES || sig_v[0] != 0 || cc.rem != 0) return -1;
    out->sig_alg = parse_sig_alg(alg_v, alg_l);
    out->sig_bytes = sig_v + 1;
    out->sig_len = sig_l - 1;

    der_cur_t tc = {tbs_v, tbs_l};
    const uint8_t *v = NULL; size_t vl = 0;
    if (der_next(&tc, &tag, &v, &vl, NULL, NULL) != 0) return -1;
    unsigned version = 0;
    if (tag == 0xa0u) {
        der_cur_t version_cur = {v, vl};
        if (positive_int(&version_cur, &v, &vl) != 0 || version_cur.rem != 0 ||
            vl != 1u || v[0] == 0 || v[0] > 2u) return -1;
        version = v[0];
        if (der_next(&tc, &tag, &v, &vl, NULL, NULL) != 0) return -1;
    }
    if (tag != 0x02u || vl == 0 || vl > 21u || (v[0] & 0x80u) ||
        (v[0] == 0 && (vl == 1u || !(v[1] & 0x80u)))) return -1;
    if (der_expect(&tc, 0x30u, &v, &vl) != 0 || !oid_eq(v, vl, alg_v, alg_l)) return -1;
    if (der_next(&tc, &tag, &v, &vl, &out->issuer_der, &out->issuer_len) != 0 || tag != 0x30u) return -1;

    /* validity */
    const uint8_t *val_v = NULL; size_t val_l = 0;
    if (der_expect(&tc, 0x30u, &val_v, &val_l) != 0) return -1;
    der_cur_t vc = {val_v, val_l};
    if (der_next(&vc, &tag, &v, &vl, NULL, NULL) != 0) return -1;
    out->not_before = parse_asn1_time(tag, v, vl);
    if (der_next(&vc, &tag, &v, &vl, NULL, NULL) != 0) return -1;
    out->not_after = parse_asn1_time(tag, v, vl);
    if (vc.rem != 0 || out->not_before < 0 || out->not_after < out->not_before) return -1;

    /* subject */
    if (der_next(&tc, &tag, &v, &vl, &out->subject_der, &out->subject_len) != 0 || tag != 0x30u) return -1;

    /* subjectPublicKeyInfo */
    if (der_expect(&tc, 0x30u, &v, &vl) != 0) return -1;
    if (parse_spki(v, vl, out) != 0) return -1;

    /* Optional context-specific fields appear once and in ascending order. */
    unsigned last = 0;
    while (tc.rem > 0) {
        if (der_next(&tc, &tag, &v, &vl, NULL, NULL) != 0) return -1;
        unsigned field = tag & 0x1fu;
        if (field <= last || version == 0) return -1;
        if (tag == 0xa3u) {
            if (version != 2 || parse_extensions(v, vl, out) != 0) return -1;
        } else if ((tag != 0x81u && tag != 0x82u) || vl == 0 || v[0] > 7u) {
            return -1;
        }
        last = field;
    }
    return 0;
}

static int b64_val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int pem_decode_one(const char *start, const char *end, uint8_t *out, size_t cap, size_t *out_len) {
    uint32_t acc = 0;
    int bits = 0;
    size_t n = 0;
    for (const char *p = start; p < end; p++) {
        if (*p == '=' || isspace((unsigned char)*p)) continue;
        int v = b64_val((unsigned char)*p);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= cap) return -1;
            out[n++] = (uint8_t)((acc >> bits) & 0xffu);
        }
    }
    *out_len = n;
    return (n > 0) ? 0 : -1;
}

int fips_ca_store_append_pem_file(fips_ca_store_t *store, const char *path) {
    if (!store || !path || !path[0]) return -1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    const size_t pem_cap = 65536;
    char *pem = malloc(pem_cap);
    if (!pem) { close(fd); return -1; }
    size_t total = 0;
    while (total + 1u < pem_cap) {
        ssize_t r = read(fd, pem + total, pem_cap - 1u - total);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) { close(fd); free(pem); return -1; }
        if (r == 0) break;
        total += (size_t)r;
    }
    close(fd);
    pem[total] = '\0';

    const char *begin_tag = "-----BEGIN CERTIFICATE-----";
    const char *end_tag = "-----END CERTIFICATE-----";
    const char *cur = pem;
    size_t added = 0;
    while (store->count < FIPS_X509_MAX_CA_CERTS) {
        const char *b = strstr(cur, begin_tag);
        if (!b) break;
        b += strlen(begin_tag);
        const char *e = strstr(b, end_tag);
        if (!e) break;
        size_t idx = store->count;
        if (pem_decode_one(b, e, store->der_buf[idx], FIPS_X509_MAX_DER_LEN, &store->der_len[idx]) == 0 &&
            fips_x509_parse(store->der_buf[idx], store->der_len[idx], &store->certs[idx]) == 0) {
            store->count++;
            added++;
        }
        cur = e + strlen(end_tag);
    }
    free(pem);
    return (added > 0) ? 0 : -1;
}

int fips_ca_store_load_pem_file(fips_ca_store_t *store, const char *path) {
    if (!store) return -1;
    memset(store, 0, sizeof(*store));
    return fips_ca_store_append_pem_file(store, path);
}

int fips_x509_verify_sig(const fips_x509_cert_t *child, const fips_x509_cert_t *issuer) {
    if (child->issuer_len != issuer->subject_len ||
        memcmp(child->issuer_der, issuer->subject_der, child->issuer_len) != 0) {
        return -1;
    }
    uint8_t hash[32];
    fips_sha256(child->tbs_der, child->tbs_len, hash);
    if (child->sig_alg == FIPS_SIG_ECDSA_SHA256 && issuer->key_type == FIPS_KEY_EC_P256) {
        return fips_ecdsa_p256_verify_der(&issuer->ec_pub, hash, child->sig_bytes, child->sig_len);
    }
    if (child->sig_alg == FIPS_SIG_RSA_PKCS1_SHA256 && issuer->key_type == FIPS_KEY_RSA) {
        return fips_rsa_verify_pkcs1_sha256(&issuer->pub, hash, child->sig_bytes, child->sig_len);
    }
    if (child->sig_alg == FIPS_SIG_RSA_PSS_SHA256 && issuer->key_type == FIPS_KEY_RSA) {
        return fips_rsa_verify_pss_sha256(&issuer->pub, hash, child->sig_bytes, child->sig_len);
    }
    return -1;
}

static int dns_match(const char *pattern, const char *host) {
    if (pattern[0] == '*' && pattern[1] == '.') {
        const char *dot = strchr(host, '.');
        if (!dot || dot == host) return 0;
        pattern += 2;
        host = dot + 1;
    }
    while (*pattern && *host) {
        if (tolower((unsigned char)*pattern) != tolower((unsigned char)*host)) return 0;
        pattern++; host++;
    }
    return (*pattern == '\0' && *host == '\0');
}

int fips_x509_match_host(const fips_x509_cert_t *cert, const char *hostname) {
    if (!cert || !hostname || !hostname[0]) return -1;
    uint8_t ip4[4];
    if (inet_pton(AF_INET, hostname, ip4) == 1) {
        for (size_t i = 0; i < cert->san_ip4_count; i++) {
            if (memcmp(cert->san_ip4[i], ip4, 4u) == 0) return 0;
        }
        return -1;
    }
    if (!dns_name_valid((const uint8_t *)hostname, strlen(hostname), 0)) return -1;
    for (size_t i = 0; i < cert->san_dns_count; i++) {
        if (dns_match(cert->san_dns[i], hostname)) return 0;
    }
    return -1;
}

static int issuer_allows(const fips_x509_cert_t *cert, size_t depth) {
    return cert->is_ca && (!cert->has_key_usage || (cert->key_usage & 0x04u)) &&
        (!cert->has_eku || cert->server_auth) &&
        (cert->path_len < 0 || depth <= (size_t)cert->path_len);
}

static int valid_at(const fips_x509_cert_t *cert, int64_t now) {
    return now >= cert->not_before && now <= cert->not_after;
}

int fips_x509_verify_chain(const fips_x509_cert_t *chain, size_t chain_len,
                           const fips_ca_store_t *ca_store, const char *hostname,
                           int64_t now_epoch) {
    if (!chain || chain_len == 0 || chain_len > FIPS_X509_MAX_CHAIN || !ca_store ||
        ca_store->count == 0 || ca_store->count > FIPS_X509_MAX_CA_CERTS) return -1;
    if (fips_x509_match_host(&chain[0], hostname) != 0 ||
        (chain[0].has_key_usage && !(chain[0].key_usage & 0x80u)) ||
        (chain[0].has_eku && !chain[0].server_auth)) return -1;
    size_t ca_depth = 0;
    for (size_t i = 0; i < chain_len; i++) {
        if (!valid_at(&chain[i], now_epoch)) return -1;
        if (i > 0 && (chain[i].issuer_len != chain[i].subject_len ||
            memcmp(chain[i].issuer_der, chain[i].subject_der, chain[i].issuer_len) != 0)) ca_depth++;
        for (size_t c = 0; c < ca_store->count; c++) {
            const fips_x509_cert_t *anchor = &ca_store->certs[c];
            if (issuer_allows(anchor, ca_depth) && valid_at(anchor, now_epoch) &&
                fips_x509_verify_sig(&chain[i], anchor) == 0) return 0;
        }
        if (i + 1u >= chain_len || !issuer_allows(&chain[i + 1u], ca_depth) ||
            fips_x509_verify_sig(&chain[i], &chain[i + 1u]) != 0) return -1;
    }
    return -1;
}
