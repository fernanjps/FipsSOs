#include "x509_verify.h"
#include "sha256_hkdf.h"

#include <ctype.h>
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
    uint8_t lb = c->p[1];
    c->p += 2;
    c->rem -= 2;
    size_t len = 0;
    if ((lb & 0x80u) == 0) {
        len = lb;
    } else {
        size_t nbytes = lb & 0x7fu;
        if (nbytes == 0 || nbytes > 4u || c->rem < nbytes) return -1;
        for (size_t i = 0; i < nbytes; i++) {
            len = (len << 8) | c->p[i];
        }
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

static fips_x509_sig_alg_t parse_sig_alg(const uint8_t *seq, size_t len) {
    static const uint8_t OID_RSA_PKCS1_SHA256[] = {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0b};
    static const uint8_t OID_RSA_PSS[]          = {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x0a};
    der_cur_t c = {seq, len};
    const uint8_t *oid = NULL;
    size_t olen = 0;
    if (der_expect(&c, 0x06u, &oid, &olen) != 0) return FIPS_SIG_UNKNOWN;
    if (oid_eq(oid, olen, OID_RSA_PKCS1_SHA256, sizeof(OID_RSA_PKCS1_SHA256))) {
        return FIPS_SIG_RSA_PKCS1_SHA256;
    }
    if (oid_eq(oid, olen, OID_RSA_PSS, sizeof(OID_RSA_PSS))) {
        return FIPS_SIG_RSA_PSS_SHA256;
    }
    return FIPS_SIG_UNKNOWN;
}

static int parse_2d(const uint8_t *p) {
    if (p[0] < '0' || p[0] > '9' || p[1] < '0' || p[1] > '9') return -1;
    return (p[0] - '0') * 10 + (p[1] - '0');
}

static int64_t parse_asn1_time(uint8_t tag, const uint8_t *p, size_t len) {
    int yr, mo, dy, hr, mn, sc;
    if (tag == 0x17u && len >= 13u && p[len - 1u] == 'Z') {
        int y2 = parse_2d(p);
        if (y2 < 0) return -1;
        yr = (y2 >= 50) ? (1900 + y2) : (2000 + y2);
        p += 2;
    } else if (tag == 0x18u && len >= 15u && p[len - 1u] == 'Z') {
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
    int64_t days = y * 365 + leaps + mdays[mo - 1] + (dy - 1) + ((mo > 2 && is_leap) ? 1 : 0);
    return days * 86400 + hr * 3600 + mn * 60 + sc;
}

static void extract_subject_cn(const uint8_t *name_der, size_t len, char out[FIPS_X509_MAX_DNS_LEN]) {
    static const uint8_t OID_CN[3] = {0x55, 0x04, 0x03};
    out[0] = '\0';
    der_cur_t c = {name_der, len};
    while (c.rem > 0) {
        const uint8_t *set_v = NULL; size_t set_l = 0;
        if (der_expect(&c, 0x31u, &set_v, &set_l) != 0) break;
        der_cur_t sc = {set_v, set_l};
        while (sc.rem > 0) {
            const uint8_t *atv = NULL; size_t atv_l = 0;
            if (der_expect(&sc, 0x30u, &atv, &atv_l) != 0) break;
            der_cur_t ac = {atv, atv_l};
            const uint8_t *oid = NULL, *val = NULL;
            size_t olen = 0, vlen = 0;
            uint8_t vtag = 0;
            if (der_expect(&ac, 0x06u, &oid, &olen) != 0) continue;
            if (der_next(&ac, &vtag, &val, &vlen, NULL, NULL) != 0) continue;
            if (oid_eq(oid, olen, OID_CN, sizeof(OID_CN)) && vlen > 0 && vlen < FIPS_X509_MAX_DNS_LEN) {
                memcpy(out, val, vlen);
                out[vlen] = '\0';
            }
        }
    }
}

static int parse_spki_rsa(const uint8_t *spki, size_t len, fips_rsa_pub_t *pub) {
    static const uint8_t OID_RSA_ENC[] = {0x2a,0x86,0x48,0x86,0xf7,0x0d,0x01,0x01,0x01};
    der_cur_t c = {spki, len};
    const uint8_t *alg_v = NULL, *bs_v = NULL;
    size_t alg_l = 0, bs_l = 0;
    if (der_expect(&c, 0x30u, &alg_v, &alg_l) != 0) return -1;
    der_cur_t ac = {alg_v, alg_l};
    const uint8_t *oid = NULL; size_t olen = 0;
    if (der_expect(&ac, 0x06u, &oid, &olen) != 0) return -1;
    if (!oid_eq(oid, olen, OID_RSA_ENC, sizeof(OID_RSA_ENC))) return -1;

    if (der_expect(&c, 0x03u, &bs_v, &bs_l) != 0 || bs_l < 2u || bs_v[0] != 0) return -1;
    der_cur_t kc = {bs_v + 1, bs_l - 1};
    const uint8_t *rseq = NULL, *nv = NULL, *ev = NULL;
    size_t rseq_l = 0, nl = 0, el = 0;
    if (der_expect(&kc, 0x30u, &rseq, &rseq_l) != 0) return -1;
    der_cur_t rc = {rseq, rseq_l};
    if (der_expect(&rc, 0x02u, &nv, &nl) != 0) return -1;
    if (der_expect(&rc, 0x02u, &ev, &el) != 0) return -1;
    while (nl > 1u && nv[0] == 0) { nv++; nl--; }
    while (el > 1u && ev[0] == 0) { ev++; el--; }
    if (nl < 128u || nl > FIPS_RSA_MAX_BYTES || el == 0 || el > sizeof(pub->e)) return -1;
    memcpy(pub->n, nv, nl);
    pub->n_len = nl;
    memcpy(pub->e, ev, el);
    pub->e_len = el;
    return 0;
}

static void parse_extensions(const uint8_t *ext_wrap, size_t len, fips_x509_cert_t *out) {
    static const uint8_t OID_SAN[3] = {0x55, 0x1d, 0x11};
    der_cur_t wc = {ext_wrap, len};
    const uint8_t *exts = NULL; size_t exts_l = 0;
    if (der_expect(&wc, 0x30u, &exts, &exts_l) != 0) return;
    der_cur_t ec = {exts, exts_l};
    while (ec.rem > 0) {
        const uint8_t *ext = NULL; size_t ext_l = 0;
        if (der_expect(&ec, 0x30u, &ext, &ext_l) != 0) break;
        der_cur_t xc = {ext, ext_l};
        const uint8_t *oid = NULL, *val = NULL;
        size_t olen = 0, vlen = 0;
        uint8_t tag = 0;
        if (der_expect(&xc, 0x06u, &oid, &olen) != 0) continue;
        if (der_next(&xc, &tag, &val, &vlen, NULL, NULL) != 0) continue;
        if (tag == 0x01u) { /* optional critical BOOLEAN */
            if (der_next(&xc, &tag, &val, &vlen, NULL, NULL) != 0) continue;
        }
        if (tag != 0x04u || !oid_eq(oid, olen, OID_SAN, sizeof(OID_SAN))) continue;
        der_cur_t sc = {val, vlen};
        const uint8_t *gn_seq = NULL; size_t gn_l = 0;
        if (der_expect(&sc, 0x30u, &gn_seq, &gn_l) != 0) continue;
        out->has_san = 1;
        der_cur_t gc = {gn_seq, gn_l};
        while (gc.rem > 0) {
            uint8_t gtag = 0; const uint8_t *gv = NULL; size_t gl = 0;
            if (der_next(&gc, &gtag, &gv, &gl, NULL, NULL) != 0) break;
            if (gtag == 0x82u && gl > 0 && gl < FIPS_X509_MAX_DNS_LEN && out->san_dns_count < FIPS_X509_MAX_SANS) {
                memcpy(out->san_dns[out->san_dns_count], gv, gl);
                out->san_dns[out->san_dns_count][gl] = '\0';
                out->san_dns_count++;
            } else if (gtag == 0x87u && gl == 4u && out->san_ip4_count < FIPS_X509_MAX_SANS) {
                memcpy(out->san_ip4[out->san_ip4_count], gv, 4u);
                out->san_ip4_count++;
            }
        }
    }
}

int fips_x509_parse(const uint8_t *der, size_t len, fips_x509_cert_t *out) {
    memset(out, 0, sizeof(*out));
    der_cur_t root = {der, len};
    const uint8_t *cert_v = NULL; size_t cert_l = 0;
    if (der_expect(&root, 0x30u, &cert_v, &cert_l) != 0 || root.rem != 0) return -1;

    der_cur_t cc = {cert_v, cert_l};
    uint8_t tag = 0;
    const uint8_t *tbs_v = NULL, *alg_v = NULL, *sig_v = NULL;
    size_t tbs_l = 0, alg_l = 0, sig_l = 0;
    if (der_next(&cc, &tag, &tbs_v, &tbs_l, &out->tbs_der, &out->tbs_len) != 0 || tag != 0x30u) return -1;
    if (der_expect(&cc, 0x30u, &alg_v, &alg_l) != 0) return -1;
    if (der_expect(&cc, 0x03u, &sig_v, &sig_l) != 0 || sig_l < 2u || sig_v[0] != 0) return -1;
    out->sig_alg = parse_sig_alg(alg_v, alg_l);
    out->sig_bytes = sig_v + 1;
    out->sig_len = sig_l - 1;

    der_cur_t tc = {tbs_v, tbs_l};
    const uint8_t *v = NULL; size_t vl = 0;
    if (der_next(&tc, &tag, &v, &vl, NULL, NULL) != 0) return -1;
    if (tag == 0xa0u) { /* explicit [0] version */
        if (der_expect(&tc, 0x02u, &v, &vl) != 0) return -1; /* serial */
    } else if (tag != 0x02u) {
        return -1;
    }
    if (der_expect(&tc, 0x30u, &v, &vl) != 0) return -1; /* tbs signature alg */
    if (der_next(&tc, &tag, &v, &vl, &out->issuer_der, &out->issuer_len) != 0 || tag != 0x30u) return -1;

    /* validity */
    const uint8_t *val_v = NULL; size_t val_l = 0;
    if (der_expect(&tc, 0x30u, &val_v, &val_l) != 0) return -1;
    der_cur_t vc = {val_v, val_l};
    if (der_next(&vc, &tag, &v, &vl, NULL, NULL) != 0) return -1;
    out->not_before = parse_asn1_time(tag, v, vl);
    if (der_next(&vc, &tag, &v, &vl, NULL, NULL) != 0) return -1;
    out->not_after = parse_asn1_time(tag, v, vl);
    if (out->not_before < 0 || out->not_after < 0) return -1;

    /* subject */
    if (der_next(&tc, &tag, &v, &vl, &out->subject_der, &out->subject_len) != 0 || tag != 0x30u) return -1;
    extract_subject_cn(v, vl, out->subject_cn);

    /* subjectPublicKeyInfo */
    if (der_expect(&tc, 0x30u, &v, &vl) != 0) return -1;
    if (parse_spki_rsa(v, vl, &out->pub) != 0) return -1;

    /* optional issuerUniqueID [1], subjectUniqueID [2], extensions [3] */
    while (tc.rem > 0) {
        if (der_next(&tc, &tag, &v, &vl, NULL, NULL) != 0) break;
        if (tag == 0xa3u) {
            parse_extensions(v, vl, out);
        }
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

int fips_ca_store_load_pem_file(fips_ca_store_t *store, const char *path) {
    memset(store, 0, sizeof(*store));
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    char pem[32768];
    size_t total = 0;
    while (total + 1u < sizeof(pem)) {
        ssize_t r = read(fd, pem + total, sizeof(pem) - 1u - total);
        if (r <= 0) break;
        total += (size_t)r;
    }
    close(fd);
    pem[total] = '\0';

    const char *begin_tag = "-----BEGIN CERTIFICATE-----";
    const char *end_tag = "-----END CERTIFICATE-----";
    const char *cur = pem;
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
        }
        cur = e + strlen(end_tag);
    }
    return (store->count > 0) ? 0 : -1;
}

int fips_x509_verify_sig(const fips_x509_cert_t *child, const fips_x509_cert_t *issuer) {
    if (child->issuer_len != issuer->subject_len ||
        memcmp(child->issuer_der, issuer->subject_der, child->issuer_len) != 0) {
        return -1;
    }
    uint8_t hash[32];
    fips_sha256(child->tbs_der, child->tbs_len, hash);
    if (child->sig_alg == FIPS_SIG_RSA_PKCS1_SHA256) {
        return fips_rsa_verify_pkcs1_sha256(&issuer->pub, hash, child->sig_bytes, child->sig_len);
    }
    if (child->sig_alg == FIPS_SIG_RSA_PSS_SHA256) {
        return fips_rsa_verify_pss_sha256(&issuer->pub, hash, child->sig_bytes, child->sig_len);
    }
    return -1;
}

static int parse_ipv4(const char *s, uint8_t out[4]) {
    unsigned parts[4] = {0, 0, 0, 0};
    int idx = 0, digits = 0;
    for (const char *p = s; *p; p++) {
        if (*p == '.') {
            if (digits == 0 || idx >= 3) return -1;
            idx++; digits = 0;
        } else if (*p >= '0' && *p <= '9') {
            parts[idx] = parts[idx] * 10u + (unsigned)(*p - '0');
            if (parts[idx] > 255u) return -1;
            digits++;
        } else {
            return -1;
        }
    }
    if (idx != 3 || digits == 0) return -1;
    for (int i = 0; i < 4; i++) out[i] = (uint8_t)parts[i];
    return 0;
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
    if (parse_ipv4(hostname, ip4) == 0) {
        for (size_t i = 0; i < cert->san_ip4_count; i++) {
            if (memcmp(cert->san_ip4[i], ip4, 4u) == 0) return 0;
        }
        if (!cert->has_san && strcmp(cert->subject_cn, hostname) == 0) return 0;
        return -1;
    }
    if (cert->has_san) {
        for (size_t i = 0; i < cert->san_dns_count; i++) {
            if (dns_match(cert->san_dns[i], hostname)) return 0;
        }
        return -1;
    }
    return (cert->subject_cn[0] && dns_match(cert->subject_cn, hostname)) ? 0 : -1;
}

int fips_x509_verify_chain(const fips_x509_cert_t *chain, size_t chain_len,
                           const fips_ca_store_t *ca_store, const char *hostname,
                           int64_t now_epoch) {
    if (!chain || chain_len == 0 || !ca_store || ca_store->count == 0) return -1;
    if (fips_x509_match_host(&chain[0], hostname) != 0) return -1;
    if (now_epoch > 1577836800LL) {
        for (size_t i = 0; i < chain_len; i++) {
            if (now_epoch < chain[i].not_before || now_epoch > chain[i].not_after) return -1;
        }
    }
    for (size_t i = 0; i < chain_len; i++) {
        /* First check if cert[i] is directly signed by a trusted CA */
        for (size_t c = 0; c < ca_store->count; c++) {
            if (fips_x509_verify_sig(&chain[i], &ca_store->certs[c]) == 0) {
                return 0;
            }
        }
        /* Otherwise it must be signed by the next cert in the chain */
        if (i + 1u >= chain_len) return -1;
        if (fips_x509_verify_sig(&chain[i], &chain[i + 1u]) != 0) return -1;
    }
    return -1;
}
