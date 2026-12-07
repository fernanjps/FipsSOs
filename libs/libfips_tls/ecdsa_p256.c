#include "ecdsa_p256.h"

#include <string.h>

typedef struct {
    uint64_t v[4];
} u256_t;

typedef struct {
    u256_t x;
    u256_t y;
    u256_t z;
    int inf;
} jac_pt_t;

static const u256_t P256_P = {{
    0xffffffffffffffffULL, 0x00000000ffffffffULL,
    0x0000000000000000ULL, 0xffffffff00000001ULL
}};

static const u256_t P256_N = {{
    0xf3b9cac2fc632551ULL, 0xbce6faada7179e84ULL,
    0xffffffffffffffffULL, 0xffffffff00000000ULL
}};

static const u256_t P256_B = {{
    0x3bce3c3e27d2604bULL, 0x651d06b0cc53b0f6ULL,
    0xb3ebbd55769886bcULL, 0x5ac635d8aa3a93e7ULL
}};

static const u256_t P256_GX = {{
    0xf4a13945d898c296ULL, 0x77037d812deb33a0ULL,
    0xf8bce6e563a440f2ULL, 0x6b17d1f2e12c4247ULL
}};

static const u256_t P256_GY = {{
    0xcbb6406837bf51f5ULL, 0x2bce33576b315eceULL,
    0x8ee7eb4a7c0f9e16ULL, 0x4fe342e2fe1a7f9bULL
}};

static int u256_is_zero(const u256_t *a) {
    return (a->v[0] | a->v[1] | a->v[2] | a->v[3]) == 0ULL;
}

static int u256_cmp(const u256_t *a, const u256_t *b) {
    for (int i = 3; i >= 0; i--) {
        if (a->v[i] < b->v[i]) return -1;
        if (a->v[i] > b->v[i]) return 1;
    }
    return 0;
}

static void u256_from_be(u256_t *out, const uint8_t in[32]) {
    for (int i = 0; i < 4; i++) {
        uint64_t w = 0;
        const uint8_t *p = in + (3 - i) * 8;
        for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
        out->v[i] = w;
    }
}

static uint64_t u256_add_raw(u256_t *r, const u256_t *a, const u256_t *b) {
    uint64_t c = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t av = a->v[i], bv = b->v[i];
        uint64_t s1 = av + bv;
        uint64_t c1 = (s1 < av) ? 1ULL : 0ULL;
        uint64_t s2 = s1 + c;
        uint64_t c2 = (s2 < s1) ? 1ULL : 0ULL;
        r->v[i] = s2;
        c = c1 + c2;
    }
    return c;
}

static uint64_t u256_sub_raw(u256_t *r, const u256_t *a, const u256_t *b) {
    uint64_t borrow = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t av = a->v[i], bv = b->v[i];
        uint64_t d1 = av - bv;
        uint64_t b1 = (av < bv) ? 1ULL : 0ULL;
        uint64_t d2 = d1 - borrow;
        uint64_t b2 = (d1 < borrow) ? 1ULL : 0ULL;
        r->v[i] = d2;
        borrow = b1 + b2;
    }
    return borrow;
}

static void mod_add(u256_t *r, const u256_t *a, const u256_t *b, const u256_t *m) {
    uint64_t c = u256_add_raw(r, a, b);
    if (c || u256_cmp(r, m) >= 0) u256_sub_raw(r, r, m);
}

static void mod_sub(u256_t *r, const u256_t *a, const u256_t *b, const u256_t *m) {
    if (u256_sub_raw(r, a, b)) u256_add_raw(r, r, m);
}

static void mod_mul(u256_t *r, const u256_t *a, const u256_t *b, const u256_t *m) {
    u256_t acc = {{0, 0, 0, 0}};
    for (int i = 3; i >= 0; i--) {
        for (int bit = 63; bit >= 0; bit--) {
            mod_add(&acc, &acc, &acc, m);
            if ((a->v[i] >> bit) & 1ULL) {
                mod_add(&acc, &acc, b, m);
            }
        }
    }
    *r = acc;
}

static void mod_sqr(u256_t *r, const u256_t *a, const u256_t *m) {
    mod_mul(r, a, a, m);
}

static void mod_pow(u256_t *r, const u256_t *base, const u256_t *exp, const u256_t *m) {
    u256_t res = {{1, 0, 0, 0}};
    u256_t cur = *base;
    for (int i = 0; i < 4; i++) {
        for (int bit = 0; bit < 64; bit++) {
            if ((exp->v[i] >> bit) & 1ULL) mod_mul(&res, &res, &cur, m);
            mod_sqr(&cur, &cur, m);
        }
    }
    *r = res;
}

static void mod_inv(u256_t *r, const u256_t *a, const u256_t *m) {
    static const u256_t TWO = {{2, 0, 0, 0}};
    u256_t exp;
    u256_sub_raw(&exp, m, &TWO);
    mod_pow(r, a, &exp, m);
}

static void pt_double(jac_pt_t *r, const jac_pt_t *p) {
    if (p->inf || u256_is_zero(&p->y)) {
        memset(r, 0, sizeof(*r));
        r->inf = 1;
        return;
    }
    jac_pt_t out;
    u256_t s, m, t1, t2, xx, yy, yyyy, zz;
    mod_sqr(&yy, &p->y, &P256_P);
    mod_sqr(&yyyy, &yy, &P256_P);
    mod_sqr(&zz, &p->z, &P256_P);

    /* s = 4 * x * y^2 */
    mod_mul(&s, &p->x, &yy, &P256_P);
    mod_add(&s, &s, &s, &P256_P);
    mod_add(&s, &s, &s, &P256_P);

    /* m = 3 * (x - z^2) * (x + z^2) */
    mod_sub(&t1, &p->x, &zz, &P256_P);
    mod_add(&t2, &p->x, &zz, &P256_P);
    mod_mul(&m, &t1, &t2, &P256_P);
    mod_add(&t1, &m, &m, &P256_P);
    mod_add(&m, &t1, &m, &P256_P);

    /* x3 = m^2 - 2*s */
    mod_sqr(&xx, &m, &P256_P);
    mod_add(&t1, &s, &s, &P256_P);
    mod_sub(&out.x, &xx, &t1, &P256_P);

    /* y3 = m * (s - x3) - 8 * y^4 */
    mod_sub(&t1, &s, &out.x, &P256_P);
    mod_mul(&t1, &m, &t1, &P256_P);
    mod_add(&t2, &yyyy, &yyyy, &P256_P);
    mod_add(&t2, &t2, &t2, &P256_P);
    mod_add(&t2, &t2, &t2, &P256_P);
    mod_sub(&out.y, &t1, &t2, &P256_P);

    /* z3 = 2 * y * z */
    mod_mul(&t1, &p->y, &p->z, &P256_P);
    mod_add(&out.z, &t1, &t1, &P256_P);
    out.inf = 0;
    *r = out;
}

static void pt_add(jac_pt_t *r, const jac_pt_t *p, const jac_pt_t *q) {
    if (p->inf) { *r = *q; return; }
    if (q->inf) { *r = *p; return; }

    u256_t z1z1, z2z2, u1, u2, s1, s2, h, hh, hhh, rdiff, v, t1, t2;
    mod_sqr(&z1z1, &p->z, &P256_P);
    mod_sqr(&z2z2, &q->z, &P256_P);
    mod_mul(&u1, &p->x, &z2z2, &P256_P);
    mod_mul(&u2, &q->x, &z1z1, &P256_P);

    mod_mul(&t1, &q->z, &z2z2, &P256_P);
    mod_mul(&s1, &p->y, &t1, &P256_P);
    mod_mul(&t1, &p->z, &z1z1, &P256_P);
    mod_mul(&s2, &q->y, &t1, &P256_P);

    if (u256_cmp(&u1, &u2) == 0) {
        if (u256_cmp(&s1, &s2) == 0) {
            pt_double(r, p);
        } else {
            memset(r, 0, sizeof(*r));
            r->inf = 1;
        }
        return;
    }

    mod_sub(&h, &u2, &u1, &P256_P);
    mod_sub(&rdiff, &s2, &s1, &P256_P);
    mod_sqr(&hh, &h, &P256_P);
    mod_mul(&hhh, &h, &hh, &P256_P);
    mod_mul(&v, &u1, &hh, &P256_P);

    jac_pt_t out;
    /* x3 = rdiff^2 - hhh - 2*v */
    mod_sqr(&t1, &rdiff, &P256_P);
    mod_sub(&t1, &t1, &hhh, &P256_P);
    mod_add(&t2, &v, &v, &P256_P);
    mod_sub(&out.x, &t1, &t2, &P256_P);

    /* y3 = rdiff * (v - x3) - s1 * hhh */
    mod_sub(&t1, &v, &out.x, &P256_P);
    mod_mul(&t1, &rdiff, &t1, &P256_P);
    mod_mul(&t2, &s1, &hhh, &P256_P);
    mod_sub(&out.y, &t1, &t2, &P256_P);

    /* z3 = h * z1 * z2 */
    mod_mul(&t1, &p->z, &q->z, &P256_P);
    mod_mul(&out.z, &t1, &h, &P256_P);
    out.inf = 0;
    *r = out;
}

static int point_on_curve(const u256_t *x, const u256_t *y) {
    if (u256_cmp(x, &P256_P) >= 0 || u256_cmp(y, &P256_P) >= 0) return 0;
    u256_t lhs, rhs, three_x;
    /* Check y^2 == x^3 - 3*x + b (mod p) */
    mod_sqr(&lhs, y, &P256_P);
    mod_sqr(&rhs, x, &P256_P);
    mod_mul(&rhs, &rhs, x, &P256_P);
    mod_add(&three_x, x, x, &P256_P);
    mod_add(&three_x, &three_x, x, &P256_P);
    mod_sub(&rhs, &rhs, &three_x, &P256_P);
    mod_add(&rhs, &rhs, &P256_B, &P256_P);
    return u256_cmp(&lhs, &rhs) == 0;
}

int fips_ecdsa_p256_parse_point(const uint8_t *sec1, size_t len, fips_ecdsa_p256_pub_t *out) {
    if (!sec1 || !out || len != 65u || sec1[0] != 0x04u) return -1;
    u256_t x, y;
    u256_from_be(&x, sec1 + 1);
    u256_from_be(&y, sec1 + 33);
    if (!point_on_curve(&x, &y)) return -1;
    memcpy(out->x, sec1 + 1, 32u);
    memcpy(out->y, sec1 + 33, 32u);
    return 0;
}

static int parse_der_uint256(const uint8_t **p, const uint8_t *end, u256_t *out) {
    if (end - *p < 2 || (*p)[0] != 0x02u) return -1;
    size_t len = (*p)[1];
    *p += 2;
    if (len == 0 || len > 33u || len > (size_t)(end - *p)) return -1;
    const uint8_t *v = *p;
    *p += len;
    if (v[0] & 0x80u) return -1;
    if (len > 1u && v[0] == 0 && !(v[1] & 0x80u)) return -1;
    if (v[0] == 0) { v++; len--; }
    if (len > 32u) return -1;
    uint8_t buf[32] = {0};
    memcpy(buf + (32u - len), v, len);
    u256_from_be(out, buf);
    return 0;
}

int fips_ecdsa_p256_verify_der(const fips_ecdsa_p256_pub_t *pub,
                               const uint8_t digest[32],
                               const uint8_t *der_sig, size_t der_len) {
    if (!pub || !digest || !der_sig || der_len < 8u || der_len > 72u) return -1;
    if (der_sig[0] != 0x30u) return -1;
    size_t seq_len = der_sig[1];
    if (seq_len + 2u != der_len) return -1;

    const uint8_t *p = der_sig + 2;
    const uint8_t *end = der_sig + der_len;
    u256_t r, s;
    if (parse_der_uint256(&p, end, &r) != 0 || parse_der_uint256(&p, end, &s) != 0 || p != end) {
        return -1;
    }
    if (u256_is_zero(&r) || u256_cmp(&r, &P256_N) >= 0) return -1;
    if (u256_is_zero(&s) || u256_cmp(&s, &P256_N) >= 0) return -1;

    u256_t z, w, u1, u2;
    u256_from_be(&z, digest);
    if (u256_cmp(&z, &P256_N) >= 0) u256_sub_raw(&z, &z, &P256_N);

    mod_inv(&w, &s, &P256_N);
    mod_mul(&u1, &z, &w, &P256_N);
    mod_mul(&u2, &r, &w, &P256_N);

    jac_pt_t g = { P256_GX, P256_GY, {{1, 0, 0, 0}}, 0 };
    jac_pt_t q = {{{0}}, {{0}}, {{1, 0, 0, 0}}, 0};
    u256_from_be(&q.x, pub->x);
    u256_from_be(&q.y, pub->y);
    if (!point_on_curve(&q.x, &q.y)) return -1;
    jac_pt_t gq;
    pt_add(&gq, &g, &q);

    jac_pt_t acc;
    memset(&acc, 0, sizeof(acc));
    acc.inf = 1;
    for (int i = 3; i >= 0; i--) {
        for (int bit = 63; bit >= 0; bit--) {
            if (!acc.inf) pt_double(&acc, &acc);
            int b1 = (int)((u1.v[i] >> bit) & 1ULL);
            int b2 = (int)((u2.v[i] >> bit) & 1ULL);
            if (b1 && b2) pt_add(&acc, &acc, &gq);
            else if (b1) pt_add(&acc, &acc, &g);
            else if (b2) pt_add(&acc, &acc, &q);
        }
    }
    if (acc.inf) return -1;

    u256_t z_inv, z2_inv, rx;
    mod_inv(&z_inv, &acc.z, &P256_P);
    mod_sqr(&z2_inv, &z_inv, &P256_P);
    mod_mul(&rx, &acc.x, &z2_inv, &P256_P);
    if (u256_cmp(&rx, &P256_N) >= 0) u256_sub_raw(&rx, &rx, &P256_N);
    return (u256_cmp(&rx, &r) == 0) ? 0 : -1;
}
