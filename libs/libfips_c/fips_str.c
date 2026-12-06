#include "fips_str.h"

size_t fips_strlcpy(char *dst, const char *src, size_t cap) {
    if (!src) {
        if (dst && cap > 0) dst[0] = '\0';
        return 0;
    }
    size_t slen = 0;
    while (src[slen] != '\0') slen++;
    if (dst && cap > 0) {
        size_t copy = slen < cap - 1 ? slen : cap - 1;
        for (size_t i = 0; i < copy; i++) dst[i] = src[i];
        dst[copy] = '\0';
    }
    return slen;
}

size_t fips_strlcat(char *dst, const char *src, size_t cap) {
    if (!dst || !src) return 0;
    size_t dlen = 0;
    while (dlen < cap && dst[dlen] != '\0') dlen++;
    if (dlen == cap) return cap + fips_strlcpy(NULL, src, 0);
    return dlen + fips_strlcpy(dst + dlen, src, cap - dlen);
}

static unsigned char to_lower_ascii(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

int fips_streq_nocase(const char *a, const char *b) {
    if (!a || !b) return 0;
    while (*a && *b) {
        if (to_lower_ascii((unsigned char)*a) != to_lower_ascii((unsigned char)*b)) return 0;
        a++;
        b++;
    }
    return *a == *b;
}

void fips_buf_init(fips_buf_t *b, char *storage, size_t cap) {
    b->data = storage;
    b->len = 0;
    b->cap = cap;
    b->overflow = 0;
    if (storage && cap > 0) storage[0] = '\0';
}

int fips_buf_append(fips_buf_t *b, const void *src, size_t len) {
    if (!b || !b->data || b->cap == 0 || (!src && len != 0)) return -1;
    if (len == 0) return 0;
    if (b->overflow || len > (b->cap - 1) - b->len) {
        b->overflow = 1;
        return -1;
    }
    const char *p = (const char *)src;
    for (size_t i = 0; i < len; i++) b->data[b->len + i] = p[i];
    b->len += len;
    b->data[b->len] = '\0';
    return 0;
}

int fips_buf_append_cstr(fips_buf_t *b, const char *s) {
    if (!s) return 0;
    size_t n = 0;
    while (s[n] != '\0') n++;
    return fips_buf_append(b, s, n);
}

int fips_buf_append_char(fips_buf_t *b, char c) {
    return fips_buf_append(b, &c, 1);
}

int fips_buf_append_u64(fips_buf_t *b, uint64_t val) {
    char tmp[24];
    size_t n = 0;
    if (val == 0) {
        tmp[n++] = '0';
    } else {
        while (val > 0 && n < sizeof(tmp)) {
            tmp[n++] = (char)('0' + (val % 10ULL));
            val /= 10ULL;
        }
    }
    for (size_t i = 0; i < n / 2; i++) {
        char t = tmp[i];
        tmp[i] = tmp[n - 1 - i];
        tmp[n - 1 - i] = t;
    }
    return fips_buf_append(b, tmp, n);
}

int fips_parse_u64(const char *s, size_t len, unsigned base, uint64_t *out) {
    if (!s || !out || len == 0 || (base != 10U && base != 16U)) return -1;
    uint64_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        unsigned d;
        if (c >= '0' && c <= '9') d = (unsigned)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (unsigned)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (unsigned)(c - 'A' + 10);
        else return -1;
        if (d >= base || acc > (UINT64_MAX - d) / base) return -1;
        acc = acc * base + d;
    }
    *out = acc;
    return 0;
}

int fips_parse_i64(const char *s, size_t len, int64_t *out) {
    if (!s || !out || len == 0) return -1;
    int neg = 0;
    size_t off = 0;
    if (s[0] == '-') {
        neg = 1;
        off = 1;
    } else if (s[0] == '+') {
        off = 1;
    }
    uint64_t mag = 0;
    if (fips_parse_u64(s + off, len - off, 10U, &mag) != 0) return -1;
    if (neg) {
        if (mag > (uint64_t)INT64_MAX + 1ULL) return -1;
        *out = (mag == (uint64_t)INT64_MAX + 1ULL) ? INT64_MIN : -(int64_t)mag;
    } else {
        if (mag > (uint64_t)INT64_MAX) return -1;
        *out = (int64_t)mag;
    }
    return 0;
}

int fips_parse_hex_u32(const char *s, size_t len, uint32_t *out) {
    uint64_t v = 0;
    if (!out || fips_parse_u64(s, len, 16U, &v) != 0 || v > UINT32_MAX) return -1;
    *out = (uint32_t)v;
    return 0;
}
