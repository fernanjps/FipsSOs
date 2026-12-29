/*
 * FipSOs - httpd_parse.h
 * Strict HTTP/1.0-1.1 request framing, path traversal defense, and constant-time token auth.
 * Shared between c_std_userland/fipsos_httpd.c and ASan/UBSan host tests (test_v1011_host.c).
 */
#ifndef FIPSOS_HTTPD_PARSE_H
#define FIPSOS_HTTPD_PARSE_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define HTTPD_MAX_HDR_BYTES 2048U
#define HTTPD_MAX_URI_BYTES 256U
#define HTTPD_MAX_BODY_BYTES 65536U

enum {
    HTTPD_OK = 200,
    HTTPD_BAD_REQUEST = 400,
    HTTPD_UNAUTHORIZED = 401,
    HTTPD_FORBIDDEN = 403,
    HTTPD_METHOD_NOT_ALLOWED = 405
};

typedef struct {
    int is_post;
    char raw_uri[HTTPD_MAX_URI_BYTES];
    char decoded_path[HTTPD_MAX_URI_BYTES];
    size_t hdr_end;
    size_t content_length;
} HttpdParsedReq;

static inline unsigned char httpd_ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static inline int httpd_is_token_char(unsigned char c) {
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) return 1;
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
        case '+': case '-': case '.': case '^': case '_': case '`': case '|': case '~':
            return 1;
        default:
            return 0;
    }
}

static inline int httpd_hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return (int)(c - 'A' + 10);
    return -1;
}

static inline int httpd_ieq_n(const char *a, size_t alen, const char *b) {
    size_t blen = strlen(b);
    if (alen != blen) return 0;
    for (size_t i = 0; i < alen; ++i) {
        if (httpd_ascii_lower((unsigned char)a[i]) != httpd_ascii_lower((unsigned char)b[i])) {
            return 0;
        }
    }
    return 1;
}

/* Prepare once at startup. Per-request loads from the secret and iteration
 * count are independent of its length and of the first differing byte. */
typedef struct {
    size_t len;
    unsigned char bytes[HTTPD_MAX_HDR_BYTES];
} HttpdToken;

static inline int httpd_token_init(HttpdToken *token, const char *secret) {
    if (!token || !secret) return 0;
    size_t n = strlen(secret);
    if (!n || n > sizeof(token->bytes)) return 0;
    memset(token, 0, sizeof(*token));
    token->len = n;
    memcpy(token->bytes, secret, n);
    return 1;
}

static inline int httpd_ct_streq(const char *a, size_t alen, const HttpdToken *token) {
    if (!a || !token || alen > sizeof(token->bytes)) return 0;
    volatile size_t diff = alen ^ token->len;
    for (size_t i = 0; i < sizeof(token->bytes); ++i) {
        unsigned char byte = i < alen ? (unsigned char)a[i] : 0;
        diff |= byte ^ token->bytes[i];
    }
    return diff == 0;
}

static inline const char *httpd_eol(const char *start, const char *end) {
    const char *cr = memchr(start, '\r', (size_t)(end - start));
    return cr && cr + 1 < end && cr[1] == '\n' ? cr : NULL;
}

static inline size_t httpd_find_hdr_end(const char *buf, size_t len) {
    if (!buf || len < 4) return 0;
    for (size_t i = 0; i + 3 < len; ++i) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            return i + 4;
        }
    }
    return 0;
}

/* Decodes %XX once; returns 0 on success, 400 on malformed escape/control, 403 on traversal. */
static inline int httpd_decode_and_check_path(
    const char *src, size_t slen, char *dst, size_t dcap, int forbid_slash
) {
    if (!src || !dst || !dcap) return HTTPD_BAD_REQUEST;
    size_t out = 0;
    for (size_t i = 0; i < slen; ++i) {
        unsigned char c = (unsigned char)src[i];
        if (c == '%') {
            if (i + 2 >= slen) return HTTPD_BAD_REQUEST;
            int hi = httpd_hex_val((unsigned char)src[i + 1]);
            int lo = httpd_hex_val((unsigned char)src[i + 2]);
            if (hi < 0 || lo < 0) return HTTPD_BAD_REQUEST;
            c = (unsigned char)((hi << 4) | lo);
            if (c == '/') return HTTPD_FORBIDDEN;
            i += 2;
        }
        if (c == '\0' || c < 0x20 || c == 0x7f) return HTTPD_BAD_REQUEST;
        if (c == '\\' || (forbid_slash && c == '/')) return HTTPD_FORBIDDEN;
        if (forbid_slash && (c == '"' || c >= 0x80)) return HTTPD_BAD_REQUEST;
        if (out + 1 >= dcap) return HTTPD_BAD_REQUEST;
        dst[out++] = (char)c;
    }
    dst[out] = '\0';
    if (strstr(dst, "..") != NULL) return HTTPD_FORBIDDEN;
    /* Reject residual %XX double-encoding tricks. */
    for (size_t i = 0; i + 2 < out; ++i) {
        if (dst[i] == '%' && httpd_hex_val((unsigned char)dst[i + 1]) >= 0 &&
            httpd_hex_val((unsigned char)dst[i + 2]) >= 0) {
            return HTTPD_FORBIDDEN;
        }
    }
    return HTTPD_OK;
}

static inline int httpd_parse_request(
    const char *buf, size_t len, size_t max_hdr, const HttpdToken *required_token, HttpdParsedReq *out
) {
    if (!buf || !out || len == 0) return HTTPD_BAD_REQUEST;
    memset(out, 0, sizeof(*out));
    if (max_hdr > HTTPD_MAX_HDR_BYTES) max_hdr = HTTPD_MAX_HDR_BYTES;
    size_t hdr_end = httpd_find_hdr_end(buf, len < max_hdr ? len : max_hdr);
    if (hdr_end == 0 || hdr_end > max_hdr) return HTTPD_BAD_REQUEST;
    if (memchr(buf, '\0', hdr_end) != NULL) return HTTPD_BAD_REQUEST;

    const char *line_end = httpd_eol(buf, buf + hdr_end);
    if (!line_end || (size_t)(line_end - buf) >= hdr_end) return HTTPD_BAD_REQUEST;
    const char *sp1 = memchr(buf, ' ', (size_t)(line_end - buf));
    if (!sp1 || sp1 == buf) return HTTPD_BAD_REQUEST;
    size_t mlen = (size_t)(sp1 - buf);
    for (size_t i = 0; i < mlen; ++i) {
        if (!httpd_is_token_char((unsigned char)buf[i])) return HTTPD_BAD_REQUEST;
    }
    const char *uri = sp1 + 1;
    const char *sp2 = memchr(uri, ' ', (size_t)(line_end - uri));
    if (!sp2 || sp2 == uri) return HTTPD_BAD_REQUEST;
    size_t ulen = (size_t)(sp2 - uri);
    const char *ver = sp2 + 1;
    size_t vlen = (size_t)(line_end - ver);
    if (!((vlen == 8 && memcmp(ver, "HTTP/1.0", 8) == 0) ||
          (vlen == 8 && memcmp(ver, "HTTP/1.1", 8) == 0))) {
        return HTTPD_BAD_REQUEST;
    }
    if (ulen == 0 || ulen >= sizeof(out->raw_uri) || uri[0] != '/') return HTTPD_BAD_REQUEST;
    for (size_t i = 0; i < ulen; ++i) {
        unsigned char c = (unsigned char)uri[i];
        if (c < 0x20 || c == 0x7f || c == '#') return HTTPD_BAD_REQUEST;
    }
    if (mlen == 3 && memcmp(buf, "GET", 3) == 0) {
        out->is_post = 0;
    } else if (mlen == 4 && memcmp(buf, "POST", 4) == 0) {
        out->is_post = 1;
    } else {
        return HTTPD_METHOD_NOT_ALLOWED;
    }

    memcpy(out->raw_uri, uri, ulen);
    out->raw_uri[ulen] = '\0';
    size_t path_len = strcspn(out->raw_uri, "?");
    int pstatus = httpd_decode_and_check_path(
        out->raw_uri, path_len, out->decoded_path, sizeof(out->decoded_path), 0
    );
    if (pstatus != HTTPD_OK) return pstatus;

    /* Validate every header line and extract Content-Length + auth token. */
    const char *cur = line_end + 2;
    const char *hdr_stop = buf + hdr_end - 2;
    int seen_cl = 0, seen_host = 0, seen_auth = 0;
    int token_ok = 0;
    while (cur < hdr_stop) {
        const char *eol = httpd_eol(cur, hdr_stop);
        if (!eol || eol > hdr_stop) return HTTPD_BAD_REQUEST;
        if (eol == cur) break;
        const char *colon = memchr(cur, ':', (size_t)(eol - cur));
        if (!colon || colon == cur) return HTTPD_BAD_REQUEST;
        size_t nlen = (size_t)(colon - cur);
        for (size_t i = 0; i < nlen; ++i) {
            if (!httpd_is_token_char((unsigned char)cur[i])) return HTTPD_BAD_REQUEST;
        }
        const char *val = colon + 1;
        const char *vend = eol;
        for (const char *p = val; p < vend; ++p) {
            unsigned char c = (unsigned char)*p;
            if ((c < 0x20 && c != '\t') || c == 0x7f) return HTTPD_BAD_REQUEST;
        }
        while (val < vend && (*val == ' ' || *val == '\t')) val++;
        while (vend > val && (vend[-1] == ' ' || vend[-1] == '\t')) vend--;
        size_t val_len = (size_t)(vend - val);

        if (httpd_ieq_n(cur, nlen, "transfer-encoding")) return HTTPD_BAD_REQUEST;
        if (httpd_ieq_n(cur, nlen, "host")) {
            if (seen_host++ || !val_len || memchr(val, ' ', val_len) || memchr(val, '\t', val_len)
                || memchr(val, ',', val_len)) return HTTPD_BAD_REQUEST;
        } else if (httpd_ieq_n(cur, nlen, "content-length")) {
            if (seen_cl || val_len == 0) return HTTPD_BAD_REQUEST;
            size_t cl = 0;
            for (size_t i = 0; i < val_len; ++i) {
                if (val[i] < '0' || val[i] > '9') return HTTPD_BAD_REQUEST;
                size_t digit = (size_t)(val[i] - '0');
                if (cl > (HTTPD_MAX_BODY_BYTES - digit) / 10U) return HTTPD_BAD_REQUEST;
                cl = cl * 10U + digit;
            }
            out->content_length = cl;
            seen_cl = 1;
        } else if (required_token) {
            if (httpd_ieq_n(cur, nlen, "authorization")) {
                if (seen_auth++) return HTTPD_BAD_REQUEST;
                if (val_len > 7 && httpd_ieq_n(val, 7, "bearer ")) {
                    if (httpd_ct_streq(val + 7, val_len - 7, required_token)) token_ok = 1;
                }
            } else if (httpd_ieq_n(cur, nlen, "x-fipsos-token")) {
                if (seen_auth++) return HTTPD_BAD_REQUEST;
                if (httpd_ct_streq(val, val_len, required_token)) token_ok = 1;
            }
        }
        cur = eol + 2;
    }

    if ((ver[7] == '1' && !seen_host) || (out->is_post && !seen_cl)
        || len - hdr_end > out->content_length) return HTTPD_BAD_REQUEST;
    if (required_token && !token_ok) {
        return HTTPD_UNAUTHORIZED;
    }
    out->hdr_end = hdr_end;
    return HTTPD_OK;
}

#endif /* FIPSOS_HTTPD_PARSE_H */
