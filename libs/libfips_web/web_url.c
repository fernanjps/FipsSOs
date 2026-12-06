#include "web_url.h"
#include "fips_str.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

static void normalize_path(const char *in, char *out, size_t cap) {
    char segs[32][96];
    int nsegs = 0;
    const char *p = in;
    if (*p == '/') p++;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len == 0 || (len == 1 && p[0] == '.')) {
            /* skip */
        } else if (len == 2 && p[0] == '.' && p[1] == '.') {
            if (nsegs > 0) nsegs--;
        } else if (nsegs < 32) {
            size_t copy = len < sizeof(segs[0]) - 1 ? len : sizeof(segs[0]) - 1;
            memcpy(segs[nsegs], p, copy);
            segs[nsegs][copy] = '\0';
            nsegs++;
        }
        if (!slash) break;
        p = slash + 1;
    }
    if (nsegs == 0) {
        fips_strlcpy(out, "/", cap);
        return;
    }
    out[0] = '\0';
    for (int i = 0; i < nsegs; i++) {
        fips_strlcat(out, "/", cap);
        fips_strlcat(out, segs[i], cap);
    }
    size_t in_len = strlen(in);
    if (in_len > 1 && in[in_len - 1] == '/' && strlen(out) + 1 < cap) {
        fips_strlcat(out, "/", cap);
    }
}

int web_url_parse(const char *url, web_url_t *out) {
    if (!url || !url[0] || !out) return -1;
    memset(out, 0, sizeof(*out));

    if (strncasecmp(url, "about:", 6) == 0) {
        fips_strlcpy(out->scheme, "about", sizeof(out->scheme));
        fips_strlcpy(out->path, url + 6, sizeof(out->path));
        out->is_about = 1;
        return 0;
    }

    const char *p = NULL;
    if (strncasecmp(url, "https://", 8) == 0) {
        fips_strlcpy(out->scheme, "https", sizeof(out->scheme));
        out->is_https = 1;
        out->port = 443;
        p = url + 8;
    } else if (strncasecmp(url, "http://", 7) == 0) {
        fips_strlcpy(out->scheme, "http", sizeof(out->scheme));
        out->port = 80;
        p = url + 7;
    } else if (strncasecmp(url, "file://", 7) == 0) {
        fips_strlcpy(out->scheme, "file", sizeof(out->scheme));
        out->is_file = 1;
        p = url + 7;
        const char *frag = strchr(p, '#');
        size_t plen = frag ? (size_t)(frag - p) : strlen(p);
        if (plen == 0 || plen >= sizeof(out->path)) return -1;
        memcpy(out->path, p, plen);
        out->path[plen] = '\0';
        if (frag) fips_strlcpy(out->fragment, frag + 1, sizeof(out->fragment));
        return 0;
    } else {
        return -1;
    }

    const char *frag = strchr(p, '#');
    const char *end_no_frag = frag ? frag : (p + strlen(p));
    if (frag) fips_strlcpy(out->fragment, frag + 1, sizeof(out->fragment));

    const char *slash = NULL;
    const char *qmark = NULL;
    for (const char *c = p; c < end_no_frag; c++) {
        if (*c == '/' && !slash) slash = c;
        if (*c == '?' && !qmark) { qmark = c; break; }
    }
    const char *host_end = slash ? slash : (qmark ? qmark : end_no_frag);
    const char *colon = NULL;
    for (const char *c = p; c < host_end; c++) {
        if (*c == ':') { colon = c; break; }
    }
    size_t hlen = (size_t)((colon ? colon : host_end) - p);
    if (hlen == 0 || hlen >= sizeof(out->host)) return -1;
    for (size_t i = 0; i < hlen; i++) {
        unsigned char c = (unsigned char)p[i];
        if (c <= 0x20u || c == 0x7fu) return -1;
    }
    memcpy(out->host, p, hlen);
    out->host[hlen] = '\0';

    if (colon) {
        uint64_t pv = 0;
        if (fips_parse_u64(colon + 1, (size_t)(host_end - (colon + 1)), 10U, &pv) != 0 ||
            pv == 0 || pv > 65535U) {
            return -1;
        }
        out->port = (uint16_t)pv;
    }

    if (slash) {
        const char *pend = qmark ? qmark : end_no_frag;
        size_t plen = (size_t)(pend - slash);
        if (plen >= sizeof(out->path)) return -1;
        memcpy(out->path, slash, plen);
        out->path[plen] = '\0';
    } else {
        fips_strlcpy(out->path, "/", sizeof(out->path));
    }

    if (qmark && qmark + 1 < end_no_frag) {
        size_t qlen = (size_t)(end_no_frag - (qmark + 1));
        if (qlen >= sizeof(out->query)) qlen = sizeof(out->query) - 1;
        memcpy(out->query, qmark + 1, qlen);
        out->query[qlen] = '\0';
    }
    return 0;
}

int web_url_format(const web_url_t *u, char *out, size_t out_cap) {
    if (!u || !out || out_cap < 16U) return -1;
    if (u->is_about) {
        int n = snprintf(out, out_cap, "about:%s", u->path);
        return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
    }
    if (u->is_file) {
        int n = snprintf(out, out_cap, "file://%s", u->path);
        return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
    }
    char port_part[16] = "";
    if ((u->is_https && u->port != 443) || (!u->is_https && u->port != 80)) {
        snprintf(port_part, sizeof(port_part), ":%u", (unsigned)u->port);
    }
    const char *p = u->path[0] ? u->path : "/";
    int n = 0;
    if (u->query[0]) {
        n = snprintf(out, out_cap, "%s://%s%s%s?%s", u->scheme, u->host, port_part, p, u->query);
    } else {
        n = snprintf(out, out_cap, "%s://%s%s%s", u->scheme, u->host, port_part, p);
    }
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

int web_url_resolve(const web_url_t *base, const char *rel, char *out, size_t out_cap) {
    if (!rel || !out || out_cap < 16U) return -1;
    while (*rel == ' ' || *rel == '\t') rel++;
    if (!rel[0]) return base ? web_url_format(base, out, out_cap) : -1;

    if (strncasecmp(rel, "http://", 7) == 0 || strncasecmp(rel, "https://", 8) == 0 ||
        strncasecmp(rel, "file://", 7) == 0 || strncasecmp(rel, "about:", 6) == 0) {
        fips_strlcpy(out, rel, out_cap);
        return 0;
    }
    if (!base || base->is_about) return -1;

    if (strncmp(rel, "//", 2) == 0) {
        int n = snprintf(out, out_cap, "%s:%s", base->scheme, rel);
        return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
    }

    web_url_t tmp = *base;
    tmp.fragment[0] = '\0';

    if (rel[0] == '#') {
        fips_strlcpy(tmp.fragment, rel + 1, sizeof(tmp.fragment));
        return web_url_format(&tmp, out, out_cap);
    }

    const char *q = strchr(rel, '?');
    const char *f = strchr(rel, '#');
    const char *path_end = (q && (!f || q < f)) ? q : (f ? f : rel + strlen(rel));
    size_t plen = (size_t)(path_end - rel);

    char raw_path[512];
    if (rel[0] == '?') {
        fips_strlcpy(raw_path, base->path[0] ? base->path : "/", sizeof(raw_path));
    } else if (rel[0] == '/') {
        if (plen >= sizeof(raw_path)) return -1;
        memcpy(raw_path, rel, plen);
        raw_path[plen] = '\0';
    } else {
        char dir[512];
        fips_strlcpy(dir, base->path[0] ? base->path : "/", sizeof(dir));
        char *last = strrchr(dir, '/');
        if (last) last[1] = '\0';
        else fips_strlcpy(dir, "/", sizeof(dir));
        if (strlen(dir) + plen >= sizeof(raw_path)) return -1;
        fips_strlcpy(raw_path, dir, sizeof(raw_path));
        size_t dlen = strlen(raw_path);
        memcpy(raw_path + dlen, rel, plen);
        raw_path[dlen + plen] = '\0';
    }

    normalize_path(raw_path, tmp.path, sizeof(tmp.path));
    tmp.query[0] = '\0';
    if (q) {
        const char *qstart = q + 1;
        const char *qend = f ? f : qstart + strlen(qstart);
        size_t qlen = (size_t)(qend - qstart);
        if (qlen >= sizeof(tmp.query)) qlen = sizeof(tmp.query) - 1;
        memcpy(tmp.query, qstart, qlen);
        tmp.query[qlen] = '\0';
    }
    return web_url_format(&tmp, out, out_cap);
}

size_t web_url_encode(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return 0;
    if (!src) { dst[0] = '\0'; return 0; }
    static const char hex[] = "0123456789ABCDEF";
    size_t out = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p && out + 1 < cap; p++) {
        unsigned char c = *p;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            dst[out++] = (char)c;
        } else if (c == ' ') {
            dst[out++] = '+';
        } else {
            if (out + 3 >= cap) break;
            dst[out++] = '%';
            dst[out++] = hex[(c >> 4) & 0x0Fu];
            dst[out++] = hex[c & 0x0Fu];
        }
    }
    dst[out] = '\0';
    return out;
}
