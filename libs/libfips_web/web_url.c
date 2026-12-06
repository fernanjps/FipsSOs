#include "web_url.h"
#include "fips_str.h"
#include "fips_url_path.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

static int copy_span(char *out, size_t cap, const char *src, size_t len) {
    if (len >= cap) return -1;
    memcpy(out, src, len);
    out[len] = '\0';
    return 0;
}

int web_url_parse(const char *url, web_url_t *out) {
    if (!url || !url[0] || !out) return -1;
    memset(out, 0, sizeof(*out));

    if (strncasecmp(url, "about:", 6) == 0) {
        fips_strlcpy(out->scheme, "about", sizeof(out->scheme));
        if (fips_strlcpy(out->path, url + 6, sizeof(out->path)) >= sizeof(out->path)) return -1;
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
        if (frag && fips_strlcpy(out->fragment, frag + 1, sizeof(out->fragment)) >= sizeof(out->fragment)) return -1;
        return 0;
    } else {
        return -1;
    }

    const char *frag = strchr(p, '#');
    const char *end_no_frag = frag ? frag : (p + strlen(p));
    if (frag && fips_strlcpy(out->fragment, frag + 1, sizeof(out->fragment)) >= sizeof(out->fragment)) return -1;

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
        if (c <= 0x20u || c == 0x7fu || c == '@') return -1;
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

    const char *path_end = qmark ? qmark : end_no_frag;
    if (slash) {
        if (fips_url_normalize_path(slash, (size_t)(path_end - slash), out->path,
                                    sizeof(out->path)) != 0) return -1;
    } else {
        fips_strlcpy(out->path, "/", sizeof(out->path));
    }
    if (qmark && copy_span(out->query, sizeof(out->query), qmark + 1,
                           (size_t)(end_no_frag - (qmark + 1))) != 0) return -1;
    return 0;
}

int web_url_format(const web_url_t *u, char *out, size_t out_cap) {
    if (!u || !out || !out_cap) return -1;
    const char *hash = u->fragment[0] ? "#" : "";
    int n;
    if (u->is_about) {
        n = snprintf(out, out_cap, "about:%s", u->path);
    } else if (u->is_file) {
        n = snprintf(out, out_cap, "file://%s%s%s", u->path, hash, u->fragment);
    } else {
        char port_part[16] = "";
        if (u->port != (u->is_https ? 443 : 80)) {
            snprintf(port_part, sizeof(port_part), ":%u", (unsigned)u->port);
        }
        n = snprintf(out, out_cap, "%s://%s%s%s%s%s%s%s", u->scheme, u->host, port_part,
                     u->path[0] ? u->path : "/", u->query[0] ? "?" : "", u->query,
                     hash, u->fragment);
    }
    return (n > 0 && (size_t)n < out_cap) ? 0 : -1;
}

int web_url_resolve(const web_url_t *base, const char *rel, char *out, size_t out_cap) {
    if (!rel || !out || !out_cap) return -1;
    while (*rel == ' ' || *rel == '\t') rel++;

    web_url_t tmp;
    size_t prefix = strcspn(rel, ":/?#");
    if (rel[prefix] == ':') {
        return web_url_parse(rel, &tmp) == 0 ? web_url_format(&tmp, out, out_cap) : -1;
    }
    if (!base) return -1;
    if (!rel[0]) return web_url_format(base, out, out_cap);
    if (base->is_about) return -1;

    if (strncmp(rel, "//", 2) == 0) {
        char absolute[sizeof(tmp)];
        int n = snprintf(absolute, sizeof(absolute), "%s:%s", base->scheme, rel);
        if (n < 0 || (size_t)n >= sizeof(absolute) || web_url_parse(absolute, &tmp) != 0) return -1;
        return web_url_format(&tmp, out, out_cap);
    }

    tmp = *base;
    const char *end = rel + strlen(rel);
    const char *frag = strchr(rel, '#');
    const char *query_end = frag ? frag : end;
    const char *query = base->is_file ? NULL : memchr(rel, '?', (size_t)(query_end - rel));
    const char *path_end = query ? query : query_end;

    tmp.fragment[0] = '\0';
    if (frag && copy_span(tmp.fragment, sizeof(tmp.fragment), frag + 1,
                          (size_t)(end - (frag + 1))) != 0) return -1;
    if (path_end != rel) {
        char merged[sizeof(tmp.path) * 2];
        const char *slash = strrchr(base->path, '/');
        size_t dir_len = rel[0] != '/' && slash ? (size_t)(slash - base->path) + 1 : 0;
        size_t rel_len = (size_t)(path_end - rel);
        if (rel_len >= sizeof(merged) - dir_len) return -1;
        memcpy(merged, base->path, dir_len);
        memcpy(merged + dir_len, rel, rel_len);
        if (fips_url_normalize_path(merged, dir_len + rel_len, tmp.path, sizeof(tmp.path)) != 0) return -1;
        tmp.query[0] = '\0';
    }
    if (query && copy_span(tmp.query, sizeof(tmp.query), query + 1,
                           (size_t)(query_end - (query + 1))) != 0) return -1;
    return web_url_format(&tmp, out, out_cap);
}

size_t web_url_encode(const char *src, char *dst, size_t cap) {
    if (!dst || cap == 0) return 0;
    if (!src) { dst[0] = '\0'; return 0; }
    static const char hex[] = "0123456789ABCDEF";
    size_t out = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p && out + 1 < cap; p++) {
        unsigned char c = *p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            dst[out++] = (char)c;
        } else if (c == ' ') {
            dst[out++] = '+';
        } else {
            if (cap - out <= 3) break;
            dst[out++] = '%';
            dst[out++] = hex[(c >> 4) & 0x0Fu];
            dst[out++] = hex[c & 0x0Fu];
        }
    }
    dst[out] = '\0';
    return out;
}
