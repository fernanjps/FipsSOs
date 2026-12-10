#include "fips_http.h"
#include "fips_str.h"
#include "fips_url_path.h"

#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

int fips_http_parse_url(const char *url, int *is_https, char *host, size_t host_cap,
                        uint16_t *port, char *path, size_t path_cap) {
    if (!url || !is_https || !host || !port || !path || path_cap < 2U) return -1;
    const char *p = NULL;
    if (strncasecmp(url, "https://", 8) == 0) {
        *is_https = 1;
        *port = 443;
        p = url + 8;
    } else if (strncasecmp(url, "http://", 7) == 0) {
        *is_https = 0;
        *port = 80;
        p = url + 7;
    } else {
        return -1;
    }
    const char *host_end = p + strcspn(p, "/?#");
    const char *colon = memchr(p, ':', (size_t)(host_end - p));
    size_t hlen = (size_t)((colon ? colon : host_end) - p);
    if (hlen == 0 || hlen >= host_cap) return -1;
    for (size_t i = 0; i < hlen; i++) {
        unsigned char c = (unsigned char)p[i];
        if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') &&
            !(c >= '0' && c <= '9') && c != '-' && c != '.' && c != '_') return -1;
        host[i] = (char)tolower(c);
    }
    host[hlen] = '\0';

    if (colon) {
        uint64_t pv = 0;
        if (fips_parse_u64(colon + 1, (size_t)(host_end - (colon + 1)), 10U, &pv) != 0 ||
            pv == 0 || pv > UINT16_MAX) {
            return -1;
        }
        *port = (uint16_t)pv;
    }
    const char *query = host_end + strcspn(host_end, "?#");
    const char *end = query + strcspn(query, "#");
    for (const unsigned char *c = (const unsigned char *)host_end; c < (const unsigned char *)end; c++) {
        if (*c <= 0x20u || *c == 0x7fu || *c == '\\') return -1;
    }
    if (host_end == query) {
        fips_strlcpy(path, "/", path_cap);
    } else if (fips_url_normalize_path(host_end, (size_t)(query - host_end), path, path_cap) != 0) {
        return -1;
    }
    size_t used = strlen(path);
    size_t query_len = (size_t)(end - query);
    if (query_len >= path_cap - used) return -1;
    memcpy(path + used, query, query_len);
    path[used + query_len] = '\0';
    return 0;
}

int fips_http_format_url(int is_https, const char *host, uint16_t port,
                         const char *path, char *out, size_t cap) {
    if (!host || !path || !out || cap == 0) return -1;
    const char *scheme = is_https ? "https" : "http";
    int n = port == (is_https ? 443 : 80) ?
        snprintf(out, cap, "%s://%s%s", scheme, host, path) :
        snprintf(out, cap, "%s://%s:%u%s", scheme, host, (unsigned)port, path);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

int fips_http_normalize_url(const char *url, int require_https, char *out, size_t cap) {
    int is_https = 0;
    uint16_t port = 0;
    char host[256], path[512];
    if (fips_http_parse_url(url, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0 ||
        (require_https && !is_https)) return -1;
    return fips_http_format_url(is_https, host, port, path, out, cap);
}

int fips_http_resolve_redirect(const char *base, const char *loc, char *out, size_t cap) {
    int is_https = 0;
    uint16_t port = 0;
    char host[256], path[512], merged[1024];
    if (!loc || fips_http_parse_url(base, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0) return -1;
    if (loc[strcspn(loc, ":/?#")] == ':') return fips_http_normalize_url(loc, is_https, out, cap);
    if (strncmp(loc, "//", 2) == 0) {
        int n = snprintf(merged, sizeof(merged), "%s:%s", is_https ? "https" : "http", loc);
        if (n <= 0 || (size_t)n >= sizeof(merged)) return -1;
    } else {
        if (loc[0] == '#' || loc[0] == '\0') return fips_http_format_url(is_https, host, port, path, out, cap);
        size_t keep = strcspn(path, "?");
        if (loc[0] == '/') keep = 0;
        else if (loc[0] != '?') {
            while (keep && path[keep - 1] != '/') keep--;
        }
        char target[1024];
        int n = snprintf(target, sizeof(target), "%.*s%s", (int)keep, path, loc);
        if (n <= 0 || (size_t)n >= sizeof(target) ||
            fips_http_format_url(is_https, host, port, target, merged, sizeof(merged)) != 0) return -1;
    }
    return fips_http_normalize_url(merged, is_https, out, cap);
}
