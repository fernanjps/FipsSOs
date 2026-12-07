#include "fips_http.h"
#include "fips_dns.h"
#include "fips_http_gzip.h"
#include "fips_str.h"
#include "fips_sys.h"
#include "fips_url_path.h"
#include "tls13_client.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

typedef struct {
    int is_https;
    int fd;
    fips_tls_conn_t tls;
} http_tr_t;

static ssize_t tr_write(http_tr_t *tr, const void *buf, size_t len) {
    if (tr->is_https) {
        return fips_tls_write(&tr->tls, buf, len);
    }
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(tr->fd, p + off, len - off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return (ssize_t)off;
}

static ssize_t tr_read(http_tr_t *tr, void *buf, size_t len) {
    if (tr->is_https) {
        return fips_tls_read(&tr->tls, buf, len);
    }
    for (;;) {
        ssize_t r = read(tr->fd, buf, len);
        if (r < 0 && errno == EINTR) continue;
        return r;
    }
}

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
        if (c <= 0x20u || c == 0x7fu || c == '@') return -1;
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
        if (*c <= 0x20u || *c == 0x7fu) return -1;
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

static int token_char(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') || (c != 0 && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

static int field_value_valid(const char *value, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)value[i];
        if ((c < 0x20u && c != '\t') || c == 0x7fu) return 0;
    }
    return 1;
}

static int extra_headers_valid(const char *line) {
    while (*line) {
        const char *colon = line;
        while (token_char((unsigned char)*colon)) colon++;
        if (colon == line || *colon != ':') return 0;
        size_t name_len = (size_t)(colon - line);
        const char *reserved[] = { "Host", "Content-Length", "Transfer-Encoding", "Connection" };
        for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++) {
            if (name_len == strlen(reserved[i]) && strncasecmp(line, reserved[i], name_len) == 0) return 0;
        }
        const char *value = colon + 1;
        const char *end = value + strcspn(value, "\r\n");
        if (end[0] != '\r' || end[1] != '\n' || !field_value_valid(value, (size_t)(end - value))) return 0;
        line = end + 2;
    }
    return 1;
}

static int parse_field(char *line, char **value) {
    char *colon = strchr(line, ':');
    if (!colon || colon == line) return -1;
    for (char *p = line; p < colon; p++) {
        if (!token_char((unsigned char)*p)) return -1;
    }
    *colon = '\0';
    char *start = colon + 1;
    while (*start == ' ' || *start == '\t') start++;
    char *end = start + strlen(start);
    while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
    *end = '\0';
    if (!field_value_valid(start, (size_t)(end - start))) return -1;
    *value = start;
    return 0;
}

typedef struct {
    int status;
    int chunked;
    int has_length;
    int has_encoding;
    int is_gzip;
    size_t content_length;
    char location[512];
    char content_type[64];
} http_hdr_meta_t;

static int parse_headers(char *header, http_hdr_meta_t *resp) {
    char *eol = strstr(header, "\r\n");
    if (!eol || eol - header < 12 ||
        (strncmp(header, "HTTP/1.0 ", 9u) != 0 && strncmp(header, "HTTP/1.1 ", 9u) != 0) ||
        (eol - header > 12 && header[12] != ' ')) return -1;
    uint64_t status = 0;
    if (fips_parse_u64(header + 9, 3u, 10u, &status) != 0 || status < 200u || status > 599u) return -1;
    for (char *line = eol + 2; *line; line = eol + 2) {
        eol = strstr(line, "\r\n");
        if (!eol) return -1;
        *eol = '\0';
        char *value = NULL;
        if (parse_field(line, &value) != 0) return -1;
        if (strcasecmp(line, "content-length") == 0) {
            uint64_t length = 0;
            if (fips_parse_u64(value, strlen(value), 10u, &length) != 0 || length > SIZE_MAX ||
                (resp->has_length && (size_t)length != resp->content_length)) return -1;
            resp->has_length = 1;
            resp->content_length = (size_t)length;
        } else if (strcasecmp(line, "transfer-encoding") == 0) {
            if (resp->chunked || strcasecmp(value, "chunked") != 0) return -1;
            resp->chunked = 1;
        } else if (strcasecmp(line, "location") == 0) {
            if (resp->location[0] || fips_strlcpy(resp->location, value,
                                                 sizeof(resp->location)) >= sizeof(resp->location)) return -1;
        } else if (strcasecmp(line, "content-type") == 0) {
            fips_strlcpy(resp->content_type, value, sizeof(resp->content_type));
        } else if (strcasecmp(line, "content-encoding") == 0) {
            if (resp->has_encoding || !value[0]) return -1;
            resp->has_encoding = 1;
            if (strcasecmp(value, "gzip") == 0 || strcasecmp(value, "x-gzip") == 0) {
                resp->is_gzip = 1;
            } else if (value[0] && strcasecmp(value, "identity") != 0) {
                return -1;
            }
        }
    }
    if (resp->has_length && resp->chunked) return -1;
    resp->status = (int)status;
    return 0;
}

typedef struct {
    http_tr_t *tr;
    uint8_t buf[16384];
    size_t pos, len;
    size_t total_delivered;
    size_t max_bytes;
    fips_http_sink_fn sink;
    void *sink_ctx;
    int overflowed;
} body_reader_t;

static int body_fill(body_reader_t *r) {
    ssize_t n = tr_read(r->tr, r->buf, sizeof(r->buf));
    r->pos = 0;
    r->len = n > 0 ? (size_t)n : 0;
    return n < 0 ? -1 : (n != 0);
}

static int body_byte(body_reader_t *r) {
    if (r->pos == r->len && body_fill(r) <= 0) return -1;
    return r->buf[r->pos++];
}

static int body_line(body_reader_t *r, char *line, size_t cap) {
    size_t len = 0;
    for (;;) {
        int c = body_byte(r);
        if (c == '\r') {
            if (body_byte(r) != '\n') return -1;
            line[len] = '\0';
            return 0;
        }
        if (c < 0 || c == 0 || c == '\n' || len + 1u == cap) return -1;
        line[len++] = (char)c;
    }
}

static int stream_body(body_reader_t *r, size_t remaining, int has_length) {
    if (has_length && r->max_bytes > 0 && remaining > r->max_bytes - r->total_delivered) {
        r->overflowed = 1;
        return -1;
    }
    while (!has_length || remaining != 0) {
        if (r->pos == r->len) {
            int n = body_fill(r);
            if (n <= 0) return (n == 0 && !has_length) ? 0 : -1;
        }
        size_t take = r->len - r->pos;
        if (has_length && take > remaining) take = remaining;
        if (take > SIZE_MAX - r->total_delivered ||
            (r->max_bytes > 0 && take > r->max_bytes - r->total_delivered)) {
            r->overflowed = 1;
            return -1;
        }
        if (r->sink && r->sink(r->buf + r->pos, take, r->sink_ctx) != 0) return -1;
        r->total_delivered += take;
        r->pos += take;
        if (has_length) remaining -= take;
    }
    return 0;
}

static int decode_chunked(body_reader_t *r) {
    char line[1024];
    for (;;) {
        if (body_line(r, line, sizeof(line)) != 0) return -1;
        char *ext = strchr(line, ';');
        size_t len = ext ? (size_t)(ext - line) : strlen(line);
        uint64_t chunk_size = 0;
        if (fips_parse_u64(line, len, 16u, &chunk_size) != 0 || chunk_size > SIZE_MAX) return -1;
        if (ext) {
            for (const unsigned char *p = (const unsigned char *)ext + 1; *p; p++) {
                if ((*p < 0x20u && *p != '\t') || *p == 0x7fu) return -1;
            }
        }
        if (chunk_size == 0) break;
        if (stream_body(r, (size_t)chunk_size, 1) != 0 || body_byte(r) != '\r' || body_byte(r) != '\n') return -1;
    }

    size_t trailer_bytes = 0;
    for (;;) {
        if (body_line(r, line, sizeof(line)) != 0) return -1;
        if (!line[0]) return 0;
        trailer_bytes += strlen(line) + 2u;
        char *value = NULL;
        if (trailer_bytes > sizeof(r->buf) || parse_field(line, &value) != 0 ||
            strcasecmp(line, "content-length") == 0 || strcasecmp(line, "transfer-encoding") == 0) return -1;
    }
}

static int is_redirect_status(int status) {
    return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

static int format_http_url(int is_https, const char *host, uint16_t port,
                           const char *path, char *out, size_t cap) {
    const char *scheme = is_https ? "https" : "http";
    int n = port == (is_https ? 443 : 80) ?
        snprintf(out, cap, "%s://%s%s", scheme, host, path) :
        snprintf(out, cap, "%s://%s:%u%s", scheme, host, (unsigned)port, path);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

static int normalize_http_url(const char *url, int require_https, char *out, size_t cap) {
    int is_https = 0;
    uint16_t port = 0;
    char host[256], path[512];
    if (fips_http_parse_url(url, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0 ||
        (require_https && !is_https)) return -1;
    return format_http_url(is_https, host, port, path, out, cap);
}

static int resolve_redirect_url(const char *base, const char *loc, char *out, size_t cap) {
    int is_https = 0;
    uint16_t port = 0;
    char host[256], path[512], merged[1024];
    if (fips_http_parse_url(base, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0) return -1;
    if (loc[strcspn(loc, ":/?#")] == ':') return normalize_http_url(loc, is_https, out, cap);
    if (strncmp(loc, "//", 2) == 0) {
        int n = snprintf(merged, sizeof(merged), "%s:%s", is_https ? "https" : "http", loc);
        if (n <= 0 || (size_t)n >= sizeof(merged)) return -1;
    } else {
        if (loc[0] == '#') return format_http_url(is_https, host, port, path, out, cap);
        size_t keep = strcspn(path, "?");
        if (loc[0] == '/') keep = 0;
        else if (loc[0] != '?') {
            while (keep && path[keep - 1] != '/') keep--;
        }
        char target[1024];
        int n = snprintf(target, sizeof(target), "%.*s%s", (int)keep, path, loc);
        if (n <= 0 || (size_t)n >= sizeof(target) ||
            format_http_url(is_https, host, port, target, merged, sizeof(merged)) != 0) return -1;
    }
    return normalize_http_url(merged, is_https, out, cap);
}

static int fips_http_stream_once(const fips_http_req_t *req, const char *url,
                                 const char *method, const void *body, size_t body_len,
                                 const char *extra,
                                 fips_http_sink_fn sink, void *sink_ctx,
                                 http_hdr_meta_t *out_meta, int *out_tls_err) {
    int is_https = 0;
    uint16_t port = 0;
    char host[256], path[512];
    if (fips_http_parse_url(url, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0) {
        return FIPS_HTTP_ERR_ARG;
    }
    for (const unsigned char *p = (const unsigned char *)method; *p; p++) {
        if (!token_char(*p)) return FIPS_HTTP_ERR_ARG;
    }
    char hdr_req[2048];
    const char *ua = (req->user_agent && req->user_agent[0]) ? req->user_agent : "libfips_net/9.1.1";
    const char *ct = (req->content_type && req->content_type[0]) ? req->content_type : "application/octet-stream";
    if (!field_value_valid(ua, strlen(ua)) || !field_value_valid(ct, strlen(ct)) ||
        !extra_headers_valid(extra)) return FIPS_HTTP_ERR_ARG;

    int n = 0;
    if (body_len > 0) {
        n = snprintf(hdr_req, sizeof(hdr_req),
                     "%s %s HTTP/1.1\r\nHost: %s:%u\r\nUser-Agent: %s\r\n"
                     "Accept-Encoding: gzip\r\nContent-Type: %s\r\nContent-Length: %zu\r\n%sConnection: close\r\n\r\n",
                     method, path, host, (unsigned)port, ua, ct, body_len, extra);
    } else {
        n = snprintf(hdr_req, sizeof(hdr_req),
                     "%s %s HTTP/1.1\r\nHost: %s:%u\r\nUser-Agent: %s\r\n"
                     "Accept-Encoding: gzip\r\n%sConnection: close\r\n\r\n",
                     method, path, host, (unsigned)port, ua, extra);
    }
    if (n <= 0 || (size_t)n >= sizeof(hdr_req)) return FIPS_HTTP_ERR_ARG;

    char ip_str[32];
    if (fips_dns_resolve(host, ip_str, sizeof(ip_str), req->timeout_ms) != 0) {
        return FIPS_HTTP_ERR_CONNECT;
    }
    int fd = fips_tcp_connect_ipv4(ip_str, port, req->timeout_ms);
    if (fd < 0) return FIPS_HTTP_ERR_CONNECT;
    uint32_t timeout_ms = req->timeout_ms ? req->timeout_ms : 5000U;
    const struct timeval timeout = {timeout_ms / 1000U, (timeout_ms % 1000U) * 1000U};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) {
        close(fd);
        return FIPS_HTTP_ERR_TLS_IO;
    }

    struct {
        http_tr_t tr;
        body_reader_t reader;
    } *state = calloc(1, sizeof(*state));
    if (!state) {
        close(fd);
        return FIPS_HTTP_ERR_TLS_IO;
    }
    http_tr_t *tr = &state->tr;
    body_reader_t *reader = &state->reader;
    tr->is_https = is_https;
    tr->fd = fd;
    int rc = FIPS_HTTP_ERR_TLS_IO;

    if (is_https) {
        int tls_rc = fips_tls_connect(&tr->tls, fd, host, req->ca_path, req->insecure);
        if (out_tls_err) *out_tls_err = tls_rc;
        if (tls_rc != FIPS_TLS_OK) {
            if (tls_rc == FIPS_TLS_ERR_CERT || tls_rc == FIPS_TLS_ERR_VERIFY) rc = FIPS_HTTP_ERR_TLS_CERT;
            goto done;
        }
    }
    if (tr_write(tr, hdr_req, (size_t)n) != n ||
        (body_len > 0 && tr_write(tr, body, body_len) != (ssize_t)body_len)) {
        goto done;
    }

    size_t hdr_end = 0, scan = 0;
    while (hdr_end == 0 && reader->len < sizeof(reader->buf)) {
        ssize_t r = tr_read(tr, reader->buf + reader->len, sizeof(reader->buf) - reader->len);
        if (r <= 0) break;
        reader->len += (size_t)r;
        for (; scan + 3u < reader->len; scan++) {
            if (memcmp(reader->buf + scan, "\r\n\r\n", 4u) == 0) {
                hdr_end = scan + 4u;
                break;
            }
        }
    }

    rc = FIPS_HTTP_ERR_PROTO;
    if (hdr_end == 0 || memchr(reader->buf, '\0', hdr_end)) goto done;
    reader->buf[hdr_end - 2u] = '\0';
    memset(out_meta, 0, sizeof(*out_meta));
    if (parse_headers((char *)reader->buf, out_meta) != 0) goto done;

    if (is_redirect_status(out_meta->status)) {
        rc = FIPS_HTTP_OK;
        goto done;
    }

    reader->tr = tr;
    reader->pos = hdr_end;
    reader->max_bytes = out_meta->is_gzip ? 0 : req->max_response_bytes;
    fips_http_gzip_ctx_t gz_ctx;
    if (out_meta->is_gzip) {
        fips_http_gzip_init(&gz_ctx, req->max_response_bytes, sink, sink_ctx);
        reader->sink = fips_http_gzip_sink_cb;
        reader->sink_ctx = &gz_ctx;
    } else {
        reader->sink = sink;
        reader->sink_ctx = sink_ctx;
    }
    int body_rc = 0;
    if (out_meta->status != 204 && out_meta->status != 304 && strcmp(method, "HEAD") != 0) {
        body_rc = out_meta->chunked ? decode_chunked(reader) :
            stream_body(reader, out_meta->content_length, out_meta->has_length);
        if (body_rc == 0 && out_meta->is_gzip) body_rc = fips_http_gzip_finish(&gz_ctx);
        if (out_meta->is_gzip && gz_ctx.overflowed) reader->overflowed = 1;
    }
    if (out_meta->is_gzip) fips_http_gzip_free(&gz_ctx);
    if (body_rc == 0) rc = FIPS_HTTP_OK;
    else if (reader->overflowed) rc = FIPS_HTTP_ERR_OVERFLOW;

done:
    if (is_https) fips_tls_close(&tr->tls);
    close(fd);
    free(state);
    return rc;
}

int fips_http_stream(const fips_http_req_t *req, fips_http_sink_fn sink, void *sink_ctx,
                     int *out_status, int *out_tls_err) {
    if (out_status) *out_status = 0;
    if (out_tls_err) *out_tls_err = 0;
    if (req && req->out_redirects) *req->out_redirects = 0;
    if (req && req->final_url_buf && req->final_url_cap) req->final_url_buf[0] = '\0';
    if (req && req->content_type_buf && req->content_type_cap) req->content_type_buf[0] = '\0';
    if (!req || !req->url || (!req->body && req->body_len != 0) || req->body_len > SSIZE_MAX) {
        return FIPS_HTTP_ERR_ARG;
    }

    enum { MAX_HOPS = 5 };
    int max_hops = req->max_redirects;
    if (max_hops == 0 || max_hops > MAX_HOPS) max_hops = MAX_HOPS;
    if (max_hops < 0) max_hops = 0;
    char visited[MAX_HOPS + 1][1024];
    const char *methods[MAX_HOPS + 1];
    const char *cur_method = (req->method && req->method[0]) ? req->method : "GET";
    if (normalize_http_url(req->url, 0, visited[0], sizeof(visited[0])) != 0) return FIPS_HTTP_ERR_ARG;
    if (req->https_only && strncmp(visited[0], "https://", 8u) != 0) return FIPS_HTTP_ERR_ARG;
    const void *cur_body = req->body;
    size_t cur_body_len = req->body_len;
    const char *extra = req->extra_headers ? req->extra_headers : "";

    for (int hop = 0; hop <= max_hops; hop++) {
        const char *cur_url = visited[hop];
        methods[hop] = cur_method;
        http_hdr_meta_t meta = {0};
        int rc = fips_http_stream_once(req, cur_url, cur_method, cur_body, cur_body_len, extra,
                                       sink, sink_ctx, &meta, out_tls_err);
        if (meta.status) {
            if (out_status) *out_status = meta.status;
            if (req->content_type_buf && req->content_type_cap) {
                fips_strlcpy(req->content_type_buf, meta.content_type, req->content_type_cap);
            }
            if (req->final_url_buf && req->final_url_cap) {
                fips_strlcpy(req->final_url_buf, cur_url, req->final_url_cap);
            }
            if (req->out_redirects) *req->out_redirects = hop;
        }
        if (rc != FIPS_HTTP_OK) return rc;

        if (!is_redirect_status(meta.status)) return FIPS_HTTP_OK;
        if (hop == max_hops || !meta.location[0]) return FIPS_HTTP_ERR_PROTO;

        char *next_url = visited[hop + 1];
        if (resolve_redirect_url(cur_url, meta.location, next_url, sizeof(visited[0])) != 0) {
            return FIPS_HTTP_ERR_PROTO;
        }
        if (req->https_only && strncmp(next_url, "https://", 8u) != 0) return FIPS_HTTP_ERR_PROTO;
        size_t origin_len = (size_t)(strchr(strstr(cur_url, "://") + 3, '/') - cur_url);
        size_t next_origin_len = (size_t)(strchr(strstr(next_url, "://") + 3, '/') - next_url);
        if (origin_len != next_origin_len || memcmp(cur_url, next_url, origin_len) != 0) extra = "";
        if ((meta.status == 301 || meta.status == 302 || meta.status == 303) &&
            strcmp(cur_method, "HEAD") != 0) {
            cur_method = "GET";
            cur_body = NULL;
            cur_body_len = 0;
        }
        for (int i = 0; i <= hop; i++) {
            if (strcmp(visited[i], next_url) == 0 && strcmp(methods[i], cur_method) == 0) {
                return FIPS_HTTP_ERR_PROTO;
            }
        }
    }
    return FIPS_HTTP_ERR_PROTO;
}

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t len;
} mem_sink_t;

static int mem_sink_cb(const uint8_t *chunk, size_t len, void *ctx) {
    mem_sink_t *ms = (mem_sink_t *)ctx;
    if (len > ms->cap - ms->len) return -1;
    memcpy(ms->buf + ms->len, chunk, len);
    ms->len += len;
    return 0;
}

int fips_http_request(const fips_http_req_t *req, fips_http_resp_t *resp) {
    if (!req || !resp || !resp->body || resp->body_cap == 0) return FIPS_HTTP_ERR_ARG;
    resp->status_code = 0;
    resp->body_len = 0;
    resp->tls_err = 0;
    resp->content_type[0] = '\0';
    resp->final_url[0] = '\0';
    resp->redirects = 0;

    fips_http_req_t local = *req;
    char final_url[1024], content_type[sizeof(resp->content_type)];
    if (local.max_response_bytes == 0 || local.max_response_bytes > resp->body_cap) {
        local.max_response_bytes = resp->body_cap;
    }
    local.final_url_buf = final_url;
    local.final_url_cap = sizeof(final_url);
    local.content_type_buf = content_type;
    local.content_type_cap = sizeof(content_type);
    local.out_redirects = &resp->redirects;
    mem_sink_t ms = { resp->body, resp->body_cap, 0 };
    int rc = fips_http_stream(&local, mem_sink_cb, &ms, &resp->status_code, &resp->tls_err);
    fips_strlcpy(resp->final_url, final_url, sizeof(resp->final_url));
    fips_strlcpy(resp->content_type, content_type, sizeof(resp->content_type));
    if (req->final_url_buf && req->final_url_cap) fips_strlcpy(req->final_url_buf, final_url, req->final_url_cap);
    if (req->content_type_buf && req->content_type_cap) fips_strlcpy(req->content_type_buf, content_type, req->content_type_cap);
    if (req->out_redirects) *req->out_redirects = resp->redirects;
    resp->body_len = ms.len;
    if (ms.len < resp->body_cap) {
        resp->body[ms.len] = '\0';
    }
    return rc;
}
