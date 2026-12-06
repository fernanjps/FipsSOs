#include "fips_http.h"
#include "fips_str.h"
#include "fips_sys.h"
#include "tls13_client.h"

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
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
        ssize_t w = write(tr->fd, p + off, len - off);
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
    if (!url || !is_https || !host || !port || !path) return -1;
    const char *p = NULL;
    if (strncmp(url, "https://", 8) == 0) {
        *is_https = 1;
        *port = 443;
        p = url + 8;
    } else if (strncmp(url, "http://", 7) == 0) {
        *is_https = 0;
        *port = 80;
        p = url + 7;
    } else {
        return -1;
    }
    const char *slash = strchr(p, '/');
    const char *host_end = slash ? slash : (p + strlen(p));
    const char *colon = NULL;
    for (const char *c = p; c < host_end; c++) {
        if (*c == ':') { colon = c; break; }
    }
    size_t hlen = (size_t)((colon ? colon : host_end) - p);
    if (hlen == 0 || hlen >= host_cap) return -1;
    memcpy(host, p, hlen);
    host[hlen] = '\0';

    if (colon) {
        uint64_t pv = 0;
        if (fips_parse_u64(colon + 1, (size_t)(host_end - (colon + 1)), 10U, &pv) != 0 ||
            pv == 0 || pv > UINT16_MAX) {
            return -1;
        }
        *port = (uint16_t)pv;
    }
    if (slash) {
        if (strlen(slash) >= path_cap) return -1;
        for (const unsigned char *c = (const unsigned char *)slash; *c; c++) {
            if (*c <= 0x20u || *c == 0x7fu) return -1;
        }
        fips_strlcpy(path, slash, path_cap);
    } else {
        fips_strlcpy(path, "/", path_cap);
    }
    return 0;
}

static int parse_field(char *line, char **value) {
    char *colon = strchr(line, ':');
    if (!colon || colon == line) return -1;
    for (char *p = line; p < colon; p++) {
        unsigned char c = (unsigned char)*p;
        if (!isalnum(c) && !strchr("!#$%&'*+-.^_`|~", c)) return -1;
    }
    *colon = '\0';
    char *start = colon + 1;
    while (*start == ' ' || *start == '\t') start++;
    char *end = start + strlen(start);
    while (end > start && (end[-1] == ' ' || end[-1] == '\t')) end--;
    *end = '\0';
    for (const unsigned char *p = (const unsigned char *)start; *p; p++) {
        if ((*p < 0x20u && *p != '\t') || *p == 0x7fu) return -1;
    }
    *value = start;
    return 0;
}

typedef struct {
    int status;
    int chunked;
    int has_length;
    size_t content_length;
} http_hdr_meta_t;

static int parse_headers(char *header, http_hdr_meta_t *resp) {
    char *eol = strstr(header, "\r\n");
    if (!eol || eol - header < 12 ||
        (strncmp(header, "HTTP/1.0 ", 9u) != 0 && strncmp(header, "HTTP/1.1 ", 9u) != 0) ||
        (eol - header > 12 && header[12] != ' ')) return -1;
    uint64_t status = 0;
    if (fips_parse_u64(header + 9, 3u, 10u, &status) != 0 || status < 200u || status > 599u) return -1;
    resp->status = (int)status;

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
        }
    }
    return (resp->has_length && resp->chunked) ? -1 : 0;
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
    while (!has_length || remaining != 0) {
        if (r->pos == r->len) {
            int n = body_fill(r);
            if (n <= 0) return (n == 0 && !has_length) ? 0 : -1;
        }
        size_t take = r->len - r->pos;
        if (has_length && take > remaining) take = remaining;
        if (r->max_bytes > 0 && take > r->max_bytes - r->total_delivered) {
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

int fips_http_stream(const fips_http_req_t *req, fips_http_sink_fn sink, void *sink_ctx,
                     int *out_status, int *out_tls_err) {
    if (!req || !req->url) return FIPS_HTTP_ERR_ARG;
    if (out_status) *out_status = 0;
    if (out_tls_err) *out_tls_err = 0;
    signal(SIGPIPE, SIG_IGN);

    int is_https = 0;
    uint16_t port = 0;
    char host[256], path[512];
    if (fips_http_parse_url(req->url, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0) {
        return FIPS_HTTP_ERR_ARG;
    }

    const char *method = (req->method && req->method[0]) ? req->method : "GET";
    int fd = fips_tcp_connect_ipv4(host, port, req->timeout_ms ? req->timeout_ms : 5000U);
    if (fd < 0) return FIPS_HTTP_ERR_CONNECT;

    static http_tr_t tr;
    memset(&tr, 0, sizeof(tr));
    tr.is_https = is_https;
    tr.fd = fd;

    if (is_https) {
        int rc = fips_tls_connect(&tr.tls, fd, host, req->ca_path, req->insecure);
        if (out_tls_err) *out_tls_err = rc;
        if (rc != FIPS_TLS_OK) {
            close(fd);
            return (rc == FIPS_TLS_ERR_CERT || rc == FIPS_TLS_ERR_VERIFY)
                ? FIPS_HTTP_ERR_TLS_CERT
                : FIPS_HTTP_ERR_TLS_IO;
        }
    }

    char hdr_req[2048];
    const char *ua = (req->user_agent && req->user_agent[0]) ? req->user_agent : "libfips_net/8.9";
    int n = 0;
    if (req->body && req->body_len > 0) {
        const char *ct = (req->content_type && req->content_type[0]) ? req->content_type : "application/octet-stream";
        n = snprintf(hdr_req, sizeof(hdr_req),
                     "%s %s HTTP/1.1\r\nHost: %s:%u\r\nUser-Agent: %s\r\n"
                     "Content-Type: %s\r\nContent-Length: %zu\r\n%sConnection: close\r\n\r\n",
                     method, path, host, (unsigned)port, ua, ct, req->body_len,
                     req->extra_headers ? req->extra_headers : "");
    } else {
        n = snprintf(hdr_req, sizeof(hdr_req),
                     "%s %s HTTP/1.1\r\nHost: %s:%u\r\nUser-Agent: %s\r\n%sConnection: close\r\n\r\n",
                     method, path, host, (unsigned)port, ua,
                     req->extra_headers ? req->extra_headers : "");
    }
    if (n <= 0 || (size_t)n >= sizeof(hdr_req) || tr_write(&tr, hdr_req, (size_t)n) != n ||
        (req->body && req->body_len > 0 && tr_write(&tr, req->body, req->body_len) != (ssize_t)req->body_len)) {
        if (is_https) fips_tls_close(&tr.tls);
        close(fd);
        return FIPS_HTTP_ERR_TLS_IO;
    }

    static uint8_t hdr_buf[16384];
    size_t hlen = 0, hdr_end = 0, scan = 0;
    while (hdr_end == 0 && hlen < sizeof(hdr_buf)) {
        ssize_t r = tr_read(&tr, hdr_buf + hlen, sizeof(hdr_buf) - hlen);
        if (r <= 0) break;
        hlen += (size_t)r;
        for (; scan + 3u < hlen; scan++) {
            if (memcmp(hdr_buf + scan, "\r\n\r\n", 4u) == 0) {
                hdr_end = scan + 4u;
                break;
            }
        }
    }

    http_hdr_meta_t meta;
    memset(&meta, 0, sizeof(meta));
    int body_rc = -1;
    int overflowed = 0;
    if (hdr_end != 0 && !memchr(hdr_buf, '\0', hdr_end)) {
        hdr_buf[hdr_end - 2u] = '\0';
        if (parse_headers((char *)hdr_buf, &meta) == 0) {
            if (out_status) *out_status = meta.status;
            static body_reader_t reader;
            memset(&reader, 0, sizeof(reader));
            reader.tr = &tr;
            reader.len = hlen - hdr_end;
            reader.max_bytes = req->max_response_bytes;
            reader.sink = sink;
            reader.sink_ctx = sink_ctx;
            memcpy(reader.buf, hdr_buf + hdr_end, reader.len);
            if (meta.status == 204 || meta.status == 304) body_rc = 0;
            else if (meta.chunked) body_rc = decode_chunked(&reader);
            else body_rc = stream_body(&reader, meta.content_length, meta.has_length);
            overflowed = reader.overflowed;
        }
    }

    if (is_https) fips_tls_close(&tr.tls);
    close(fd);
    if (overflowed) return FIPS_HTTP_ERR_OVERFLOW;
    return (body_rc == 0) ? FIPS_HTTP_OK : FIPS_HTTP_ERR_PROTO;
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

    fips_http_req_t local = *req;
    if (local.max_response_bytes == 0 || local.max_response_bytes > resp->body_cap) {
        local.max_response_bytes = resp->body_cap;
    }
    mem_sink_t ms = { resp->body, resp->body_cap, 0 };
    int rc = fips_http_stream(&local, mem_sink_cb, &ms, &resp->status_code, &resp->tls_err);
    resp->body_len = ms.len;
    if (ms.len < resp->body_cap) {
        resp->body[ms.len] = '\0';
    }
    return rc;
}
