#include "tls13_client.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    int is_https;
    int fd;
    fips_tls_conn_t tls;
} transport_t;

static ssize_t tr_write(transport_t *tr, const void *buf, size_t len) {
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

static ssize_t tr_read(transport_t *tr, void *buf, size_t len) {
    if (tr->is_https) {
        return fips_tls_read(&tr->tls, buf, len);
    }
    for (;;) {
        ssize_t r = read(tr->fd, buf, len);
        if (r < 0 && errno == EINTR) continue;
        return r;
    }
}

static int parse_url(const char *url, int *is_https, char *host, size_t host_cap,
                     uint16_t *port, char *path, size_t path_cap) {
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
        unsigned pv = 0;
        for (const char *c = colon + 1; c < host_end; c++) {
            if (*c < '0' || *c > '9') return -1;
            pv = pv * 10u + (unsigned)(*c - '0');
            if (pv > UINT16_MAX) return -1;
        }
        if (pv == 0) return -1;
        *port = (uint16_t)pv;
    }
    if (slash) {
        if (strlen(slash) >= path_cap) return -1;
        for (const unsigned char *c = (const unsigned char *)slash; *c; c++) {
            if (*c <= 0x20u || *c == 0x7fu) return -1;
        }
        strcpy(path, slash);
    } else {
        strcpy(path, "/");
    }
    return 0;
}

static int parse_size(const char *p, size_t len, unsigned base, size_t *out) {
    if (len == 0) return -1;
    size_t value = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)p[i];
        unsigned digit;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10u;
        else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10u;
        else return -1;
        if (digit >= base || value > (SIZE_MAX - digit) / base) return -1;
        value = value * base + digit;
    }
    *out = value;
    return 0;
}

static int parse_field(char *line, char **value) {
    char *colon = strchr(line, ':');
    if (!colon || colon == line) return -1;
    for (char *p = line; p < colon; p++) {
        unsigned char c = (unsigned char)*p;
        if (!isalnum(c) && !strchr("!#$%&'*+-.^_\x60|~", c)) return -1;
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
} response_t;

static int parse_headers(char *header, response_t *resp) {
    char *eol = strstr(header, "\r\n");
    if (!eol || eol - header < 12 ||
        (strncmp(header, "HTTP/1.0 ", 9u) != 0 && strncmp(header, "HTTP/1.1 ", 9u) != 0) ||
        (eol - header > 12 && header[12] != ' ')) return -1;
    size_t status;
    if (parse_size(header + 9, 3u, 10u, &status) != 0 || status < 200u || status > 599u) return -1;
    resp->status = (int)status;

    for (char *line = eol + 2; *line; line = eol + 2) {
        eol = strstr(line, "\r\n");
        if (!eol) return -1;
        *eol = '\0';
        char *value;
        if (parse_field(line, &value) != 0) return -1;
        if (strcasecmp(line, "content-length") == 0) {
            size_t length;
            if (parse_size(value, strlen(value), 10u, &length) != 0 ||
                (resp->has_length && length != resp->content_length)) return -1;
            resp->has_length = 1;
            resp->content_length = length;
        } else if (strcasecmp(line, "transfer-encoding") == 0) {
            if (resp->chunked || strcasecmp(value, "chunked") != 0) return -1;
            resp->chunked = 1;
        }
    }
    return resp->has_length && resp->chunked ? -1 : 0;
}

typedef struct {
    transport_t *tr;
    uint8_t buf[16384];
    size_t pos, len;
} body_reader_t;

static int body_fill(body_reader_t *r) {
    ssize_t n = tr_read(r->tr, r->buf, sizeof(r->buf));
    r->pos = 0;
    r->len = n > 0 ? (size_t)n : 0;
    return n < 0 ? -1 : n != 0;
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
            if (n <= 0) return n == 0 && !has_length ? 0 : -1;
        }
        size_t take = r->len - r->pos;
        if (has_length && take > remaining) take = remaining;
        if (fwrite(r->buf + r->pos, 1, take, stdout) != take) return -1;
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
        size_t chunk_size;
        if (parse_size(line, len, 16u, &chunk_size) != 0) return -1;
        if (ext) {
            for (const unsigned char *p = (const unsigned char *)ext + 1; *p; p++) {
                if ((*p < 0x20u && *p != '\t') || *p == 0x7fu) return -1;
            }
        }
        if (chunk_size == 0) break;
        if (stream_body(r, chunk_size, 1) != 0 || body_byte(r) != '\r' || body_byte(r) != '\n') return -1;
    }

    size_t trailer_bytes = 0;
    for (;;) {
        if (body_line(r, line, sizeof(line)) != 0) return -1;
        if (!line[0]) return 0;
        trailer_bytes += strlen(line) + 2u;
        char *value;
        if (trailer_bytes > sizeof(r->buf) || parse_field(line, &value) != 0 ||
            strcasecmp(line, "content-length") == 0 || strcasecmp(line, "transfer-encoding") == 0) return -1;
    }
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    const char *ca_path = NULL;
    const char *url = NULL;
    int insecure = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) {
            ca_path = argv[++i];
        } else if (strcmp(argv[i], "--insecure") == 0) {
            insecure = 1;
        } else if (argv[i][0] != '-') {
            url = argv[i];
        } else {
            fprintf(stderr, "Usage: fips_fetch [--ca <pem>] [--insecure] <http|https://url>\n");
            return 2;
        }
    }
    if (!url) {
        fprintf(stderr, "Usage: fips_fetch [--ca <pem>] [--insecure] <http|https://url>\n");
        return 2;
    }

    int is_https = 0;
    uint16_t port = 0;
    char host[256], path[512];
    if (parse_url(url, &is_https, host, sizeof(host), &port, path, sizeof(path)) != 0) {
        fprintf(stderr, "[fips_fetch] Invalid URL: %s\n", url);
        return 2;
    }

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
        fprintf(stderr, "[fips_fetch] Hostname must be IPv4 literal: %s\n", host);
        return 2;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        fprintf(stderr, "[fips_fetch] socket() failed: %d\n", errno);
        return 3;
    }
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        fprintf(stderr, "[fips_fetch] connect(%s:%u) failed: %d\n", host, port, errno);
        close(fd);
        return 3;
    }

    static transport_t tr;
    memset(&tr, 0, sizeof(tr));
    tr.is_https = is_https;
    tr.fd = fd;

    if (is_https) {
        int rc = fips_tls_connect(&tr.tls, fd, host, ca_path, insecure);
        if (rc != FIPS_TLS_OK) {
            fprintf(stderr, "[fips_fetch] TLS 1.3 handshake failed (err=%d)\n", rc);
            close(fd);
            return (rc == FIPS_TLS_ERR_CERT || rc == FIPS_TLS_ERR_VERIFY) ? 2 : 3;
        }
    }

    char req[1024];
    int req_len = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\nHost: %s:%u\r\nUser-Agent: fips_fetch/8.7.1\r\nConnection: close\r\n\r\n",
        path, host, port);
    if (req_len <= 0 || (size_t)req_len >= sizeof(req) || tr_write(&tr, req, (size_t)req_len) != req_len) {
        fprintf(stderr, "[fips_fetch] HTTP request write failed\n");
        if (is_https) fips_tls_close(&tr.tls);
        close(fd);
        return 3;
    }

    static uint8_t hdr_buf[16384];
    size_t hlen = 0, hdr_end = 0, scan = 0;
    while (hdr_end == 0 && hlen < sizeof(hdr_buf)) {
        ssize_t n = tr_read(&tr, hdr_buf + hlen, sizeof(hdr_buf) - hlen);
        if (n <= 0) break;
        hlen += (size_t)n;
        for (; scan + 3u < hlen; scan++) {
            if (memcmp(hdr_buf + scan, "\r\n\r\n", 4u) == 0) {
                hdr_end = scan + 4u;
                break;
            }
        }
    }

    response_t resp = {0};
    int body_rc = -1;
    if (hdr_end != 0 && !memchr(hdr_buf, '\0', hdr_end)) {
        hdr_buf[hdr_end - 2u] = '\0';
        if (parse_headers((char *)hdr_buf, &resp) == 0) {
            static body_reader_t reader;
            reader.tr = &tr;
            reader.len = hlen - hdr_end;
            memcpy(reader.buf, hdr_buf + hdr_end, reader.len);
            if (resp.status == 204 || resp.status == 304) body_rc = 0;
            else if (resp.chunked) body_rc = decode_chunked(&reader);
            else body_rc = stream_body(&reader, resp.content_length, resp.has_length);
        }
    }

    if (fflush(stdout) != 0) body_rc = -1;
    if (is_https) fips_tls_close(&tr.tls);
    close(fd);
    if (body_rc != 0) {
        fprintf(stderr, "[fips_fetch] Invalid or incomplete HTTP response\n");
        return 3;
    }
    return resp.status < 300 ? 0 : 1;
}
