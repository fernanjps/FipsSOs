#include "tls13_client.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
        long pv = strtol(colon + 1, NULL, 10);
        if (pv <= 0 || pv > 65535) return -1;
        *port = (uint16_t)pv;
    }
    if (slash) {
        if (strlen(slash) >= path_cap) return -1;
        strcpy(path, slash);
    } else {
        strcpy(path, "/");
    }
    return 0;
}

static int ci_starts_with(const char *line, const char *prefix) {
    while (*prefix) {
        if (tolower((unsigned char)*line) != tolower((unsigned char)*prefix)) return 0;
        line++; prefix++;
    }
    return 1;
}

static int ci_contains(const char *hay, const char *needle) {
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int decode_chunked(transport_t *tr, const uint8_t *initial, size_t init_len) {
    static uint8_t buf[32768];
    size_t len = 0, pos = 0;
    if (init_len > sizeof(buf)) return -1;
    if (init_len > 0) {
        memcpy(buf, initial, init_len);
        len = init_len;
    }
    for (;;) {
        /* Find chunk size line ending with \r\n */
        size_t crlf = pos;
        int found = 0;
        for (;;) {
            for (size_t i = pos; i + 1u < len; i++) {
                if (buf[i] == '\r' && buf[i + 1u] == '\n') { crlf = i; found = 1; break; }
            }
            if (found) break;
            if (pos > 0) {
                memmove(buf, buf + pos, len - pos);
                len -= pos; pos = 0;
            }
            if (len >= sizeof(buf)) return -1;
            ssize_t r = tr_read(tr, buf + len, sizeof(buf) - len);
            if (r <= 0) return -1;
            len += (size_t)r;
        }
        size_t chunk_sz = 0;
        for (size_t i = pos; i < crlf; i++) {
            char c = (char)buf[i];
            if (c == ';') break;
            if (c >= '0' && c <= '9') chunk_sz = (chunk_sz << 4) | (size_t)(c - '0');
            else if (c >= 'a' && c <= 'f') chunk_sz = (chunk_sz << 4) | (size_t)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') chunk_sz = (chunk_sz << 4) | (size_t)(c - 'A' + 10);
            else if (c != ' ' && c != '\t') return -1;
        }
        pos = crlf + 2u;
        if (chunk_sz == 0) return 0;

        size_t rem = chunk_sz;
        while (rem > 0) {
            if (pos < len) {
                size_t take = (len - pos < rem) ? (len - pos) : rem;
                if (fwrite(buf + pos, 1, take, stdout) != take) return -1;
                pos += take;
                rem -= take;
            } else {
                pos = 0; len = 0;
                ssize_t r = tr_read(tr, buf, sizeof(buf));
                if (r <= 0) return -1;
                len = (size_t)r;
            }
        }
        /* Consume trailing \r\n after chunk data */
        while (len - pos < 2u) {
            if (pos > 0) {
                memmove(buf, buf + pos, len - pos);
                len -= pos; pos = 0;
            }
            ssize_t r = tr_read(tr, buf + len, sizeof(buf) - len);
            if (r <= 0) return -1;
            len += (size_t)r;
        }
        pos += 2u;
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
        "GET %s HTTP/1.1\r\nHost: %s:%u\r\nUser-Agent: fips_fetch/8.6\r\nConnection: close\r\n\r\n",
        path, host, port);
    if (req_len <= 0 || tr_write(&tr, req, (size_t)req_len) != req_len) {
        fprintf(stderr, "[fips_fetch] HTTP request write failed\n");
        if (is_https) fips_tls_close(&tr.tls);
        close(fd);
        return 3;
    }

    static uint8_t hdr_buf[16384];
    size_t hlen = 0, hdr_end = 0;
    int got_hdr = 0;
    while (!got_hdr && hlen < sizeof(hdr_buf) - 1u) {
        ssize_t r = tr_read(&tr, hdr_buf + hlen, sizeof(hdr_buf) - 1u - hlen);
        if (r <= 0) break;
        hlen += (size_t)r;
        for (size_t i = 0; i + 3u < hlen; i++) {
            if (hdr_buf[i] == '\r' && hdr_buf[i + 1] == '\n' &&
                hdr_buf[i + 2] == '\r' && hdr_buf[i + 3] == '\n') {
                hdr_end = i + 4u;
                got_hdr = 1;
                break;
            }
        }
    }
    if (!got_hdr) {
        fprintf(stderr, "[fips_fetch] Incomplete HTTP headers\n");
        if (is_https) fips_tls_close(&tr.tls);
        close(fd);
        return 3;
    }

    int status_code = 0;
    long content_length = -1;
    int chunked = 0;
    char *hstr = (char *)hdr_buf;
    hstr[hdr_end - 2u] = '\0';
    char *line = hstr;
    int first = 1;
    while (line && *line) {
        char *eol = strstr(line, "\r\n");
        if (eol) *eol = '\0';
        if (first) {
            char *sp = strchr(line, ' ');
            if (sp) status_code = atoi(sp + 1);
            first = 0;
        } else if (ci_starts_with(line, "content-length:")) {
            content_length = strtol(line + 15, NULL, 10);
        } else if (ci_starts_with(line, "transfer-encoding:") && ci_contains(line + 18, "chunked")) {
            chunked = 1;
        }
        line = eol ? (eol + 2) : NULL;
    }

    size_t body_init = hlen - hdr_end;
    int body_rc = 0;
    if (chunked) {
        body_rc = decode_chunked(&tr, hdr_buf + hdr_end, body_init);
    } else {
        size_t written = 0;
        if (body_init > 0) {
            size_t to_w = body_init;
            if (content_length >= 0 && to_w > (size_t)content_length) to_w = (size_t)content_length;
            fwrite(hdr_buf + hdr_end, 1, to_w, stdout);
            written += to_w;
        }
        static uint8_t io_buf[8192];
        while (content_length < 0 || written < (size_t)content_length) {
            ssize_t r = tr_read(&tr, io_buf, sizeof(io_buf));
            if (r <= 0) break;
            size_t to_w = (size_t)r;
            if (content_length >= 0 && written + to_w > (size_t)content_length) {
                to_w = (size_t)content_length - written;
            }
            fwrite(io_buf, 1, to_w, stdout);
            written += to_w;
        }
    }
    fflush(stdout);

    if (is_https) fips_tls_close(&tr.tls);
    close(fd);
    if (body_rc != 0) return 3;
    return (status_code >= 200 && status_code < 300) ? 0 : 1;
}
