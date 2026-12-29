/*
 * FipSOs - fipsos_httpd.c
 * Userland HTTP/1.0 File & Telemetry Server for FipSOs v10.11.0 (/bin/httpd, /bin/fipsos_httpd)
 */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>
#include "httpd_parse.h"
#include "simd_nn_rt.h"

static int64_t g_http_reqs = 0, g_trav_hits = 0, g_err_hits = 0;
static int g_guard_blocks = 0;
static const char *g_auth_token = NULL;

static void ai_guard_write_state(const char *verdict) {
    if (access("/mnt/fat0", W_OK) != 0) return;
    int sfd = open("/mnt/fat0/ai_guard.state", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (sfd >= 0) {
        char sbuf[64];
        int slen = snprintf(sbuf, sizeof(sbuf), "%s|%s|%d\n", verdict, fnn_simd_backend(), g_guard_blocks);
        if (slen > 0) { ssize_t r = write(sfd, sbuf, (size_t)slen); (void)r; }
        close(sfd);
    }
}

static int ai_guard_eval(const char *uri, int is_trav, int is_err) {
    g_http_reqs++;
    if (is_trav) g_trav_hits++;
    if (is_err)  g_err_hits++;
    int64_t cls = fnn_guard_infer(g_http_reqs, is_trav ? 1 : 0, is_err ? 1 : 0, 2, 0, 20);
    if (is_trav || cls == 2) {
        g_guard_blocks++;
        if (access("/mnt/fat0", W_OK) == 0) {
            int lfd = open("/mnt/fat0/security_ai.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
            if (lfd >= 0) {
                char lbuf[256];
                int llen = snprintf(lbuf, sizeof(lbuf),
                    "[AI_GUARD] backend=%s verdict=INTRUSION uri=%s blocks=%d us=%lld\n",
                    fnn_simd_backend(), uri, g_guard_blocks, (long long)fnn_last_us());
                if (llen > 0) { ssize_t r = write(lfd, lbuf, (size_t)llen); (void)r; }
                close(lfd);
            }
            ai_guard_write_state("INTRUSION");
        }
        return 2;
    }
    const char *lbl = (cls == 0) ? "SAFE" : "SUSPICIOUS";
    if (g_http_reqs == 1) ai_guard_write_state(lbl);
    printf("[AI_GUARD] backend=%s verdict=%s uri=%s us=%lld\n",
           fnn_simd_backend(), lbl, uri, (long long)fnn_last_us());
    return (int)cls;
}

static void send_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            break;
        }
        sent += (size_t)n;
    }
}

static void send_http_error(int cli, const char *status, const char *msg) {
    char hdr[256];
    int hlen = snprintf(
        hdr,
        sizeof(hdr),
        "HTTP/1.0 %s\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        status,
        strlen(msg),
        msg
    );
    if (hlen > 0 && (size_t)hlen < sizeof(hdr)) {
        send_all(cli, hdr, (size_t)hlen);
    }
}

/* Each open of /proc/fipsos/security pins one complete kernel JSON snapshot.
 * Never mix generations by reopening after a short read or returning a prefix. */
static ssize_t read_security(int fd, char *body, size_t capacity) {
    static const char end[] = "\n  ]\n}\n";
    size_t len = 0;
    if (!capacity) return -1;
    body[0] = '\0';
    for (;;) {
        char extra;
        size_t room = capacity - 1 - len;
        ssize_t got = read(fd, room ? body + len : &extra, room ? room : 1);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0 || (size_t)got > room) return -1;
        if (!got) break;
        if (memchr(body + len, '\0', (size_t)got)) return -1;
        len += (size_t)got;
        body[len] = '\0';
    }
    /* An event or a nested object may also end in a closing brace. */
    if (len < sizeof end || body[0] != '{' ||
        memcmp(body + len - (sizeof end - 1), end, sizeof end - 1)) return -1;
    return (ssize_t)len;
}

static void serve_metrics(int cli, int security) {
    char body[8192];
    size_t len = 0;
    if (security) {
        int fd;
        do { fd = open("/proc/fipsos/security", O_RDONLY | O_CLOEXEC); }
        while (fd < 0 && errno == EINTR);
        if (fd < 0) goto unavailable;
        ssize_t got = read_security(fd, body, sizeof body);
        close(fd);
        if (got < 0) goto unavailable;
        len = (size_t)got;
    } else {
        struct utsname u;
        struct timespec ts;
        if (uname(&u) || clock_gettime(CLOCK_MONOTONIC, &ts)) goto unavailable;
        size_t release_len = strnlen(u.release, sizeof u.release);
        if (release_len == sizeof u.release ||
            strspn(u.release, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-_+") != release_len)
            goto unavailable;
        int n = snprintf(body, sizeof(body),
            "{\"ok\":true,\"version\":\"%s\",\"uptime_sec\":%lld,"
            "\"webpanel\":{\"total_requests\":%lld},\"guard_blocks\":%d}\n",
            u.release, (long long)ts.tv_sec, (long long)g_http_reqs, g_guard_blocks);
        if (n < 0 || (size_t)n >= sizeof(body)) goto unavailable;
        len = (size_t)n;
    }
    char hdr[192];
    int n = snprintf(hdr, sizeof(hdr),
        "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n"
        "Content-Length: %zu\r\nConnection: close\r\n\r\n", len);
    if (n <= 0 || (size_t)n >= sizeof(hdr)) goto unavailable;
    send_all(cli, hdr, (size_t)n);
    send_all(cli, body, len);
    return;
unavailable:
    send_http_error(cli, "503 Service Unavailable", "Telemetry unavailable\n");
}

static void handle_upload(
    int cli, const char *req, size_t req_len, const HttpdParsedReq *parsed
) {
    const char *q = strchr(parsed->raw_uri, '?');
    const char *fname = NULL;
    if (q) {
        const char *fp = strstr(q + 1, "file=");
        if (fp) fname = fp + 5;
    }
    char clean[128];
    if (!fname || !*fname) {
        send_http_error(cli, "400 Bad Request", "Missing file= parameter\n");
        close(cli);
        return;
    }
    size_t flen = strcspn(fname, "& \r\n");
    if (flen == 0 || flen >= sizeof(clean)) {
        send_http_error(cli, "400 Bad Request", "Invalid filename\n");
        close(cli);
        return;
    }
    int fstat_rc = httpd_decode_and_check_path(fname, flen, clean, sizeof(clean), 1);
    if (fstat_rc == HTTPD_FORBIDDEN) {
        send_http_error(cli, "403 Forbidden", "Path traversal rejected\n");
        close(cli);
        return;
    }
    if (fstat_rc != HTTPD_OK || clean[0] == '\0') {
        send_http_error(cli, "400 Bad Request", "Invalid filename\n");
        close(cli);
        return;
    }

    const char *hdr_end = req + parsed->hdr_end;
    size_t clen = parsed->content_length;
    size_t already = (req_len > parsed->hdr_end) ? (req_len - parsed->hdr_end) : 0;

    char path[192];
    snprintf(path, sizeof(path), "/mnt/fat0/%s", clean);
    int out_fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out_fd < 0) {
        send_http_error(cli, errno == EROFS ? "403 Forbidden" : "500 Internal Server Error",
                        errno == EROFS ? "Live RO storage is read-only\n" : "Cannot open target file\n");
        close(cli);
        return;
    }

    size_t written = 0;
    size_t first = (clen > 0 && already > clen) ? clen : already;
    if (first > 0) {
        ssize_t w = write(out_fd, hdr_end, first);
        if (w > 0) written += (size_t)w;
    }
    char buf[1024];
    while (clen > 0 && written < clen) {
        size_t want = clen - written;
        if (want > sizeof(buf)) want = sizeof(buf);
        ssize_t r = recv(cli, buf, want, 0);
        if (r <= 0) break;
        ssize_t w = write(out_fd, buf, (size_t)r);
        if (w > 0) written += (size_t)w;
    }
    close(out_fd);

    char body[192];
    int blen = snprintf(body, sizeof(body), "{\"ok\":true,\"file\":\"%s\",\"bytes\":%zu}\n", clean, written);
    char hdr[256];
    int hlen = snprintf(
        hdr, sizeof(hdr),
        "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
        blen
    );
    if (hlen > 0) send_all(cli, hdr, (size_t)hlen < sizeof(hdr) ? (size_t)hlen : sizeof(hdr) - 1);
    if (blen > 0) send_all(cli, body, (size_t)blen < sizeof(body) ? (size_t)blen : sizeof(body) - 1);
    close(cli);
}

static void handle_client(int cli) {
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)setsockopt(cli, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(cli, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char req[HTTPD_MAX_HDR_BYTES + 1];
    size_t total = 0;
    while (total < HTTPD_MAX_HDR_BYTES) {
        ssize_t n;
        do { n = recv(cli, req + total, HTTPD_MAX_HDR_BYTES - total, 0); }
        while (n < 0 && errno == EINTR);
        if (n < 0) {
            if (total == 0) { close(cli); return; }
            break;
        }
        if (n == 0) break;
        total += (size_t)n;
        if (httpd_find_hdr_end(req, total) != 0) break;
    }
    if (total == 0) {
        close(cli);
        return;
    }
    req[total] = '\0';

    HttpdParsedReq parsed;
    int parse_rc = httpd_parse_request(req, total, HTTPD_MAX_HDR_BYTES, g_auth_token, &parsed);
    if (parse_rc != HTTPD_OK) {
        if (parse_rc == HTTPD_FORBIDDEN) {
            ai_guard_eval(parsed.raw_uri[0] ? parsed.raw_uri : "/", 1, 1);
            send_http_error(cli, "403 Forbidden", "AI Guard: Path traversal blocked\n");
        } else if (parse_rc == HTTPD_UNAUTHORIZED) {
            send_http_error(cli, "401 Unauthorized", "Missing or invalid bearer token\n");
        } else if (parse_rc == HTTPD_METHOD_NOT_ALLOWED) {
            send_http_error(cli, "405 Method Not Allowed", "Only GET/POST supported\n");
        } else {
            send_http_error(cli, "400 Bad Request", "Malformed or oversized HTTP request\n");
        }
        close(cli);
        return;
    }

    if (parsed.is_post) {
        if (strcmp(parsed.decoded_path, "/upload") == 0) {
            handle_upload(cli, req, total, &parsed);
        } else {
            send_http_error(cli, "404 Not Found", "Use POST /upload?file=<name>\n");
            close(cli);
        }
        return;
    }

    const char *rel = parsed.decoded_path;
    if (ai_guard_eval(rel, 0, 0) == 2) {
        send_http_error(cli, "403 Forbidden", "AI Guard: INTRUSION blocked\n");
        close(cli);
        return;
    }

    if (!strcmp(rel, "/api/security") || !strcmp(rel, "/api/status")) {
        serve_metrics(cli, !strcmp(rel, "/api/security"));
        close(cli);
        return;
    }

    if (strcmp(rel, "/") == 0 || strcmp(rel, "/index.html") == 0) {
        char hwmon[512];
        memset(hwmon, 0, sizeof(hwmon));
        int hfd = open("/sys/fipsos/hwmon", O_RDONLY);
        if (hfd >= 0) {
            ssize_t hr = read(hfd, hwmon, sizeof(hwmon) - 1);
            if (hr > 0) {
                hwmon[hr] = '\0';
            }
            close(hfd);
        } else {
            snprintf(hwmon, sizeof(hwmon), "hwmon unavailable");
        }
        char body[3072];
        int blen = snprintf(
            body,
            sizeof(body),
            "<!doctype html><html lang=es><meta charset=utf-8><title>FipSOs v10.11.0</title>"
            "<style>body{max-width:58rem;margin:3rem auto;padding:0 1rem;background:#121621;color:#edf2f8;"
            "font:16px system-ui}section{padding:1rem;background:#1c2636;border-left:4px solid #6bd3bc}"
            "pre{white-space:pre-wrap}h2{margin:0}a{color:#6bd3bc}</style>"
            "<body><h1>FipSOs v10.11.0 HTTP File Server</h1>"
            "<section><h2>Integridad y aislamiento</h2><p id=counts>Consultando eventos…</p>"
            "<pre id=events></pre><a href=/api/security>Ver informe JSON</a></section>"
            "<script>async function refresh(){const c=document.getElementById('counts'),"
            "e=document.getElementById('events');try{const r=await fetch('/api/security');"
            "if(!r.ok)throw Error();const a=await r.json(),f=a.firewall;"
            "c.textContent=Object.entries(a.categories).map(([k,v])=>k+' '+v).join(' · ')+"
            "' | Reglas '+f.rules+' · Descartes '+f.drops+' · Bloqueos activos '+f.active_bans+"
            "' · Filtros seccomp '+a.seccomp.installs;"
            "e.textContent=a.events.slice(-5).reverse().map(x=>'#'+x.seq+'  PID '+x.pid+"
            "'  '+x.category+' / '+x.action+'  ('+x.code+')').join('\\n')||'Sin eventos';"
            "}catch{c.textContent='Telemetría no disponible';e.textContent='';}}refresh()</script>"
            "<p>Root: <code>/mnt/fat0/</code> (e.g. <code>GET /hello.lua</code>)</p>"
            "<pre>%s</pre></body></html>\n",
            hwmon
        );
        if (blen < 0 || (size_t)blen >= sizeof(body)) {
            send_http_error(cli, "500 Internal Server Error", "Panel unavailable\n");
            close(cli);
            return;
        }
        char hdr[256];
        int hlen = snprintf(
            hdr,
            sizeof(hdr),
            "HTTP/1.0 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
            blen
        );
        if (hlen > 0) {
            send_all(cli, hdr, (size_t)hlen);
        }
        if (blen > 0) {
            send_all(cli, body, (size_t)blen);
        }
        close(cli);
        return;
    }

    const char *clean = (rel[0] == '/') ? (rel + 1) : rel;
    char full_path[300];
    snprintf(full_path, sizeof(full_path), "/mnt/fat0/%s", clean);

    int ffd = open(full_path, O_RDONLY);
    if (ffd < 0) {
        send_http_error(cli, "404 Not Found", "File not found in /mnt/fat0\n");
        close(cli);
        return;
    }

    struct stat st;
    if (fstat(ffd, &st) < 0 || st.st_size < 0) {
        close(ffd);
        send_http_error(cli, "500 Internal Server Error", "fstat failed\n");
        close(cli);
        return;
    }
    size_t fsize = (size_t)st.st_size;

    char hdr[256];
    int hlen = snprintf(
        hdr,
        sizeof(hdr),
        "HTTP/1.0 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
        fsize
    );
    if (hlen > 0) {
        size_t send_hlen = ((size_t)hlen < sizeof(hdr)) ? (size_t)hlen : sizeof(hdr) - 1;
        send_all(cli, hdr, send_hlen);
    }

    char chunk[4096];
    size_t sent_bytes = 0;
    while (sent_bytes < fsize) {
        size_t want = fsize - sent_bytes;
        if (want > sizeof(chunk)) {
            want = sizeof(chunk);
        }
        ssize_t r = read(ffd, chunk, want);
        if (r <= 0) {
            break;
        }
        send_all(cli, chunk, (size_t)r);
        sent_bytes += (size_t)r;
    }
    close(ffd);
    close(cli);
}

static int serve_http(int port, int max_req) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("[httpd] socket");
        return 1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("[httpd] bind");
        close(srv);
        return 1;
    }
    if (listen(srv, 4) < 0) {
        perror("[httpd] listen");
        close(srv);
        return 1;
    }

    printf("[httpd] Escuchando HTTP/1.0 en 0.0.0.0:%d (/mnt/fat0)...\n", port);
    fflush(stdout);

    int handled = 0;
    for (;;) {
        int cli = accept(srv, NULL, NULL);
        if (cli >= 0) {
            handle_client(cli);
            handled++;
            if (max_req > 0 && handled >= max_req) break;
        }
    }
    close(srv);
    return 0;
}

int main(int argc, char **argv) {
    printf("\n======================================================================\n");
    printf("  FipSOs v10.11.0 HTTP File & Telemetry Server (/mnt/fat0)\n");
    printf("  Uso: httpd serve [puerto] | httpd status\n");
    printf("======================================================================\n");

    if (argc > 1 && strcmp(argv[1], "serve") == 0) {
        int port = 8080;
        int bg = 0;
        int force_fg = 0;
        int max_req = 0;
        for (int i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--fg") == 0) {
                force_fg = 1;
            } else if (strcmp(argv[i], "--bg") == 0) {
                bg = 1;
            } else if (strcmp(argv[i], "--max") == 0 && i + 1 < argc) {
                max_req = atoi(argv[++i]);
            } else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) {
                g_auth_token = argv[++i];
            } else {
                int p = atoi(argv[i]);
                if (p > 0 && p <= 65535) port = p;
            }
        }
        if (bg && !force_fg) {
            int srv = socket(AF_INET, SOCK_STREAM, 0);
            if (srv < 0) return 1;
            struct sockaddr_in addr;
            memset(&addr, 0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_port = htons((uint16_t)port);
            addr.sin_addr.s_addr = htonl(INADDR_ANY);
            if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(srv, 4) < 0) {
                close(srv);
                return 1;
            }
            uint16_t p16 = (uint16_t)port;
            setsockopt(srv, SOL_SOCKET, 0x4648, &p16, sizeof(p16));
            return 0;
        }
        return serve_http(port, max_req);
    }

    if (argc > 1 && strcmp(argv[1], "status") == 0) {
        printf("[httpd] Conectando a servidor local 10.0.2.15:80...\n");
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) {
            perror("[httpd] socket");
            return 1;
        }
        struct sockaddr_in srv;
        memset(&srv, 0, sizeof(srv));
        srv.sin_family = AF_INET;
        srv.sin_port = htons(80);
        inet_pton(AF_INET, "10.0.2.15", &srv.sin_addr);
        if (connect(sock, (struct sockaddr *)&srv, sizeof(srv)) < 0) {
            perror("[httpd] connect");
            close(sock);
            return 1;
        }
        const char *req = "GET /api/status HTTP/1.1\r\nHost: 10.0.2.15\r\nConnection: close\r\n\r\n";
        send(sock, req, strlen(req), 0);
        char buf[512];
        ssize_t n;
        while ((n = recv(sock, buf, sizeof(buf) - 1, 0)) > 0) {
            buf[n] = '\0';
            printf("%s", buf);
        }
        close(sock);
        printf("\n");
    }
    return 0;
}
