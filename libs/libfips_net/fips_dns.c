#include "fips_dns.h"
#include "fips_str.h"
#include "fips_sys.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

static int is_valid_ipv4(const char *s) {
    struct in_addr a;
    return s && inet_pton(AF_INET, s, &a) == 1;
}

static int extract_ip_token(const char *p, char *out, size_t cap) {
    size_t i = 0;
    while (*p == ' ' || *p == '\t') p++;
    while (p[i] && p[i] != ' ' && p[i] != '\t' && p[i] != '\r' &&
           p[i] != '\n' && p[i] != ',' && p[i] != ')') {
        if (i + 1 >= cap) return -1;
        out[i] = p[i];
        i++;
    }
    out[i] = '\0';
    return is_valid_ipv4(out) ? 0 : -1;
}

static int parse_resolv_conf(char *out, size_t cap) {
    uint8_t buf[1024];
    size_t len = 0;
    if (fips_read_file("/etc/resolv.conf", buf, sizeof(buf) - 1, &len) != 0) return -1;
    buf[len] = '\0';
    char *p = (char *)buf;
    while (*p) {
        char *eol = strchr(p, '\n');
        if (eol) *eol = '\0';
        char *s = p;
        while (*s == ' ' || *s == '\t') s++;
        if (strncmp(s, "nameserver", 10) == 0 && (s[10] == ' ' || s[10] == '\t')) {
            char cand[32];
            if (extract_ip_token(s + 10, cand, sizeof(cand)) == 0 &&
                strcmp(cand, "0.0.0.0") != 0) {
                fips_strlcpy(out, cand, cap);
                return 0;
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
    return -1;
}

static int parse_sysfs_dns(const char *path, char *out, size_t cap) {
    uint8_t buf[2048];
    size_t len = 0;
    if (fips_read_file(path, buf, sizeof(buf) - 1, &len) != 0) return -1;
    buf[len] = '\0';
    const char *keys[] = {"DNS=", "dns="};
    for (size_t k = 0; k < 2; k++) {
        const char *hit = strstr((const char *)buf, keys[k]);
        if (hit) {
            char cand[32];
            if (extract_ip_token(hit + 4, cand, sizeof(cand)) == 0 &&
                strcmp(cand, "0.0.0.0") != 0) {
                fips_strlcpy(out, cand, cap);
                return 0;
            }
        }
    }
    return -1;
}

int fips_dns_get_nameserver(char *out_ipv4, size_t out_cap) {
    if (!out_ipv4 || out_cap < 16U) return -1;
    if (parse_resolv_conf(out_ipv4, out_cap) == 0) return 0;
    if (parse_sysfs_dns("/sys/fipsos/net", out_ipv4, out_cap) == 0) return 0;
    if (parse_sysfs_dns("/sys/fipsos/hwmon", out_ipv4, out_cap) == 0) return 0;
    fips_strlcpy(out_ipv4, "10.0.2.3", out_cap);
    return 0;
}

static int build_dns_query(const char *host, uint16_t tx_id, uint8_t *pkt, size_t cap, size_t *out_len) {
    size_t hlen = strlen(host);
    if (hlen == 0 || hlen > 253U || cap < 12U + hlen + 6U) return -1;

    memset(pkt, 0, 12);
    pkt[0] = (uint8_t)(tx_id >> 8);
    pkt[1] = (uint8_t)(tx_id & 0xFFu);
    pkt[2] = 0x01; /* RD=1 */
    pkt[5] = 0x01; /* QDCOUNT=1 */

    size_t pos = 12;
    const char *p = host;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t lab = dot ? (size_t)(dot - p) : strlen(p);
        if (lab == 0 || lab > 63U || pos + 1U + lab >= cap - 5U) return -1;
        pkt[pos++] = (uint8_t)lab;
        memcpy(pkt + pos, p, lab);
        pos += lab;
        if (!dot) break;
        p = dot + 1;
        if (*p == '\0') break;
    }
    pkt[pos++] = 0x00;
    pkt[pos++] = 0x00; pkt[pos++] = 0x01; /* QTYPE = A */
    pkt[pos++] = 0x00; pkt[pos++] = 0x01; /* QCLASS = IN */
    *out_len = pos;
    return 0;
}

static int skip_dns_name(const uint8_t *pkt, size_t pkt_len, size_t offset, size_t *next_off) {
    size_t cur = offset;
    int jumped = 0;
    int jumps = 0;
    size_t expanded_len = 1; /* Root label. */
    while (cur < pkt_len) {
        uint8_t len = pkt[cur];
        if (len == 0) {
            if (!jumped) *next_off = cur + 1U;
            return 0;
        }
        if ((len & 0xC0u) == 0xC0u) {
            if (cur + 1U >= pkt_len) return -1;
            uint16_t ptr = (uint16_t)(((uint16_t)(len & 0x3Fu) << 8) | pkt[cur + 1U]);
            if (ptr >= pkt_len || ++jumps > 16) return -1;
            if (!jumped) {
                *next_off = cur + 2U;
                jumped = 1;
            }
            cur = ptr;
        } else if ((len & 0xC0u) == 0) {
            if (cur + 1U + len > pkt_len || expanded_len + 1U + len > 255U) return -1;
            expanded_len += 1U + len;
            cur += 1U + len;
        } else {
            return -1;
        }
    }
    return -1;
}

static int parse_dns_response(const uint8_t *pkt, size_t len, uint16_t tx_id,
                              const uint8_t *query, size_t qlen, char *out_ipv4, size_t out_cap) {
    if (len < 12U) return -1;
    uint16_t id = (uint16_t)(((uint16_t)pkt[0] << 8) | pkt[1]);
    uint16_t flags = (uint16_t)(((uint16_t)pkt[2] << 8) | pkt[3]);
    uint16_t qdcount = (uint16_t)(((uint16_t)pkt[4] << 8) | pkt[5]);
    uint16_t ancount = (uint16_t)(((uint16_t)pkt[6] << 8) | pkt[7]);
    if (id != tx_id || (flags & 0xFA0Fu) != 0x8000u || qdcount != 1 || ancount == 0) return -1;

    if (len < qlen) return -1;
    for (size_t i = 12; i < qlen; i++) {
        if (tolower(pkt[i]) != tolower(query[i])) return -1;
    }

    size_t off = qlen;
    const uint8_t *address = NULL;
    for (uint16_t a = 0; a < ancount; a++) {
        if (skip_dns_name(pkt, len, off, &off) != 0 || off + 10U > len) return -1;
        uint16_t rtype = (uint16_t)(((uint16_t)pkt[off] << 8) | pkt[off + 1]);
        uint16_t rclass = (uint16_t)(((uint16_t)pkt[off + 2] << 8) | pkt[off + 3]);
        uint16_t rdlen = (uint16_t)(((uint16_t)pkt[off + 8] << 8) | pkt[off + 9]);
        off += 10U;
        if (off + rdlen > len) return -1;
        if (!address && rtype == 1U && rclass == 1U && rdlen == 4U) address = pkt + off;
        off += rdlen;
    }
    return address && inet_ntop(AF_INET, address, out_ipv4, (socklen_t)out_cap) ? 0 : -1;
}

int fips_dns_resolve(const char *host, char *out_ipv4, size_t out_cap, uint32_t timeout_ms) {
    if (!host || !host[0] || !out_ipv4 || out_cap < 16U) return -1;

    if (is_valid_ipv4(host)) {
        fips_strlcpy(out_ipv4, host, out_cap);
        return 0;
    }
    if (strcasecmp(host, "localhost") == 0) {
        fips_strlcpy(out_ipv4, "127.0.0.1", out_cap);
        return 0;
    }

    char ns_ip[32];
    if (fips_dns_get_nameserver(ns_ip, sizeof(ns_ip)) != 0) return -1;

    struct sockaddr_in ns_addr = {0};
    ns_addr.sin_family = AF_INET;
    ns_addr.sin_port = htons(53);
    if (inet_pton(AF_INET, ns_ip, &ns_addr.sin_addr) != 1) return -1;

    uint16_t tx_id = 0;
    if (fips_getrandom(&tx_id, sizeof(tx_id)) != (ssize_t)sizeof(tx_id) || tx_id == 0) {
        tx_id = (uint16_t)(fips_monotonic_ms() ^ 0x5A3Cu);
        if (tx_id == 0) tx_id = 0x1337u;
    }

    uint8_t query[320];
    size_t qlen = 0;
    if (build_dns_query(host, tx_id, query, sizeof(query), &qlen) != 0) return -1;

    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;

    uint32_t eff_timeout = timeout_ms ? timeout_ms : 2500U;
    uint64_t start = fips_monotonic_ms();
    uint64_t retry_at = start + eff_timeout / 2U;
    uint64_t deadline = start + eff_timeout;
    int retried = 0;
    int rc = -1;

    if (sendto(fd, query, qlen, 0, (struct sockaddr *)&ns_addr, sizeof(ns_addr)) < 0) {
        close(fd);
        return -1;
    }

    uint8_t resp[512];
    for (;;) {
        struct sockaddr_in from = {0};
        socklen_t flen = sizeof(from);
        ssize_t n = recvfrom(fd, resp, sizeof(resp), MSG_DONTWAIT, (struct sockaddr *)&from, &flen);
        if (n > 0) {
            if (flen >= sizeof(from) && from.sin_family == AF_INET &&
                from.sin_port == ns_addr.sin_port && from.sin_addr.s_addr == ns_addr.sin_addr.s_addr &&
                parse_dns_response(resp, (size_t)n, tx_id, query, qlen, out_ipv4, out_cap) == 0) {
                rc = 0;
                break;
            }
        } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            break;
        }

        uint64_t now = fips_monotonic_ms();
        if (now >= deadline) break;
        if (!retried && now >= retry_at) {
            (void)sendto(fd, query, qlen, 0, (struct sockaddr *)&ns_addr, sizeof(ns_addr));
            retried = 1;
        }
        fips_sleep_ms(5);
    }

    close(fd);
    return rc;
}
