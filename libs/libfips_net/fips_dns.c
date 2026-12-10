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

static void add_ns(char list[][32], int *count, int max_ns, const char *ip) {
    if (!ip || !ip[0] || strcmp(ip, "0.0.0.0") == 0 || *count >= max_ns) return;
    for (int i = 0; i < *count; i++) {
        if (strcmp(list[i], ip) == 0) return;
    }
    fips_strlcpy(list[*count], ip, 32U);
    (*count)++;
}

static void parse_resolv_servers(char list[][32], int *count, int max_ns) {
    uint8_t buf[1024];
    size_t len = 0;
    if (fips_read_file("/etc/resolv.conf", buf, sizeof(buf) - 1, &len) != 0) return;
    buf[len] = '\0';
    char *p = (char *)buf;
    while (*p && *count < max_ns) {
        char *eol = strchr(p, '\n');
        if (eol) *eol = '\0';
        char *s = p;
        while (*s == ' ' || *s == '\t') s++;
        if (strncmp(s, "nameserver", 10) == 0 && (s[10] == ' ' || s[10] == '\t')) {
            char cand[32];
            if (extract_ip_token(s + 10, cand, sizeof(cand)) == 0) {
                add_ns(list, count, max_ns, cand);
            }
        }
        if (!eol) break;
        p = eol + 1;
    }
}

static void parse_sysfs_net_info(const char *path, char list[][32], int *count, int max_ns,
                                 int *has_gw) {
    uint8_t buf[2048];
    size_t len = 0;
    if (fips_read_file(path, buf, sizeof(buf) - 1, &len) != 0) return;
    buf[len] = '\0';
    const char *text = (const char *)buf;
    const char *keys[] = {"DNS=", "dns=", "DNS2=", "dns2="};
    for (size_t k = 0; k < 4; k++) {
        const char *hit = strstr(text, keys[k]);
        if (hit) {
            char cand[32];
            if (extract_ip_token(hit + strlen(keys[k]), cand, sizeof(cand)) == 0) {
                add_ns(list, count, max_ns, cand);
            }
        }
    }
    if (has_gw) {
        const char *gw = strstr(text, "GW=");
        if (gw) {
            char cand[32];
            if (extract_ip_token(gw + 3, cand, sizeof(cand)) == 0 && strcmp(cand, "0.0.0.0") != 0) {
                *has_gw = 1;
            }
        }
    }
}

int fips_dns_get_nameserver(char *out_ipv4, size_t out_cap) {
    if (!out_ipv4 || out_cap < 16U) return -1;
    char list[4][32];
    int count = 0;
    parse_resolv_servers(list, &count, 4);
    if (count == 0) parse_sysfs_net_info("/sys/fipsos/net", list, &count, 4, NULL);
    if (count == 0) parse_sysfs_net_info("/sys/fipsos/hwmon", list, &count, 4, NULL);
    if (count > 0) {
        fips_strlcpy(out_ipv4, list[0], out_cap);
        return 0;
    }
    fips_strlcpy(out_ipv4, "10.0.2.3", out_cap);
    return 0;
}

static int build_dns_query(const char *host, uint16_t tx_id, uint8_t *pkt, size_t cap, size_t *out_len) {
    size_t hlen = strlen(host);
    while (hlen > 0 && host[hlen - 1] == '.') hlen--;
    if (hlen == 0 || hlen > 253U || cap < 12U + hlen + 6U) return -1;

    memset(pkt, 0, 12);
    pkt[0] = (uint8_t)(tx_id >> 8);
    pkt[1] = (uint8_t)(tx_id & 0xFFu);
    pkt[2] = 0x01; /* RD=1 */
    pkt[5] = 0x01; /* QDCOUNT=1 */

    size_t pos = 12;
    const char *p = host;
    const char *end = host + hlen;
    while (p < end) {
        const char *dot = memchr(p, '.', (size_t)(end - p));
        size_t lab = dot ? (size_t)(dot - p) : (size_t)(end - p);
        if (lab == 0 || lab > 63U || pos + 1U + lab >= cap - 5U) return -1;
        pkt[pos++] = (uint8_t)lab;
        memcpy(pkt + pos, p, lab);
        pos += lab;
        if (!dot) break;
        p = dot + 1;
    }
    pkt[pos++] = 0x00;
    pkt[pos++] = 0x00; pkt[pos++] = 0x01; /* QTYPE = A */
    pkt[pos++] = 0x00; pkt[pos++] = 0x01; /* QCLASS = IN */
    *out_len = pos;
    return 0;
}

static int decode_dns_name(const uint8_t *pkt, size_t pkt_len, size_t offset,
                           size_t *next_off, char *out_name, size_t out_cap) {
    size_t cur = offset;
    int jumped = 0;
    int jumps = 0;
    size_t out_pos = 0;

    while (cur < pkt_len) {
        uint8_t len = pkt[cur];
        if (len == 0) {
            if (!jumped) *next_off = cur + 1U;
            out_name[out_pos] = '\0';
            return 0;
        }
        if ((len & 0xC0u) == 0xC0u) {
            if (cur + 1U >= pkt_len) return -1;
            uint16_t ptr = (uint16_t)(((uint16_t)(len & 0x3Fu) << 8) | pkt[cur + 1U]);
            if (ptr < 12U || ptr >= cur || ++jumps > 16) return -1;
            if (!jumped) {
                *next_off = cur + 2U;
                jumped = 1;
            }
            cur = ptr;
        } else if ((len & 0xC0u) == 0) {
            if (cur + 1U + len > pkt_len) return -1;
            size_t need = out_pos + (out_pos != 0) + len;
            if (need >= out_cap || need > 253U) return -1;
            if (out_pos > 0) out_name[out_pos++] = '.';
            for (size_t i = 0; i < len; ++i) {
                uint8_t c = pkt[cur + 1U + i];
                if (c <= 0x20U || c >= 0x7fU || c == '.') return -1;
                out_name[out_pos++] = (char)c;
            }
            cur += 1U + len;
        } else {
            return -1;
        }
    }
    return -1;
}

enum { DNS_FOLLOW_CNAME = 1, DNS_MAX_HOPS = 4 };

static int parse_dns_response(const uint8_t *pkt, size_t len, uint16_t tx_id,
                              const uint8_t *query, size_t qlen,
                              char *out_ipv4,
                              char *out_cname, size_t cname_cap) {
    if (len < 12U) return FIPS_DNS_ERR_TIMEOUT;
    uint16_t id = (uint16_t)(((uint16_t)pkt[0] << 8) | pkt[1]);
    uint16_t flags = (uint16_t)(((uint16_t)pkt[2] << 8) | pkt[3]);
    uint16_t qdcount = (uint16_t)(((uint16_t)pkt[4] << 8) | pkt[5]);
    uint16_t ancount = (uint16_t)(((uint16_t)pkt[6] << 8) | pkt[7]);
    if (id != tx_id || (flags & 0xFA00u) != 0x8000u || qdcount != 1) return FIPS_DNS_ERR_TIMEOUT;
    if (len < qlen) return FIPS_DNS_ERR_TIMEOUT;
    for (size_t i = 12; i < qlen; i++) {
        if (tolower(pkt[i]) != tolower(query[i])) return FIPS_DNS_ERR_TIMEOUT;
    }
    uint8_t rcode = (uint8_t)(flags & 0x000Fu);
    if (rcode == 3U) return FIPS_DNS_ERR_NXDOMAIN;
    if (rcode != 0U || ancount == 0) return FIPS_DNS_ERR_TIMEOUT;

    char current[256];
    size_t qend;
    if (decode_dns_name(pkt, len, 12U, &qend, current, sizeof(current)) != 0 ||
        qend + 4U != qlen) return FIPS_DNS_ERR_TIMEOUT;

    for (unsigned hop = 0; hop <= DNS_MAX_HOPS; ++hop) {
        size_t off = qlen;
        const uint8_t *address = NULL;
        char target[256] = {0};
        for (uint16_t a = 0; a < ancount; ++a) {
            char owner[256];
            if (decode_dns_name(pkt, len, off, &off, owner, sizeof(owner)) != 0 ||
                off + 10U > len) return FIPS_DNS_ERR_TIMEOUT;
            uint16_t rtype = (uint16_t)(((uint16_t)pkt[off] << 8) | pkt[off + 1]);
            uint16_t rclass = (uint16_t)(((uint16_t)pkt[off + 2] << 8) | pkt[off + 3]);
            uint16_t rdlen = (uint16_t)(((uint16_t)pkt[off + 8] << 8) | pkt[off + 9]);
            off += 10U;
            if (off + rdlen > len) return FIPS_DNS_ERR_TIMEOUT;
            if (rclass == 1U && strcasecmp(owner, current) == 0) {
                if (!address && rtype == 1U && rdlen == 4U) {
                    address = pkt + off;
                } else if (rtype == 5U) {
                    size_t end;
                    char alias[256];
                    if (rdlen == 0U ||
                        decode_dns_name(pkt, len, off, &end, alias, sizeof(alias)) != 0 ||
                        end != off + rdlen || !alias[0] ||
                        (target[0] && strcasecmp(target, alias) != 0)) return FIPS_DNS_ERR_TIMEOUT;
                    fips_strlcpy(target, alias, sizeof(target));
                }
            }
            off += rdlen;
        }
        if (target[0]) {
            if (address || strcasecmp(target, current) == 0) return FIPS_DNS_ERR_TIMEOUT;
            fips_strlcpy(current, target, sizeof(current));
            continue;
        }
        if (hop > 0) fips_strlcpy(out_cname, current, cname_cap);
        if (address && inet_ntop(AF_INET, address, out_ipv4, INET_ADDRSTRLEN)) return FIPS_DNS_OK;
        return hop > 0 ? DNS_FOLLOW_CNAME : FIPS_DNS_ERR_TIMEOUT;
    }
    return FIPS_DNS_ERR_TIMEOUT;
}

static int query_single_server(const char *host, const char *ns_ip, char *out_ipv4,
                               char *out_cname, size_t cname_cap,
                               uint32_t timeout_ms) {
    struct sockaddr_in ns_addr = {0};
    ns_addr.sin_family = AF_INET;
    ns_addr.sin_port = htons(53);
    if (inet_pton(AF_INET, ns_ip, &ns_addr.sin_addr) != 1) return FIPS_DNS_ERR_ARG;

    char current[256];
    if (fips_strlcpy(current, host, sizeof(current)) >= sizeof(current)) return FIPS_DNS_ERR_ARG;
    char final_cname[256] = {0};

    for (int hop = 0; hop <= DNS_MAX_HOPS; hop++) {
        uint16_t tx_id = 0;
        if (fips_getrandom(&tx_id, sizeof(tx_id)) != (ssize_t)sizeof(tx_id) || tx_id == 0) {
            tx_id = (uint16_t)(fips_monotonic_ms() ^ 0x5A3Cu);
            if (tx_id == 0) tx_id = 0x1337u;
        }
        uint8_t query[320];
        size_t qlen = 0;
        if (build_dns_query(current, tx_id, query, sizeof(query), &qlen) != 0) {
            return FIPS_DNS_ERR_ARG;
        }
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        if (fd < 0) return FIPS_DNS_ERR_NET;

        uint32_t eff_timeout = timeout_ms ? timeout_ms : 2000U;
        uint64_t start = fips_monotonic_ms();
        uint64_t retry_at = start + eff_timeout / 2U;
        uint64_t deadline = start + eff_timeout;
        int retried = 0;
        int rc = FIPS_DNS_ERR_TIMEOUT;

        if (sendto(fd, query, qlen, 0, (struct sockaddr *)&ns_addr, sizeof(ns_addr)) < 0) {
            int err = errno;
            close(fd);
            return (err == EHOSTUNREACH || err == ENETUNREACH || err == EIO) ? FIPS_DNS_ERR_NET
                                                                             : FIPS_DNS_ERR_TIMEOUT;
        }

        char next_cname[256] = {0};
        uint8_t resp[512];
        for (;;) {
            struct sockaddr_in from = {0};
            socklen_t flen = sizeof(from);
            ssize_t n = recvfrom(fd, resp, sizeof(resp), MSG_DONTWAIT, (struct sockaddr *)&from, &flen);
            if (n > 0) {
                if (flen >= sizeof(from) && from.sin_family == AF_INET &&
                    from.sin_port == ns_addr.sin_port &&
                    from.sin_addr.s_addr == ns_addr.sin_addr.s_addr) {
                    int pr = parse_dns_response(resp, (size_t)n, tx_id, query, qlen,
                                                out_ipv4, next_cname, sizeof(next_cname));
                    if (pr == FIPS_DNS_OK || pr == FIPS_DNS_ERR_NXDOMAIN || pr == DNS_FOLLOW_CNAME) {
                        rc = pr;
                        break;
                    }
                }
            } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                rc = FIPS_DNS_ERR_NET;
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

        if (rc == FIPS_DNS_OK || rc == FIPS_DNS_ERR_NXDOMAIN || rc == FIPS_DNS_ERR_NET) {
            if (rc == FIPS_DNS_OK && out_cname && cname_cap > 0) {
                fips_strlcpy(out_cname, next_cname[0] ? next_cname : final_cname, cname_cap);
            }
            return rc;
        }
        if (rc == DNS_FOLLOW_CNAME) {
            fips_strlcpy(final_cname, next_cname, sizeof(final_cname));
            fips_strlcpy(current, next_cname, sizeof(current));
            continue;
        }
        return rc;
    }
    return FIPS_DNS_ERR_TIMEOUT;
}

int fips_dns_resolve_ex(const char *host, char *out_ipv4, size_t out_cap,
                        char *out_cname, size_t cname_cap, uint32_t timeout_ms) {
    if (!host || !host[0] || !out_ipv4 || out_cap < 16U) return FIPS_DNS_ERR_ARG;
    if (out_cname && cname_cap > 0) out_cname[0] = '\0';

    if (is_valid_ipv4(host)) {
        fips_strlcpy(out_ipv4, host, out_cap);
        return FIPS_DNS_OK;
    }
    if (strcasecmp(host, "localhost") == 0) {
        fips_strlcpy(out_ipv4, "127.0.0.1", out_cap);
        return FIPS_DNS_OK;
    }

    char servers[6][32];
    int count = 0;
    int has_gw = 0;
    parse_resolv_servers(servers, &count, 4);
    parse_sysfs_net_info("/sys/fipsos/net", servers, &count, 4, &has_gw);
    if (count == 0) {
        add_ns(servers, &count, 4, "10.0.2.3");
    }
    int allow_public = has_gw && strcmp(servers[0], "127.0.0.1") != 0;
    if (allow_public) {
        add_ns(servers, &count, 6, "1.1.1.1");
        add_ns(servers, &count, 6, "8.8.8.8");
    }

    int last_rc = FIPS_DNS_ERR_TIMEOUT;
    uint32_t per_srv_ms = timeout_ms ? timeout_ms : 1500U;
    for (int i = 0; i < count; i++) {
        int rc = query_single_server(host, servers[i], out_ipv4,
                                     out_cname, cname_cap, per_srv_ms);
        if (rc == FIPS_DNS_OK || rc == FIPS_DNS_ERR_NXDOMAIN || rc == FIPS_DNS_ERR_ARG) return rc;
        last_rc = rc;
    }
    return last_rc;
}

int fips_dns_resolve(const char *host, char *out_ipv4, size_t out_cap, uint32_t timeout_ms) {
    return fips_dns_resolve_ex(host, out_ipv4, out_cap, NULL, 0, timeout_ms);
}
