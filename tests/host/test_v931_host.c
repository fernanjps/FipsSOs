#include "fips_dns.h"
#include "fips_http.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

/* The HTTP redirect implementation is internal to libfips_net. */
int fips_http_resolve_redirect(const char *base, const char *loc, char *out, size_t cap);

static enum { CHAIN, FOLLOW, UNRELATED, BAD_LENGTH, LOOP } fixture;
static unsigned queries;
static uint8_t wire[512];
static size_t wire_len;
static struct sockaddr_in server;
static const uint8_t alias[] = {3, 'c', 'd', 'n', 4, 't', 'e', 's', 't', 0};
static const uint8_t decoy[] = {4, 'n', 'o', 'p', 'e', 4, 't', 'e', 's', 't', 0};
static const uint8_t question_owner[] = {0xc0, 0x0c};

int __wrap_fips_read_file(const char *path, uint8_t *out, size_t cap, size_t *len) {
    const char conf[] = "nameserver 127.0.0.1\n";
    if (strcmp(path, "/etc/resolv.conf") != 0) return -1;
    assert(cap >= sizeof(conf) - 1);
    memcpy(out, conf, sizeof(conf) - 1);
    *len = sizeof(conf) - 1;
    return 0;
}

static void append(const uint8_t *data, size_t len) {
    assert(len <= sizeof(wire) - wire_len);
    memcpy(wire + wire_len, data, len);
    wire_len += len;
}

static void record(const uint8_t *owner, size_t owner_len, uint8_t type,
                   const uint8_t *data, size_t len) {
    const uint8_t rr[] = {0, type, 0, 1, 0, 0, 0, 60, 0, (uint8_t)len};
    append(owner, owner_len);
    append(rr, sizeof(rr));
    append(data, len);
    ++wire[7];
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *addr, socklen_t addrlen) {
    (void)fd;
    (void)flags;
    assert(addrlen == sizeof(server) && len >= 17 && len <= sizeof(wire));
    memcpy(&server, addr, sizeof(server));
    memcpy(wire, buf, len);
    wire[2] = 0x81;
    wire[3] = 0x80;
    wire_len = len;
    ++queries;

    const uint8_t ip[] = {203, 0, 113, 10};
    const uint8_t unrelated[] = {192, 0, 2, 55};
    if (fixture == FOLLOW && wire[13] == 'c') {
        assert(memcmp(wire + 12, alias, sizeof(alias)) == 0);
        record(question_owner, sizeof(question_owner), 1, ip, sizeof(ip));
    } else if (fixture == LOOP) {
        record(question_owner, sizeof(question_owner), 5, question_owner, sizeof(question_owner));
    } else if (fixture == BAD_LENGTH) {
        record(question_owner, sizeof(question_owner), 5, alias, sizeof(alias) - 1);
        record(alias, sizeof(alias), 1, ip, sizeof(ip));
    } else {
        record(decoy, sizeof(decoy), 1, unrelated, sizeof(unrelated));
        if (fixture == CHAIN) {
            /* A before its CNAME, with the CNAME pointing back to the A owner. */
            assert(wire_len < 256);
            const uint8_t ptr[] = {0xc0, (uint8_t)wire_len};
            record(alias, sizeof(alias), 1, ip, sizeof(ip));
            record(question_owner, sizeof(question_owner), 5, ptr, sizeof(ptr));
        } else if (fixture == FOLLOW) {
            record(question_owner, sizeof(question_owner), 5, alias, sizeof(alias));
        }
    }
    return (ssize_t)len;
}

ssize_t __wrap_recvfrom(int fd, void *buf, size_t len, int flags,
                        struct sockaddr *addr, socklen_t *addrlen) {
    (void)fd;
    (void)flags;
    if (!wire_len) {
        errno = EAGAIN;
        return -1;
    }
    assert(*addrlen >= sizeof(server) && len >= wire_len);
    memcpy(addr, &server, sizeof(server));
    *addrlen = sizeof(server);
    memcpy(buf, wire, wire_len);
    size_t sent = wire_len;
    wire_len = 0;
    return (ssize_t)sent;
}

ssize_t __wrap___recvfrom_chk(int fd, void *buf, size_t len, size_t cap, int flags,
                              struct sockaddr *addr, socklen_t *addrlen) {
    assert(len <= cap);
    return __wrap_recvfrom(fd, buf, len, flags, addr, addrlen);
}

static void test_dns(void) {
    char ip[16], cname[256];
    for (fixture = CHAIN; fixture <= FOLLOW; ++fixture) {
        queries = 0;
        assert(fips_dns_resolve_ex("www.test", ip, sizeof(ip), cname, sizeof(cname), 100) == FIPS_DNS_OK);
        assert(strcmp(ip, "203.0.113.10") == 0 && strcmp(cname, "cdn.test") == 0);
        assert(queries == (fixture == CHAIN ? 1U : 2U));
    }
    for (fixture = UNRELATED; fixture <= LOOP; ++fixture) {
        assert(fips_dns_resolve_ex("www.test", ip, sizeof(ip), cname, sizeof(cname), 10) == FIPS_DNS_ERR_TIMEOUT);
        assert(cname[0] == '\0');
    }
}

static void test_url(void) {
    int tls;
    uint16_t port;
    char host[256], path[512], out[512];
    assert(fips_http_parse_url("HTTPS://Example.TEST:8443/a/../b?q=1#x", &tls,
                               host, sizeof(host), &port, path, sizeof(path)) == 0);
    assert(tls && port == 8443 && strcmp(host, "example.test") == 0 && strcmp(path, "/b?q=1") == 0);
    assert(fips_http_parse_url("http://example.test?q", &tls,
                               host, sizeof(host), &port, path, sizeof(path)) == 0);
    assert(!tls && port == 80 && strcmp(path, "/?q") == 0);
    const char *invalid[] = {"http://:80", "http://x:65536", "http://x:0", "http://x:",
                             "http://u@x/", "http://x\\y/", "http://x/a\r\nb", "ftp://x"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        assert(fips_http_parse_url(invalid[i], &tls, host, sizeof(host), &port, path, sizeof(path)) < 0);
    }
    assert(fips_http_parse_url("http://x/?y", &tls, host, sizeof(host), &port, path, 3) < 0);

    const char base[] = "https://example.test/a/current?q=1";
    assert(fips_http_resolve_redirect(base, "../next?z=1#x", out, sizeof(out)) == 0);
    assert(strcmp(out, "https://example.test/next?z=1") == 0);
    assert(fips_http_resolve_redirect(base, "?z=2", out, sizeof(out)) == 0);
    assert(strcmp(out, "https://example.test/a/current?z=2") == 0);
    assert(fips_http_resolve_redirect(base, "", out, sizeof(out)) == 0 && strcmp(out, base) == 0);
    assert(fips_http_resolve_redirect(base, "http://example.test/", out, sizeof(out)) < 0);
}

int main(void) {
    test_dns();
    test_url();
    puts("v9.3.1 DNS CNAME/A and HTTP URL checks passed");
    return 0;
}
