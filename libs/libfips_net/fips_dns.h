#ifndef FIPS_DNS_H
#define FIPS_DNS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FIPS_DNS_OK           0
#define FIPS_DNS_ERR_ARG      -1
#define FIPS_DNS_ERR_NET      -2
#define FIPS_DNS_ERR_TIMEOUT  -3
#define FIPS_DNS_ERR_NXDOMAIN -4

/* Returns active IPv4 DNS server from /etc/resolv.conf, /sys/fipsos/net, or 10.0.2.3. */
int fips_dns_get_nameserver(char *out_ipv4, size_t out_cap);

/* Resolves host (IPv4 literal, localhost, or domain name via UDP/53 Type A + CNAME) to out_ipv4. */
int fips_dns_resolve(const char *host, char *out_ipv4, size_t out_cap, uint32_t timeout_ms);

/* Extended resolver returning FIPS_DNS_* status and optional final CNAME target. */
int fips_dns_resolve_ex(const char *host, char *out_ipv4, size_t out_cap,
                        char *out_cname, size_t cname_cap, uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_DNS_H */
