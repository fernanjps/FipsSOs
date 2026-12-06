#ifndef FIPS_DNS_H
#define FIPS_DNS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns active IPv4 DNS server from /etc/resolv.conf, /sys/fipsos/net, or 10.0.2.3. */
int fips_dns_get_nameserver(char *out_ipv4, size_t out_cap);

/* Resolves host (IPv4 literal, localhost, or domain name via UDP/53 Type A) to out_ipv4. */
int fips_dns_resolve(const char *host, char *out_ipv4, size_t out_cap, uint32_t timeout_ms);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_DNS_H */
