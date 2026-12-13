/*
 * FipSOs v9.3.1 - sh_netdiag.c
 * Shell built-in `netcfg diag [dominio] [puerto]` step-by-step real network diagnostics.
 */

#include "sh_builtins.h"
#include "fips_dns.h"
#include "fips_str.h"
#include "fips_sys.h"
#include "tls13_client.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define FIPSOS_IOCTL_NETCFG_CTL 0xC0105309UL
#define FIPSOS_IOCTL_NET_PING   0xC010530BUL

struct NetCfgDiagIoctl {
    uint32_t op;
    uint32_t mode;
    uint32_t link_up;
    uint32_t lease_secs;
    uint8_t ip[4];
    uint8_t netmask[4];
    uint8_t gateway[4];
    uint8_t dns[4];
    uint8_t dhcp_server[4];
    uint8_t mac[6];
    uint8_t _pad[2];
    char driver[32];
};

struct NetPingDiagIoctl {
    uint8_t ip[4];
    uint16_t seq;
    uint16_t timeout_ms;
    uint32_t received;
    uint32_t ttl;
    uint32_t rtt_us;
};

static void read_sysfs_field(const char *txt, const char *key, char *out, size_t cap, const char *def) {
    fips_strlcpy(out, def, cap);
    if (!txt) return;
    const size_t key_len = strlen(key);
    for (const char *p = txt; p && *p; ) {
        if (strncmp(p, key, key_len) == 0) {
            p += key_len;
            size_t len = strcspn(p, "\r\n");
            if (len != 0 && len < cap) {
                memcpy(out, p, len);
                out[len] = '\0';
            }
            return;
        }
        p = strchr(p, '\n');
        if (p) ++p;
    }
}

static const char *diag_mode_str(uint32_t mode) {
    if (mode == 1U) return "DHCP";
    if (mode == 2U) return "STATIC";
    return "FALLBACK";
}

void cmd_netcfg_diag(int argc, char **argv) {
    const char *host = (argc >= 3 && argv[2] && argv[2][0]) ? argv[2] : "example.com";
    uint16_t port = 80U;
    if (argc > 4) {
        printf("Uso: netcfg diag [dominio] [puerto]\n");
        return;
    }
    if (argc >= 4 && argv[3]) {
        uint64_t p = 0;
        if (fips_parse_u64(argv[3], strlen(argv[3]), 10U, &p) == 0 && p > 0U && p <= 65535U) {
            port = (uint16_t)p;
        } else {
            printf("[netcfg diag] Puerto invalido (1..65535).\n");
            return;
        }
    }

    struct NetCfgDiagIoctl ctl;
    memset(&ctl, 0, sizeof(ctl));
    ctl.op = 1U;
    if (sh_ctl_ioctl(FIPSOS_IOCTL_NETCFG_CTL, &ctl) < 0) {
        printf("\033[1;31m[netcfg diag]\033[0m Error consultando controlador de red.\n");
        return;
    }

    uint8_t sys_buf[1024];
    size_t sys_len = 0;
    const char *sys_txt = NULL;
    if (fips_read_file("/sys/fipsos/net", sys_buf, sizeof(sys_buf) - 1, &sys_len) == 0) {
        sys_buf[sys_len] = '\0';
        sys_txt = (const char *)sys_buf;
    }

    ctl.driver[sizeof(ctl.driver) - 1] = '\0';
    char pci[48], link[16], tx[24], rx[24], txd[24], rxd[24], state[24], dns2[32];
    read_sysfs_field(sys_txt, "PCI=", pci, sizeof(pci), "N/A");
    read_sysfs_field(sys_txt, "LINK=", link, sizeof(link), ctl.link_up ? "UP" : "DOWN");
    read_sysfs_field(sys_txt, "TX=", tx, sizeof(tx), "N/A");
    read_sysfs_field(sys_txt, "RX=", rx, sizeof(rx), "N/A");
    read_sysfs_field(sys_txt, "TX_DROPS=", txd, sizeof(txd), "N/A");
    read_sysfs_field(sys_txt, "RX_DROPS=", rxd, sizeof(rxd), "N/A");
    read_sysfs_field(sys_txt, "STATE=", state, sizeof(state), diag_mode_str(ctl.mode));
    read_sysfs_field(sys_txt, "DNS2=", dns2, sizeof(dns2), "0.0.0.0");

    printf("=== Diagnostico de Red FipSOs (%s:%u) ===\n", host, (unsigned)port);
    printf("[1/5] Interfaz: eth0 (%s) | PCI=%s | Link=%s\n"
           "      MAC=%02x:%02x:%02x:%02x:%02x:%02x | TX=%s RX=%s (drops TX=%s RX=%s)\n",
           ctl.driver[0] ? ctl.driver : "none", pci, link,
           (unsigned)ctl.mac[0], (unsigned)ctl.mac[1], (unsigned)ctl.mac[2],
           (unsigned)ctl.mac[3], (unsigned)ctl.mac[4], (unsigned)ctl.mac[5],
           tx, rx, txd, rxd);

    printf("[2/5] Configuracion (%s | %s): IP=%u.%u.%u.%u MASK=%u.%u.%u.%u GW=%u.%u.%u.%u\n"
           "      DNS=%u.%u.%u.%u | DNS2=%s | Lease=%us\n",
           diag_mode_str(ctl.mode), state,
           (unsigned)ctl.ip[0], (unsigned)ctl.ip[1], (unsigned)ctl.ip[2], (unsigned)ctl.ip[3],
           (unsigned)ctl.netmask[0], (unsigned)ctl.netmask[1], (unsigned)ctl.netmask[2], (unsigned)ctl.netmask[3],
           (unsigned)ctl.gateway[0], (unsigned)ctl.gateway[1], (unsigned)ctl.gateway[2], (unsigned)ctl.gateway[3],
           (unsigned)ctl.dns[0], (unsigned)ctl.dns[1], (unsigned)ctl.dns[2], (unsigned)ctl.dns[3],
           dns2, (unsigned)ctl.lease_secs);

    struct NetPingDiagIoctl ping;
    memset(&ping, 0, sizeof(ping));
    memcpy(ping.ip, ctl.gateway, 4);
    ping.seq = 1U;
    ping.timeout_ms = 600U;
    int gw_ok = (sh_ctl_ioctl(FIPSOS_IOCTL_NET_PING, &ping) == 0 && ping.received);

    char gw_str[24];
    snprintf(gw_str, sizeof(gw_str), "%u.%u.%u.%u",
             (unsigned)ctl.gateway[0], (unsigned)ctl.gateway[1],
             (unsigned)ctl.gateway[2], (unsigned)ctl.gateway[3]);
    uint8_t arp_buf[1024]; /* Header plus the full 16-entry cache. */
    size_t arp_len = 0;
    char gw_mac[32] = "NO_RESUELTA";
    if (fips_read_file("/proc/net/arp", arp_buf, sizeof(arp_buf) - 1, &arp_len) == 0) {
        arp_buf[arp_len] = '\0';
        size_t ip_len = strlen(gw_str);
        for (const char *p = (const char *)arp_buf; p && *p; ) {
            if (strncmp(p, gw_str, ip_len) == 0 && p[ip_len] == ' ') {
                const char *m = p + ip_len;
                while (*m == ' ') ++m;
                size_t len = strcspn(m, " \r\n");
                if (len == 17U) {
                    memcpy(gw_mac, m, len);
                    gw_mac[len] = '\0';
                }
                break;
            }
            p = strchr(p, '\n');
            if (p) ++p;
        }
    }
    printf("[3/5] Gateway %s: ARP=%s | ICMP=%s",
           gw_str, gw_mac, gw_ok ? "OK" : "TIMEOUT");
    if (gw_ok) {
        printf(" (ttl=%u, rtt=%u.%03u ms)", (unsigned)ping.ttl,
               (unsigned)(ping.rtt_us / 1000U), (unsigned)(ping.rtt_us % 1000U));
    }
    printf("\n");

    char resolved_ip[32] = {0};
    char cname[256] = {0};
    int dns_rc = fips_dns_resolve_ex(host, resolved_ip, sizeof(resolved_ip),
                                     cname, sizeof(cname), 2000U);
    if (dns_rc == FIPS_DNS_OK) {
        if (cname[0]) {
            printf("[4/5] DNS UDP/53: OK | %s -> CNAME %s -> A %s\n", host, cname, resolved_ip);
        } else {
            printf("[4/5] DNS UDP/53: OK | %s -> A %s\n", host, resolved_ip);
        }
    } else {
        const char *reason = (dns_rc == FIPS_DNS_ERR_NXDOMAIN) ? "NXDOMAIN"
                           : (dns_rc == FIPS_DNS_ERR_NET) ? "SIN_RUTA_O_ENLACE"
                                                          : "TIMEOUT";
        printf("[4/5] DNS UDP/53: FALLO (%s, rc=%d)\n", reason, dns_rc);
        printf("[5/5] TCP/%u: OMITIDO (DNS fallo)\n", (unsigned)port);
        return;
    }

    int fd = fips_tcp_connect_ipv4(resolved_ip, port, 3000U);
    if (fd < 0) {
        printf("[5/5] TCP %s:%u: FALLO (errno=%d)\n", resolved_ip, (unsigned)port, errno);
        return;
    }
    printf("[5/5] TCP %s:%u: CONECTADO", resolved_ip, (unsigned)port);
    if (port == 443U) {
        fips_tls_conn_t tls = {0};
        int trc = fips_tls_connect(&tls, fd, host, "/etc/ssl/certs/ca-bundle.pem", 0);
        if (trc == FIPS_TLS_OK) {
            printf(" | TLS 1.3: OK\n");
        } else {
            printf(" | TLS 1.3: FALLO (rc=%d)\n", trc);
        }
        fips_tls_close(&tls);
    } else {
        printf("\n");
    }
    close(fd);
}
