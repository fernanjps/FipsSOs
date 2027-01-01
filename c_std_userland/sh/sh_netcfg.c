/*
 * FipSOs v8.3.1 - sh_netcfg.c
 * Shell built-in `netcfg status | dhcp | static <ip> <mask> <gw> [dns] [dns2]`
 * controlling the Ring 0 dynamic/static IPv4 network stack via FIPSOS_IOCTL_NETCFG_CTL.
 */

#include "sh_builtins.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define FIPSOS_IOCTL_NETCFG_CTL 0xC0105309UL
#define FIPSOS_IOCTL_NET_PING   0xC010530BUL

#define NETCFG_OP_STATUS 1U
#define NETCFG_OP_DHCP   2U
#define NETCFG_OP_STATIC 3U

struct NetCfgIoctl {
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

static const char *mode_name(uint32_t mode) {
    if (mode == 1U) {
        return "dhcp";
    }
    if (mode == 2U) {
        return "static";
    }
    return "fallback";
}

static int parse_ipv4_strict(const char *s, uint8_t out[4]) {
    if (!s || !*s) {
        return 0;
    }
    const char *p = s;
    for (int i = 0; i < 4; ++i) {
        if (*p < '0' || *p > '9') {
            return 0;
        }
        unsigned int val = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10U + (unsigned int)(*p - '0');
            if (val > 255U) {
                return 0;
            }
            ++p;
            ++digits;
            if (digits > 3) {
                return 0;
            }
        }
        out[i] = (uint8_t)val;
        if (i < 3) {
            if (*p != '.') {
                return 0;
            }
            ++p;
        }
    }
    return *p == '\0';
}

static int is_zero_or_broadcast(const uint8_t ip[4]) {
    if (ip[0] == 0U && ip[1] == 0U && ip[2] == 0U && ip[3] == 0U) {
        return 1;
    }
    if (ip[0] == 255U && ip[1] == 255U && ip[2] == 255U && ip[3] == 255U) {
        return 1;
    }
    return 0;
}

static void print_netcfg_usage(void) {
    printf("Uso: netcfg <status | dhcp | static <ip> <mask> <gw> [dns] [dns2] | diag [dominio] [puerto] | save>\n");
}

static void print_netcfg_state(const struct NetCfgIoctl *c) {
    char drv[32];
    memcpy(drv, c->driver, sizeof(drv));
    drv[sizeof(drv) - 1] = '\0';
    printf(
        "[netcfg] NIC=%s | MAC=%02x:%02x:%02x:%02x:%02x:%02x | Link=%s\n"
        "         IP=%u.%u.%u.%u | MASK=%u.%u.%u.%u | GW=%u.%u.%u.%u | DNS=%u.%u.%u.%u\n"
        "         MODE=%s | LEASE=%us\n",
        drv[0] ? drv : "none",
        (unsigned)c->mac[0], (unsigned)c->mac[1], (unsigned)c->mac[2],
        (unsigned)c->mac[3], (unsigned)c->mac[4], (unsigned)c->mac[5],
        c->link_up ? "UP" : "DOWN",
        (unsigned)c->ip[0], (unsigned)c->ip[1], (unsigned)c->ip[2], (unsigned)c->ip[3],
        (unsigned)c->netmask[0], (unsigned)c->netmask[1], (unsigned)c->netmask[2], (unsigned)c->netmask[3],
        (unsigned)c->gateway[0], (unsigned)c->gateway[1], (unsigned)c->gateway[2], (unsigned)c->gateway[3],
        (unsigned)c->dns[0], (unsigned)c->dns[1], (unsigned)c->dns[2], (unsigned)c->dns[3],
        mode_name(c->mode),
        (unsigned)c->lease_secs
    );
}

void cmd_netcfg(int argc, char **argv) {
    if (argc < 2 || !argv[1]) {
        print_netcfg_usage();
        return;
    }

    struct NetCfgIoctl ctl;
    memset(&ctl, 0, sizeof(ctl));

    if (strcmp(argv[1], "status") == 0) {
        ctl.op = NETCFG_OP_STATUS;
        if (sh_ctl_ioctl(FIPSOS_IOCTL_NETCFG_CTL, &ctl) < 0) {
            printf("\033[1;31m[netcfg]\033[0m Error consultando configuracion de red.\n");
            return;
        }
        print_netcfg_state(&ctl);
        return;
    }

    if (strcmp(argv[1], "dhcp") == 0) {
        ctl.op = NETCFG_OP_DHCP;
        if (sh_ctl_ioctl(FIPSOS_IOCTL_NETCFG_CTL, &ctl) < 0) {
            printf("\033[1;31m[netcfg]\033[0m Error renovando DHCPv4 (sin respuesta o sin enlace).\n");
            return;
        }
        printf("\033[1;32m[netcfg]\033[0m Lease DHCPv4 aplicado correctamente.\n");
        print_netcfg_state(&ctl);
        return;
    }

    if (strcmp(argv[1], "static") == 0) {
        if (argc < 5 || argc > 7) {
            printf("\033[1;31m[netcfg]\033[0m Error: argumentos invalidos.\n");
            print_netcfg_usage();
            return;
        }
        uint8_t ip[4], mask[4], gw[4], dns[4], dns2[4];
        memset(dns, 0, sizeof(dns));
        memset(dns2, 0, sizeof(dns2));
        if (!parse_ipv4_strict(argv[2], ip)
            || !parse_ipv4_strict(argv[3], mask)
            || !parse_ipv4_strict(argv[4], gw)
            || is_zero_or_broadcast(ip)
            || is_zero_or_broadcast(mask)
            || is_zero_or_broadcast(gw)) {
            printf("\033[1;31m[netcfg]\033[0m Error: direccion IPv4 o mascara invalida.\n");
            return;
        }
        if (argc >= 6) {
            if (!parse_ipv4_strict(argv[5], dns) || is_zero_or_broadcast(dns)) {
                printf("\033[1;31m[netcfg]\033[0m Error: servidor DNS invalido.\n");
                return;
            }
        } else {
            memcpy(dns, gw, sizeof(dns));
        }
        if (argc == 7) {
            if (!parse_ipv4_strict(argv[6], dns2) || is_zero_or_broadcast(dns2)) {
                printf("\033[1;31m[netcfg]\033[0m Error: servidor DNS secundario invalido.\n");
                return;
            }
        }

        ctl.op = NETCFG_OP_STATIC;
        memcpy(ctl.ip, ip, sizeof(ip));
        memcpy(ctl.netmask, mask, sizeof(mask));
        memcpy(ctl.gateway, gw, sizeof(gw));
        memcpy(ctl.dns, dns, sizeof(dns));
        memcpy(ctl.dhcp_server, dns2, sizeof(dns2));

        if (sh_ctl_ioctl(FIPSOS_IOCTL_NETCFG_CTL, &ctl) < 0) {
            printf("\033[1;31m[netcfg]\033[0m Error: configuracion estatica rechazada por el kernel.\n");
            return;
        }
        printf("\033[1;32m[netcfg]\033[0m Configuracion estatica aplicada correctamente.\n");
        print_netcfg_state(&ctl);
        return;
    }

    if (strcmp(argv[1], "diag") == 0) {
        cmd_netcfg_diag(argc, argv);
        return;
    }

    if (strcmp(argv[1], "save") == 0) {
        if (bootcfg_save_config() < 0) {
            printf("\033[1;31m[netcfg]\033[0m Error guardando configuracion en disco persistente.\n");
        }
        return;
    }

    print_netcfg_usage();
}

struct NetPingIoctl {
    uint8_t ip[4];
    uint16_t seq;
    uint16_t timeout_ms;
    uint32_t received;
    uint32_t ttl;
    uint32_t rtt_us;
};

void cmd_ping(int argc, char **argv) {
    if (argc < 2 || argc > 3 || !argv[1]) {
        printf("Uso: ping <ip> [count]\n");
        return;
    }
    uint8_t ip[4];
    if (!parse_ipv4_strict(argv[1], ip) || is_zero_or_broadcast(ip)) {
        printf("\033[1;31m[ping]\033[0m Direccion IPv4 invalida: %s\n", argv[1]);
        return;
    }
    int count = 4;
    if (argc >= 3 && argv[2]) {
        char *end;
        errno = 0;
        long c = strtol(argv[2], &end, 10);
        if (errno != 0 || end == argv[2] || *end != '\0' || c < 1 || c > 16) {
            printf("\033[1;31m[ping]\033[0m Conteo invalido (1..16).\n");
            return;
        }
        count = (int)c;
    }
    printf("PING %u.%u.%u.%u: %d paquetes ICMP Echo\n",
           (unsigned)ip[0], (unsigned)ip[1], (unsigned)ip[2], (unsigned)ip[3], count);
    int rx = 0;
    for (int seq = 1; seq <= count; ++seq) {
        struct NetPingIoctl req;
        memset(&req, 0, sizeof(req));
        memcpy(req.ip, ip, sizeof(ip));
        req.seq = (uint16_t)seq;
        req.timeout_ms = 600U;
        if (sh_ctl_ioctl(FIPSOS_IOCTL_NET_PING, &req) < 0) {
            printf("\033[1;31m[ping]\033[0m Error ejecutando ping ICMP (CAP_NET requerido).\n");
            return;
        }
        if (req.received) {
            ++rx;
            printf("64 bytes from %u.%u.%u.%u: icmp_seq=%d ttl=%u time=%u.%03u ms\n",
                   (unsigned)ip[0], (unsigned)ip[1], (unsigned)ip[2], (unsigned)ip[3],
                   seq, (unsigned)req.ttl,
                   (unsigned)(req.rtt_us / 1000U), (unsigned)(req.rtt_us % 1000U));
        } else {
            printf("Request timeout for icmp_seq=%d\n", seq);
        }
    }
    printf("--- %u.%u.%u.%u ping statistics ---\n%d packets transmitted, %d received\n",
           (unsigned)ip[0], (unsigned)ip[1], (unsigned)ip[2], (unsigned)ip[3], count, rx);
}

void cmd_arp(void) {
    int fd = open("/proc/net/arp", O_RDONLY);
    if (fd < 0) {
        printf("\033[1;31m[arp]\033[0m No se pudo leer /proc/net/arp.\n");
        return;
    }
    char buf[512];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (write(1, buf, (size_t)n) < 0) {
            break;
        }
    }
    close(fd);
}
