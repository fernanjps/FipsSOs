/*
 * FipSOs v8.7.1 - sh_fw.c
 * Shell built-in `fw <status | add <allow|deny> <tcp|udp|icmp|any> <src_ip/prefix|any> <port|any> | del <id> | reset>`
 * controlling the Ring 0 Packet Firewall via FIPSOS_IOCTL_FIREWALL_CTL (requires CAP_NET).
 */

#include "sh_builtins.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define FIPSOS_IOCTL_FIREWALL_CTL 0xC010530CUL
#define FW_MAX_RULES 32

#define FW_OP_STATUS     1U
#define FW_OP_ADD        2U
#define FW_OP_DEL        3U
#define FW_OP_RESET      4U
#define FW_OP_SET_POLICY 5U
#define FW_OP_SET_RATE   6U

#define FW_ACT_ALLOW 0U
#define FW_ACT_DENY  1U

#define FW_PROTO_ANY  0U
#define FW_PROTO_TCP  1U
#define FW_PROTO_UDP  2U
#define FW_PROTO_ICMP 3U

struct FwCtlReq {
    uint32_t op;
    uint32_t id;
    uint8_t action;
    uint8_t proto;
    uint8_t src_prefix_len;
    uint8_t _pad;
    uint16_t dst_port;
    uint16_t _pad2;
    uint8_t src_ip[4];
    uint32_t _pad3;
    uint64_t data_ptr;
    uint64_t data_len;
};

struct FwRuleInfo {
    uint32_t id;
    uint8_t action;
    uint8_t proto;
    uint8_t src_prefix_len;
    uint8_t _pad;
    uint16_t dst_port;
    uint16_t _pad2;
    uint8_t src_ip[4];
    uint64_t hits;
};

struct FwStatusResp {
    uint32_t default_allow;
    uint32_t rule_count;
    uint64_t rx_allowed;
    uint64_t rx_dropped;
    uint64_t reserved;
    struct FwRuleInfo rules[FW_MAX_RULES];
};

_Static_assert(sizeof(struct FwCtlReq) == 40, "FwCtlReq ABI mismatch");
_Static_assert(sizeof(struct FwRuleInfo) == 24, "FwRuleInfo ABI mismatch");
_Static_assert(sizeof(struct FwStatusResp) == 800, "FwStatusResp ABI mismatch");

static const char *fw_act_str(uint8_t a) {
    return (a == FW_ACT_DENY) ? "DENY" : "ALLOW";
}

static const char *fw_proto_str(uint8_t p) {
    switch (p) {
        case FW_PROTO_TCP:  return "tcp";
        case FW_PROTO_UDP:  return "udp";
        case FW_PROTO_ICMP: return "icmp";
        default:            return "any";
    }
}

static int parse_ipv4_cidr(const char *s, uint8_t ip_out[4], uint8_t *prefix_out) {
    if (!s || !*s) return 0;
    if (strcmp(s, "any") == 0) {
        memset(ip_out, 0, 4);
        *prefix_out = 0;
        return 1;
    }
    const char *p = s;
    for (int i = 0; i < 4; ++i) {
        if (*p < '0' || *p > '9') return 0;
        unsigned int val = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10U + (unsigned int)(*p - '0');
            if (val > 255U || ++digits > 3) return 0;
            ++p;
        }
        ip_out[i] = (uint8_t)val;
        if (i < 3) {
            if (*p != '.') return 0;
            ++p;
        }
    }
    if (*p == '\0') {
        *prefix_out = 32;
        return 1;
    }
    if (*p != '/') return 0;
    ++p;
    if (*p < '0' || *p > '9') return 0;
    unsigned int pref = 0;
    int pdigits = 0;
    while (*p >= '0' && *p <= '9') {
        pref = pref * 10U + (unsigned int)(*p - '0');
        if (pref > 32U || ++pdigits > 2) return 0;
        ++p;
    }
    if (*p != '\0' || pref > 32U) return 0;
    *prefix_out = (uint8_t)pref;
    return 1;
}

static int parse_port(const char *s, uint16_t *port_out) {
    if (!s || !*s) return 0;
    if (strcmp(s, "any") == 0 || strcmp(s, "0") == 0) {
        *port_out = 0;
        return 1;
    }
    if (*s < '0' || *s > '9') return 0;
    char *endp = NULL;
    unsigned long v = strtoul(s, &endp, 10);
    if (!endp || *endp != '\0' || v == 0 || v > 65535UL) return 0;
    *port_out = (uint16_t)v;
    return 1;
}

static void print_fw_usage(void) {
    printf("Uso:\n"
           "  fw status\n"
           "  fw policy <allow|deny>\n"
           "  fw rate <umbral 1..32> <ventana 1..360000 ticks> <bloqueo 1..360000 ticks>\n"
           "  fw add <allow|deny> <tcp|udp|icmp|any> <src_ip[/prefix]|any> <port|any>\n"
           "  fw del <id>\n"
           "  fw reset\n");
}

static void fw_status(void) {
    struct FwStatusResp resp;
    struct FwCtlReq req;
    memset(&resp, 0, sizeof(resp));
    memset(&req, 0, sizeof(req));
    req.op = FW_OP_STATUS;
    req.data_ptr = (uint64_t)(uintptr_t)&resp;
    req.data_len = (uint64_t)sizeof(resp);
    if (sh_ctl_ioctl(FIPSOS_IOCTL_FIREWALL_CTL, &req) < 0) {
        fprintf(stderr, "fw status: error (errno=%d)\n", errno);
        return;
    }
    printf("[fw] Policy=%s | Rules=%u/%u | rx_allowed=%llu | rx_dropped=%llu | conntrack_hits=%llu\n",
           resp.default_allow ? "ALLOW" : "DENY",
           resp.rule_count, (unsigned)FW_MAX_RULES,
           (unsigned long long)resp.rx_allowed,
           (unsigned long long)resp.rx_dropped,
           (unsigned long long)resp.reserved);
    if (resp.rule_count == 0) {
        printf("  (sin reglas activas)\n");
        return;
    }
    printf("  %-4s %-6s %-5s %-19s %-6s %s\n", "ID", "ACTION", "PROTO", "SRC", "DPORT", "HITS");
    for (uint32_t i = 0; i < resp.rule_count && i < FW_MAX_RULES; ++i) {
        const struct FwRuleInfo *r = &resp.rules[i];
        char src_buf[24];
        if (r->src_prefix_len == 0) {
            snprintf(src_buf, sizeof(src_buf), "any");
        } else {
            snprintf(src_buf, sizeof(src_buf), "%u.%u.%u.%u/%u",
                     (unsigned)r->src_ip[0], (unsigned)r->src_ip[1],
                     (unsigned)r->src_ip[2], (unsigned)r->src_ip[3],
                     (unsigned)r->src_prefix_len);
        }
        char port_buf[12];
        if (r->dst_port == 0) snprintf(port_buf, sizeof(port_buf), "any");
        else snprintf(port_buf, sizeof(port_buf), "%u", (unsigned)r->dst_port);
        printf("  %-4u %-6s %-5s %-19s %-6s %llu\n",
               r->id, fw_act_str(r->action), fw_proto_str(r->proto),
               src_buf, port_buf, (unsigned long long)r->hits);
    }
}

void cmd_fw(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "status") == 0) {
        fw_status();
        return;
    }
    if (strcmp(argv[1], "rate") == 0) {
        if (argc != 5) { print_fw_usage(); return; }
        /* Same 40-byte control envelope, three unsigned parameters after op. */
        uint32_t req[10] = {FW_OP_SET_RATE};
        for (int i = 1; i <= 3; ++i) {
            char *end;
            const char *s = argv[i + 1];
            errno = 0;
            unsigned long v = strtoul(s, &end, 10);
            if (errno || *s < '0' || *s > '9' || *end || v == 0 || v > (i == 1 ? 32UL : 360000UL)) {
                print_fw_usage();
                return;
            }
            req[i] = (uint32_t)v;
        }
        if (sh_ctl_ioctl(FIPSOS_IOCTL_FIREWALL_CTL, req) < 0) {
            fprintf(stderr, "fw rate: fallo (errno=%d)\n", errno);
            return;
        }
        printf("[fw] threshold=%u window_ticks=%u ban_ticks=%u\n", req[1], req[2], req[3]);
        return;
    }
    if (strcmp(argv[1], "add") == 0) {
        if (argc != 6) {
            print_fw_usage();
            return;
        }
        struct FwCtlReq req;
        memset(&req, 0, sizeof(req));
        req.op = FW_OP_ADD;
        if (strcmp(argv[2], "allow") == 0) req.action = FW_ACT_ALLOW;
        else if (strcmp(argv[2], "deny") == 0) req.action = FW_ACT_DENY;
        else { fprintf(stderr, "fw add: accion invalida '%s'\n", argv[2]); return; }

        if (strcmp(argv[3], "any") == 0) req.proto = FW_PROTO_ANY;
        else if (strcmp(argv[3], "tcp") == 0) req.proto = FW_PROTO_TCP;
        else if (strcmp(argv[3], "udp") == 0) req.proto = FW_PROTO_UDP;
        else if (strcmp(argv[3], "icmp") == 0) req.proto = FW_PROTO_ICMP;
        else { fprintf(stderr, "fw add: protocolo invalido '%s'\n", argv[3]); return; }

        if (!parse_ipv4_cidr(argv[4], req.src_ip, &req.src_prefix_len)) {
            fprintf(stderr, "fw add: origen invalido '%s' (usa IPv4/0..32 o any)\n", argv[4]);
            return;
        }
        if (!parse_port(argv[5], &req.dst_port)) {
            fprintf(stderr, "fw add: puerto invalido '%s'\n", argv[5]);
            return;
        }
        if (req.proto == FW_PROTO_ICMP && req.dst_port != 0) {
            fprintf(stderr, "fw add: icmp no admite puerto destino\n");
            return;
        }
        int rc = sh_ctl_ioctl(FIPSOS_IOCTL_FIREWALL_CTL, &req);
        if (rc < 0) {
            fprintf(stderr, "fw add: fallo (errno=%d)\n", errno);
            return;
        }
        printf("[fw] Regla #%u agregada (%s %s %s %s)\n",
               req.id, argv[2], argv[3], argv[4], argv[5]);
        return;
    }
    if (strcmp(argv[1], "del") == 0) {
        if (argc != 3) {
            print_fw_usage();
            return;
        }
        char *endp = NULL;
        unsigned long id = strtoul(argv[2], &endp, 10);
        if (!endp || *endp != '\0' || id == 0 || id > 0xFFFFFFFFUL) {
            fprintf(stderr, "fw del: id invalido '%s'\n", argv[2]);
            return;
        }
        struct FwCtlReq req;
        memset(&req, 0, sizeof(req));
        req.op = FW_OP_DEL;
        req.id = (uint32_t)id;
        if (sh_ctl_ioctl(FIPSOS_IOCTL_FIREWALL_CTL, &req) < 0) {
            fprintf(stderr, "fw del: fallo eliminando #%lu (errno=%d)\n", id, errno);
            return;
        }
        printf("[fw] Regla #%lu eliminada.\n", id);
        return;
    }
    if (strcmp(argv[1], "policy") == 0) {
        if (argc != 3) {
            print_fw_usage();
            return;
        }
        struct FwCtlReq req;
        memset(&req, 0, sizeof(req));
        req.op = FW_OP_SET_POLICY;
        if (strcmp(argv[2], "allow") == 0) req.action = FW_ACT_ALLOW;
        else if (strcmp(argv[2], "deny") == 0) req.action = FW_ACT_DENY;
        else { fprintf(stderr, "fw policy: politica invalida '%s' (usa allow|deny)\n", argv[2]); return; }
        if (sh_ctl_ioctl(FIPSOS_IOCTL_FIREWALL_CTL, &req) < 0) {
            fprintf(stderr, "fw policy: fallo (errno=%d)\n", errno);
            return;
        }
        printf("[fw] Politica por defecto actualizada a %s.\n",
               req.action == FW_ACT_ALLOW ? "ALLOW" : "DENY");
        return;
    }
    if (strcmp(argv[1], "reset") == 0) {
        struct FwCtlReq req;
        memset(&req, 0, sizeof(req));
        req.op = FW_OP_RESET;
        if (sh_ctl_ioctl(FIPSOS_IOCTL_FIREWALL_CTL, &req) < 0) {
            fprintf(stderr, "fw reset: fallo (errno=%d)\n", errno);
            return;
        }
        printf("[fw] Todas las reglas eliminadas (politica por defecto ALLOW).\n");
        return;
    }
    print_fw_usage();
}
