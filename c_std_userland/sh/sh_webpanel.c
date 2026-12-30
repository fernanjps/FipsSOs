/*
 * FipSOs v8.3.1 - sh_webpanel.c
 * Shell built-in `webpanel start|stop|status|token` controlling the Hybrid Node Web Panel.
 */

#include "sh_builtins.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

#define FIPSOS_IOCTL_WEBPANEL_CTL 0xC0105308UL

struct WebPanelCtl {
    uint32_t op;
    uint16_t port;
    uint16_t active;
    uint32_t active_conns;
    uint32_t reserved;
    uint64_t total_reqs;
    char token[128];
};

static int valid_token_chars(const char *token) {
    for (const unsigned char *p = (const unsigned char *)token; *p; ++p) {
        if (*p < 0x21 || *p > 0x7e) {
            return 0;
        }
    }
    return 1;
}

static void print_webpanel_usage(void) {
    printf("Uso: webpanel <start [puerto] | stop | status | token <tok> | autostart <on|off> | save>\n");
}

void cmd_webpanel(int argc, char** argv) {
    if (argc < 2 || !argv[1]) {
        print_webpanel_usage();
        return;
    }

    struct WebPanelCtl ctl;
    memset(&ctl, 0, sizeof(ctl));

    if (strcmp(argv[1], "start") == 0) {
        ctl.op = 1;
        unsigned port = 8080;
        if (argc > 3 || (argc == 3 && (!argv[2] || !*argv[2]))) {
            print_webpanel_usage();
            return;
        }
        if (argc == 3) {
            port = 0;
            for (const char *p = argv[2]; *p; ++p) {
                if (*p < '0' || *p > '9' || (port = port * 10 + (*p - '0')) > 65535) {
                    print_webpanel_usage();
                    return;
                }
            }
            if (!port) {
                print_webpanel_usage();
                return;
            }
        }
        ctl.port = (uint16_t)port;
        if (sh_ctl_ioctl(FIPSOS_IOCTL_WEBPANEL_CTL, &ctl) < 0) {
            printf("\033[1;31m[webpanel]\033[0m Error iniciando el panel web en puerto %u.\n", port);
            return;
        }
        ctl.token[sizeof(ctl.token) - 1] = '\0';
        printf(
            "\033[1;32m[webpanel]\033[0m Panel Web Hibrido FipSOs v10.15.1 ACTIVO en el puerto %u\n"
            "           Token activo: %s\n",
            (unsigned)ctl.port,
            ctl.token
        );
        return;
    }

    if (strcmp(argv[1], "stop") == 0) {
        ctl.op = 2;
        if (sh_ctl_ioctl(FIPSOS_IOCTL_WEBPANEL_CTL, &ctl) < 0) {
            printf("\033[1;31m[webpanel]\033[0m Error deteniendo el panel web.\n");
            return;
        }
        printf("\033[1;33m[webpanel]\033[0m Panel Web detenido limpiamente (UsedFr estable).\n");
        return;
    }

    if (strcmp(argv[1], "status") == 0) {
        ctl.op = 3;
        if (sh_ctl_ioctl(FIPSOS_IOCTL_WEBPANEL_CTL, &ctl) < 0) {
            printf("\033[1;31m[webpanel]\033[0m Error consultando estado.\n");
            return;
        }
        ctl.token[sizeof(ctl.token) - 1] = '\0';
        if (ctl.active) {
            printf(
                "\033[1;32m[webpanel]\033[0m Estado: ACTIVO | Puerto: %u | Conns: %u | Reqs: %llu | Token: %s\n",
                (unsigned)ctl.port,
                (unsigned)ctl.active_conns,
                (unsigned long long)ctl.total_reqs,
                ctl.token
            );
        } else {
            printf("\033[1;33m[webpanel]\033[0m Estado: DETENIDO (usa 'webpanel start' para iniciar en :8080)\n");
        }
        return;
    }

    if (strcmp(argv[1], "token") == 0) {
        const char *token = argc == 3 ? argv[2] : NULL;
        size_t len = token ? strlen(token) : 0;
        if (len < 12 || len >= sizeof(ctl.token)
            || !valid_token_chars(token)) {
            printf("\033[1;31m[webpanel]\033[0m Token invalido (12 a 127 caracteres ASCII visibles, sin espacios).\n");
            return;
        }
        ctl.op = 4;
        memcpy(ctl.token, token, len);
        if (sh_ctl_ioctl(FIPSOS_IOCTL_WEBPANEL_CTL, &ctl) < 0) {
            printf("\033[1;31m[webpanel]\033[0m Error rotando token.\n");
            return;
        }
        ctl.token[sizeof(ctl.token) - 1] = '\0';
        printf("\033[1;32m[webpanel]\033[0m Token rotado correctamente: %s\n", ctl.token);
        return;
    }

    if (strcmp(argv[1], "autostart") == 0 && argc >= 3 && argv[2]) {
        int en = -1;
        if (strcmp(argv[2], "on") == 0 || strcmp(argv[2], "1") == 0) {
            en = 1;
        } else if (strcmp(argv[2], "off") == 0 || strcmp(argv[2], "0") == 0) {
            en = 0;
        }
        if (en < 0) {
            printf("\033[1;31m[webpanel]\033[0m Uso: webpanel autostart <on|off>\n");
            return;
        }
        if (bootcfg_set_webpanel_autostart(en) < 0) {
            printf("\033[1;31m[webpanel]\033[0m Error configurando autostart.\n");
            return;
        }
        printf("\033[1;32m[webpanel]\033[0m Autostart configurado en: %s\n", en ? "on" : "off");
        return;
    }

    if (strcmp(argv[1], "save") == 0) {
        if (bootcfg_save_config() < 0) {
            printf("\033[1;31m[webpanel]\033[0m Error guardando configuracion en disco persistente.\n");
        }
        return;
    }

    print_webpanel_usage();
}
