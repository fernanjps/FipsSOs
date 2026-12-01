/*
 * FipSOs v7.8 - sh_webpanel.c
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

static void print_webpanel_usage(void) {
    printf("Uso: webpanel <start [puerto] | stop | status | token <nuevo_token>>\n");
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
        int port = 8080;
        if (argc >= 3 && argv[2]) {
            int p = atoi(argv[2]);
            if (p > 0 && p <= 65535) {
                port = p;
            }
        }
        ctl.port = (uint16_t)port;
        if (ioctl(1, FIPSOS_IOCTL_WEBPANEL_CTL, &ctl) < 0) {
            printf("\033[1;31m[webpanel]\033[0m Error iniciando el panel web en puerto %d.\n", port);
            return;
        }
        ctl.token[sizeof(ctl.token) - 1] = '\0';
        printf(
            "\033[1;32m[webpanel]\033[0m Panel Web Hibrido FipSOs v7.8 ACTIVO en http://10.0.2.15:%u/\n"
            "           Token activo: %s\n",
            (unsigned)ctl.port,
            ctl.token
        );
        return;
    }

    if (strcmp(argv[1], "stop") == 0) {
        ctl.op = 2;
        if (ioctl(1, FIPSOS_IOCTL_WEBPANEL_CTL, &ctl) < 0) {
            printf("\033[1;31m[webpanel]\033[0m Error deteniendo el panel web.\n");
            return;
        }
        printf("\033[1;33m[webpanel]\033[0m Panel Web detenido limpiamente (UsedFr estable).\n");
        return;
    }

    if (strcmp(argv[1], "status") == 0) {
        ctl.op = 3;
        if (ioctl(1, FIPSOS_IOCTL_WEBPANEL_CTL, &ctl) < 0) {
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
        if (argc < 3 || !argv[2] || strlen(argv[2]) < 6) {
            printf("\033[1;31m[webpanel]\033[0m Token invalido (minimo 6 caracteres ASCII imprimibles).\n");
            return;
        }
        ctl.op = 4;
        snprintf(ctl.token, sizeof(ctl.token), "%s", argv[2]);
        if (ioctl(1, FIPSOS_IOCTL_WEBPANEL_CTL, &ctl) < 0) {
            printf("\033[1;31m[webpanel]\033[0m Error rotando token.\n");
            return;
        }
        ctl.token[sizeof(ctl.token) - 1] = '\0';
        printf("\033[1;32m[webpanel]\033[0m Token rotado correctamente: %s\n", ctl.token);
        return;
    }

    print_webpanel_usage();
}
