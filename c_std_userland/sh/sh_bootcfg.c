/*
 * FipSOs v8.3 - sh_bootcfg.c
 * Shell built-ins `bootcfg`, `dmesg`, and initial persistent config loader (`fipsos.cfg`).
 */

#include "sh_builtins.h"
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define FIPSOS_IOCTL_BOOTCFG_CTL 0xC010530AUL

#define BOOTCFG_OP_STATUS             1U
#define BOOTCFG_OP_SET_TARGET         2U
#define BOOTCFG_OP_SET_SPLASH         3U
#define BOOTCFG_OP_SAVE               4U
#define BOOTCFG_OP_LOAD_APPLY         5U
#define BOOTCFG_OP_SET_WP_AUTOSTART   6U

struct BootCfgIoctl {
    uint32_t op;
    uint32_t boot_target;
    uint32_t boot_splash;
    uint32_t webpanel_autostart;
    uint32_t webpanel_port;
    uint32_t com1_present;
    uint32_t cfg_loaded;
    uint32_t reserved;
    char cfg_path[64];
};

static const char *target_name(uint32_t t) {
    if (t == 1U) {
        return "desktop";
    }
    if (t == 2U) {
        return "appliance";
    }
    return "shell";
}

static void print_bootcfg_state(const struct BootCfgIoctl *c) {
    char path[64];
    memcpy(path, c->cfg_path, sizeof(path));
    path[sizeof(path) - 1] = '\0';
    printf(
        "[bootcfg] Target=%s | Splash=%s | WebPanelAutostart=%s (port=%u)\n"
        "          COM1=%s | Persist=%s (loaded=%s)\n",
        target_name(c->boot_target),
        c->boot_splash ? "on" : "off",
        c->webpanel_autostart ? "on" : "off",
        (unsigned)c->webpanel_port,
        c->com1_present ? "present" : "absent",
        path[0] ? path : "none",
        c->cfg_loaded ? "yes" : "no"
    );
}

int bootcfg_save_config(void) {
    struct BootCfgIoctl ctl;
    memset(&ctl, 0, sizeof(ctl));
    ctl.op = BOOTCFG_OP_SAVE;
    if (ioctl(1, FIPSOS_IOCTL_BOOTCFG_CTL, &ctl) < 0) {
        return -1;
    }
    ctl.cfg_path[sizeof(ctl.cfg_path) - 1] = '\0';
    printf("\033[1;32m[bootcfg]\033[0m Configuracion guardada y sincronizada en %s\n", ctl.cfg_path);
    return 0;
}

int bootcfg_set_webpanel_autostart(int enabled) {
    struct BootCfgIoctl ctl;
    memset(&ctl, 0, sizeof(ctl));
    ctl.op = BOOTCFG_OP_SET_WP_AUTOSTART;
    ctl.webpanel_autostart = enabled ? 1U : 0U;
    return ioctl(1, FIPSOS_IOCTL_BOOTCFG_CTL, &ctl);
}

int bootcfg_apply_startup(void) {
    struct BootCfgIoctl ctl;
    memset(&ctl, 0, sizeof(ctl));
    ctl.op = BOOTCFG_OP_LOAD_APPLY;
    if (ioctl(1, FIPSOS_IOCTL_BOOTCFG_CTL, &ctl) < 0) {
        return 0;
    }
    return (int)ctl.boot_target;
}

void cmd_bootcfg(int argc, char **argv) {
    if (argc < 2 || !argv[1]) {
        printf("Uso: bootcfg <status | target <shell|desktop|appliance> | splash <on|off> | save>\n");
        return;
    }
    struct BootCfgIoctl ctl;
    memset(&ctl, 0, sizeof(ctl));

    if (strcmp(argv[1], "status") == 0) {
        ctl.op = BOOTCFG_OP_STATUS;
        if (ioctl(1, FIPSOS_IOCTL_BOOTCFG_CTL, &ctl) < 0) {
            printf("\033[1;31m[bootcfg]\033[0m Error consultando configuracion de arranque.\n");
            return;
        }
        print_bootcfg_state(&ctl);
        return;
    }

    if (strcmp(argv[1], "target") == 0 && argc >= 3 && argv[2]) {
        ctl.op = BOOTCFG_OP_SET_TARGET;
        if (strcmp(argv[2], "shell") == 0) {
            ctl.boot_target = 0U;
        } else if (strcmp(argv[2], "desktop") == 0) {
            ctl.boot_target = 1U;
        } else if (strcmp(argv[2], "appliance") == 0) {
            ctl.boot_target = 2U;
        } else {
            printf("\033[1;31m[bootcfg]\033[0m Target invalido (usa: shell | desktop | appliance).\n");
            return;
        }
        if (ioctl(1, FIPSOS_IOCTL_BOOTCFG_CTL, &ctl) < 0) {
            printf("\033[1;31m[bootcfg]\033[0m Error aplicando boot target.\n");
            return;
        }
        print_bootcfg_state(&ctl);
        return;
    }

    if (strcmp(argv[1], "splash") == 0 && argc >= 3 && argv[2]) {
        ctl.op = BOOTCFG_OP_SET_SPLASH;
        if (strcmp(argv[2], "on") == 0 || strcmp(argv[2], "1") == 0) {
            ctl.boot_splash = 1U;
        } else if (strcmp(argv[2], "off") == 0 || strcmp(argv[2], "0") == 0) {
            ctl.boot_splash = 0U;
        } else {
            printf("\033[1;31m[bootcfg]\033[0m Valor splash invalido (usa: on | off).\n");
            return;
        }
        if (ioctl(1, FIPSOS_IOCTL_BOOTCFG_CTL, &ctl) < 0) {
            printf("\033[1;31m[bootcfg]\033[0m Error configurando boot splash.\n");
            return;
        }
        print_bootcfg_state(&ctl);
        return;
    }

    if (strcmp(argv[1], "save") == 0) {
        if (bootcfg_save_config() < 0) {
            printf("\033[1;31m[bootcfg]\033[0m Error guardando fipsos.cfg (sin volumen persistente o permiso denegado).\n");
        }
        return;
    }

    printf("Uso: bootcfg <status | target <shell|desktop|appliance> | splash <on|off> | save>\n");
}

void cmd_dmesg(void) {
    int fd = open("/proc/dmesg", O_RDONLY);
    if (fd < 0) {
        printf("\033[1;31m[dmesg]\033[0m No se pudo abrir /proc/dmesg.\n");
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
