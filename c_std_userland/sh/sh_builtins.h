#ifndef FIPSOS_SH_BUILTINS_H
#define FIPSOS_SH_BUILTINS_H

#include <stddef.h>
#include <string.h>

/* recv() supplies a byte count, and may split the delimiter between reads. */
static inline size_t sh_http_body_offset(const char *data, size_t length) {
    for (size_t i = 4; i <= length; ++i)
        if (memcmp(data + i - 4, "\r\n\r\n", 4) == 0) return i;
    return 0;
}

int handle_builtin(int argc, char** argv, int* exit_code);
void cmd_help(void);
void print_banner(void);
void cmd_webpanel(int argc, char** argv);
void cmd_netcfg(int argc, char** argv);
void cmd_netcfg_diag(int argc, char** argv);
void cmd_ping(int argc, char** argv);
void cmd_arp(void);
void cmd_bootcfg(int argc, char** argv);
void cmd_fw(int argc, char** argv);
void cmd_dmesg(void);
int bootcfg_save_config(void);
int bootcfg_set_webpanel_autostart(int enabled);
int sh_ctl_ioctl(unsigned long req, void *arg);

#endif /* FIPSOS_SH_BUILTINS_H */
