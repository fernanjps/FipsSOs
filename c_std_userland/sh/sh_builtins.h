#ifndef FIPSOS_SH_BUILTINS_H
#define FIPSOS_SH_BUILTINS_H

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
