#ifndef FIPSOS_SH_BUILTINS_H
#define FIPSOS_SH_BUILTINS_H

int handle_builtin(int argc, char** argv);
void print_banner(void);
void cmd_webpanel(int argc, char** argv);
void cmd_netcfg(int argc, char** argv);

#endif /* FIPSOS_SH_BUILTINS_H */
