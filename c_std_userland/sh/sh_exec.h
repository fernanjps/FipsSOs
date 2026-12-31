#ifndef FIPSOS_SH_EXEC_H
#define FIPSOS_SH_EXEC_H

#define SH_MAX_ARGS   48
#define SH_MAX_STAGES 16
#define SH_MAX_LIST   32

typedef int (*sh_builtin_fn)(int argc, char **argv, int *exit_code);

void sh_set_builtin_handler(sh_builtin_fn fn);
void sh_set_interactive(int on);
int  sh_last_status(void);
void sh_set_last_status(int status);
int  sh_exec_line(const char *line);

#endif /* FIPSOS_SH_EXEC_H */
