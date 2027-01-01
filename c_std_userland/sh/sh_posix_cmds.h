#ifndef FIPSOS_SH_POSIX_CMDS_H
#define FIPSOS_SH_POSIX_CMDS_H

#include <stddef.h>

/* Text inspection and filtering commands (c_std_userland/sh/sh_text_cmds.c) */
int sh_cmd_grep(int argc, char **argv);
int sh_cmd_head(int argc, char **argv);
int sh_cmd_tail(int argc, char **argv);
int sh_cmd_wc(int argc, char **argv);
int sh_cmd_sort(int argc, char **argv);
int sh_cmd_cut(int argc, char **argv);

/* System, filesystem and environment commands (c_std_userland/sh/sh_sys_cmds.c) */
int sh_cmd_find(int argc, char **argv);
int sh_cmd_env(int argc, char **argv);
int sh_cmd_export(int argc, char **argv);
int sh_cmd_unset(int argc, char **argv);
int sh_cmd_which(int argc, char **argv);
int sh_cmd_df(int argc, char **argv);
int sh_cmd_free(int argc, char **argv);
int sh_cmd_ps(int argc, char **argv);
int sh_cmd_chmod(int argc, char **argv);

/* Helper for path resolution shared with shell executor and which */
int sh_find_in_path(const char *cmd, char *out, size_t cap);

#endif /* FIPSOS_SH_POSIX_CMDS_H */
