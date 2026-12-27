#ifndef FIPSOS_SH_READLINE_H
#define FIPSOS_SH_READLINE_H

#include <stddef.h>

#define CMD_HISTORY_MAX 256
#define CMD_HISTORY_LINE_LEN 512

struct tab_cycle {
    char **items;
    size_t count;
    size_t next;
    size_t replace_start;
    size_t current_end;
    char dir_prefix[CMD_HISTORY_LINE_LEN];
    char user_quote;
};

void history_load(void);
void history_save(const char* cmd);
size_t history_count(void);
const char* history_at(size_t index);
void tab_cycle_reset(struct tab_cycle* cycle);
int shell_complete_cycle(char* buf, size_t cap, size_t* cursor, struct tab_cycle* cycle);
int shell_complete(char* buf, size_t cap, size_t* cursor, int list);
int read_shell_line(char* buf, size_t max_len, const char* prompt);

#endif /* FIPSOS_SH_READLINE_H */
