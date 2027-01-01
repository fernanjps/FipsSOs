#include "sh_readline.h"
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifndef SHELL_BIN
#define SHELL_BIN "/bin"
#define SHELL_USR_BIN "/usr/bin"
#endif
#ifndef SHELL_PKG_USB_BIN
#define SHELL_PKG_USB_BIN "/mnt/usb0/fips_apps/usr/bin"
#endif
#ifndef SHELL_PKG_RAM_BIN
#define SHELL_PKG_RAM_BIN "/tmp/fips_apps/usr/bin"
#endif

/* Builtins plus the aliases resolved by execute_command. */
static const char *const commands[] = {
    "help", "pwd", "cd", "ls", "cat", "touch", "mkdir", "rm", "rmdir", "echo",
    "uname", "ps", "kill", "free", "mem", "sensors", "hwmon", "msrtest", "webpanel",
    "netcfg", "bootcfg", "fw", "dmesg", "arp", "ping", "net", "wget", "curl", "sync",
    "disk", "pkg", "lsblk", "ringtest", "clear", "poweroff", "shutdown", "reboot",
    "exit", "sandbox", "audio", "gui", "desktop", "capp", "npu", "infer", "simd",
    "busybox", "nproc", "sleep", "fault", "edit", "kilo", "ai", "docker",
    "grep", "head", "tail", "wc", "find", "sort", "cut", "env", "export", "unset",
    "which", "df", "chmod", "true", "false"
};

struct matches {
    char **names;
    size_t count, capacity;
};

static int add(struct matches *m, const char *name, int dir) {
    if (m->count == m->capacity) {
        size_t next = m->capacity ? m->capacity * 2 : 32;
        char **names = realloc(m->names, next * sizeof *names);
        if (!names) return 0;
        m->names = names;
        m->capacity = next;
    }
    size_t len = strlen(name);
    char *copy = malloc(len + 2);
    if (!copy) return 0;
    memcpy(copy, name, len);
    if (dir) copy[len++] = '/';
    copy[len] = 0;
    m->names[m->count++] = copy;
    return 1;
}

static void free_matches(struct matches *m) {
    for (size_t i = 0; i < m->count; ++i) free(m->names[i]);
    free(m->names);
    m->names = NULL;
    m->count = 0;
    m->capacity = 0;
}

void tab_cycle_reset(struct tab_cycle *c) {
    if (!c) return;
    for (size_t i = 0; i < c->count; ++i) free(c->items[i]);
    free(c->items);
    memset(c, 0, sizeof *c);
}

static int printable(const char *name) {
    for (; *name; ++name) {
        unsigned char c = (unsigned char)*name;
        if (c < 32U || c > 126U) return 0;
    }
    return 1;
}

static int scan(struct matches *m, const char *dir, const char *prefix, int executable) {
    DIR *stream = opendir(dir);
    if (!stream) return 1;
    size_t n = strlen(prefix);
    size_t dlen = strlen(dir);
    const char *sep = (dlen > 0 && dir[dlen - 1] == '/') ? "" : "/";
    int ok = 1;
    struct dirent *ent;
    while ((ent = readdir(stream))) {
        const char *name = ent->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..") ||
            (name[0] == '.' && prefix[0] != '.') || strncmp(name, prefix, n)) continue;
        if (!printable(name)) continue;
        char path[CMD_HISTORY_LINE_LEN + 256];
        int len = snprintf(path, sizeof path, "%s%s%s", dir, sep, name);
        struct stat st;
        if (len < 0 || (size_t)len >= sizeof path || stat(path, &st)) continue;
        if (executable && (!S_ISREG(st.st_mode) || !(st.st_mode & 0111))) continue;
        if (!add(m, name, S_ISDIR(st.st_mode))) { ok = 0; break; }
    }
    closedir(stream);
    return ok;
}

static int compare(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static void deduplicate(struct matches *m) {
    if (m->count < 2) return;
    size_t write_idx = 1;
    for (size_t i = 1; i < m->count; ++i) {
        if (!strcmp(m->names[i], m->names[write_idx - 1])) {
            free(m->names[i]);
        } else {
            m->names[write_idx++] = m->names[i];
        }
    }
    m->count = write_idx;
}

static void show(const struct matches *m) {
    size_t column = 0;
    putchar('\n');
    for (size_t i = 0; i < m->count; ++i) {
        size_t n = strlen(m->names[i]);
        if (column && column + n > 64) { putchar('\n'); column = 0; }
        printf("%s  ", m->names[i]);
        column += n + 2;
    }
    putchar('\n');
}

static int build_replacement(
    char *out, size_t cap, const char *dir_prefix, const char *name,
    char user_quote, int is_final, char next_char
) {
    char raw[CMD_HISTORY_LINE_LEN];
    int raw_len = snprintf(raw, sizeof raw, "%s%s", dir_prefix, name);
    if (raw_len < 0 || (size_t)raw_len >= sizeof raw) return 0;
    size_t rlen = (size_t)raw_len;
    if (rlen > 0 && raw[rlen - 1] == '/' && next_char == '/') raw[--rlen] = 0;

    if (user_quote && memchr(raw, user_quote, rlen)) return 0;
    int wrap = !user_quote && strcspn(raw, " \t'\"|>&") < rlen;
    if (strpbrk(raw, "$\\;#<") && user_quote != '\'') {
        if (user_quote || strchr(raw, '\'')) return 0;
        wrap = 1;
        user_quote = '\'';
    }
    if (wrap && memchr(raw, '"', rlen)) return 0;
    int close_quote = wrap && is_final && (rlen == 0 || raw[rlen - 1] != '/');
    size_t need = rlen + (size_t)wrap + (size_t)close_quote;
    if (need >= cap) return 0;

    size_t pos = 0;
    if (wrap) out[pos++] = user_quote ? user_quote : '"';
    memcpy(out + pos, raw, rlen);
    pos += rlen;
    if (close_quote) out[pos++] = user_quote ? user_quote : '"';
    out[pos] = 0;
    return 1;
}

static int apply_span(char *buf, size_t cap, size_t start, size_t end, const char *rep, size_t *new_end) {
    size_t len = strlen(buf);
    size_t rep_len = strlen(rep);
    if (end > len || start > end) return 0;
    size_t next_len = len - (end - start) + rep_len;
    if (next_len >= cap) return 0;
    memmove(buf + start + rep_len, buf + end, len - end + 1);
    memcpy(buf + start, rep, rep_len);
    *new_end = start + rep_len;
    return 1;
}

/* Cyclic Tab completion:
 * - Unique match: completes inline immediately.
 * - Multiple matches:
 *     * 1st Tab: completes longest common prefix and shows suggestions (or if already at LCP,
 *       shows suggestions and completes the 1st match immediately).
 *     * Subsequent Tabs: rotate inline through matches (m[0] -> m[1] -> ... -> m[0]) leaving
 *       cursor at end of the candidate ready for Enter. */
int shell_complete_cycle(char *buf, size_t cap, size_t *cursor, struct tab_cycle *cycle) {
    size_t end = cursor ? *cursor : 0;
    if (!buf || !cursor || end >= cap || end >= CMD_HISTORY_LINE_LEN || !memchr(buf, 0, cap) || end > strlen(buf)) {
        tab_cycle_reset(cycle);
        return 0;
    }

    if (cycle && cycle->count >= 2 && end == cycle->current_end) {
        for (size_t tried = 0; tried < cycle->count; ++tried) {
            size_t idx = (cycle->next + tried) % cycle->count;
            const char *cand = cycle->items[idx];
            char rep[CMD_HISTORY_LINE_LEN];
            size_t new_end = end;
            if (build_replacement(rep, sizeof rep, cycle->dir_prefix, cand,
                                  cycle->user_quote, 1, buf[end]) &&
                apply_span(buf, cap, cycle->replace_start, cycle->current_end, rep, &new_end)) {
                cycle->current_end = new_end;
                *cursor = new_end;
                cycle->next = (idx + 1) % cycle->count;
                break;
            }
        }
        return 1;
    }

    tab_cycle_reset(cycle);

    size_t start = 0;
    int command = 1;
    char quote = 0;
    for (size_t i = 0; i < end; ++i) {
        char ch = buf[i];
        if (quote) {
            if (ch == quote) quote = 0;
        } else if (ch == '"' || ch == '\'') {
            if (i != start) return 0;
            quote = ch;
            start = i + 1;
        } else if (ch == ' ' || ch == '\t' || ch == '>' || ch == '<' || ch == '|' || ch == ';' || ch == '&') {
            if (i > start || ch == '>' || ch == '<') command = 0;
            if (ch == '|' || ch == ';' || ch == '&') command = 1;
            start = i + 1;
        }
    }

    char token[CMD_HISTORY_LINE_LEN];
    memcpy(token, buf + start, end - start);
    token[end - start] = 0;
    char *slash = strrchr(token, '/');
    const char *prefix = slash ? slash + 1 : token;
    size_t n = strlen(prefix);
    char dir_prefix[CMD_HISTORY_LINE_LEN] = {0};
    if (slash) {
        size_t dlen = (size_t)(slash - token) + 1;
        memcpy(dir_prefix, token, dlen);
        dir_prefix[dlen] = 0;
    }

    struct matches m = {0};
    if (command && !slash) {
        for (size_t i = 0; i < sizeof commands / sizeof *commands; ++i)
            if (!strncmp(commands[i], prefix, n) && !add(&m, commands[i], 0)) goto fail;
        if (!scan(&m, SHELL_BIN, prefix, 1) || !scan(&m, SHELL_USR_BIN, prefix, 1) ||
            !scan(&m, SHELL_PKG_USB_BIN, prefix, 1) || !scan(&m, SHELL_PKG_RAM_BIN, prefix, 1)) goto fail;
    } else {
        const char *dir = slash ? dir_prefix : ".";
        if (!scan(&m, dir, prefix, 0)) goto fail;
    }
    if (!m.count) goto fail;

    qsort(m.names, m.count, sizeof *m.names, compare);
    deduplicate(&m);

    if (m.count == 1) {
        char rep[CMD_HISTORY_LINE_LEN];
        size_t new_end = end;
        if (build_replacement(rep, sizeof rep, dir_prefix, m.names[0], quote, 1, buf[end]) &&
            apply_span(buf, cap, start, end, rep, &new_end)) {
            *cursor = new_end;
        }
        free_matches(&m);
        return 0;
    }

    const char *first = m.names[0], *last = m.names[m.count - 1];
    size_t common = n;
    while (first[common] && first[common] == last[common]) ++common;

    show(&m);

    size_t new_end = end;
    size_t next_idx = 0;
    if (common > n) {
        char lcp[CMD_HISTORY_LINE_LEN];
        if (common < sizeof lcp) {
            memcpy(lcp, first, common);
            lcp[common] = 0;
            char rep[CMD_HISTORY_LINE_LEN];
            if (build_replacement(rep, sizeof rep, dir_prefix, lcp, quote, 0, buf[end]) &&
                apply_span(buf, cap, start, end, rep, &new_end)) {
                *cursor = new_end;
            }
        }
    } else {
        char rep[CMD_HISTORY_LINE_LEN];
        if (build_replacement(rep, sizeof rep, dir_prefix, first, quote, 1, buf[end]) &&
            apply_span(buf, cap, start, end, rep, &new_end)) {
            *cursor = new_end;
            next_idx = 1 % m.count;
        }
    }

    if (cycle) {
        cycle->items = m.names;
        cycle->count = m.count;
        cycle->next = next_idx;
        cycle->replace_start = start;
        cycle->current_end = *cursor;
        memcpy(cycle->dir_prefix, dir_prefix, sizeof cycle->dir_prefix);
        cycle->user_quote = quote;
        return 1;
    }
    free_matches(&m);
    return 1;

fail:
    free_matches(&m);
    return 0;
}

int shell_complete(char *buf, size_t cap, size_t *cursor, int list) {
    (void)list;
    return shell_complete_cycle(buf, cap, cursor, NULL);
}
