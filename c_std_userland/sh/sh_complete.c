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

/* Builtins plus the aliases resolved by execute_command. */
static const char *const commands[] = {
    "help", "pwd", "cd", "ls", "cat", "touch", "mkdir", "rm", "rmdir", "echo",
    "uname", "ps", "kill", "free", "mem", "sensors", "hwmon", "msrtest", "webpanel",
    "netcfg", "bootcfg", "fw", "dmesg", "arp", "ping", "net", "wget", "curl", "sync",
    "disk", "pkg", "lsblk", "ringtest", "clear", "poweroff", "shutdown", "reboot",
    "exit", "sandbox", "audio", "gui", "desktop", "capp", "npu", "infer", "simd",
    "avatar", "cpp", "busybox", "nproc", "sleep", "fault", "edit", "kilo", "sample",
    "sample_tool", "ai", "docker"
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

static int printable(const char *name) {
    for (; *name; ++name) if (*name < 32 || *name > 126) return 0;
    return 1;
}

static int scan(struct matches *m, const char *dir, const char *prefix, int executable) {
    DIR *stream = opendir(dir);
    if (!stream) return 1;
    size_t n = strlen(prefix);
    int ok = 1;
    struct dirent *ent;
    while ((ent = readdir(stream))) {
        const char *name = ent->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..") ||
            (name[0] == '.' && prefix[0] != '.') || strncmp(name, prefix, n)) continue;
        if (!printable(name)) continue;
        char path[CMD_HISTORY_LINE_LEN + 256];
        int len = snprintf(path, sizeof path, "%s%s%s", dir, dir[strlen(dir) - 1] == '/' ? "" : "/", name);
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

static void show(const struct matches *m) {
    size_t column = 0;
    putchar('\n');
    for (size_t i = 0; i < m->count; ++i) {
        if (i && !strcmp(m->names[i], m->names[i - 1])) continue;
        size_t n = strlen(m->names[i]);
        if (column && column + n > 64) { putchar('\n'); column = 0; }
        printf("%s  ", m->names[i]);
        column += n + 2;
    }
    putchar('\n');
}

/* Complete up to the caret. Keep arguments to its right, and leave a
 * directory ready for another Tab. The return value arms a second Tab. */
int shell_complete(char *buf, size_t cap, size_t *cursor, int list) {
    size_t end = *cursor, start = 0;
    if (end >= cap || end >= CMD_HISTORY_LINE_LEN || end > strlen(buf)) return 0;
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
        } else if (ch == ' ' || ch == '\t' || ch == '>' || ch == '|') {
            if (i > start || ch == '>') command = 0;
            if (ch == '|') command = 1;
            start = i + 1;
        }
    }

    char token[CMD_HISTORY_LINE_LEN];
    memcpy(token, buf + start, end - start);
    token[end - start] = 0;
    char *slash = strrchr(token, '/');
    const char *prefix = slash ? slash + 1 : token;
    size_t n = strlen(prefix);
    struct matches m = {0};
    int multiple = 0;
    if (command && !slash) {
        for (size_t i = 0; i < sizeof commands / sizeof *commands; ++i)
            if (!strncmp(commands[i], prefix, n) && !add(&m, commands[i], 0)) goto done;
        if (!scan(&m, SHELL_BIN, prefix, 1) || !scan(&m, SHELL_USR_BIN, prefix, 1)) goto done;
    } else {
        char dir[CMD_HISTORY_LINE_LEN] = ".";
        if (slash) {
            size_t size = (size_t)(slash - token) + 1;
            memcpy(dir, token, size);
            dir[size] = 0;
        }
        if (!scan(&m, dir, prefix, 0)) goto done;
    }
    if (!m.count) goto done;
    qsort(m.names, m.count, sizeof *m.names, compare);
    const char *first = m.names[0], *last = m.names[m.count - 1];
    multiple = strcmp(first, last) != 0;
    if (multiple && list) { show(&m); goto done; }

    size_t common = n;
    while (first[common] && first[common] == last[common]) ++common;
    size_t extra = common - n;
    if (extra && first[common - 1] == '/' && buf[end] == '/') --extra;
    if (!extra) goto done;
    const char *tail = first + n;
    if (quote && memchr(tail, quote, extra)) goto done;
    int wrap = !quote && strcspn(tail, " \t'\"|>&") < extra;
    if (wrap && memchr(tail, '"', extra)) goto done;
    int close_quote = wrap && !multiple && first[common - 1] != '/';
    size_t added = extra + wrap + close_quote;
    size_t length = strlen(buf);
    if (length + added >= cap) goto done;
    memmove(buf + end + added, buf + end, length - end + 1);
    if (wrap) {
        memmove(buf + start + 1, buf + start, end - start);
        buf[start] = '"';
        ++end;
    }
    memcpy(buf + end, tail, extra);
    if (close_quote) buf[end + extra] = '"';
    *cursor += added;
done:
    for (size_t i = 0; i < m.count; ++i) free(m.names[i]);
    free(m.names);
    return multiple;
}
