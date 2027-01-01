/*
 * FipSOs v10.19.0 - sh_text_cmds.c
 * POSIX text utilities: grep (-i -n -v -c), head (-n), tail (-n),
 * wc (-l -w -c), sort (-r -u), cut (-d -f).
 */

#include "sh_posix_cmds.h"

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TAIL_MAX_LINES 16384

static int parse_nonneg_long(const char *s, long *out) {
    if (!s || !*s) return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v < 0) return -1;
    *out = v;
    return 0;
}

static int substr_match(const char *line, size_t len, const char *pat, int icase) {
    size_t plen = strlen(pat);
    if (plen == 0) return 1;
    if (plen > len) return 0;
    if (!icase) {
        for (size_t i = 0; i + plen <= len; i++) {
            if (memcmp(line + i, pat, plen) == 0) return 1;
        }
        return 0;
    }
    for (size_t i = 0; i + plen <= len; i++) {
        size_t j = 0;
        while (j < plen &&
               tolower((unsigned char)line[i + j]) == tolower((unsigned char)pat[j])) {
            j++;
        }
        if (j == plen) return 1;
    }
    return 0;
}

static int grep_stream(FILE *fp, const char *label, int show_name, const char *pat,
                       int icase, int show_num, int invert, int count_only, int *matched_any) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;
    unsigned long lineno = 0;
    unsigned long count = 0;

    while ((nread = getline(&line, &cap, fp)) >= 0) {
        lineno++;
        size_t len = (size_t)nread;
        int has_nl = (len > 0 && line[len - 1] == '\n');
        size_t cmp_len = has_nl ? (len - 1) : len;
        int m = substr_match(line, cmp_len, pat, icase);
        if (invert) m = !m;
        if (m) {
            count++;
            *matched_any = 1;
            if (!count_only) {
                if (show_name) printf("%s:", label);
                if (show_num) printf("%lu:", lineno);
                fwrite(line, 1, len, stdout);
                if (!has_nl) putchar('\n');
            }
        }
    }
    free(line);
    if (count_only) {
        if (show_name) printf("%s:", label);
        printf("%lu\n", count);
    }
    return ferror(fp) || !feof(fp) || ferror(stdout) ? -1 : 0;
}

int sh_cmd_grep(int argc, char **argv) {
    int icase = 0, show_num = 0, invert = 0, count_only = 0;
    int i = 1;
    while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
        if (strcmp(argv[i], "--") == 0) { i++; break; }
        for (const char *p = argv[i] + 1; *p; p++) {
            if (*p == 'i') icase = 1;
            else if (*p == 'n') show_num = 1;
            else if (*p == 'v') invert = 1;
            else if (*p == 'c') count_only = 1;
            else {
                fprintf(stderr, "grep: opcion invalida '-%c'\n", *p);
                return 2;
            }
        }
        i++;
    }
    if (i >= argc) {
        fprintf(stderr, "Uso: grep [-i] [-n] [-v] [-c] <patron> [archivo...]\n");
        return 2;
    }
    const char *pat = argv[i++];
    int nfiles = argc - i;
    int matched = 0, had_err = 0;

    if (nfiles == 0) {
        clearerr(stdin);
        if (grep_stream(stdin, "(stdin)", 0, pat, icase, show_num, invert, count_only, &matched) != 0) {
            had_err = 1;
        }
        clearerr(stdin);
    } else {
        for (int f = i; f < argc; f++) {
            int use_stdin = (strcmp(argv[f], "-") == 0);
            FILE *fp = use_stdin ? stdin : fopen(argv[f], "r");
            if (!fp) {
                fprintf(stderr, "grep: %s: %s\n", argv[f], strerror(errno));
                had_err = 1;
                continue;
            }
            if (grep_stream(fp, argv[f], nfiles > 1, pat, icase, show_num, invert, count_only, &matched) != 0) {
                had_err = 1;
            }
            if (!use_stdin) fclose(fp);
            else clearerr(stdin);
        }
    }
    if (had_err) return 2;
    return matched ? 0 : 1;
}

static int head_stream(FILE *fp, long nlines) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;
    long count = 0;
    while (count < nlines && (nread = getline(&line, &cap, fp)) >= 0) {
        fwrite(line, 1, (size_t)nread, stdout);
        count++;
    }
    free(line);
    return ferror(fp) || (count < nlines && !feof(fp)) || ferror(stdout) ? -1 : 0;
}

int sh_cmd_head(int argc, char **argv) {
    long nlines = 10;
    int i = 1;
    while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
        if (strcmp(argv[i], "--") == 0) { i++; break; }
        if (strcmp(argv[i], "-n") == 0) {
            if (i + 1 >= argc || parse_nonneg_long(argv[i + 1], &nlines) != 0) {
                fprintf(stderr, "head: numero de lineas invalido\n");
                return 1;
            }
            i += 2;
        } else if (argv[i][1] == 'n' && argv[i][2] != '\0') {
            if (parse_nonneg_long(argv[i] + 2, &nlines) != 0) {
                fprintf(stderr, "head: numero de lineas invalido\n");
                return 1;
            }
            i++;
        } else if (isdigit((unsigned char)argv[i][1])) {
            if (parse_nonneg_long(argv[i] + 1, &nlines) != 0) {
                fprintf(stderr, "head: numero de lineas invalido\n");
                return 1;
            }
            i++;
        } else {
            fprintf(stderr, "Uso: head [-n N] [archivo...]\n");
            return 1;
        }
    }
    int nfiles = argc - i;
    int rc = 0;
    if (nfiles == 0) {
        clearerr(stdin);
        if (head_stream(stdin, nlines) != 0) rc = 1;
        clearerr(stdin);
        return rc;
    }
    for (int f = i; f < argc; f++) {
        int use_stdin = (strcmp(argv[f], "-") == 0);
        FILE *fp = use_stdin ? stdin : fopen(argv[f], "r");
        if (!fp) {
            fprintf(stderr, "head: %s: %s\n", argv[f], strerror(errno));
            rc = 1;
            continue;
        }
        if (nfiles > 1) printf("%s==> %s <==\n", (f > i) ? "\n" : "", argv[f]);
        if (head_stream(fp, nlines) != 0) rc = 1;
        if (!use_stdin) fclose(fp);
        else clearerr(stdin);
    }
    return rc;
}

static int tail_stream(FILE *fp, long nlines) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;
    if (nlines == 0) return 0;
    if (nlines > TAIL_MAX_LINES) {
        fprintf(stderr, "tail: limite de lineas excedido\n");
        return -1;
    }
    size_t keep = (size_t)nlines;
    char **ring = calloc(keep, sizeof(char *));
    size_t *lens = calloc(keep, sizeof(size_t));
    if (!ring || !lens) {
        free(ring);
        free(lens);
        return -1;
    }
    size_t pos = 0, total = 0;
    while ((nread = getline(&line, &cap, fp)) >= 0) {
        char *copy = malloc((size_t)nread + 1);
        if (!copy) {
            for (size_t k = 0; k < keep; k++) free(ring[k]);
            free(ring);
            free(lens);
            free(line);
            return -1;
        }
        memcpy(copy, line, (size_t)nread + 1);
        free(ring[pos]);
        ring[pos] = copy;
        lens[pos] = (size_t)nread;
        pos = (pos + 1) % keep;
        total++;
    }
    free(line);
    size_t count = (total < keep) ? total : keep;
    size_t start = (total < keep) ? 0 : pos;
    for (size_t k = 0; k < count; k++) {
        size_t idx = (start + k) % keep;
        fwrite(ring[idx], 1, lens[idx], stdout);
    }
    for (size_t k = 0; k < keep; k++) free(ring[k]);
    free(ring);
    free(lens);
    return ferror(fp) || !feof(fp) || ferror(stdout) ? -1 : 0;
}

int sh_cmd_tail(int argc, char **argv) {
    long nlines = 10;
    int i = 1;
    while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
        if (strcmp(argv[i], "--") == 0) { i++; break; }
        if (strcmp(argv[i], "-n") == 0) {
            if (i + 1 >= argc || parse_nonneg_long(argv[i + 1], &nlines) != 0) {
                fprintf(stderr, "tail: numero de lineas invalido\n");
                return 1;
            }
            i += 2;
        } else if (argv[i][1] == 'n' && argv[i][2] != '\0') {
            if (parse_nonneg_long(argv[i] + 2, &nlines) != 0) {
                fprintf(stderr, "tail: numero de lineas invalido\n");
                return 1;
            }
            i++;
        } else if (isdigit((unsigned char)argv[i][1])) {
            if (parse_nonneg_long(argv[i] + 1, &nlines) != 0) {
                fprintf(stderr, "tail: numero de lineas invalido\n");
                return 1;
            }
            i++;
        } else {
            fprintf(stderr, "Uso: tail [-n N] [archivo...]\n");
            return 1;
        }
    }
    int nfiles = argc - i;
    int rc = 0;
    if (nfiles == 0) {
        clearerr(stdin);
        if (tail_stream(stdin, nlines) != 0) rc = 1;
        clearerr(stdin);
        return rc;
    }
    for (int f = i; f < argc; f++) {
        int use_stdin = (strcmp(argv[f], "-") == 0);
        FILE *fp = use_stdin ? stdin : fopen(argv[f], "r");
        if (!fp) {
            fprintf(stderr, "tail: %s: %s\n", argv[f], strerror(errno));
            rc = 1;
            continue;
        }
        if (nfiles > 1) printf("%s==> %s <==\n", (f > i) ? "\n" : "", argv[f]);
        if (tail_stream(fp, nlines) != 0) rc = 1;
        if (!use_stdin) fclose(fp);
        else clearerr(stdin);
    }
    return rc;
}

static int wc_stream(FILE *fp, unsigned long *lines, unsigned long *words, unsigned long *bytes) {
    unsigned char buf[2048];
    size_t n;
    int in_word = 0;
    *lines = 0;
    *words = 0;
    *bytes = 0;
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
        *bytes += (unsigned long)n;
        for (size_t i = 0; i < n; i++) {
            unsigned char c = buf[i];
            if (c == '\n') (*lines)++;
            if (isspace(c)) {
                in_word = 0;
            } else if (!in_word) {
                in_word = 1;
                (*words)++;
            }
        }
    }
    return ferror(fp) || ferror(stdout) ? -1 : 0;
}

static void wc_print(unsigned long l, unsigned long w, unsigned long c,
                     int fl, int fw, int fc, const char *name) {
    int printed = 0;
    if (fl) { printf("%lu", l); printed = 1; }
    if (fw) { printf("%s%lu", printed ? " " : "", w); printed = 1; }
    if (fc) { printf("%s%lu", printed ? " " : "", c); }
    if (name) printf(" %s", name);
    putchar('\n');
}

int sh_cmd_wc(int argc, char **argv) {
    int fl = 0, fw = 0, fc = 0;
    int i = 1;
    while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
        if (strcmp(argv[i], "--") == 0) { i++; break; }
        for (const char *p = argv[i] + 1; *p; p++) {
            if (*p == 'l') fl = 1;
            else if (*p == 'w') fw = 1;
            else if (*p == 'c') fc = 1;
            else {
                fprintf(stderr, "wc: opcion invalida '-%c'\n", *p);
                return 1;
            }
        }
        i++;
    }
    if (!fl && !fw && !fc) fl = fw = fc = 1;
    int nfiles = argc - i;
    int rc = 0;
    unsigned long tl = 0, tw = 0, tc = 0;
    if (nfiles == 0) {
        clearerr(stdin);
        unsigned long l = 0, w = 0, c = 0;
        if (wc_stream(stdin, &l, &w, &c) != 0) rc = 1;
        else wc_print(l, w, c, fl, fw, fc, NULL);
        clearerr(stdin);
        return rc;
    }
    for (int f = i; f < argc; f++) {
        int use_stdin = (strcmp(argv[f], "-") == 0);
        FILE *fp = use_stdin ? stdin : fopen(argv[f], "r");
        if (!fp) {
            fprintf(stderr, "wc: %s: %s\n", argv[f], strerror(errno));
            rc = 1;
            continue;
        }
        unsigned long l = 0, w = 0, c = 0;
        if (wc_stream(fp, &l, &w, &c) != 0) rc = 1;
        else {
            wc_print(l, w, c, fl, fw, fc, argv[f]);
            tl += l; tw += w; tc += c;
        }
        if (!use_stdin) fclose(fp);
        else clearerr(stdin);
    }
    if (nfiles > 1) wc_print(tl, tw, tc, fl, fw, fc, "total");
    return rc;
}
