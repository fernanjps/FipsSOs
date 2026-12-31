/*
 * FipSOs v10.18.0 - sh_filter_cmds.c
 * POSIX stream filtering utilities: sort (-r, -u) and cut (-d, -f).
 */

#include "sh_posix_cmds.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SORT_MAX_LINES 65536
#define CUT_MAX_FIELDS 256

static int cmp_str_asc(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int cmp_str_desc(const void *a, const void *b) {
    return strcmp(*(const char *const *)b, *(const char *const *)a);
}

static int sort_append_stream(FILE *fp, char ***arr, size_t *cnt, size_t *cap) {
    char *line = NULL;
    size_t lcap = 0;
    ssize_t nread;
    while ((nread = getline(&line, &lcap, fp)) >= 0) {
        if (*cnt >= SORT_MAX_LINES) {
            free(line);
            fprintf(stderr, "sort: limite de lineas excedido\n");
            return -1;
        }
        size_t len = (size_t)nread;
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) len--;
        line[len] = '\0';
        if (*cnt == *cap) {
            size_t next = (*cap == 0) ? 64 : (*cap * 2);
            if (next > SORT_MAX_LINES) next = SORT_MAX_LINES;
            char **na = realloc(*arr, next * sizeof(char *));
            if (!na) { free(line); return -1; }
            *arr = na;
            *cap = next;
        }
        char *copy = malloc(len + 1);
        if (!copy) { free(line); return -1; }
        memcpy(copy, line, len + 1);
        (*arr)[(*cnt)++] = copy;
    }
    free(line);
    return ferror(fp) ? -1 : 0;
}

int sh_cmd_sort(int argc, char **argv) {
    int rev = 0, uniq = 0;
    int i = 1;
    while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
        if (strcmp(argv[i], "--") == 0) { i++; break; }
        for (const char *p = argv[i] + 1; *p; p++) {
            if (*p == 'r') rev = 1;
            else if (*p == 'u') uniq = 1;
            else {
                fprintf(stderr, "sort: opcion invalida '-%c'\n", *p);
                return 1;
            }
        }
        i++;
    }
    char **lines = NULL;
    size_t cnt = 0, cap = 0;
    int rc = 0;
    if (i == argc) {
        clearerr(stdin);
        if (sort_append_stream(stdin, &lines, &cnt, &cap) != 0) rc = 1;
        clearerr(stdin);
    } else {
        for (int f = i; f < argc; f++) {
            int use_stdin = (strcmp(argv[f], "-") == 0);
            FILE *fp = use_stdin ? stdin : fopen(argv[f], "r");
            if (!fp) {
                fprintf(stderr, "sort: %s: %s\n", argv[f], strerror(errno));
                rc = 1;
                continue;
            }
            if (sort_append_stream(fp, &lines, &cnt, &cap) != 0) rc = 1;
            if (!use_stdin) fclose(fp);
            else clearerr(stdin);
        }
    }
    if (cnt > 1) qsort(lines, cnt, sizeof(char *), rev ? cmp_str_desc : cmp_str_asc);
    for (size_t k = 0; k < cnt; k++) {
        if (uniq && k > 0 && strcmp(lines[k], lines[k - 1]) == 0) continue;
        printf("%s\n", lines[k]);
    }
    for (size_t k = 0; k < cnt; k++) free(lines[k]);
    free(lines);
    return rc;
}

static int parse_cut_fields(const char *spec, unsigned char sel[CUT_MAX_FIELDS + 1]) {
    if (!spec || !*spec) return -1;
    memset(sel, 0, CUT_MAX_FIELDS + 1);
    const char *p = spec;
    while (*p) {
        long start = 1, end = CUT_MAX_FIELDS;
        if (*p == '-') {
            p++;
            if (!isdigit((unsigned char)*p)) return -1;
            char *ep = NULL;
            end = strtol(p, &ep, 10);
            p = ep;
        } else if (isdigit((unsigned char)*p)) {
            char *ep = NULL;
            start = strtol(p, &ep, 10);
            p = ep;
            if (*p == '-') {
                p++;
                if (isdigit((unsigned char)*p)) {
                    end = strtol(p, &ep, 10);
                    p = ep;
                } else {
                    end = CUT_MAX_FIELDS;
                }
            } else {
                end = start;
            }
        } else {
            return -1;
        }
        if (start < 1 || end < start) return -1;
        if (start <= CUT_MAX_FIELDS) {
            if (end > CUT_MAX_FIELDS) end = CUT_MAX_FIELDS;
            for (long k = start; k <= end; k++) sel[k] = 1;
        }
        if (*p == ',') p++;
        else if (*p != '\0') return -1;
    }
    return 0;
}

static int cut_stream(FILE *fp, char delim, const unsigned char sel[CUT_MAX_FIELDS + 1]) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;
    while ((nread = getline(&line, &cap, fp)) >= 0) {
        size_t len = (size_t)nread;
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) len--;
        line[len] = '\0';
        if (!strchr(line, delim)) {
            printf("%s\n", line);
            continue;
        }
        int field = 1, printed = 0;
        const char *p = line;
        for (;;) {
            const char *sep = strchr(p, delim);
            size_t flen = sep ? (size_t)(sep - p) : strlen(p);
            if (field <= CUT_MAX_FIELDS && sel[field]) {
                if (printed) putchar(delim);
                fwrite(p, 1, flen, stdout);
                printed = 1;
            }
            if (!sep) break;
            p = sep + 1;
            field++;
        }
        putchar('\n');
    }
    free(line);
    return ferror(fp) ? -1 : 0;
}

int sh_cmd_cut(int argc, char **argv) {
    char delim = '\t';
    const char *fspec = NULL;
    int i = 1;
    while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
        if (strcmp(argv[i], "--") == 0) { i++; break; }
        if (strcmp(argv[i], "-d") == 0) {
            if (i + 1 >= argc || strlen(argv[i + 1]) != 1) {
                fprintf(stderr, "cut: delimitador debe ser un solo caracter\n");
                return 1;
            }
            delim = argv[i + 1][0];
            i += 2;
        } else if (argv[i][1] == 'd' && argv[i][2] != '\0') {
            if (argv[i][3] != '\0') {
                fprintf(stderr, "cut: delimitador debe ser un solo caracter\n");
                return 1;
            }
            delim = argv[i][2];
            i++;
        } else if (strcmp(argv[i], "-f") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "cut: falta lista de campos para -f\n");
                return 1;
            }
            fspec = argv[i + 1];
            i += 2;
        } else if (argv[i][1] == 'f' && argv[i][2] != '\0') {
            fspec = argv[i] + 2;
            i++;
        } else {
            fprintf(stderr, "Uso: cut [-d delim] -f campos [archivo...]\n");
            return 1;
        }
    }
    unsigned char sel[CUT_MAX_FIELDS + 1];
    if (!fspec || parse_cut_fields(fspec, sel) != 0) {
        fprintf(stderr, "Uso: cut [-d delim] -f campos [archivo...]\n");
        return 1;
    }
    int rc = 0;
    if (i == argc) {
        clearerr(stdin);
        if (cut_stream(stdin, delim, sel) != 0) rc = 1;
        clearerr(stdin);
        return rc;
    }
    for (int f = i; f < argc; f++) {
        int use_stdin = (strcmp(argv[f], "-") == 0);
        FILE *fp = use_stdin ? stdin : fopen(argv[f], "r");
        if (!fp) {
            fprintf(stderr, "cut: %s: %s\n", argv[f], strerror(errno));
            rc = 1;
            continue;
        }
        if (cut_stream(fp, delim, sel) != 0) rc = 1;
        if (!use_stdin) fclose(fp);
        else clearerr(stdin);
    }
    return rc;
}
