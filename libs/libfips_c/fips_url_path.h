#ifndef FIPS_URL_PATH_H
#define FIPS_URL_PATH_H

#include <stddef.h>
#include <string.h>

/* Remove dot segments from an absolute path, preserving empty segments. */
static inline int fips_url_normalize_path(const char *in, size_t len, char *out, size_t cap) {
    size_t used = 0;
    if (!len || in[0] != '/') return -1;
    for (size_t pos = 0; pos < len;) {
        size_t start = pos++;
        while (pos < len && in[pos] != '/') pos++;
        size_t count = pos - start;
        int parent = count == 3 && in[start + 1] == '.' && in[start + 2] == '.';
        if (parent || (count == 2 && in[start + 1] == '.')) {
            if (parent && used) {
                do { used--; } while (used && out[used] != '/');
            }
            if (pos != len) continue;
            count = 1; /* A terminal /. or /.. denotes a directory. */
        }
        if (used >= cap || count >= cap - used) return -1;
        memcpy(out + used, in + start, count);
        used += count;
    }
    out[used] = '\0';
    return 0;
}

#endif
