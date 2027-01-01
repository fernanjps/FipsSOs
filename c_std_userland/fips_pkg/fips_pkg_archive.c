/* Bounds-checked USTAR, per-file PAX and GNU long name iterator. */
#include "fips_pkg.h"
#include <stdio.h>
#include <string.h>

static int octal(const uint8_t *p, size_t n, uint64_t *out) {
    size_t i = 0;
    while (i < n && p[i] == ' ') ++i;
    size_t first = i;
    uint64_t v = 0;
    while (i < n && p[i] >= '0' && p[i] <= '7') {
        if (v > UINT64_MAX / 8) return -1;
        v = v * 8 + (p[i++] - '0');
    }
    if (i == first) return -1;
    while (i < n && (!p[i] || p[i] == ' ')) ++i;
    *out = v;
    return i == n ? 0 : -1;
}

static int override_name(char dst[260], const uint8_t *s, size_t n) {
    if (*dst || !n || n >= 260 || memchr(s, 0, n)) return -1;
    memcpy(dst, s, n);
    dst[n] = 0;
    return 0;
}

static int pax(const uint8_t *p, size_t left, fips_tar_entry_t *e, int global) {
    if (!left) return -1;
    while (left) {
        size_t n = 0, i = 0;
        while (i < left && p[i] >= '0' && p[i] <= '9') {
            if (n > left / 10) return -1;
            n = n * 10 + (p[i++] - '0');
        }
        if (n > left || n <= i + 3 || p[i++] != ' ' || p[n-1] != '\n') return -1;
        const uint8_t *eq = memchr(p+i, '=', n-i-1);
        if (!eq || eq == p+i || memchr(p+i, 0, n-i-1)) return -1;
        size_t k = (size_t)(eq - (p+i)), bytes = n-i-k-2;
        if (k == 4 && !memcmp(p+i, "path", 4)) {
            if (global || override_name(e->path, eq+1, bytes)) return -1;
        } else if (k == 8 && !memcmp(p+i, "linkpath", 8)) {
            if (global || override_name(e->link, eq+1, bytes)) return -1;
        } else if ((k == 4 && !memcmp(p+i, "size", 4)) ||
                   (k >= 10 && !memcmp(p+i, "GNU.sparse", 10))) return -1;
        p += n;
        left -= n;
    }
    return 0;
}

/* Alpine's control and signature streams can end directly on a record boundary. */
int fips_tar_next(const uint8_t *tar, size_t len, size_t *off, fips_tar_entry_t *e) {
    memset(e, 0, sizeof(*e));
    if (!len || len % 512 || *off > len) return -1;
    unsigned ext = 0;
    while (*off < len) {
        if (len - *off < 512) return -1;
        const uint8_t *h = tar + *off;
        if (!h[0]) {
            if (ext || len - *off < 1024) return -1;
            for (; *off < len; ++*off) if (tar[*off]) return -1;
            return 0;
        }
        uint64_t sum = 0, stored, size, mode, unused;
        for (int i = 0; i < 512; ++i) sum += (i >= 148 && i < 156) ? ' ' : h[i];
        if (octal(h+148, 8, &stored) || sum != stored ||
            octal(h+100, 8, &mode) || octal(h+108, 8, &unused) ||
            octal(h+116, 8, &unused) || octal(h+136, 12, &unused) ||
            octal(h+124, 12, &size) || size > SIZE_MAX - 511) return -1;
        *off += 512;
        size_t padded = ((size_t)size + 511) & ~(size_t)511;
        if (padded > len - *off) return -1;
        e->data = tar + *off;
        e->size = (size_t)size;
        e->mode = (unsigned)mode;
        *off += padded;
        char t = (char)h[156];
        if (t == 'x' || t == 'g' || t == 'L' || t == 'K') {
            if (++ext > 4 || !size) return -1;
            if (t == 'x' || t == 'g') {
                if (pax(e->data, e->size, e, t == 'g')) return -1;
            } else if (e->data[size-1] ||
                       override_name(t == 'L' ? e->path : e->link, e->data, e->size-1)) return -1;
            continue;
        }
        if (!e->path[0]) {
            if (h[345] && !memcmp(h+257, "ustar\0", 6))
                snprintf(e->path, sizeof(e->path), "%.155s/%.100s", (const char *)h+345, (const char *)h);
            else snprintf(e->path, sizeof(e->path), "%.100s", (const char *)h);
        }
        if (!e->link[0]) snprintf(e->link, sizeof(e->link), "%.100s", (const char *)h+157);
        e->type = t ? t : '0';
        if (e->type != '0' && size) return -1;
        return 1;
    }
    return ext ? -1 : 0;
}
