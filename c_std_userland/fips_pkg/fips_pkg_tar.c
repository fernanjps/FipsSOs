/*
 * FipSOs v10.18.0 - fips_pkg_tar.c
 * Two-pass ustar/PAX tar reader/extractor for multi-member .apk and .tar.gz archives.
 * Strictly rejects path traversal (..), absolute paths, device nodes, and symlink escapes.
 */

#include "fips_pkg.h"
#include "fips_str.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int fips_pkg_validate_relpath(const char *raw, char *clean, size_t cap) {
    if (!raw || !*raw || !clean || cap < 4) return FIPS_PKG_ERR_TRAVERSAL;
    if (raw[0] == '/') return FIPS_PKG_ERR_TRAVERSAL;
    const char *p = raw;
    while (p[0] == '.' && p[1] == '/') p += 2;
    size_t out = 0;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *seg = p;
        while (*p && *p != '/') {
            unsigned char c = (unsigned char)*p;
            if (c < 0x20U || c == 0x7FU || c == '\\') return FIPS_PKG_ERR_TRAVERSAL;
            p++;
        }
        size_t slen = (size_t)(p - seg);
        if (slen == 1 && seg[0] == '.') continue;
        if (slen == 2 && seg[0] == '.' && seg[1] == '.') return FIPS_PKG_ERR_TRAVERSAL;
        if (out > 0) {
            if (out + 1 >= cap) return FIPS_PKG_ERR_TRAVERSAL;
            clean[out++] = '/';
        }
        if (out + slen >= cap) return FIPS_PKG_ERR_TRAVERSAL;
        memcpy(clean + out, seg, slen);
        out += slen;
    }
    clean[out] = '\0';
    return out > 0 ? FIPS_PKG_OK : FIPS_PKG_ERR_TRAVERSAL;
}

int fips_pkg_validate_link_target(const char *entry_rel, const char *target) {
    if (!entry_rel || !target || !*target) return FIPS_PKG_ERR_TRAVERSAL;
    if (target[0] == '/') return FIPS_PKG_ERR_TRAVERSAL;
    int depth = 0;
    for (const char *s = entry_rel; *s; s++) {
        if (*s == '/') depth++;
    }
    const char *p = target;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *seg = p;
        while (*p && *p != '/') {
            unsigned char c = (unsigned char)*p;
            if (c < 0x20U || c == 0x7FU || c == '\\') return FIPS_PKG_ERR_TRAVERSAL;
            p++;
        }
        size_t slen = (size_t)(p - seg);
        if (slen == 1 && seg[0] == '.') continue;
        if (slen == 2 && seg[0] == '.' && seg[1] == '.') {
            depth--;
            if (depth < 0) return FIPS_PKG_ERR_TRAVERSAL;
        } else {
            depth++;
        }
    }
    return FIPS_PKG_OK;
}

static int tar_is_zero_block(const uint8_t blk[512]) {
    for (int i = 0; i < 512; i++) if (blk[i] != 0) return 0;
    return 1;
}

static void tar_parse_octal(const uint8_t *field, size_t len, uint64_t *out) {
    uint64_t v = 0;
    size_t i = 0;
    while (i < len && (field[i] == ' ' || field[i] == '\0')) i++;
    while (i < len && field[i] >= '0' && field[i] <= '7') {
        v = (v << 3) | (uint64_t)(field[i] - '0');
        i++;
    }
    *out = v;
}

static int tar_verify_checksum(const uint8_t hdr[512]) {
    uint64_t stored = 0;
    tar_parse_octal(hdr + 148, 8, &stored);
    uint64_t usum = 0;
    for (int i = 0; i < 512; i++) {
        usum += (i >= 148 && i < 156) ? (uint64_t)' ' : (uint64_t)hdr[i];
    }
    return usum == stored ? 0 : -1;
}

static void parse_pax_records(const uint8_t *data, size_t len,
                              char *pax_path, size_t pcap,
                              char *pax_link, size_t lcap) {
    size_t pos = 0;
    while (pos < len) {
        size_t rlen = 0, start = pos;
        while (pos < len && data[pos] >= '0' && data[pos] <= '9') {
            rlen = rlen * 10U + (size_t)(data[pos] - '0');
            pos++;
        }
        if (rlen == 0 || start + rlen > len || pos >= len || data[pos] != ' ') break;
        pos++;
        size_t end = start + rlen;
        if (end > pos && data[end - 1] == '\n') end--;
        const char *rec = (const char *)(data + pos);
        size_t klen = end - pos;
        if (klen > 5 && strncmp(rec, "path=", 5) == 0 && (klen - 5) < pcap) {
            memcpy(pax_path, rec + 5, klen - 5);
            pax_path[klen - 5] = '\0';
        } else if (klen > 9 && strncmp(rec, "linkpath=", 9) == 0 && (klen - 9) < lcap) {
            memcpy(pax_link, rec + 9, klen - 9);
            pax_link[klen - 9] = '\0';
        }
        pos = start + rlen;
    }
}

static int is_apk_meta_entry(const char *rel) {
    return strcmp(rel, ".PKGINFO") == 0
        || strncmp(rel, ".SIGN.", 6) == 0
        || strncmp(rel, ".pre-", 5) == 0
        || strncmp(rel, ".post-", 6) == 0
        || strcmp(rel, ".trigger") == 0;
}

void fips_pkg_extract_res_free(fips_pkg_extract_res_t *res) {
    if (!res) return;
    for (size_t i = 0; i < res->file_count; i++) free(res->files[i]);
    free(res->files);
    memset(res, 0, sizeof(*res));
}

static int res_push_file(fips_pkg_extract_res_t *res, const char *rel) {
    if (res->file_count >= FIPS_PKG_MAX_FILES) return -1;
    if (res->file_count == res->file_cap) {
        size_t ncap = res->file_cap ? res->file_cap * 2U : 32U;
        if (ncap > FIPS_PKG_MAX_FILES) ncap = FIPS_PKG_MAX_FILES;
        char **nf = realloc(res->files, ncap * sizeof(char *));
        if (!nf) return -1;
        res->files = nf;
        res->file_cap = ncap;
    }
    char *copy = malloc(strlen(rel) + 1);
    if (!copy) return -1;
    strcpy(copy, rel);
    res->files[res->file_count++] = copy;
    return 0;
}

static void parse_desktop_meta(const uint8_t *data, size_t len, const char *root_dir,
                               fips_pkg_extract_res_t *res) {
    char *txt = malloc(len + 1);
    if (!txt) return;
    memcpy(txt, data, len);
    txt[len] = '\0';
    char *cur = txt;
    while (*cur) {
        char *eol = strchr(cur, '\n');
        if (eol) *eol = '\0';
        size_t l = strlen(cur);
        if (l > 0 && cur[l - 1] == '\r') cur[--l] = '\0';
        if (strncmp(cur, "Name=", 5) == 0 && cur[5]) {
            fips_strlcpy(res->gui_title, cur + 5, sizeof(res->gui_title));
            res->is_gui = 1;
        } else if (strncmp(cur, "Exec=", 5) == 0 && cur[5]) {
            char bin[64];
            const char *e = cur + 5;
            while (*e == ' ') e++;
            size_t bl = strcspn(e, " \t");
            if (bl > 0 && bl < sizeof(bin)) {
                memcpy(bin, e, bl);
                bin[bl] = '\0';
                char clean_bin[80];
                const char *rel_in = (bin[0] == '/') ? (bin + 1) : bin;
                if (fips_pkg_validate_relpath(rel_in, clean_bin, sizeof(clean_bin)) == FIPS_PKG_OK) {
                    if (bin[0] == '/') {
                        snprintf(res->gui_exec, sizeof(res->gui_exec), "%s/%s", root_dir, clean_bin);
                    } else {
                        snprintf(res->gui_exec, sizeof(res->gui_exec), "%s/usr/bin/%s", root_dir, clean_bin);
                    }
                    res->is_gui = 1;
                }
            }
        } else if (strncmp(cur, "Keywords=", 9) == 0 && cur[9]) {
            fips_strlcpy(res->gui_kw, cur + 9, sizeof(res->gui_kw));
            for (char *p = res->gui_kw; *p; p++) if (*p == ';') *p = ' ';
        }
        if (!eol) break;
        cur = eol + 1;
    }
    free(txt);
}

static int write_extracted_file(const char *root_dir, const char *rel,
                                const uint8_t *data, size_t len, unsigned mode) {
    char full[384];
    int n = snprintf(full, sizeof(full), "%s/%s", root_dir, rel);
    if (n <= 0 || (size_t)n >= sizeof(full)) return FIPS_PKG_ERR_IO;
    char *slash = strrchr(full, '/');
    if (slash && slash > full) {
        *slash = '\0';
        if (fips_pkg_mkdir_p(full, 0755) != 0) return FIPS_PKG_ERR_IO;
        *slash = '/';
    }
    mode_t eff_mode = (mode_t)(mode ? (mode & 0777) : 0644);
    int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, eff_mode);
    if (fd < 0) return FIPS_PKG_ERR_IO;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { close(fd); return FIPS_PKG_ERR_IO; }
        off += (size_t)w;
    }
    if (close(fd) != 0) return FIPS_PKG_ERR_IO;
    (void)chmod(full, eff_mode);
    return FIPS_PKG_OK;
}

static int process_tar_buffer(const uint8_t *tar, size_t tar_len, const char *root_dir,
                              int do_extract, fips_pkg_extract_res_t *res, size_t *total_entries) {
    char pax_path[256] = {0}, pax_link[256] = {0};
    size_t off = 0;
    while (off + 512U <= tar_len) {
        const uint8_t *hdr = tar + off;
        if (tar_is_zero_block(hdr)) break;
        if (tar_verify_checksum(hdr) != 0) return FIPS_PKG_ERR_FORMAT;

        uint64_t fsize = 0, fmode = 0;
        tar_parse_octal(hdr + 124, 12, &fsize);
        tar_parse_octal(hdr + 100, 8, &fmode);
        size_t data_off = off + 512U;
        if (fsize > tar_len - data_off) return FIPS_PKG_ERR_FORMAT;
        size_t padded = ((size_t)fsize + 511U) & ~511U;
        if (padded > tar_len - data_off) return FIPS_PKG_ERR_FORMAT;

        char type = (char)hdr[156];
        if (type == 'x') {
            parse_pax_records(tar + data_off, (size_t)fsize,
                              pax_path, sizeof(pax_path), pax_link, sizeof(pax_link));
            off = data_off + padded;
            continue;
        }
        if (type == 'g') { off = data_off + padded; continue; }

        char raw_name[260];
        if (pax_path[0]) {
            fips_strlcpy(raw_name, pax_path, sizeof(raw_name));
        } else {
            char name_part[101], pref_part[156];
            memcpy(name_part, hdr, 100); name_part[100] = '\0';
            memcpy(pref_part, hdr + 345, 155); pref_part[155] = '\0';
            if (pref_part[0]) snprintf(raw_name, sizeof(raw_name), "%s/%s", pref_part, name_part);
            else snprintf(raw_name, sizeof(raw_name), "%s", name_part);
        }

        char raw_link[260];
        if (pax_link[0]) {
            fips_strlcpy(raw_link, pax_link, sizeof(raw_link));
        } else {
            memcpy(raw_link, hdr + 157, 100);
            raw_link[100] = '\0';
        }
        pax_path[0] = '\0';
        pax_link[0] = '\0';

        if (type == '3' || type == '4' || type == '6') return FIPS_PKG_ERR_TRAVERSAL;

        if (strcmp(raw_name, ".") == 0 || strcmp(raw_name, "./") == 0) {
            off = data_off + padded;
            continue;
        }
        char rel[240];
        if (fips_pkg_validate_relpath(raw_name, rel, sizeof(rel)) != FIPS_PKG_OK) {
            return FIPS_PKG_ERR_TRAVERSAL;
        }
        if (type == '2' || type == '1') {
            if (fips_pkg_validate_link_target(rel, raw_link) != FIPS_PKG_OK) {
                return FIPS_PKG_ERR_TRAVERSAL;
            }
        }
        if (++(*total_entries) > FIPS_PKG_MAX_FILES) return FIPS_PKG_ERR_FORMAT;

        if (do_extract && !is_apk_meta_entry(rel)) {
            if (type == '5') {
                char dpath[384];
                snprintf(dpath, sizeof(dpath), "%s/%s", root_dir, rel);
                if (fips_pkg_mkdir_p(dpath, 0755) != 0) return FIPS_PKG_ERR_IO;
            } else if (type == '0' || type == '\0') {
                int wrc = write_extracted_file(root_dir, rel, tar + data_off,
                                               (size_t)fsize, (unsigned)fmode);
                if (wrc != FIPS_PKG_OK) return wrc;
                if (res_push_file(res, rel) != 0) return FIPS_PKG_ERR_IO;
                size_t rlen = strlen(rel);
                if (strncmp(rel, "usr/share/applications/", 23) == 0 &&
                    rlen > 8 && strcmp(rel + rlen - 8, ".desktop") == 0) {
                    parse_desktop_meta(tar + data_off, (size_t)fsize, root_dir, res);
                }
            } else if (type == '2') {
                char lfull[384];
                snprintf(lfull, sizeof(lfull), "%s/%s", root_dir, rel);
                char *sl = strrchr(lfull, '/');
                if (sl && sl > lfull) { *sl = '\0'; (void)fips_pkg_mkdir_p(lfull, 0755); *sl = '/'; }
                (void)unlink(lfull);
                if (symlink(raw_link, lfull) == 0) {
                    if (res_push_file(res, rel) != 0) return FIPS_PKG_ERR_IO;
                }
            }
        }
        off = data_off + padded;
    }
    return FIPS_PKG_OK;
}

int fips_pkg_extract_apk(const uint8_t *apk, size_t apk_len, const char *root_dir,
                         fips_pkg_extract_res_t *res) {
    if (!apk || apk_len < 18U || !root_dir || !res) return FIPS_PKG_ERR_ARG;
    memset(res, 0, sizeof(*res));

    /* Two-pass extraction: Pass 0 validates every gzip member & tar entry with zero disk writes. */
    for (int pass = 0; pass < 2; pass++) {
        size_t off = 0, total_entries = 0;
        while (off < apk_len) {
            uint8_t *tar = NULL;
            size_t tar_len = 0, used = 0;
            int irc = fips_pkg_inflate_gzip_member(apk + off, apk_len - off, &tar, &tar_len, &used,
                                                   FIPS_PKG_MAX_MEMBER_BYTES);
            if (irc != FIPS_PKG_OK) {
                fips_pkg_extract_res_free(res);
                return irc;
            }
            int trc = process_tar_buffer(tar, tar_len, root_dir, pass == 1, res, &total_entries);
            free(tar);
            if (trc != FIPS_PKG_OK) {
                fips_pkg_extract_res_free(res);
                return trc;
            }
            off += used;
        }
    }
    return FIPS_PKG_OK;
}

int fips_pkg_extract_targz_member(const uint8_t *tgz, size_t tgz_len, const char *target_name,
                                  uint8_t **out_data, size_t *out_len, size_t max_bytes) {
    if (!tgz || !target_name || !out_data || !out_len) return FIPS_PKG_ERR_ARG;
    *out_data = NULL;
    *out_len = 0;
    size_t off = 0;
    while (off < tgz_len) {
        uint8_t *tar = NULL;
        size_t tar_len = 0, used = 0;
        int irc = fips_pkg_inflate_gzip_member(tgz + off, tgz_len - off, &tar, &tar_len, &used, max_bytes);
        if (irc != FIPS_PKG_OK) return irc;

        size_t toff = 0;
        while (toff + 512U <= tar_len) {
            const uint8_t *hdr = tar + toff;
            if (tar_is_zero_block(hdr)) break;
            if (tar_verify_checksum(hdr) != 0) { free(tar); return FIPS_PKG_ERR_FORMAT; }
            uint64_t fsize = 0;
            tar_parse_octal(hdr + 124, 12, &fsize);
            size_t doff = toff + 512U;
            if (fsize > tar_len - doff) { free(tar); return FIPS_PKG_ERR_FORMAT; }
            size_t padded = ((size_t)fsize + 511U) & ~511U;
            if (padded > tar_len - doff) { free(tar); return FIPS_PKG_ERR_FORMAT; }

            char name[101];
            memcpy(name, hdr, 100);
            name[100] = '\0';
            const char *clean = (strncmp(name, "./", 2) == 0) ? (name + 2) : name;
            if (strcmp(clean, target_name) == 0) {
                uint8_t *copy = malloc((size_t)fsize + 1U);
                if (!copy) { free(tar); return FIPS_PKG_ERR_IO; }
                memcpy(copy, tar + doff, (size_t)fsize);
                copy[fsize] = '\0';
                *out_data = copy;
                *out_len = (size_t)fsize;
                free(tar);
                return FIPS_PKG_OK;
            }
            toff = doff + padded;
        }
        free(tar);
        off += used;
    }
    return FIPS_PKG_ERR_NOTFOUND;
}
