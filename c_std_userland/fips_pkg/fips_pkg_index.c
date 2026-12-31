/*
 * FipSOs v10.18.0 - fips_pkg_index.c
 * Alpine APKINDEX.tar.gz fetcher/parser, package search, direct D: dependency
 * resolver, SHA-256 verified download and clean installation into USB RW / RAM.
 */

#include "fips_pkg.h"
#include "fips_http.h"
#include "fips_str.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
    size_t   max_bytes;
    int      overflow;
} mem_sink_t;

static int mem_sink_cb(const uint8_t *chunk, size_t len, void *ctx) {
    mem_sink_t *m = (mem_sink_t *)ctx;
    if (!m || m->overflow) return -1;
    if (len == 0) return 0;
    if (len > m->max_bytes - m->len) {
        m->overflow = 1;
        return -1;
    }
    size_t need = m->len + len;
    if (need > m->cap) {
        size_t ncap = m->cap ? m->cap * 2U : 8192U;
        while (ncap < need) ncap = (ncap <= m->max_bytes / 2U) ? (ncap * 2U) : m->max_bytes;
        uint8_t *nb = realloc(m->buf, ncap);
        if (!nb) return -1;
        m->buf = nb;
        m->cap = ncap;
    }
    memcpy(m->buf + m->len, chunk, len);
    m->len += len;
    return 0;
}

static int http_fetch_buf(const char *url, const char *ca_path,
                          uint8_t **out_buf, size_t *out_len, size_t max_bytes) {
    mem_sink_t sink;
    memset(&sink, 0, sizeof(sink));
    sink.max_bytes = max_bytes;

    fips_http_req_t req;
    memset(&req, 0, sizeof(req));
    req.method = "GET";
    req.url = url;
    req.ca_path = (ca_path && ca_path[0]) ? ca_path : NULL;
    req.https_only = 0;
    req.timeout_ms = 10000;
    req.max_response_bytes = max_bytes;
    req.user_agent = "FipSOs-fips_pkg/10.18.0";

    int status = 0, tls_err = 0;
    int rc = fips_http_stream(&req, mem_sink_cb, &sink, &status, &tls_err);
    if (rc != FIPS_HTTP_OK || status != 200 || sink.len == 0 || sink.overflow) {
        fprintf(stderr, "[fips_pkg] Error descargando %s (rc=%d HTTP=%d TLS=%d)\n",
                url, rc, status, tls_err);
        free(sink.buf);
        return FIPS_PKG_ERR_NET;
    }
    *out_buf = sink.buf;
    *out_len = sink.len;
    return FIPS_PKG_OK;
}

static void normalize_repo_base(const char *raw, char *out, size_t cap) {
    const char *src = (raw && raw[0]) ? raw : FIPS_PKG_DEFAULT_REPO;
    fips_strlcpy(out, src, cap);
    size_t len = strlen(out);
    const char *sfx = "/APKINDEX.tar.gz";
    size_t slen = strlen(sfx);
    if (len > slen && strcmp(out + len - slen, sfx) == 0) {
        out[len - slen] = '\0';
        len -= slen;
    }
    while (len > 0 && out[len - 1] == '/') out[--len] = '\0';
}

static int save_repo_url(const char *root_path, const char *base_url) {
    char p[256];
    snprintf(p, sizeof(p), "%s/db/repo.url", root_path);
    FILE *fp = fopen(p, "w");
    if (!fp) return -1;
    fprintf(fp, "%s\n", base_url);
    return fclose(fp) == 0 ? 0 : -1;
}

static void load_repo_url(const char *root_path, char *out, size_t cap) {
    char p[256];
    snprintf(p, sizeof(p), "%s/db/repo.url", root_path);
    FILE *fp = fopen(p, "r");
    if (fp) {
        char line[256];
        if (fgets(line, sizeof(line), fp)) {
            size_t l = strlen(line);
            while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
            if (l > 0) {
                normalize_repo_base(line, out, cap);
                fclose(fp);
                return;
            }
        }
        fclose(fp);
    }
    normalize_repo_base(FIPS_PKG_DEFAULT_REPO, out, cap);
}

int fips_pkg_parse_stanza(const char *text, fips_pkg_meta_t *meta) {
    if (!text || !meta) return -1;
    memset(meta, 0, sizeof(*meta));
    const char *cur = text;
    while (*cur) {
        const char *eol = strchr(cur, '\n');
        size_t len = eol ? (size_t)(eol - cur) : strlen(cur);
        while (len > 0 && cur[len - 1] == '\r') len--;
        if (len >= 2 && cur[1] == ':') {
            char key = cur[0];
            const char *val = cur + 2;
            size_t vlen = len - 2;
            char tmp[256];
            if (vlen >= sizeof(tmp)) vlen = sizeof(tmp) - 1;
            memcpy(tmp, val, vlen);
            tmp[vlen] = '\0';

            if (key == 'C') fips_strlcpy(meta->checksum, tmp, sizeof(meta->checksum));
            else if (key == 'P') fips_strlcpy(meta->name, tmp, sizeof(meta->name));
            else if (key == 'V') fips_strlcpy(meta->version, tmp, sizeof(meta->version));
            else if (key == 'A') fips_strlcpy(meta->arch, tmp, sizeof(meta->arch));
            else if (key == 'T') fips_strlcpy(meta->desc, tmp, sizeof(meta->desc));
            else if (key == 'D') fips_strlcpy(meta->deps, tmp, sizeof(meta->deps));
            else if (key == 'p') fips_strlcpy(meta->provides, tmp, sizeof(meta->provides));
            else if (key == 'S') meta->size = strtoull(tmp, NULL, 10);
            else if (key == 'I') meta->installed_size = strtoull(tmp, NULL, 10);
        }
        if (!eol) break;
        cur = eol + 1;
    }
    return (meta->name[0] && meta->version[0] && fips_pkg_valid_name(meta->name)) ? 0 : -1;
}

static int next_stanza(FILE *fp, char *buf, size_t cap) {
    size_t pos = 0;
    char line[512];
    int got_any = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (line[0] == '\n' || (line[0] == '\r' && line[1] == '\n')) {
            if (got_any) break;
            continue;
        }
        got_any = 1;
        size_t l = strlen(line);
        if (pos + l < cap) {
            memcpy(buf + pos, line, l);
            pos += l;
        }
    }
    buf[pos] = '\0';
    return got_any ? 1 : 0;
}

static int contains_ci(const char *hay, const char *needle) {
    if (!needle || !*needle) return 1;
    if (!hay) return 0;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t j = 0;
        while (j < nlen && p[j] &&
               tolower((unsigned char)p[j]) == tolower((unsigned char)needle[j])) {
            j++;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

int fips_pkg_index_lookup(const char *index_path, const char *pkg_name, fips_pkg_meta_t *out) {
    FILE *fp = fopen(index_path, "r");
    if (!fp) return FIPS_PKG_ERR_NOTFOUND;
    char stanza[2048];
    while (next_stanza(fp, stanza, sizeof(stanza))) {
        fips_pkg_meta_t m;
        if (fips_pkg_parse_stanza(stanza, &m) == 0 && strcmp(m.name, pkg_name) == 0) {
            *out = m;
            fclose(fp);
            return FIPS_PKG_OK;
        }
    }
    fclose(fp);
    return FIPS_PKG_ERR_NOTFOUND;
}

static void strip_dep_constraint(const char *tok, char *out, size_t cap) {
    size_t i = 0;
    while (tok[i] && tok[i] != '=' && tok[i] != '>' && tok[i] != '<' && tok[i] != '~' && i + 1 < cap) {
        out[i] = tok[i];
        i++;
    }
    out[i] = '\0';
}

int fips_pkg_index_lookup_provider(const char *index_path, const char *dep_tok, fips_pkg_meta_t *out) {
    char dep_name[96];
    strip_dep_constraint(dep_tok, dep_name, sizeof(dep_name));
    if (!dep_name[0] || dep_name[0] == '!') return FIPS_PKG_ERR_NOTFOUND;
    if (fips_pkg_valid_name(dep_name) &&
        fips_pkg_index_lookup(index_path, dep_name, out) == FIPS_PKG_OK) {
        return FIPS_PKG_OK;
    }
    FILE *fp = fopen(index_path, "r");
    if (!fp) return FIPS_PKG_ERR_NOTFOUND;
    char stanza[2048];
    while (next_stanza(fp, stanza, sizeof(stanza))) {
        fips_pkg_meta_t m;
        if (fips_pkg_parse_stanza(stanza, &m) != 0 || !m.provides[0]) continue;
        char pcopy[256], *save = NULL;
        fips_strlcpy(pcopy, m.provides, sizeof(pcopy));
        for (char *t = strtok_r(pcopy, " \t", &save); t; t = strtok_r(NULL, " \t", &save)) {
            char pname[96];
            strip_dep_constraint(t, pname, sizeof(pname));
            if (strcmp(pname, dep_name) == 0) {
                *out = m;
                fclose(fp);
                return FIPS_PKG_OK;
            }
        }
    }
    fclose(fp);
    return FIPS_PKG_ERR_NOTFOUND;
}

int fips_pkg_index_search(const char *index_path, const char *term) {
    FILE *fp = fopen(index_path, "r");
    if (!fp) {
        fprintf(stderr, "[fips_pkg] Sin indice local. Ejecute: fips_pkg update\n");
        return FIPS_PKG_ERR_NOTFOUND;
    }
    char stanza[2048];
    size_t hits = 0;
    while (next_stanza(fp, stanza, sizeof(stanza))) {
        fips_pkg_meta_t m;
        if (fips_pkg_parse_stanza(stanza, &m) != 0) continue;
        if (contains_ci(m.name, term) || contains_ci(m.desc, term)) {
            printf("  %-22s %-14s %s\n", m.name, m.version, m.desc);
            hits++;
        }
    }
    fclose(fp);
    printf("[fips_pkg] %zu coincidencia(s) para '%s'\n", hits, term ? term : "");
    return hits > 0 ? FIPS_PKG_OK : FIPS_PKG_ERR_NOTFOUND;
}

int fips_pkg_cmd_update(int ephemeral, const char *override_root,
                        const char *repo_url, const char *ca_path) {
    fips_pkg_root_t root;
    if (fips_pkg_select_root(ephemeral, override_root, &root) != FIPS_PKG_OK ||
        fips_pkg_ensure_layout(&root) != FIPS_PKG_OK) {
        fprintf(stderr, "[fips_pkg] Error preparando directorio destino\n");
        return 1;
    }

    char base[256], url[320];
    if (repo_url && repo_url[0]) normalize_repo_base(repo_url, base, sizeof(base));
    else load_repo_url(root.path, base, sizeof(base));
    snprintf(url, sizeof(url), "%s/APKINDEX.tar.gz", base);

    uint8_t *tgz = NULL;
    size_t tgz_len = 0;
    if (http_fetch_buf(url, ca_path, &tgz, &tgz_len, FIPS_PKG_MAX_INDEX_COMP) != FIPS_PKG_OK) {
        return 1;
    }

    uint8_t *idx_data = NULL;
    size_t idx_len = 0;
    int erc = fips_pkg_extract_targz_member(tgz, tgz_len, "APKINDEX",
                                            &idx_data, &idx_len, FIPS_PKG_MAX_MEMBER_BYTES);
    free(tgz);
    if (erc != FIPS_PKG_OK || idx_len == 0) {
        fprintf(stderr, "[fips_pkg] APKINDEX.tar.gz invalido o sin entrada APKINDEX\n");
        free(idx_data);
        return 1;
    }

    char idx_path[256];
    snprintf(idx_path, sizeof(idx_path), "%s/db/APKINDEX", root.path);
    int fd = open(idx_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        free(idx_data);
        return 1;
    }
    size_t off = 0;
    while (off < idx_len) {
        ssize_t w = write(fd, idx_data + off, idx_len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { close(fd); free(idx_data); return 1; }
        off += (size_t)w;
    }
    close(fd);

    size_t pkg_cnt = 0;
    const char *p = (const char *)idx_data;
    while (*p) {
        if (p[0] == 'P' && p[1] == ':') pkg_cnt++;
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    free(idx_data);
    (void)save_repo_url(root.path, base);
    fips_pkg_sync_if_usb(&root);
    printf("[fips_pkg] Indice actualizado (%zu paquetes) en %s [%s]\n",
           pkg_cnt, root.path, root.origin);
    return 0;
}

int fips_pkg_cmd_search(int ephemeral, const char *override_root, const char *term) {
    fips_pkg_root_t root;
    if (fips_pkg_select_root(ephemeral, override_root, &root) != FIPS_PKG_OK) return 1;
    char idx_path[256];
    snprintf(idx_path, sizeof(idx_path), "%s/db/APKINDEX", root.path);
    return fips_pkg_index_search(idx_path, term ? term : "") == FIPS_PKG_OK ? 0 : 1;
}

static int is_already_installed(const char *root_path, const char *pkg_name) {
    fips_pkg_inst_t *items = calloc(FIPS_PKG_MAX_INSTALLED, sizeof(*items));
    if (!items) return 0;
    size_t cnt = 0;
    (void)fips_pkg_db_load(root_path, items, FIPS_PKG_MAX_INSTALLED, &cnt);
    int found = 0;
    for (size_t i = 0; i < cnt; i++) {
        if (strcmp(items[i].name, pkg_name) == 0) { found = 1; break; }
    }
    free(items);
    return found;
}

static int install_recursive(const fips_pkg_root_t *root, const char *idx_path,
                             const char *repo_base, const char *ca_path,
                             const char *pkg_name, int depth) {
    if (depth > FIPS_PKG_MAX_DEP_DEPTH) return FIPS_PKG_ERR_FORMAT;
    if (!fips_pkg_valid_name(pkg_name)) return FIPS_PKG_ERR_ARG;

    fips_pkg_meta_t meta;
    if (fips_pkg_index_lookup(idx_path, pkg_name, &meta) != FIPS_PKG_OK) {
        fprintf(stderr, "[fips_pkg] Paquete '%s' no encontrado en APKINDEX\n", pkg_name);
        return FIPS_PKG_ERR_NOTFOUND;
    }

    /* Resolve direct D: dependencies declared in the index before installing this package. */
    if (meta.deps[0]) {
        char dcopy[256], *save = NULL;
        fips_strlcpy(dcopy, meta.deps, sizeof(dcopy));
        for (char *tok = strtok_r(dcopy, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
            fips_pkg_meta_t dep_meta;
            if (fips_pkg_index_lookup_provider(idx_path, tok, &dep_meta) == FIPS_PKG_OK) {
                if (strcmp(dep_meta.name, meta.name) != 0 &&
                    !is_already_installed(root->path, dep_meta.name)) {
                    int drc = install_recursive(root, idx_path, repo_base, ca_path,
                                                dep_meta.name, depth + 1);
                    if (drc != FIPS_PKG_OK) return drc;
                }
            }
        }
    }

    char apk_url[384];
    snprintf(apk_url, sizeof(apk_url), "%s/%s-%s.apk", repo_base, meta.name, meta.version);
    uint8_t *apk = NULL;
    size_t apk_len = 0;
    if (http_fetch_buf(apk_url, ca_path, &apk, &apk_len, FIPS_PKG_MAX_APK_BYTES) != FIPS_PKG_OK) {
        return FIPS_PKG_ERR_NET;
    }

    char sha_hex[65];
    if (fips_pkg_verify_apk_digest(apk, apk_len, meta.checksum, meta.size, sha_hex) != FIPS_PKG_OK) {
        fprintf(stderr, "[fips_pkg] RECHAZADO SHA256_MISMATCH para '%s' (integridad invalida)\n",
                meta.name);
        free(apk);
        return FIPS_PKG_ERR_DIGEST;
    }

    fips_pkg_extract_res_t res;
    int erc = fips_pkg_extract_apk(apk, apk_len, root->path, &res);
    free(apk);
    if (erc != FIPS_PKG_OK) {
        if (erc == FIPS_PKG_ERR_TRAVERSAL) {
            fprintf(stderr, "[fips_pkg] RECHAZADO PATH_TRAVERSAL/SYMLINK_ESCAPE en '%s'\n",
                    meta.name);
        } else {
            fprintf(stderr, "[fips_pkg] Error extrayendo '%s' (err=%d)\n", meta.name, erc);
        }
        return erc;
    }

    fips_pkg_inst_t *items = calloc(FIPS_PKG_MAX_INSTALLED, sizeof(*items));
    if (!items) { fips_pkg_extract_res_free(&res); return FIPS_PKG_ERR_IO; }
    size_t cnt = 0;
    (void)fips_pkg_db_load(root->path, items, FIPS_PKG_MAX_INSTALLED, &cnt);
    size_t slot = 0;
    while (slot < cnt && strcmp(items[slot].name, meta.name) != 0) slot++;
    if (slot == FIPS_PKG_MAX_INSTALLED) {
        free(items);
        fips_pkg_extract_res_free(&res);
        return FIPS_PKG_ERR_IO;
    }
    memset(&items[slot], 0, sizeof(items[slot]));
    fips_strlcpy(items[slot].name, meta.name, sizeof(items[slot].name));
    fips_strlcpy(items[slot].version, meta.version, sizeof(items[slot].version));
    fips_strlcpy(items[slot].sha256, sha_hex, sizeof(items[slot].sha256));
    items[slot].size = meta.installed_size ? meta.installed_size : (uint64_t)apk_len;
    if (res.is_gui && res.gui_exec[0]) {
        fips_strlcpy(items[slot].gui_title, res.gui_title[0] ? res.gui_title : meta.name,
                     sizeof(items[slot].gui_title));
        fips_strlcpy(items[slot].gui_exec, res.gui_exec, sizeof(items[slot].gui_exec));
        fips_strlcpy(items[slot].gui_kw, res.gui_kw[0] ? res.gui_kw : meta.name,
                     sizeof(items[slot].gui_kw));
    }
    size_t new_cnt = cnt + (slot == cnt ? 1U : 0U);
    int save_ok = fips_pkg_manifest_save(root->path, meta.name, res.files, res.file_count) == 0
        && fips_pkg_db_save(root->path, items, new_cnt) == 0
        && fips_pkg_write_desktop_manifest(root->path, items, new_cnt) == 0;
    size_t nfiles = res.file_count;
    int is_gui = res.is_gui;
    free(items);
    fips_pkg_extract_res_free(&res);
    if (!save_ok) return FIPS_PKG_ERR_IO;

    fips_pkg_sync_if_usb(root);
    printf("[fips_pkg] Instalado %s %s (%zu archivos, SHA256=%.16s...) en %s [%s]%s\n",
           meta.name, meta.version, nfiles, sha_hex, root->path, root->origin,
           is_gui ? " [GUI Wayland]" : "");
    return FIPS_PKG_OK;
}

int fips_pkg_cmd_install(int ephemeral, const char *override_root, const char *pkg_name,
                         const char *repo_url, const char *ca_path) {
    fips_pkg_root_t root;
    if (fips_pkg_select_root(ephemeral, override_root, &root) != FIPS_PKG_OK ||
        fips_pkg_ensure_layout(&root) != FIPS_PKG_OK) {
        fprintf(stderr, "[fips_pkg] Error seleccionando destino de instalacion\n");
        return 1;
    }
    char idx_path[256], base[256];
    snprintf(idx_path, sizeof(idx_path), "%s/db/APKINDEX", root.path);
    if (repo_url && repo_url[0]) normalize_repo_base(repo_url, base, sizeof(base));
    else load_repo_url(root.path, base, sizeof(base));

    if (access(idx_path, R_OK) != 0) {
        if (fips_pkg_cmd_update(ephemeral, override_root, base, ca_path) != 0) return 1;
    }
    return install_recursive(&root, idx_path, base, ca_path, pkg_name, 0) == FIPS_PKG_OK ? 0 : 1;
}
