/*
 * FipSOs v10.18.1 - fips_pkg_index.c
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
    req.https_only = !strncmp(url, "https://", 8);
    req.timeout_ms = 10000;
    req.max_response_bytes = max_bytes;
    req.user_agent = "FipSOs-fips_pkg/10.18.1";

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

static int normalize_repo_base(const char *raw, char *out, size_t cap) {
    const char *src = (raw && raw[0]) ? raw : FIPS_PKG_DEFAULT_REPO;
    if (strpbrk(src, " \t\r\n") || fips_strlcpy(out, src, cap) >= cap) return -1;
    size_t len = strlen(out);
    const char *sfx = "/APKINDEX.tar.gz";
    size_t slen = strlen(sfx);
    if (len > slen && strcmp(out + len - slen, sfx) == 0) {
        out[len - slen] = '\0';
        len -= slen;
    }
    while (len > 0 && out[len - 1] == '/') out[--len] = '\0';
    return (!strncmp(out, "https://", 8) || !strncmp(out, "http://", 7)) ? 0 : -1;
}

static int repo_base(const char *root, const char *url, char out[256]) {
    if (url && *url) return normalize_repo_base(url, out, 256);
    char path[256], line[258];
    snprintf(path, sizeof(path), "%s/db/repo.url", root);
    FILE *fp = pkg_open_record(path);
    if (!fp) return errno == ENOENT ? normalize_repo_base(NULL, out, 256) : -1;
    size_t n = fread(line, 1, sizeof(line), fp);
    int bad = ferror(fp) || n < 2 || n == sizeof(line) || line[n-1] != '\n' || memchr(line, 0, n);
    if (fclose(fp) || bad) return -1;
    line[n-1] = 0;
    return normalize_repo_base(line, out, 256);
}

int fips_pkg_parse_stanza(const char *text, fips_pkg_meta_t *meta) {
    if (!text || !meta) return -1;
    memset(meta, 0, sizeof(*meta));
    const char *cur = text;
    unsigned char seen[256] = {0};
    while (*cur) {
        const char *eol = strchr(cur, '\n');
        size_t len = eol ? (size_t)(eol - cur) : strlen(cur);
        while (len > 0 && cur[len - 1] == '\r') len--;
        if (len && (len < 2 || cur[1] != ':')) return -1;
        if (len && strchr("CPVATDpSI", *cur)) {
            unsigned char key = (unsigned char)*cur;
            if (seen[key]++) return -1;
            const char *val = cur + 2;
            size_t vlen = len - 2;
            char tmp[256];
            if (vlen >= sizeof(tmp) || memchr(val, '\r', vlen)) return -1;
            memcpy(tmp, val, vlen);
            tmp[vlen] = '\0';

            if (key == 'C') { if (fips_strlcpy(meta->checksum, tmp, sizeof(meta->checksum)) >= sizeof(meta->checksum)) return -1; }
            if (key == 'P') { if (fips_strlcpy(meta->name, tmp, sizeof(meta->name)) >= sizeof(meta->name)) return -1; }
            if (key == 'V') { if (fips_strlcpy(meta->version, tmp, sizeof(meta->version)) >= sizeof(meta->version)) return -1; }
            if (key == 'A') { if (fips_strlcpy(meta->arch, tmp, sizeof(meta->arch)) >= sizeof(meta->arch)) return -1; }
            if (key == 'T') { if (fips_strlcpy(meta->desc, tmp, sizeof(meta->desc)) >= sizeof(meta->desc)) return -1; }
            if (key == 'D') { if (fips_strlcpy(meta->deps, tmp, sizeof(meta->deps)) >= sizeof(meta->deps)) return -1; }
            if (key == 'p') { if (fips_strlcpy(meta->provides, tmp, sizeof(meta->provides)) >= sizeof(meta->provides)) return -1; }
            if (key == 'S') { if (pkg_decimal(tmp, &meta->size)) return -1; }
            if (key == 'I') { if (pkg_decimal(tmp, &meta->installed_size)) return -1; }
        }
        if (!eol) break;
        cur = eol + 1;
    }
    return (fips_pkg_valid_name(meta->version) && fips_pkg_valid_name(meta->name)) ? 0 : -1;
}

static int next_stanza(FILE *fp, char *buf, size_t cap) {
    size_t pos = 0;
    int invalid = 0, c, blank = 1;
    while ((c = fgetc(fp)) != EOF) {
        if (c == '\n' && blank) {
            if (pos && buf[pos-1] == '\r') --pos;
            if (!invalid && pos) break;
            invalid = 0;
            pos = 0;
            continue;
        }
        if (c != '\r') blank = c == '\n';
        if (!c || pos+1 >= cap) invalid = 1;
        else buf[pos++] = (char)c;
    }
    buf[pos] = 0;
    return !ferror(fp) && !invalid && pos > 0 && buf[pos-1] == '\n';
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
    FILE *fp = pkg_open_record(index_path);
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
    if (tok[i] && !strchr("=><~", tok[i])) i = 0;
    out[i] = 0;
}

int fips_pkg_index_lookup_provider(const char *index_path, const char *dep_tok, fips_pkg_meta_t *out) {
    char dep_name[96];
    strip_dep_constraint(dep_tok, dep_name, sizeof(dep_name));
    if (!dep_name[0] || dep_name[0] == '!') return FIPS_PKG_ERR_NOTFOUND;
    if (fips_pkg_valid_name(dep_name) &&
        fips_pkg_index_lookup(index_path, dep_name, out) == FIPS_PKG_OK) {
        return FIPS_PKG_OK;
    }
    FILE *fp = pkg_open_record(index_path);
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
    FILE *fp = pkg_open_record(index_path);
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
    if (repo_base(root.path, repo_url, base)) return 1;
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
    if (erc != FIPS_PKG_OK || idx_len == 0 || idx_data[idx_len-1] != '\n') {
        fprintf(stderr, "[fips_pkg] APKINDEX.tar.gz invalido o sin entrada APKINDEX\n");
        free(idx_data);
        return 1;
    }

    size_t pkg_cnt = 0;
    const char *p = (const char *)idx_data;
    while (*p) {
        if (p[0] == 'P' && p[1] == ':') pkg_cnt++;
        const char *nl = strchr(p, '\n');
        if (!nl) break;
        p = nl + 1;
    }
    pkg_txn_t tx;
    if (!pkg_cnt || pkg_txn_begin(&tx, root.path)) { free(idx_data); return 1; }
    char idx[192], repo[192], line[258];
    snprintf(idx, sizeof(idx), "%s/db/APKINDEX", tx.stage);
    snprintf(repo, sizeof(repo), "%s/db/repo.url", tx.stage);
    snprintf(line, sizeof(line), "%s\n", base);
    fips_pkg_meta_t first;
    char stanza[2048];
    int valid = 0;
    if (!pkg_write_new(idx, idx_data, idx_len)) {
        FILE *fp = pkg_open_record(idx);
        if (fp) {
            while (next_stanza(fp, stanza, sizeof(stanza))) {
                if (!fips_pkg_parse_stanza(stanza, &first)) { valid = 1; break; }
            }
            fclose(fp);
        }
    }
    free(idx_data);
    int ok = valid && !pkg_write_new(repo, line, strlen(line)) &&
             !pkg_txn_move(&tx, "db/repo.url", 1) && !pkg_txn_move(&tx, "db/APKINDEX", 1);
    if (pkg_txn_end(&tx, ok) || !ok) return 1;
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

typedef struct {
    pkg_txn_t tx;
    fips_pkg_inst_t items[FIPS_PKG_MAX_INSTALLED];
    fips_pkg_extract_res_t added[FIPS_PKG_MAX_INSTALLED];
    size_t count, initial;
    const char *active[FIPS_PKG_MAX_DEP_DEPTH+1];
    const char *index, *base, *ca;
} install_t;

static int install_recursive(install_t *ctx, const char *pkg_name, int depth) {
    if (depth > FIPS_PKG_MAX_DEP_DEPTH) return FIPS_PKG_ERR_FORMAT;
    for (int i = 0; i < depth; ++i)
        if (!strcmp(ctx->active[i], pkg_name)) return FIPS_PKG_ERR_FORMAT;
    for (size_t i = 0; i < ctx->count; ++i)
        if (!strcmp(ctx->items[i].name, pkg_name)) return 0;
    ctx->active[depth] = pkg_name;

    fips_pkg_meta_t meta;
    if (fips_pkg_index_lookup(ctx->index, pkg_name, &meta) != FIPS_PKG_OK) {
        fprintf(stderr, "[fips_pkg] Paquete '%s' no encontrado en APKINDEX\n", pkg_name);
        return FIPS_PKG_ERR_NOTFOUND;
    }

    /* Resolve direct D: dependencies declared in the index before installing this package. */
    if (meta.deps[0]) {
        char dcopy[256], *save = NULL;
        fips_strlcpy(dcopy, meta.deps, sizeof(dcopy));
        for (char *tok = strtok_r(dcopy, " \t", &save); tok; tok = strtok_r(NULL, " \t", &save)) {
            if (*tok == '!') continue;
            fips_pkg_meta_t dep;
            if (fips_pkg_index_lookup_provider(ctx->index, tok, &dep)) return FIPS_PKG_ERR_NOTFOUND;
            int rc = install_recursive(ctx, dep.name, depth+1);
            if (rc) return rc;
        }
    }
    if (ctx->count == FIPS_PKG_MAX_INSTALLED || !meta.size || meta.size > FIPS_PKG_MAX_APK_BYTES ||
        !*meta.checksum) return FIPS_PKG_ERR_FORMAT;

    char apk_url[400];
    if ((size_t)snprintf(apk_url, sizeof(apk_url), "%s/%s-%s.apk", ctx->base, meta.name,
                         meta.version) >= sizeof(apk_url)) return FIPS_PKG_ERR_FORMAT;
    uint8_t *apk = NULL;
    size_t apk_len = 0;
    if (http_fetch_buf(apk_url, ctx->ca, &apk, &apk_len, (size_t)meta.size) != FIPS_PKG_OK) {
        return FIPS_PKG_ERR_NET;
    }

    char sha_hex[65];
    if (fips_pkg_verify_apk_digest(apk, apk_len, meta.checksum, meta.size, sha_hex) != FIPS_PKG_OK) {
        fprintf(stderr, "[fips_pkg] RECHAZADO SHA256_MISMATCH para '%s' (integridad invalida)\n",
                meta.name);
        free(apk);
        return FIPS_PKG_ERR_DIGEST;
    }

    fips_pkg_extract_res_t *res = &ctx->added[ctx->count];
    int erc = fips_pkg_extract_apk(apk, apk_len, ctx->tx.root, res);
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

    fips_pkg_inst_t *items = ctx->items;
    size_t slot = ctx->count++;
    fips_strlcpy(items[slot].name, meta.name, sizeof(items[slot].name));
    fips_strlcpy(items[slot].version, meta.version, sizeof(items[slot].version));
    fips_strlcpy(items[slot].sha256, sha_hex, sizeof(items[slot].sha256));
    items[slot].size = meta.installed_size ? meta.installed_size : (uint64_t)apk_len;
    if (res->is_gui && res->gui_exec[0]) {
        fips_strlcpy(items[slot].gui_title, res->gui_title[0] ? res->gui_title : meta.name,
                     sizeof(items[slot].gui_title));
        fips_strlcpy(items[slot].gui_exec, res->gui_exec, sizeof(items[slot].gui_exec));
        fips_strlcpy(items[slot].gui_kw, res->gui_kw[0] ? res->gui_kw : meta.name,
                     sizeof(items[slot].gui_kw));
    }
    char rel[96], stage[256];
    snprintf(rel, sizeof(rel), "db/files/%s.list", meta.name);
    snprintf(stage, sizeof(stage), "%s/%s", ctx->tx.stage, rel);
    if (fips_pkg_manifest_save(ctx->tx.stage, meta.name, res->files, res->file_count) ||
        pkg_txn_move(&ctx->tx, rel, 1)) {
        unlink(stage);
        return FIPS_PKG_ERR_IO;
    }
    return 0;
}

int fips_pkg_cmd_install(int ephemeral, const char *override_root, const char *pkg_name,
                         const char *repo_url, const char *ca_path) {
    if (!fips_pkg_valid_name(pkg_name)) return 1;
    fips_pkg_root_t root;
    if (fips_pkg_select_root(ephemeral, override_root, &root) != FIPS_PKG_OK ||
        fips_pkg_ensure_layout(&root) != FIPS_PKG_OK) {
        fprintf(stderr, "[fips_pkg] Error seleccionando destino de instalacion\n");
        return 1;
    }
    char idx_path[256], base[256];
    snprintf(idx_path, sizeof(idx_path), "%s/db/APKINDEX", root.path);
    if (repo_base(root.path, repo_url, base)) return 1;

    if (access(idx_path, R_OK) != 0) {
        if (fips_pkg_cmd_update(ephemeral, override_root, base, ca_path) != 0) return 1;
    }
    install_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx || pkg_txn_begin(&ctx->tx, root.path)) { free(ctx); return 1; }
    ctx->index = idx_path;
    ctx->base = base;
    ctx->ca = ca_path;
    int rc = fips_pkg_db_load(root.path, ctx->items, FIPS_PKG_MAX_INSTALLED, &ctx->count);
    ctx->initial = ctx->count;
    if (!rc) rc = install_recursive(ctx, pkg_name, 0);
    if (!rc && ctx->count != ctx->initial) rc = pkg_txn_store(&ctx->tx, ctx->items, ctx->count);
    int cleanup = pkg_txn_end(&ctx->tx, !rc);
    if (rc) {
        for (size_t i = ctx->count; i > ctx->initial; --i)
            fips_pkg_rollback(root.path, &ctx->added[i-1]);
    }
    for (size_t i = ctx->initial; i < ctx->count; ++i) {
        if (!rc) printf("[fips_pkg] Instalado %s %s (%zu archivos, SHA256=%.16s...) en %s [%s]%s\n",
                    ctx->items[i].name, ctx->items[i].version, ctx->added[i].file_count,
                    ctx->items[i].sha256, root.path, root.origin,
                    ctx->added[i].is_gui ? " [GUI Wayland]" : "");
        fips_pkg_extract_res_free(&ctx->added[i]);
    }
    free(ctx);
    fips_pkg_sync_if_usb(&root);
    return rc || cleanup;
}
