#include "pkg_https.h"
#include "fips_http.h"
#include "fips_json.h"
#include "fips_str.h"
#include "fips_sys.h"
#include "sha256_hkdf.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define PKG_DEFAULT_REPO "https://10.0.2.2:8443/index.json"

int pkg_is_valid_name(const char *name) {
    if (!name || !name[0] || strlen(name) >= 48) return 0;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 0;
    static const char *const reserved[] = { "index.json", "index.cfg", "repo.cfg", "installed.cfg" };
    for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++) {
        if (strcasecmp(name, reserved[i]) == 0) return 0;
    }
    for (const char *p = name; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

static void sha256_to_hex(const uint8_t digest[32], char hex_out[65]) {
    static const char HEX[] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        hex_out[i * 2] = HEX[(digest[i] >> 4) & 0xf];
        hex_out[i * 2 + 1] = HEX[digest[i] & 0xf];
    }
    hex_out[64] = '\0';
}

static int is_valid_sha256_hex(const char *s) {
    if (!s || strlen(s) != 64) return 0;
    for (int i = 0; i < 64; i++) {
        if (!isxdigit((unsigned char)s[i])) return 0;
    }
    return 1;
}

int pkg_sha256_file(const char *path, char hex_out[65]) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    fips_sha256_ctx_t ctx;
    fips_sha256_init(&ctx);
    uint8_t buf[2048];
    for (;;) {
        ssize_t r = read(fd, buf, sizeof(buf));
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) { close(fd); return -1; }
        if (r == 0) break;
        fips_sha256_update(&ctx, buf, (size_t)r);
    }
    close(fd);
    uint8_t digest[32];
    fips_sha256_final(&ctx, digest);
    sha256_to_hex(digest, hex_out);
    return 0;
}

static int resolve_pkg_url(const char *repo_url, const char *raw, char *out, size_t cap) {
    if (!raw[0] || strpbrk(raw, "|\r\n")) return -1;
    if (strncasecmp(raw, "https://", 8) == 0) return fips_strlcpy(out, raw, cap) < cap ? 0 : -1;
    if (strstr(raw, "://") || strncmp(raw, "//", 2) == 0) return -1;
    const char *scheme_end = strstr(repo_url, "://");
    const char *host_start = scheme_end ? (scheme_end + 3) : repo_url;
    const char *slash = strchr(host_start, '/');
    size_t origin_len = slash ? (size_t)(slash - repo_url) : strlen(repo_url);
    int n;
    if (raw[0] == '/') {
        n = snprintf(out, cap, "%.*s%s", (int)origin_len, repo_url, raw);
    } else {
        const char *end = host_start + strcspn(host_start, "?#");
        const char *dir_end = end;
        while (dir_end > host_start && dir_end[-1] != '/') dir_end--;
        size_t dir_len = dir_end == host_start ? origin_len : (size_t)(dir_end - repo_url);
        n = snprintf(out, cap, "%.*s%s%s", (int)dir_len, repo_url, dir_end == host_start ? "/" : "", raw);
    }
    return n >= 0 && (size_t)n < cap ? 0 : -1;
}

static int parse_index_json(const char *json, size_t len, const char *repo_url,
                            pkg_entry_t *entries, size_t *out_count) {
    fips_json_tok_t toks[256];
    int tok_count = 0;
    if (fips_json_parse(json, len, toks, 256, &tok_count) != 0 || tok_count < 1 ||
        toks[0].type != FIPS_JSON_OBJECT) {
        return -1;
    }
    int arr_idx = fips_json_obj_get(json, toks, tok_count, 0, "packages");
    if (arr_idx < 0 || toks[arr_idx].type != FIPS_JSON_ARRAY) return -1;

    size_t n = 0;
    for (int i = 0; i < toks[arr_idx].size && n < PKG_MAX_ITEMS; i++) {
        int obj = fips_json_arr_get(toks, tok_count, arr_idx, i);
        if (obj < 0 || toks[obj].type != FIPS_JSON_OBJECT) continue;
        int t_name = fips_json_obj_get(json, toks, tok_count, obj, "name");
        int t_ver  = fips_json_obj_get(json, toks, tok_count, obj, "version");
        int t_desc = fips_json_obj_get(json, toks, tok_count, obj, "desc");
        int t_url  = fips_json_obj_get(json, toks, tok_count, obj, "url");
        if (t_url < 0) t_url = fips_json_obj_get(json, toks, tok_count, obj, "path");
        int t_sha  = fips_json_obj_get(json, toks, tok_count, obj, "sha256");
        if (t_name < 0 || t_url < 0 || t_sha < 0) continue;

        pkg_entry_t e;
        memset(&e, 0, sizeof(e));
        char raw_url[256] = "";
        if (fips_json_unescape_str(json, &toks[t_name], e.name, sizeof(e.name)) != 0 ||
            !pkg_is_valid_name(e.name)) continue;
        if (t_ver >= 0) (void)fips_json_unescape_str(json, &toks[t_ver], e.version, sizeof(e.version));
        else fips_strlcpy(e.version, "1.0", sizeof(e.version));
        if (t_desc >= 0) (void)fips_json_unescape_str(json, &toks[t_desc], e.desc, sizeof(e.desc));
        if (fips_json_unescape_str(json, &toks[t_url], raw_url, sizeof(raw_url)) != 0) continue;
        if (fips_json_unescape_str(json, &toks[t_sha], e.sha256, sizeof(e.sha256)) != 0 ||
            !is_valid_sha256_hex(e.sha256)) continue;
        if (resolve_pkg_url(repo_url, raw_url, e.url, sizeof(e.url)) != 0) continue;
        for (char *p = e.desc; *p; p++) if (*p == '|' || (unsigned char)*p < 32) *p = ' ';
        if (strpbrk(e.version, "|\r\n")) continue;
        for (size_t j = 0; j < n; j++) if (strcasecmp(entries[j].name, e.name) == 0) return -1;
        entries[n++] = e;
    }
    *out_count = n;
    return 0;
}

static int load_installed(const char *root, pkg_installed_t *items, size_t *out_count) {
    char path[192];
    snprintf(path, sizeof(path), "%s/installed.cfg", root);
    *out_count = 0;
    uint8_t buf[4096];
    size_t len = 0;
    if (fips_read_file(path, buf, sizeof(buf) - 1, &len) != 0) return 0;
    buf[len] = '\0';
    char *cur = (char *)buf;
    while (*cur && *out_count < PKG_MAX_ITEMS) {
        char *eol = strchr(cur, '\n');
        if (eol) *eol = '\0';
        char *c1 = strchr(cur, '|');
        char *c2 = c1 ? strchr(c1 + 1, '|') : NULL;
        char *c3 = c2 ? strchr(c2 + 1, '|') : NULL;
        if (c1 && c2 && c3) {
            *c1 = '\0'; *c2 = '\0'; *c3 = '\0';
            pkg_installed_t *it = &items[*out_count];
            snprintf(it->path, sizeof(it->path), "%.127s/%.47s", root, cur);
            if (pkg_is_valid_name(cur) && is_valid_sha256_hex(c2 + 1) && strcmp(it->path, c3 + 1) == 0) {
                fips_strlcpy(it->name, cur, sizeof(it->name));
                fips_strlcpy(it->version, c1 + 1, sizeof(it->version));
                fips_strlcpy(it->sha256, c2 + 1, sizeof(it->sha256));
                (*out_count)++;
            }
        }
        if (!eol) break;
        cur = eol + 1;
    }
    return 0;
}

static int save_installed(const char *root, const pkg_installed_t *items, size_t count) {
    char path[192];
    snprintf(path, sizeof(path), "%s/installed.cfg", root);
    char buf[4096];
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        int n = snprintf(buf + pos, sizeof(buf) - pos, "%s|%s|%s|%s\n",
                         items[i].name, items[i].version, items[i].sha256, items[i].path);
        if (n <= 0 || (size_t)n >= sizeof(buf) - pos) return -1;
        pos += (size_t)n;
    }
    return fips_write_file(path, (const uint8_t *)buf, pos);
}

static void load_repo_url(const char *root, char *out, size_t cap) {
    char cfg[192];
    snprintf(cfg, sizeof(cfg), "%s/repo.cfg", root);
    uint8_t buf[256];
    size_t len = 0;
    if (fips_read_file(cfg, buf, sizeof(buf) - 1, &len) == 0 && len > 0) {
        buf[len] = '\0';
        while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r')) buf[--len] = '\0';
        if (strncasecmp((char *)buf, "https://", 8) == 0) {
            fips_strlcpy(out, (char *)buf, cap);
            return;
        }
    }
    fips_strlcpy(out, PKG_DEFAULT_REPO, cap);
}

int pkg_cmd_update(const char *repo_url, const char *ca_path) {
    char root[128];
    if (pkg_select_root(root, sizeof(root)) != 0) {
        fprintf(stderr, "[pkg] Error: sin almacenamiento escribible\n");
        return 1;
    }
    char url[256];
    if (repo_url && repo_url[0]) {
        if (fips_strlcpy(url, repo_url, sizeof(url)) >= sizeof(url)) return 1;
    }
    else load_repo_url(root, url, sizeof(url));

    if (strncasecmp(url, "https://", 8) != 0) {
        fprintf(stderr, "[pkg] Error: se requiere URL https:// (%s)\n", url);
        return 1;
    }

    uint8_t *body = malloc(16384);
    if (!body) return 1;
    fips_http_req_t req = {0};
    req.method = "GET";
    req.url = url;
    req.https_only = 1;
    req.ca_path = (ca_path && ca_path[0]) ? ca_path : NULL;
    req.timeout_ms = 5000;
    req.user_agent = "FipSOs-Pkg/9.3.1";

    fips_http_resp_t resp = {0};
    resp.body = body;
    resp.body_cap = 16383;
    int rc = fips_http_request(&req, &resp);
    if (rc != FIPS_HTTP_OK || resp.status_code != 200) {
        fprintf(stderr, "[pkg] Error HTTPS update (%d, HTTP %d, TLS %d)\n", rc, resp.status_code, resp.tls_err);
        free(body);
        return 1;
    }
    if (resp.final_url[0] && fips_strlcpy(url, resp.final_url, sizeof(url)) >= sizeof(url)) {
        free(body);
        return 1;
    }

    pkg_entry_t entries[PKG_MAX_ITEMS];
    size_t count = 0;
    if (parse_index_json((const char *)body, resp.body_len, url, entries, &count) != 0 || count == 0) {
        fprintf(stderr, "[pkg] Error: index.json invalido o vacio\n");
        free(body);
        return 1;
    }

    char idx_json[192], idx_cfg[192], repo_cfg[192];
    snprintf(idx_json, sizeof(idx_json), "%s/index.json", root);
    snprintf(idx_cfg, sizeof(idx_cfg), "%s/index.cfg", root);
    snprintf(repo_cfg, sizeof(repo_cfg), "%s/repo.cfg", root);
    char cfg_buf[PKG_MAX_ITEMS * sizeof(pkg_entry_t)];
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        int n = snprintf(cfg_buf + pos, sizeof(cfg_buf) - pos, "%s|%s|%s|%s|%s\n",
                         entries[i].name, entries[i].version, entries[i].desc, entries[i].url, entries[i].sha256);
        if (n < 0 || (size_t)n >= sizeof(cfg_buf) - pos) {
            free(body);
            return 1;
        }
        pos += (size_t)n;
    }
    int saved = fips_write_file(idx_json, body, resp.body_len) == 0 &&
        fips_write_file(repo_cfg, (const uint8_t *)url, strlen(url)) == 0 &&
        fips_write_file(idx_cfg, (const uint8_t *)cfg_buf, pos) == 0;
    free(body);
    if (!saved) {
        fprintf(stderr, "[pkg] Error guardando indice en %s\n", root);
        return 1;
    }
    printf("[pkg] Indice actualizado (%zu paquetes) en %s\n", count, root);
    return 0;
}

static int load_cached_index(const char *root, pkg_entry_t *entries, size_t *out_count) {
    char idx_json[192], repo_url[256];
    snprintf(idx_json, sizeof(idx_json), "%s/index.json", root);
    load_repo_url(root, repo_url, sizeof(repo_url));
    uint8_t *buf = malloc(16384);
    if (!buf) return -1;
    size_t len = 0;
    if (fips_read_file(idx_json, buf, 16383, &len) != 0) {
        free(buf);
        return -1;
    }
    buf[len] = '\0';
    int rc = parse_index_json((const char *)buf, len, repo_url, entries, out_count);
    free(buf);
    return rc;
}

int pkg_cmd_list(void) {
    char root[128];
    if (pkg_select_root(root, sizeof(root)) != 0) return 1;
    pkg_entry_t entries[PKG_MAX_ITEMS];
    size_t count = 0;
    if (load_cached_index(root, entries, &count) != 0) {
        printf("[pkg] Sin indice local. Ejecute: pkg update <https://...>\n");
        return 1;
    }
    pkg_installed_t inst[PKG_MAX_ITEMS];
    size_t icount = 0;
    load_installed(root, inst, &icount);
    for (size_t i = 0; i < count; i++) {
        int is_inst = 0;
        for (size_t j = 0; j < icount; j++) {
            if (strcmp(inst[j].name, entries[i].name) == 0) { is_inst = 1; break; }
        }
        printf("  %-20s v%-8s [%s] %s\n", entries[i].name, entries[i].version,
               is_inst ? "INSTALADO" : "DISPONIBLE", entries[i].desc);
    }
    return 0;
}

typedef struct {
    int fd;
    fips_sha256_ctx_t sha;
    size_t written;
} dl_sink_t;

static int write_all(int fd, const uint8_t *data, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, data, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        data += n;
        len -= (size_t)n;
    }
    return 0;
}

static int dl_sink_cb(const uint8_t *chunk, size_t len, void *ctx) {
    dl_sink_t *dl = (dl_sink_t *)ctx;
    if (write_all(dl->fd, chunk, len) != 0) return -1;
    fips_sha256_update(&dl->sha, chunk, len);
    dl->written += len;
    return 0;
}

static int publish_package(int src, const char *root, const char *dst) {
    if (lseek(src, 0, SEEK_SET) < 0) return -1;
    /* FipSOs FAT32 supports writes but has no rename operation. */
    int fat = strcmp(root, "/mnt/fat0/apps") == 0;
    char stage[192];
    snprintf(stage, sizeof(stage), "%s/.pkg-XXXXXX", root);
    int fd = fat ? open(dst, O_CREAT | O_WRONLY | O_TRUNC, 0755) : mkstemp(stage);
    if (fd < 0) return -1;
    uint8_t buf[2048];
    int rc = 0;
    for (;;) {
        ssize_t n = read(src, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n == 0) break;
        if (n < 0 || write_all(fd, buf, (size_t)n) != 0) { rc = -1; break; }
    }
    if (close(fd) != 0) rc = -1;
    if (!fat) {
        if (rc == 0 && (chmod(stage, 0755) != 0 || rename(stage, dst) != 0)) rc = -1;
        if (rc != 0) unlink(stage);
    }
    return rc;
}

int pkg_cmd_install(const char *name, const char *ca_path) {
    if (!pkg_is_valid_name(name)) {
        fprintf(stderr, "[pkg] Nombre invalido\n");
        return 1;
    }
    char root[128];
    if (pkg_select_root(root, sizeof(root)) != 0) return 1;
    pkg_entry_t entries[PKG_MAX_ITEMS];
    size_t count = 0;
    if (load_cached_index(root, entries, &count) != 0) {
        fprintf(stderr, "[pkg] Sin indice. Ejecute pkg update primero.\n");
        return 1;
    }
    const pkg_entry_t *found = NULL;
    for (size_t i = 0; i < count; i++) {
        if (strcmp(entries[i].name, name) == 0) { found = &entries[i]; break; }
    }
    if (!found) {
        fprintf(stderr, "[pkg] Paquete no encontrado: %s\n", name);
        return 1;
    }

    pkg_installed_t inst[PKG_MAX_ITEMS];
    size_t icount = 0;
    load_installed(root, inst, &icount);
    size_t slot = 0;
    while (slot < icount && strcmp(inst[slot].name, found->name) != 0) slot++;
    if (slot == PKG_MAX_ITEMS) {
        fprintf(stderr, "[pkg] Registro de instalacion lleno\n");
        return 1;
    }
    char tmp_path[] = "/tmp/pkg_XXXXXX";
    char dst_path[192];
    snprintf(dst_path, sizeof(dst_path), "%s/%s", root, found->name);

    int fd = mkstemp(tmp_path);
    if (fd < 0) {
        fprintf(stderr, "[pkg] Error creando %s\n", tmp_path);
        return 1;
    }

    dl_sink_t dl = {0};
    dl.fd = fd;
    fips_sha256_init(&dl.sha);
    fips_http_req_t req = {0};
    req.method = "GET";
    req.url = found->url;
    req.https_only = 1;
    req.ca_path = (ca_path && ca_path[0]) ? ca_path : NULL;
    req.timeout_ms = 5000;
    req.max_response_bytes = 2U * 1024U * 1024U;
    req.user_agent = "FipSOs-Pkg/9.3.1";

    int status = 0, tls_err = 0;
    int rc = fips_http_stream(&req, dl_sink_cb, &dl, &status, &tls_err);
    if (rc != FIPS_HTTP_OK || status != 200 || dl.written == 0) {
        fprintf(stderr, "[pkg] Descarga fallida (%d, HTTP %d, TLS %d)\n", rc, status, tls_err);
        goto cleanup;
    }

    uint8_t digest[32];
    char got_hex[65];
    fips_sha256_final(&dl.sha, digest);
    sha256_to_hex(digest, got_hex);
    if (strcasecmp(got_hex, found->sha256) != 0) {
        fprintf(stderr, "[pkg] SHA256_MISMATCH esperado=%s obtenido=%s (archivo eliminado)\n",
                found->sha256, got_hex);
        goto cleanup;
    }

    if (publish_package(fd, root, dst_path) != 0) {
        fprintf(stderr, "[pkg] Error instalando en %s\n", dst_path);
        goto cleanup;
    }
    fips_strlcpy(inst[slot].name, found->name, sizeof(inst[slot].name));
    fips_strlcpy(inst[slot].version, found->version, sizeof(inst[slot].version));
    fips_strlcpy(inst[slot].sha256, got_hex, sizeof(inst[slot].sha256));
    fips_strlcpy(inst[slot].path, dst_path, sizeof(inst[slot].path));
    if (save_installed(root, inst, icount + (slot == icount)) != 0) {
        fprintf(stderr, "[pkg] Error guardando registro de instalacion\n");
        goto cleanup;
    }
    printf("[pkg] Instalado %s (%zu B) SHA256=%s OK en %s\n", found->name, dl.written, got_hex, dst_path);
    close(fd);
    unlink(tmp_path);
    return 0;

cleanup:
    close(fd);
    unlink(tmp_path);
    return 1;
}

int pkg_cmd_remove(const char *name) {
    if (!pkg_is_valid_name(name)) return 1;
    char root[128];
    if (pkg_select_root(root, sizeof(root)) != 0) return 1;
    pkg_installed_t inst[PKG_MAX_ITEMS];
    size_t icount = 0;
    load_installed(root, inst, &icount);
    int removed = 0;
    for (size_t i = 0; i < icount; i++) {
        if (strcmp(inst[i].name, name) == 0) {
            if (unlink(inst[i].path) != 0 && errno != ENOENT) return 1;
            memmove(&inst[i], &inst[i + 1], (icount - i - 1) * sizeof(inst[0]));
            icount--;
            removed = 1;
            break;
        }
    }
    if (!removed) {
        fprintf(stderr, "[pkg] No instalado: %s\n", name);
        return 1;
    }
    if (save_installed(root, inst, icount) != 0) return 1;
    printf("[pkg] Eliminado %s\n", name);
    return 0;
}

int pkg_cmd_verify(const char *name) {
    if (!pkg_is_valid_name(name)) return 1;
    char root[128];
    if (pkg_select_root(root, sizeof(root)) != 0) return 1;
    pkg_installed_t inst[PKG_MAX_ITEMS];
    size_t icount = 0;
    load_installed(root, inst, &icount);
    for (size_t i = 0; i < icount; i++) {
        if (strcmp(inst[i].name, name) == 0) {
            char got[65];
            if (pkg_sha256_file(inst[i].path, got) != 0) {
                fprintf(stderr, "[pkg] Archivo faltante: %s\n", inst[i].path);
                return 1;
            }
            if (strcasecmp(got, inst[i].sha256) != 0) {
                fprintf(stderr, "[pkg] VERIFY_FAIL %s\n", name);
                return 1;
            }
            printf("[pkg] VERIFY_OK %s SHA256=%s\n", name, got);
            return 0;
        }
    }
    fprintf(stderr, "[pkg] No instalado: %s\n", name);
    return 1;
}
