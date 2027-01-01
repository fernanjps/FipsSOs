#ifndef FIPS_PKG_H
#define FIPS_PKG_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define FIPS_PKG_DEFAULT_REPO      "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64"
#define FIPS_PKG_USB_MOUNT         "/mnt/usb0"
#define FIPS_PKG_USB_ROOT          "/mnt/usb0/fips_apps"
#define FIPS_PKG_RAM_ROOT          "/tmp/fips_apps"

#define FIPS_PKG_MAX_APK_BYTES     (16U * 1024U * 1024U)
#define FIPS_PKG_MAX_MEMBER_BYTES  (24U * 1024U * 1024U)
#define FIPS_PKG_MAX_INDEX_COMP    (4U * 1024U * 1024U)
#define FIPS_PKG_MAX_FILES         2048
#define FIPS_PKG_MAX_INSTALLED     256
#define FIPS_PKG_MAX_DEP_DEPTH     8

#define FIPS_PKG_OK                0
#define FIPS_PKG_ERR_ARG          -1
#define FIPS_PKG_ERR_IO           -2
#define FIPS_PKG_ERR_NET          -3
#define FIPS_PKG_ERR_DIGEST       -4
#define FIPS_PKG_ERR_TRAVERSAL    -5
#define FIPS_PKG_ERR_FORMAT       -6
#define FIPS_PKG_ERR_NOTFOUND     -7
#define FIPS_PKG_ERR_RO           -8

typedef struct {
    char path[128];
    char origin[16];
    int  is_usb;
} fips_pkg_root_t;

typedef struct {
    char     name[64];
    char     version[64];
    char     arch[24];
    char     checksum[96];
    char     desc[160];
    char     deps[256];
    char     provides[256];
    uint64_t size;
    uint64_t installed_size;
} fips_pkg_meta_t;

typedef struct {
    char     name[64];
    char     version[64];
    char     sha256[65];
    uint64_t size;
    char     gui_title[32];
    char     gui_exec[96];
    char     gui_kw[96];
} fips_pkg_inst_t;

typedef struct {
    char  **files;
    size_t  file_count;
    size_t  file_cap;
    char  **created_dirs;
    size_t  dir_count;
    size_t  dir_cap;
    char    gui_title[32];
    char    gui_exec[96];
    char    gui_kw[96];
    int     is_gui;
} fips_pkg_extract_res_t;

/* A writer holds an exclusive staging directory on the target filesystem. */
typedef struct {
    const char *root;
    char stage[160];
    char **moved;
    size_t count, capacity;
} pkg_txn_t;
int pkg_txn_begin(pkg_txn_t *tx, const char *root);
int pkg_txn_move(pkg_txn_t *tx, const char *rel, int publish);
int pkg_txn_end(pkg_txn_t *tx, int commit);
int pkg_txn_store(pkg_txn_t *tx, const fips_pkg_inst_t *items, size_t n);
int pkg_write_new(const char *path, const void *data, size_t len);
int pkg_decimal(const char *s, uint64_t *value);
FILE *pkg_open_record(const char *path);

/* fips_pkg_store.c */
int  fips_pkg_valid_name(const char *name);
int  fips_pkg_is_protected_internal(const char *path);
int  fips_pkg_usb_mount_line(const char *line);
int  fips_pkg_select_root(int ephemeral, const char *override_root, fips_pkg_root_t *out);
int  fips_pkg_ensure_layout(const fips_pkg_root_t *root);
int  fips_pkg_mkdir_p(const char *path, unsigned mode);
int  pkg_make_payload_dirs(const char *path, fips_pkg_extract_res_t *res);
void fips_pkg_sync_if_usb(const fips_pkg_root_t *root);
int  fips_pkg_db_load(const char *root_path, fips_pkg_inst_t *items, size_t cap, size_t *out_count);
int  fips_pkg_db_save(const char *root_path, const fips_pkg_inst_t *items, size_t count);
int  fips_pkg_manifest_save(const char *root_path, const char *pkg_name,
                            char *const *files, size_t file_count);
int  fips_pkg_write_desktop_manifest(const char *root_path, const fips_pkg_inst_t *items, size_t count);
int  fips_pkg_cmd_list(int ephemeral, const char *override_root);
int  fips_pkg_cmd_remove(int ephemeral, const char *override_root, const char *pkg_name);

/* fips_pkg_verify.c */
int  fips_pkg_inflate_gzip_member(const uint8_t *src, size_t src_len,
                                  uint8_t **out_buf, size_t *out_len,
                                  size_t *consumed, size_t max_out);
int  fips_pkg_verify_apk_digest(const uint8_t *apk, size_t apk_len,
                                const char *expected_checksum, uint64_t expected_size,
                                char out_sha256_hex[65]);

/* One checked iterator shared by APK extraction, APKINDEX and control metadata. */
typedef struct {
    char path[260], link[260], type;
    const uint8_t *data;
    size_t size;
    unsigned mode;
} fips_tar_entry_t;
int fips_tar_next(const uint8_t *tar, size_t len, size_t *off, fips_tar_entry_t *e);
int fips_pkg_check_parents(const char *path);
int fips_pkg_payload_path(const char *rel);
void fips_pkg_rollback(const char *root, const fips_pkg_extract_res_t *res);

/* fips_pkg_tar.c */
void fips_pkg_extract_res_free(fips_pkg_extract_res_t *res);
int  fips_pkg_validate_relpath(const char *raw, char *clean, size_t cap);
int  fips_pkg_validate_link_target(const char *entry_rel, const char *target);
int  fips_pkg_extract_apk(const uint8_t *apk, size_t apk_len, const char *root_dir,
                          fips_pkg_extract_res_t *res);
int  fips_pkg_extract_targz_member(const uint8_t *tgz, size_t tgz_len, const char *target_name,
                                   uint8_t **out_data, size_t *out_len, size_t max_bytes);

/* fips_pkg_index.c */
int  fips_pkg_parse_stanza(const char *text, fips_pkg_meta_t *meta);
int  fips_pkg_index_lookup(const char *index_path, const char *pkg_name, fips_pkg_meta_t *out);
int  fips_pkg_index_lookup_provider(const char *index_path, const char *dep_tok, fips_pkg_meta_t *out);
int  fips_pkg_index_search(const char *index_path, const char *term);
int  fips_pkg_cmd_update(int ephemeral, const char *override_root, const char *repo_url, const char *ca_path);
int  fips_pkg_cmd_search(int ephemeral, const char *override_root, const char *term);
int  fips_pkg_cmd_install(int ephemeral, const char *override_root, const char *pkg_name,
                          const char *repo_url, const char *ca_path);

/* fips_pkg_run.c */
int  fips_pkg_cmd_run(int ephemeral, const char *override_root, int argc, char **argv);

#endif /* FIPS_PKG_H */
