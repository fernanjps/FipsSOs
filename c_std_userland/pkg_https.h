#ifndef PKG_HTTPS_H
#define PKG_HTTPS_H

#include <stddef.h>

#define PKG_MAX_ITEMS 16

typedef struct {
    char name[48];
    char version[24];
    char desc[96];
    char url[256];
    char sha256[65];
} pkg_entry_t;

typedef struct {
    char name[48];
    char version[24];
    char sha256[65];
    char path[192];
} pkg_installed_t;

int pkg_select_root(char *root, size_t cap);
int pkg_is_valid_name(const char *name);
int pkg_sha256_file(const char *path, char hex_out[65]);

int pkg_cmd_update(const char *repo_url, const char *ca_path);
int pkg_cmd_list(void);
int pkg_cmd_install(const char *name, const char *ca_path);
int pkg_cmd_remove(const char *name);
int pkg_cmd_verify(const char *name);

#endif /* PKG_HTTPS_H */
