#ifndef WEB_URL_H
#define WEB_URL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    char scheme[16];
    char host[256];
    uint16_t port;
    char path[512];
    char query[256];
    char fragment[128];
    int is_https;
    int is_file;
    int is_about;
} web_url_t;

/* Parses http://, https://, file://, or about: URLs into structured fields. */
int web_url_parse(const char *url, web_url_t *out);

/* Resolves relative, root-relative, scheme-relative, or absolute URL against base. */
int web_url_resolve(const web_url_t *base, const char *rel, char *out, size_t out_cap);

/* Formats a web_url_t back into a normalized URL string. */
int web_url_format(const web_url_t *u, char *out, size_t out_cap);

/* Percent-encodes src for application/x-www-form-urlencoded GET queries. */
size_t web_url_encode(const char *src, char *dst, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* WEB_URL_H */
