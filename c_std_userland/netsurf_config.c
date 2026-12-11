#include "netsurf_config.h"

#include <string.h>

static int set_field(char *dest, size_t capacity, const char *value) {
    size_t n = 0;
    while (value[n]) {
        unsigned char ch = (unsigned char)value[n];
        if (n + 1 == capacity || ch < 32 || ch == 127) return 0;
        n++;
    }
    if (!n) return 0;
    memcpy(dest, value, n + 1);
    return 1;
}

static int set_url(struct netsurf_config *config, const char *value) {
    return value[0] != '-' && set_field(config->url, sizeof(config->url), value);
}

int netsurf_config_args(struct netsurf_config *config, int argc, char *const argv[]) {
    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *ca = NULL;
        if (!strcmp(arg, "--ca")) {
            if (++i == argc) return 0;
            ca = argv[i];
        } else if (!strncmp(arg, "--ca=", 5)) {
            ca = arg + 5;
        } else if (config->url[0] || !set_url(config, arg)) {
            return 0;
        }
        if (ca && !set_field(config->ca_host, sizeof(config->ca_host), ca)) return 0;
    }
    return 1;
}

int netsurf_config_read(struct netsurf_config *config, FILE *stream) {
    char line[sizeof(config->url) + 5];
    for (;;) {
        size_t len = 0;
        int invalid = 0;
        int ch;
        while ((ch = fgetc(stream)) != EOF && ch != '\n') {
            if (ch == '\0' || len == sizeof(line) - 1) invalid = 1;
            if (!invalid) line[len++] = (char)ch;
        }
        if (!invalid && len) {
            if (line[len - 1] == '\r') len--;
            line[len] = '\0';
            if (!config->url[0] && !strncmp(line, "url=", 4)) {
                (void)set_url(config, line + 4);
            } else if (!config->ca_host[0] && !strncmp(line, "ca=", 3)) {
                (void)set_field(config->ca_host, sizeof(config->ca_host), line + 3);
            }
        }
        if (ch == EOF) return !ferror(stream);
    }
}

int netsurf_config_env(struct netsurf_config *config, const char *url, const char *ca) {
    if (!config->url[0] && !set_url(config, url && *url ? url : NETSURF_DEFAULT_URL)) return 0;
    if (!config->ca_host[0] && ca && *ca
        && !set_field(config->ca_host, sizeof(config->ca_host), ca)) {
        return 0;
    }
    return 1;
}
