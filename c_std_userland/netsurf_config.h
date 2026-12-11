#ifndef NETSURF_CONFIG_H
#define NETSURF_CONFIG_H

#include <stdio.h>

#define NETSURF_DEFAULT_URL "https://www.netsurf-browser.org/"

struct netsurf_config {
    char url[256];
    char ca_host[192];
};

int netsurf_config_args(struct netsurf_config *config, int argc, char *const argv[]);
int netsurf_config_read(struct netsurf_config *config, FILE *stream);
int netsurf_config_env(struct netsurf_config *config, const char *url, const char *ca);

#endif
