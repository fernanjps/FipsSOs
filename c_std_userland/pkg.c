/*
 * FipSOs - pkg.c
 * Verified HTTPS Package Manager (/bin/pkg.elf)
 */

#include "pkg_https.h"

#include <stdio.h>
#include <string.h>

static void print_usage(void) {
    printf("Uso:\n");
    printf("  pkg update [url_index_json] [--ca <ruta>]\n");
    printf("  pkg list\n");
    printf("  pkg install <nombre> [--ca <ruta>]\n");
    printf("  pkg verify <nombre>\n");
    printf("  pkg remove <nombre>\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    const char *cmd = argv[1];
    const char *arg = NULL;
    const char *ca_path = NULL;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) {
            ca_path = argv[++i];
        } else if (!arg) {
            arg = argv[i];
        }
    }

    if (strcmp(cmd, "update") == 0) {
        return pkg_cmd_update(arg, ca_path);
    }
    if (strcmp(cmd, "list") == 0) {
        return pkg_cmd_list();
    }
    if (strcmp(cmd, "install") == 0) {
        if (!arg) {
            print_usage();
            return 1;
        }
        return pkg_cmd_install(arg, ca_path);
    }
    if (strcmp(cmd, "remove") == 0) {
        if (!arg) {
            print_usage();
            return 1;
        }
        return pkg_cmd_remove(arg);
    }
    if (strcmp(cmd, "verify") == 0) {
        if (!arg) {
            print_usage();
            return 1;
        }
        return pkg_cmd_verify(arg);
    }

    print_usage();
    return 1;
}
