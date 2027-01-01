/*
 * FipSOs v10.19.0 - fips_pkg_main.c
 * Real x86_64 musl / Alpine .apk package manager (/bin/fips_pkg)
 * Respects Live RO: installs to /mnt/usb0/fips_apps (USB RW) or /tmp/fips_apps (RAM).
 */

#include "fips_pkg.h"

#include <stdio.h>
#include <string.h>

static void print_usage(void) {
    printf("FipSOs v10.19.0 - Gestor de paquetes musl/Alpine (/bin/fips_pkg)\n");
    printf("Uso:\n");
    printf("  fips_pkg update [--repo <url>] [--ephemeral] [--ca <pem>]\n");
    printf("  fips_pkg search <termino> [--ephemeral]\n");
    printf("  fips_pkg install <paquete> [--repo <url>] [--ephemeral] [--ca <pem>]\n");
    printf("  fips_pkg list [--ephemeral]\n");
    printf("  fips_pkg run [--ephemeral] <comando> [args...]\n");
    printf("  fips_pkg remove <paquete> [--ephemeral]\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    const char *sub = argv[1];
    if (strcmp(sub, "-h") == 0 || strcmp(sub, "--help") == 0) {
        print_usage();
        return 0;
    }

    int ephemeral = 0;
    const char *repo_url = NULL;
    const char *ca_path = NULL;
    const char *override_root = NULL;

    if (strcmp(sub, "run") == 0) {
        int idx = 2;
        while (idx < argc) {
            if (strcmp(argv[idx], "--ephemeral") == 0) { ephemeral = 1; idx++; }
            else if (strcmp(argv[idx], "--root") == 0 && idx + 1 < argc) { override_root = argv[idx + 1]; idx += 2; }
            else if (!strcmp(argv[idx], "--")) { ++idx; break; }
            else if (argv[idx][0] == '-') return 1;
            else break;
        }
        if ((override_root && !*override_root) || idx >= argc) {
            print_usage();
            return 1;
        }
        return fips_pkg_cmd_run(ephemeral, override_root, argc - idx, argv + idx);
    }

    const char *pos_arg = NULL;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--ephemeral") == 0) {
            ephemeral = 1;
        } else if (strcmp(argv[i], "--repo") == 0 && i + 1 < argc) {
            repo_url = argv[++i];
        } else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) {
            ca_path = argv[++i];
        } else if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            override_root = argv[++i];
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "[fips_pkg] Opcion desconocida: %s\n", argv[i]);
            return 1;
        } else if (!pos_arg) {
            pos_arg = argv[i];
        } else return 1;
    }

    if (override_root && !*override_root) return 1;
    if (strcmp(sub, "update") == 0) {
        return fips_pkg_cmd_update(ephemeral, override_root, repo_url, ca_path);
    }
    if (strcmp(sub, "search") == 0) {
        if (!pos_arg) { print_usage(); return 1; }
        return fips_pkg_cmd_search(ephemeral, override_root, pos_arg);
    }
    if (strcmp(sub, "install") == 0) {
        if (!pos_arg) { print_usage(); return 1; }
        return fips_pkg_cmd_install(ephemeral, override_root, pos_arg, repo_url, ca_path);
    }
    if (strcmp(sub, "list") == 0) {
        return fips_pkg_cmd_list(ephemeral, override_root);
    }
    if (strcmp(sub, "remove") == 0) {
        if (!pos_arg) { print_usage(); return 1; }
        return fips_pkg_cmd_remove(ephemeral, override_root, pos_arg);
    }

    fprintf(stderr, "[fips_pkg] Subcomando desconocido: %s\n", sub);
    print_usage();
    return 1;
}
