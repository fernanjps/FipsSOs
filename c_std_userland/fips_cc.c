/*
 * FipSOs v9.3.1 - fips_cc.c
 * Native C compiler wrapper (`/bin/fips-cc`) invoking `/bin/tcc` preconfigured
 * with `/usr/include/fipsos` and `-lfips_sdk` for instant Ring 3 SDK development.
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void print_usage(void) {
    printf("Uso: fips-cc <archivo.c> [-o salida.elf] [opciones tcc...]\n"
           "Ejemplo: fips-cc /usr/share/examples/hello_sdk.c -o /tmp/hello.elf\n");
}

int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        print_usage();
        return (argc < 2) ? 1 : 0;
    }

    char *tcc_argv[65];
    /* execve accepts up to 64 entries, including injected options. */
    if (argc > 59) {
        fprintf(stderr, "[fips-cc] Demasiados argumentos.\n");
        return 1;
    }
    int has_out = 0, compile_only = 0, preprocess = 0;
    const char *first_c = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-o") == 0) {
            if (i + 1 == argc || !argv[i + 1][0] || argv[i + 1][0] == '-') {
                fprintf(stderr, "[fips-cc] Falta el archivo de salida de -o.\n");
                return 1;
            }
            has_out = 1;
            ++i;
        } else if (strcmp(argv[i], "-I") == 0 || strcmp(argv[i], "-L") == 0 ||
                   strcmp(argv[i], "-D") == 0 || strcmp(argv[i], "-U") == 0 ||
                   strcmp(argv[i], "-include") == 0 || strcmp(argv[i], "-isystem") == 0) {
            if (i + 1 < argc) ++i;
        } else if (strcmp(argv[i], "-c") == 0 || strcmp(argv[i], "-r") == 0) {
            compile_only = 1;
        } else if (strcmp(argv[i], "-E") == 0 || strcmp(argv[i], "-run") == 0) {
            preprocess = strcmp(argv[i], "-E") == 0;
            has_out = 1;
            if (!preprocess) break;
        } else if (!first_c && argv[i][0] != '-') {
            first_c = argv[i];
        }
    }

    char default_out[256];
    default_out[0] = '\0';
    if (!has_out && !compile_only) {
        if (first_c) {
            const char *base = strrchr(first_c, '/');
            base = base ? base + 1 : first_c;
            const char *dot = strrchr(base, '.');
            size_t stem = (dot && dot > base) ? (size_t)(dot - base) : strlen(base);
            if (stem + sizeof(".elf") <= sizeof(default_out)) {
                memcpy(default_out, base, stem);
                memcpy(default_out + stem, ".elf", 5U);
            }
        }
        if (!default_out[0]) {
            strcpy(default_out, "a.out");
        }
    }

    int n = 0;
    tcc_argv[n++] = "/bin/tcc";
    tcc_argv[n++] = "-I/usr/include/fipsos";
    for (int i = 1; i < argc; i++) {
        if (!compile_only && !preprocess && strcmp(argv[i], "-run") == 0) {
            tcc_argv[n++] = "-lfips_sdk";
            compile_only = 1; /* The remaining arguments belong to tcc -run. */
        }
        tcc_argv[n++] = argv[i];
    }
    if (default_out[0]) {
        tcc_argv[n++] = "-o";
        tcc_argv[n++] = default_out;
    }
    if (!compile_only && !preprocess) tcc_argv[n++] = "-lfips_sdk";
    tcc_argv[n] = NULL;

    execv(tcc_argv[0], tcc_argv);
    perror("[fips-cc] /bin/tcc");
    return 127;
}
