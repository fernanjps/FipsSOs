/*
 * FipSOs v9.3 - fips_cc.c
 * Native C compiler wrapper (`/bin/fips-cc`) invoking `/bin/tcc` preconfigured
 * with `/usr/include/fipsos` and `-lfips_sdk` for instant Ring 3 SDK development.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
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

    int has_out = 0;
    const char *first_c = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-o") == 0) {
            has_out = 1;
        } else if (!first_c && argv[i][0] != '-') {
            first_c = argv[i];
        }
    }

    char default_out[256];
    default_out[0] = '\0';
    if (!has_out) {
        if (first_c) {
            size_t len = strlen(first_c);
            const char *dot = strrchr(first_c, '.');
            size_t stem = (dot && dot > first_c) ? (size_t)(dot - first_c) : len;
            if (stem + 5U < sizeof(default_out)) {
                memcpy(default_out, first_c, stem);
                memcpy(default_out + stem, ".elf", 5U);
            }
        }
        if (!default_out[0]) {
            strcpy(default_out, "a.out");
        }
    }

    const char *tcc_argv[64];
    int n = 0;
    tcc_argv[n++] = "/bin/tcc";
    tcc_argv[n++] = "-I/usr/include/fipsos";
    for (int i = 1; i < argc && n < 56; i++) {
        tcc_argv[n++] = argv[i];
    }
    if (!has_out) {
        tcc_argv[n++] = "-o";
        tcc_argv[n++] = default_out;
    }
    tcc_argv[n++] = "-lfips_sdk";
    tcc_argv[n] = NULL;

    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "[fips-cc] Error en fork()\n");
        return 1;
    }
    if (pid == 0) {
        execve("/bin/tcc", (char *const *)tcc_argv, NULL);
        fprintf(stderr, "[fips-cc] Error ejecutando /bin/tcc\n");
        _exit(127);
    }

    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        fprintf(stderr, "[fips-cc] Error esperando a /bin/tcc\n");
        return 1;
    }
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    return 1;
}
