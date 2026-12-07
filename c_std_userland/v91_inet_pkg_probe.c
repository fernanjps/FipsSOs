/*
 * FipSOs v9.1 Probe:
 *   1. Loads /etc/ssl/certs/ca-bundle.pem (real Root CA bundle)
 *   2. Fetches HTTPS URL over TLS 1.3 (AES-128-GCM + ECDSA P-256 + 3-cert chain + gzip)
 *   3. Rejects tampered/untrusted ECDSA certificate
 *   4. Exercises /bin/pkg.elf (update, list, install, verify, exec, corrupt SHA-256 reject)
 */

#include "fips_http.h"
#include "x509_verify.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int run_cmd(char *const argv[]) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execv(argv[0], argv);
        _exit(127);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) < 0) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static const char *find_installed_bin(const char *name, char *buf, size_t cap) {
    static const char *const roots[] = { "/mnt/fat0/apps", "/mnt/ext2/apps", "/tmp/apps" };
    for (size_t i = 0; i < 3; i++) {
        snprintf(buf, cap, "%s/%s", roots[i], name);
        if (access(buf, X_OK) == 0) return buf;
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "Uso: %s <https_gzip_url> <bad_tls_url> <repo_index_url> <ca_pem>\n", argv[0]);
        return 1;
    }
    const char *gzip_url = argv[1];
    const char *bad_url  = argv[2];
    const char *repo_url = argv[3];
    const char *ca_pem   = argv[4];

    /* 1. Verify Root CA bundle in initramfs */
    fips_ca_store_t *store = calloc(1, sizeof(*store));
    if (!store) return 1;
    if (fips_ca_store_load_pem_file(store, "/etc/ssl/certs/ca-bundle.pem") != 0 || store->count < 8u) {
        fprintf(stderr, "[v91_probe] FAIL: ca-bundle.pem count=%zu\n", store->count);
        free(store);
        return 1;
    }
    printf("[v91_probe] CA_BUNDLE_OK count=%zu\n", store->count);
    free(store);

    /* 2. HTTPS TLS 1.3 (AES-128-GCM + ECDSA P-256 + intermediate + gzip) */
    uint8_t *body = malloc(65536);
    if (!body) return 1;
    fips_http_req_t req = {0};
    req.method = "GET";
    req.url = gzip_url;
    req.ca_path = ca_pem;
    req.timeout_ms = 5000;
    fips_http_resp_t resp = {0};
    resp.body = body;
    resp.body_cap = 65535;
    int rc = fips_http_request(&req, &resp);
    if (rc != FIPS_HTTP_OK || resp.status_code != 200 ||
        strstr((const char *)body, "FIPSOS_V91_GZIP_ECDSA_GCM_OK") == NULL) {
        fprintf(stderr, "[v91_probe] FAIL: gzip HTTPS rc=%d status=%d tls=%d len=%zu\n",
                rc, resp.status_code, resp.tls_err, resp.body_len);
        free(body);
        return 1;
    }
    printf("[v91_probe] HTTPS_ECDSA_GCM_GZIP_OK bytes=%zu\n", resp.body_len);

    /* 3. Reject untrusted/tampered ECDSA cert */
    fips_http_req_t bad_req = {0};
    bad_req.method = "GET";
    bad_req.url = bad_url;
    bad_req.ca_path = ca_pem;
    bad_req.timeout_ms = 5000;
    fips_http_resp_t bad_resp = {0};
    bad_resp.body = body;
    bad_resp.body_cap = 65535;
    int bad_rc = fips_http_request(&bad_req, &bad_resp);
    free(body);
    if (bad_rc != FIPS_HTTP_ERR_TLS_CERT) {
        fprintf(stderr, "[v91_probe] FAIL: expected TLS_CERT error, got %d\n", bad_rc);
        return 1;
    }
    printf("[v91_probe] BAD_ECDSA_REJECTED_OK\n");

    /* 4. pkg update, list, install valid, verify, exec, reject corrupt */
    char *const upd_av[] = { "/bin/pkg.elf", "update", (char *)repo_url, "--ca", (char *)ca_pem, NULL };
    if (run_cmd(upd_av) != 0) { fprintf(stderr, "[v91_probe] FAIL: pkg update\n"); return 1; }

    char *const lst_av[] = { "/bin/pkg.elf", "list", NULL };
    if (run_cmd(lst_av) != 0) { fprintf(stderr, "[v91_probe] FAIL: pkg list\n"); return 1; }

    char *const ins_av[] = { "/bin/pkg.elf", "install", "sample_tool.elf", "--ca", (char *)ca_pem, NULL };
    if (run_cmd(ins_av) != 0) { fprintf(stderr, "[v91_probe] FAIL: pkg install sample_tool.elf\n"); return 1; }

    char *const ver_av[] = { "/bin/pkg.elf", "verify", "sample_tool.elf", NULL };
    if (run_cmd(ver_av) != 0) { fprintf(stderr, "[v91_probe] FAIL: pkg verify\n"); return 1; }

    char bin_path[192];
    if (!find_installed_bin("sample_tool.elf", bin_path, sizeof(bin_path))) {
        fprintf(stderr, "[v91_probe] FAIL: sample_tool.elf missing\n");
        return 1;
    }
    char *const run_av[] = { bin_path, NULL };
    if (run_cmd(run_av) != 0) { fprintf(stderr, "[v91_probe] FAIL: exec installed sample_tool.elf\n"); return 1; }
    printf("[v91_probe] PKG_INSTALL_VERIFY_EXEC_OK\n");

    char *const bad_ins[] = { "/bin/pkg.elf", "install", "corrupt.elf", "--ca", (char *)ca_pem, NULL };
    if (run_cmd(bad_ins) == 0) {
        fprintf(stderr, "[v91_probe] FAIL: corrupt.elf should have been rejected\n");
        return 1;
    }
    char corrupt_path[192];
    if (find_installed_bin("corrupt.elf", corrupt_path, sizeof(corrupt_path)) != NULL) {
        fprintf(stderr, "[v91_probe] FAIL: corrupt.elf left on disk\n");
        return 1;
    }
    printf("[v91_probe] PKG_CORRUPT_REJECTED_OK\n");
    printf("[v91_probe] V91_PROBE_PASS\n");
    fflush(stdout);
    return 0;
}
