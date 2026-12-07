#include "fips_http.h"

#include <stdio.h>
#include <string.h>

static int stdout_sink(const uint8_t *chunk, size_t len, void *ctx) {
    (void)ctx;
    return fwrite(chunk, 1, len, stdout) == len ? 0 : -1;
}

int main(int argc, char **argv) {
    const char *ca_path = NULL;
    const char *url = NULL;
    int insecure = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) {
            ca_path = argv[++i];
        } else if (strcmp(argv[i], "--insecure") == 0) {
            insecure = 1;
        } else if (argv[i][0] != '-') {
            url = argv[i];
        } else {
            fprintf(stderr, "Usage: fips_fetch [--ca <pem>] [--insecure] <http|https://url>\n");
            return 2;
        }
    }
    if (!url) {
        fprintf(stderr, "Usage: fips_fetch [--ca <pem>] [--insecure] <http|https://url>\n");
        return 2;
    }

    fips_http_req_t req;
    memset(&req, 0, sizeof(req));
    req.method = "GET";
    req.url = url;
    req.ca_path = ca_path;
    req.insecure = insecure;
    req.user_agent = "fips_fetch/9.1.1";

    int status = 0;
    int tls_err = 0;
    int rc = fips_http_stream(&req, stdout_sink, NULL, &status, &tls_err);
    if (fflush(stdout) != 0 && rc == FIPS_HTTP_OK) {
        rc = FIPS_HTTP_ERR_PROTO;
    }
    if (rc != FIPS_HTTP_OK) {
        if (rc == FIPS_HTTP_ERR_TLS_CERT || rc == FIPS_HTTP_ERR_TLS_IO) {
            fprintf(stderr, "[fips_fetch] TLS 1.3 handshake failed (err=%d)\n", tls_err);
            return rc == FIPS_HTTP_ERR_TLS_CERT ? 2 : 3;
        }
        if (rc == FIPS_HTTP_ERR_ARG) {
            fprintf(stderr, "[fips_fetch] Invalid request (rc=%d)\n", rc);
            return 2;
        }
        fprintf(stderr, "[fips_fetch] Invalid or incomplete HTTP response (rc=%d)\n", rc);
        return 3;
    }
    return status < 300 ? 0 : 1;
}
