#ifndef FIPS_HTTP_H
#define FIPS_HTTP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FIPS_HTTP_OK            0
#define FIPS_HTTP_ERR_ARG      -1
#define FIPS_HTTP_ERR_CONNECT  -2
#define FIPS_HTTP_ERR_TLS_CERT -3
#define FIPS_HTTP_ERR_TLS_IO   -4
#define FIPS_HTTP_ERR_PROTO    -5
#define FIPS_HTTP_ERR_OVERFLOW -6
#define FIPS_HTTP_ERR_DNS_TIMEOUT  -7
#define FIPS_HTTP_ERR_DNS_NXDOMAIN -8
#define FIPS_HTTP_ERR_NET_ROUTE    -9

typedef struct {
    const char *method;       /* "GET" (default if NULL) or "POST" */
    const char *url;          /* http:// or https:// hostname or IPv4 literal URL */
    const char *ca_path;      /* Optional CA PEM path for https:// */
    int insecure;             /* 0 = verify CA/SAN, 1 = skip verification */
    const char *content_type; /* Optional Content-Type for POST */
    const char *extra_headers;/* Optional CRLF-terminated fields, stripped on cross-origin redirects */
    const void *body;         /* Optional request body */
    size_t body_len;          /* Request body length */
    uint32_t timeout_ms;      /* Connect and receive timeouts in ms (0 = default 5000) */
    size_t max_response_bytes;/* Optional cap (0 = body_cap or unlimited stream) */
    const char *user_agent;   /* Optional User-Agent string */
    int max_redirects;        /* 0 = default 5, <0 = disable redirects */
    char *final_url_buf;      /* Optional buffer for final URL after redirects */
    size_t final_url_cap;
    char *content_type_buf;   /* Optional buffer for Content-Type */
    size_t content_type_cap;
    int *out_redirects;       /* Optional redirect hop count output */
    int https_only;           /* Require HTTPS for the initial URL and every redirect */
} fips_http_req_t;

typedef struct {
    int status_code;
    size_t body_len;
    size_t body_cap;
    uint8_t *body;
    int tls_err;
    char content_type[64];
    char final_url[512];
    int redirects;
} fips_http_resp_t;

typedef int (*fips_http_sink_fn)(const uint8_t *chunk, size_t len, void *ctx);

int fips_http_parse_url(const char *url, int *is_https, char *host, size_t host_cap,
                        uint16_t *port, char *path, size_t path_cap);

int fips_http_stream(const fips_http_req_t *req, fips_http_sink_fn sink, void *sink_ctx,
                     int *out_status, int *out_tls_err);

int fips_http_request(const fips_http_req_t *req, fips_http_resp_t *resp);

#ifdef __cplusplus
}
#endif

#endif /* FIPS_HTTP_H */
