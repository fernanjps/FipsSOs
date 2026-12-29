/*
 * FipSOs v10.11.0 - ASan / UBSan Host Test for Hardened HTTP Request Parser (httpd_parse.h)
 * Verifies path traversal, oversized/unterminated headers, embedded NUL, smuggling, and token auth.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "c_std_userland/httpd_parse.h"

static void check_case(
    const char *buf, size_t len, const char *tok, int expected
) {
    HttpdParsedReq req;
    int rc = httpd_parse_request(buf, len, HTTPD_MAX_HDR_BYTES, tok, &req);
    assert(rc == expected);
}

int main(void) {
    const char *tok = "FipSOs-Secret-Token-2026";
    HttpdParsedReq req;

    /* 1. Embedded NUL byte inside request line or headers -> 400 Bad Request. */
    const char nul_uri[] = "GET /api/status\0../../etc/passwd HTTP/1.0\r\n\r\n";
    check_case(nul_uri, sizeof(nul_uri) - 1, NULL, HTTPD_BAD_REQUEST);
    const char nul_hdr[] = "GET /api/status HTTP/1.0\r\nX-Test: ok\0evil\r\n\r\n";
    check_case(nul_hdr, sizeof(nul_hdr) - 1, NULL, HTTPD_BAD_REQUEST);

    /* 2. Oversized & unterminated headers -> 400 Bad Request. */
    char huge[3000];
    memset(huge, 'A', sizeof(huge));
    memcpy(huge, "GET /api/status HTTP/1.0\r\nX-Pad: ", 33);
    memcpy(huge + sizeof(huge) - 5, "\r\n\r\n", 4);
    check_case(huge, sizeof(huge) - 1, NULL, HTTPD_BAD_REQUEST);
    const char unterm[] = "GET /api/status HTTP/1.0\r\nHost: 10.0.2.15\r\n";
    check_case(unterm, sizeof(unterm) - 1, NULL, HTTPD_BAD_REQUEST);

    /* 3. HTTP smuggling / malformed headers -> 400 Bad Request. */
    const char te_smug[] = "GET /api/status HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    check_case(te_smug, sizeof(te_smug) - 1, NULL, HTTPD_BAD_REQUEST);
    const char dup_cl[] = "POST /upload?file=a.txt HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n";
    check_case(dup_cl, sizeof(dup_cl) - 1, NULL, HTTPD_BAD_REQUEST);
    const char bad_ver[] = "GET /api/status HTTP/9.9\r\n\r\n";
    check_case(bad_ver, sizeof(bad_ver) - 1, NULL, HTTPD_BAD_REQUEST);
    const char bad_method[] = "DELETE /api/status HTTP/1.0\r\n\r\n";
    check_case(bad_method, sizeof(bad_method) - 1, NULL, HTTPD_METHOD_NOT_ALLOWED);

    /* 4. Path traversal (literal, percent-encoded, double-encoded, backslash) -> 403 Forbidden. */
    const char *traversals[] = {
        "GET /../../etc/passwd HTTP/1.0\r\n\r\n",
        "GET /%2e%2e/%2e%2e/etc/passwd HTTP/1.0\r\n\r\n",
        "GET /%252e%252e/secret HTTP/1.0\r\n\r\n",
        "GET /..\\..\\etc\\passwd HTTP/1.0\r\n\r\n",
        "GET /%5c..%5cetc HTTP/1.0\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof(traversals) / sizeof(traversals[0]); ++i) {
        check_case(traversals[i], strlen(traversals[i]), tok, HTTPD_FORBIDDEN);
    }

    /* Upload filename traversal -> 403 Forbidden. */
    char clean[64];
    assert(httpd_decode_and_check_path("../pwn.txt", 10, clean, sizeof(clean), 1) == HTTPD_FORBIDDEN);
    assert(httpd_decode_and_check_path("a%2fb.txt", 9, clean, sizeof(clean), 1) == HTTPD_FORBIDDEN);
    assert(httpd_decode_and_check_path("ok_note.txt", 11, clean, sizeof(clean), 1) == HTTPD_OK);
    assert(strcmp(clean, "ok_note.txt") == 0);

    /* 5. Token authentication (missing, wrong, prefix, valid Bearer, valid X-FipSOs-Token). */
    const char no_tok[] = "GET /api/security HTTP/1.0\r\n\r\n";
    check_case(no_tok, sizeof(no_tok) - 1, tok, HTTPD_UNAUTHORIZED);
    const char bad_tok[] = "GET /api/security HTTP/1.0\r\nAuthorization: Bearer wrong-token\r\n\r\n";
    check_case(bad_tok, sizeof(bad_tok) - 1, tok, HTTPD_UNAUTHORIZED);
    const char pfx_tok[] = "GET /api/security HTTP/1.0\r\nAuthorization: Bearer FipSOs-Secret\r\n\r\n";
    check_case(pfx_tok, sizeof(pfx_tok) - 1, tok, HTTPD_UNAUTHORIZED);

    const char ok_bearer[] =
        "GET /api/security HTTP/1.1\r\nAuthorization: Bearer FipSOs-Secret-Token-2026\r\n\r\n";
    assert(httpd_parse_request(ok_bearer, strlen(ok_bearer), HTTPD_MAX_HDR_BYTES, tok, &req) == HTTPD_OK);
    assert(req.is_post == 0 && strcmp(req.decoded_path, "/api/security") == 0);

    const char ok_hdr[] =
        "GET /api/status HTTP/1.0\r\nX-FipSOs-Token: FipSOs-Secret-Token-2026\r\n\r\n";
    assert(httpd_parse_request(ok_hdr, strlen(ok_hdr), HTTPD_MAX_HDR_BYTES, tok, &req) == HTTPD_OK);
    assert(strcmp(req.decoded_path, "/api/status") == 0);

    /* Default no-token mode still permits /api/security cleanly (v105 compatibility). */
    assert(httpd_parse_request(no_tok, sizeof(no_tok) - 1, HTTPD_MAX_HDR_BYTES, NULL, &req) == HTTPD_OK);

    puts("v1011 HTTP parser & token auth ASan/UBSan checks passed");
    return 0;
}
