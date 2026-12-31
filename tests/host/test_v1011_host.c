/*
 * FipSOs v10.17.1 - ASan / UBSan Host Test for Hardened HTTP Request Parser (httpd_parse.h)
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
    HttpdToken secret;
    if (tok) assert(httpd_token_init(&secret, tok));
    int rc = httpd_parse_request(buf, len, HTTPD_MAX_HDR_BYTES, tok ? &secret : NULL, &req);
    assert(rc == expected);
}

#define main audit_main
#include "c_std_userland/fips_sec_audit.c"
#undef main

#include <sys/socket.h>
static const char *wire;
static size_t wire_len;
static unsigned interruptions;
static int upload_fd = -1;
static ssize_t recv_one(int fd, void *buf, size_t size, int flags) {
    assert(fd >= 0 && size > 0 && !flags);
    if (interruptions) { --interruptions; errno = EINTR; return -1; }
    if (!wire_len) return 0;
    --wire_len;
    *(char *)buf = *wire++;
    return 1;
}
static int upload_open(const char *path, int flags, ...) {
    assert(!strcmp(path, "/mnt/fat0/note") && flags == (O_WRONLY|O_CREAT|O_TRUNC));
    assert(upload_fd >= 0);
    return dup(upload_fd);
}
static ssize_t write_one(int fd, const void *buf, size_t size) {
    assert(size);
    return write(fd, buf, 1);
}
#define main httpd_main
#define open upload_open
#define recv recv_one
#define write write_one
#include "c_std_userland/fipsos_httpd.c"
#undef write
#undef recv
#undef open
#undef main

static void fragmented_upload(void) {
    const char data[] = "POST /upload?file=note HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\na\0bc";
    for (int complete = 0; complete <= 1; ++complete) {
        int pair[2];
        assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
        FILE *file = tmpfile();
        assert(file);
        upload_fd = complete ? fileno(file) : -1;
        wire = data;
        wire_len = sizeof data - 2 + complete;
        interruptions = 2;
        handle_client(pair[0]);
        char status[13] = {0};
        assert(recv(pair[1], status, 12, MSG_WAITALL) == 12);
        assert(!strcmp(status, complete ? "HTTP/1.0 200" : "HTTP/1.0 400"));
        assert(!wire_len);
        if (complete) {
            char body[4];
            assert(pread(upload_fd, body, sizeof body, 0) == 4);
            assert(!memcmp(body, "a\0bc", 4));
        }
        fclose(file);
        close(pair[1]);
    }
}

static void snapshots(void) {
    static const char json[] = "{\"events\":[\n  ]\n}\n";
    char dst[64];
    for (size_t n = 0; n < sizeof json; ++n) {
        FILE *file = tmpfile();
        assert(file && fwrite(json, 1, n, file) == n);
        rewind(file);
        assert(read_security(fileno(file), dst, sizeof dst) ==
               (n == sizeof json - 1 ? (ssize_t)n : -1));
        rewind(file);
        assert(read_security(fileno(file), dst, n) == -1);
        fclose(file);
    }
    assert(read_file_all("/dev/null", dst, sizeof dst) == -1 && !dst[0]);
    assert(read_file_all("/dev/null", dst, 0) == -1);
    AuditMemory m;
    const char mem[] = "MemTotal: 64 kB\nMemFree: 0 kB\nTlbShootdowns: 0\nTlbTimeouts: 0\nQuarantinedFr: 0\n";
    assert(parse_memory(mem, &m) && m.free_kib == 0 && m.quarantined == 0);
    assert(!parse_memory("MemTotal: 64 kB\nMemFree: 0 kB\nTlbShootdowns: 0\nTlbTimeouts: 0\n", &m));
    assert(!parse_memory("MemTotal: 64\nMemFree: 65\nTlbShootdowns: 0\nTlbTimeouts: 0\nQuarantinedFr: 0\n", &m));
    assert(!complete_crash_table(""));
    assert(!complete_crash_table("# (total=1, showing=1)\nID SIG\n"));
    assert(!complete_crash_table("# (total=1, showing=1)\nID SIG\n1 11"));
    assert(complete_crash_table("# (total=1, showing=1)\nID SIG\n1 11\n"));
    assert(complete_crash_table("# (total=0, showing=0)\nID SIG\n"));
    assert(json_bool("", "live_ro", -1) == -1);
    json_str("key: \"ALLOW", "key", dst, sizeof dst, "UNKNOWN");
    assert(!strcmp(dst,"UNKNOWN"));
    assert(proc_kv_u64("MemFree: -1", "MemFree:", 7) == 7);
    assert(json_u64("n: 999999999999999999999999999999", "n", -1) == -1);
}

static void framing(void) {
    char req[512];
    const char *bad[] = {
        "Content-Length: -1", "Content-Length: 65537", "Content-Length: +0",
        "Content-Length: 18446744073709551616", "Content-Length: 0\r\ncontent-length: 0",
        "tRaNsFeR-EnCoDiNg: identity", "Transfer-Encoding: ", "Host: x", "X: a\nb",
        "Content-Length: 0,0", "Content-Length: 0\r\n X: folded"
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        int n = snprintf(req, sizeof req, "GET / HTTP/1.1\r\nHost: localhost\r\n%s\r\n\r\n",bad[i]);
        assert(n > 0 && (size_t)n < sizeof req);
        check_case(req, (size_t)n, NULL, HTTPD_BAD_REQUEST);
    }
    const char *uris[] = {"/a%2Fb", "/a%2fb", "/a%5Cb", "/a%00b", "/a%0"};
    for (size_t i = 0; i < sizeof uris / sizeof *uris; ++i) {
        int n = snprintf(req, sizeof req, "GET %s HTTP/1.0\r\n\r\n", uris[i]);
        check_case(req, (size_t)n, NULL, i < 3 ? HTTPD_FORBIDDEN : HTTPD_BAD_REQUEST);
    }
    const char post[] = "POST /upload?file=a HTTP/1.1\r\nHost: x\r\nContent-Length: 65536\r\n\r\n";
    size_t len = sizeof post - 1;
    for (size_t i = 0; i < len; ++i) {
        assert(!httpd_find_hdr_end(post, i));
        check_case(post, i, NULL, HTTPD_BAD_REQUEST);
    }
    char exact[sizeof post - 1];
    memcpy(exact, post, sizeof exact);
    HttpdParsedReq parsed;
    assert(httpd_parse_request(exact, len, len, NULL, &parsed) == HTTPD_OK);
    assert(parsed.content_length == 65536 && parsed.hdr_end == len);
    assert(httpd_parse_request(exact, len, len - 1, NULL, &parsed) == HTTPD_BAD_REQUEST);
    const char surplus[] = "POST / HTTP/1.0\r\nContent-Length: 0\r\n\r\nz";
    check_case(surplus, sizeof surplus - 1, NULL, HTTPD_BAD_REQUEST);
    HttpdToken secret;
    assert(!httpd_token_init(&secret, ""));
    assert(httpd_token_init(&secret, "abcd"));
    assert(httpd_ct_streq("abcd", 4, &secret));
    assert(!httpd_ct_streq("abcd\0", 5, &secret));
    assert(!httpd_ct_streq("abc", 3, &secret));
    assert(!httpd_ct_streq("abcde", 5, &secret));
    assert(!httpd_ct_streq("zbcd", 4, &secret));
    assert(!httpd_ct_streq("abcz", 4, &secret));
    assert(httpd_decode_and_check_path("",0,req,0,1) == HTTPD_BAD_REQUEST);
}

int main(void) {
    fragmented_upload();
    snapshots();
    framing();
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

    HttpdToken secret;
    assert(httpd_token_init(&secret, tok));
    const char ok_bearer[] =
        "GET /api/security HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer FipSOs-Secret-Token-2026\r\n\r\n";
    assert(httpd_parse_request(ok_bearer, strlen(ok_bearer), HTTPD_MAX_HDR_BYTES, &secret, &req) == HTTPD_OK);
    assert(req.is_post == 0 && strcmp(req.decoded_path, "/api/security") == 0);

    const char ok_hdr[] =
        "GET /api/status HTTP/1.0\r\nX-FipSOs-Token: FipSOs-Secret-Token-2026\r\n\r\n";
    assert(httpd_parse_request(ok_hdr, strlen(ok_hdr), HTTPD_MAX_HDR_BYTES, &secret, &req) == HTTPD_OK);
    assert(strcmp(req.decoded_path, "/api/status") == 0);

    /* Default no-token mode still permits /api/security cleanly (v105 compatibility). */
    assert(httpd_parse_request(no_tok, sizeof(no_tok) - 1, HTTPD_MAX_HDR_BYTES, NULL, &req) == HTTPD_OK);

    puts("v1011 HTTP parser & token auth ASan/UBSan checks passed");
    return 0;
}
