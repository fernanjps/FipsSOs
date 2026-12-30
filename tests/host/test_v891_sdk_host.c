#include "fips_http.h"
#include "fips_inflate.h"
#include "fips_json.h"
#include "fips_png.h"
#include "fips_str.h"
#include "fips_surface.h"
#include "fips_sys.h"
#include "fips_thread.h"

#include <arpa/inet.h>
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void be32(uint8_t *p, uint32_t n) {
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(n >> (24U - 8U * i));
}

static void le32(uint8_t *p, uint32_t n) {
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(n >> (8U * i));
}

static size_t deflate_stored(uint8_t *dst, const uint8_t *raw, uint16_t len) {
    uint16_t nlen = (uint16_t)~len;
    uint8_t hdr[] = {0x78, 0x01, 0x01, (uint8_t)len, (uint8_t)(len >> 8),
                     (uint8_t)nlen, (uint8_t)(nlen >> 8)};
    memcpy(dst, hdr, sizeof(hdr));
    memcpy(dst + sizeof(hdr), raw, len);
    uint32_t a = 1U, b = len;
    for (uint16_t i = 0; i < len; i++) {
        a += raw[i];
        b = (b + (uint32_t)(len - i) * raw[i]) % 65521U;
    }
    be32(dst + sizeof(hdr) + len, (b << 16) | (a % 65521U));
    return sizeof(hdr) + len + 4U;
}

static void put_bits(uint8_t *b, size_t *bit, unsigned value, unsigned count) {
    for (unsigned i = 0; i < count; i++, (*bit)++) {
        b[*bit / 8U] |= (uint8_t)(((value >> i) & 1U) << (*bit % 8U));
    }
}

static size_t empty_dynamic(uint8_t *b, unsigned code_bits, unsigned hlit, unsigned hdist) {
    memset(b, 0, 32);
    b[0] = 0x78;
    b[1] = 0x01;
    size_t bit = 16;
    put_bits(b, &bit, 5, 3); /* Final dynamic block. */
    put_bits(b, &bit, hlit, 5);
    put_bits(b, &bit, hdist, 5);
    put_bits(b, &bit, 14, 4); /* 18 code-length entries. */
    for (unsigned i = 0; i < 18; i++) {
        put_bits(b, &bit, i == 2 || i == 17 ? code_bits : 0, 3); /* symbols 18 and 1 */
    }
    put_bits(b, &bit, 1U << (code_bits - 1U), code_bits);
    put_bits(b, &bit, 127, 7); /* 138 zeros */
    put_bits(b, &bit, 1U << (code_bits - 1U), code_bits);
    put_bits(b, &bit, 107, 7); /* 118 zeros */
    put_bits(b, &bit, 0, code_bits); /* one-bit end-of-block code */
    put_bits(b, &bit, 0, code_bits); /* one-bit distance code */
    put_bits(b, &bit, 0, 1); /* End of block. */
    size_t end = (bit + 7U) / 8U;
    be32(b + end, 1);
    return end + 4U;
}

static void test_inflate(void) {
    const uint8_t raw[] = "abc";
    uint8_t compressed[32], out[sizeof(raw)];
    size_t n = deflate_stored(compressed, raw, sizeof(raw)), used = 0;
    assert(fips_zlib_inflate(compressed, n, out, sizeof(out), &used) == FIPS_INFLATE_OK);
    assert(used == sizeof(raw) && memcmp(raw, out, used) == 0);
    assert(fips_zlib_inflate(compressed, n, out, sizeof(out) - 1, &used) == FIPS_INFLATE_ERR_OVER);
    for (size_t cut = 0; cut < n; cut++) {
        assert(fips_zlib_inflate(compressed, cut, out, sizeof(out), &used) != FIPS_INFLATE_OK);
    }
    compressed[0] ^= 1;
    assert(fips_zlib_inflate(compressed, n, out, sizeof(out), &used) == FIPS_INFLATE_ERR_HEADER);
    compressed[0] ^= 1;
    compressed[5] ^= 1;
    assert(fips_zlib_inflate(compressed, n, out, sizeof(out), &used) == FIPS_INFLATE_ERR_DATA);
    compressed[5] ^= 1;
    compressed[n - 1] ^= 1;
    assert(fips_zlib_inflate(compressed, n, out, sizeof(out), &used) == FIPS_INFLATE_ERR_ADLER);

    const uint8_t fixed[] = {0x78, 0x9c, 0x4b, 0x4c, 0x4a, 0x06, 0x00, 0x02, 0x4d, 0x01, 0x27};
    assert(fips_zlib_inflate(fixed, sizeof(fixed), out, sizeof(out), &used) == FIPS_INFLATE_OK);
    assert(used == sizeof(raw) - 1 && memcmp(raw, out, used) == 0);

    n = empty_dynamic(compressed, 1, 0, 0);
    assert(fips_zlib_inflate(compressed, n, out, 0, &used) == FIPS_INFLATE_OK && used == 0);
    n = empty_dynamic(compressed, 2, 0, 0);
    assert(fips_zlib_inflate(compressed, n, out, 0, &used) == FIPS_INFLATE_ERR_DATA);
    n = empty_dynamic(compressed, 1, 31, 0);
    assert(fips_zlib_inflate(compressed, n, out, 0, &used) == FIPS_INFLATE_ERR_DATA);
    n = empty_dynamic(compressed, 1, 0, 31);
    assert(fips_zlib_inflate(compressed, n, out, 0, &used) == FIPS_INFLATE_ERR_DATA);
}

static size_t png_chunk(uint8_t *out, const char *tag, const uint8_t *data, uint32_t len) {
    static const uint32_t crc_nibble[] = {
        0x00000000, 0x1db71064, 0x3b6e20c8, 0x26d930ac,
        0x76dc4190, 0x6b6b51f4, 0x4db26158, 0x5005713c,
        0xedb88320, 0xf00f9344, 0xd6d6a3e8, 0xcb61b38c,
        0x9b64c2b0, 0x86d3d2d4, 0xa00ae278, 0xbdbdf21c
    };
    be32(out, len);
    memcpy(out + 4, tag, 4);
    if (len) memcpy(out + 8, data, len);
    uint32_t crc = UINT32_MAX;
    for (size_t i = 4; i < (size_t)len + 8; i++) {
        crc ^= out[i];
        crc = (crc >> 4) ^ crc_nibble[crc & 0xfU];
        crc = (crc >> 4) ^ crc_nibble[crc & 0xfU];
    }
    be32(out + 8 + len, ~crc);
    return 12U + len;
}

static size_t png_fixture(uint8_t *out, uint32_t w, uint32_t h, uint8_t filter,
                          unsigned ihdr_count, int truncate_idat) {
    static const uint8_t signature[] = {0x89, 'P', 'N', 'G', 13, 10, 26, 10};
    uint8_t ihdr[13] = {0};
    uint8_t row[] = {filter, 0xf5, 0x9e, 0x0b, 0xff}, idat[32];
    be32(ihdr, w);
    be32(ihdr + 4, h);
    ihdr[8] = 8;
    ihdr[9] = 6;
    memcpy(out, signature, sizeof(signature));
    size_t n = sizeof(signature);
    for (unsigned i = 0; i < ihdr_count; i++) {
        n += png_chunk(out + n, "IHDR", ihdr, sizeof(ihdr));
    }
    size_t idat_len = deflate_stored(idat, row, sizeof(row));
    n += png_chunk(out + n, "IDAT", idat, (uint32_t)idat_len - (unsigned)truncate_idat);
    return n + png_chunk(out + n, "IEND", NULL, 0);
}

static void test_images(void) {
    uint8_t png[128], scratch[128];
    uint32_t out[2] = {0};
    fips_img_info_t info;
    for (uint8_t filter = 0; filter <= 4; filter++) {
        size_t len = png_fixture(png, 1, 1, filter, 1, 0);
        assert(fips_png_decode(png, len, out, 1, scratch, sizeof(scratch), &info) == 0);
        assert(info.width == 1 && info.height == 1 && out[0] == 0xfff59e0b);
    }

    struct { uint32_t w, h; uint8_t filter; unsigned ihdr; int truncate_idat; } bad[] = {
        {0, 1, 0, 1, 0}, {1, 0, 0, 1, 0}, {UINT32_MAX, UINT32_MAX, 0, 1, 0},
        {FIPS_IMG_MAX_DIM + 1U, 1, 0, 1, 0}, {1, FIPS_IMG_MAX_DIM + 1U, 0, 1, 0},
        {FIPS_IMG_MAX_DIM, FIPS_IMG_MAX_DIM, 0, 1, 0}, {1, 1, 5, 1, 0},
        {1, 1, 0, 0, 0}, {1, 1, 0, 2, 0}, {1, 1, 0, 1, 1},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        size_t n = png_fixture(png, bad[i].w, bad[i].h, bad[i].filter, bad[i].ihdr, bad[i].truncate_idat);
        assert(fips_png_decode(png, n, out, SIZE_MAX, scratch, sizeof(scratch), NULL) < 0);
    }
    size_t n = png_fixture(png, 1, 1, 0, 1, 0);
    for (size_t cut = 0; cut < n; cut++) {
        assert(fips_png_decode(png, cut, out, 1, scratch, sizeof(scratch), NULL) < 0);
    }
    assert(fips_png_decode(png, n, out, 1, scratch, 16, NULL) < 0);
    png[29] ^= 1; /* IHDR CRC */
    assert(fips_png_decode(png, n, out, 1, scratch, sizeof(scratch), NULL) < 0);
    png[29] ^= 1;
    be32(png + 33, 0x80000000U); /* IDAT chunk length */
    assert(fips_png_decode(png, n, out, 1, scratch, sizeof(scratch), NULL) < 0);

    uint8_t bmp[62] = { 'B', 'M', [10] = 54, [14] = 40, [18] = 1, [22] = 2,
                        [26] = 1, [28] = 24, [54] = 0x11, [58] = 0x22 };
    assert(fips_bmp_decode(bmp, sizeof(bmp), out, 2, &info) == 0);
    assert(info.height == 2 && out[0] == 0xff000022 && out[1] == 0xff000011);
    le32(bmp + 22, (uint32_t)-2);
    assert(fips_bmp_decode(bmp, sizeof(bmp), out, 2, &info) == 0);
    assert(out[0] == 0xff000011 && out[1] == 0xff000022);
    le32(bmp + 22, (uint32_t)INT32_MIN);
    assert(fips_bmp_decode(bmp, sizeof(bmp), out, 2, NULL) < 0);
    le32(bmp + 22, 0);
    assert(fips_bmp_decode(bmp, sizeof(bmp), out, 2, NULL) < 0);
    le32(bmp + 22, 2);
    assert(fips_bmp_decode(bmp, sizeof(bmp) - 1, out, 2, NULL) < 0);
    le32(bmp + 10, UINT32_MAX);
    assert(fips_bmp_decode(bmp, sizeof(bmp), out, 2, NULL) < 0);
    le32(bmp + 10, 54);
    le32(bmp + 14, UINT32_MAX);
    assert(fips_bmp_decode(bmp, sizeof(bmp), out, 2, NULL) < 0);
    le32(bmp + 14, 40);
    bmp[28] = 16;
    assert(fips_bmp_decode(bmp, sizeof(bmp), out, 2, NULL) < 0);
}

static void test_json(void) {
    fips_json_tok_t tokens[FIPS_JSON_MAX_DEPTH + 2];
    int count;
    char nested[2 * (FIPS_JSON_MAX_DEPTH + 1) + 1];
    memset(nested, '[', FIPS_JSON_MAX_DEPTH + 1);
    nested[FIPS_JSON_MAX_DEPTH + 1] = '0';
    memset(nested + FIPS_JSON_MAX_DEPTH + 2, ']', FIPS_JSON_MAX_DEPTH + 1);
    assert(fips_json_parse(nested, sizeof(nested), tokens, FIPS_JSON_MAX_DEPTH + 2, &count) < 0);
    assert(fips_json_parse(nested + 1, sizeof(nested) - 2, tokens, FIPS_JSON_MAX_DEPTH + 1, &count) == 0);
    assert(count == FIPS_JSON_MAX_DEPTH + 1);
    assert(fips_json_parse("[1,2]", 5, tokens, 3, &count) == 0 && count == 3);
    assert(fips_json_parse("[1,2]", 5, tokens, 2, &count) < 0);
    assert(fips_json_parse("0", (size_t)INT_MAX + 1U, tokens, 2, &count) < 0);
    const char *invalid[] = { "\"\\", "\"\\u12", "true false", "0]", "[]x" };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        assert(fips_json_parse(invalid[i], strlen(invalid[i]), tokens, 2, &count) < 0);
    }

    const char nums[] = "[-9223372036854775808,9223372036854775807,-9223372036854775809,9223372036854775808]";
    assert(fips_json_parse(nums, sizeof(nums) - 1, tokens, 5, &count) == 0);
    int64_t num;
    assert(fips_json_get_i64(nums, &tokens[1], &num) == 0 && num == INT64_MIN);
    assert(fips_json_get_i64(nums, &tokens[2], &num) == 0 && num == INT64_MAX);
    assert(fips_json_get_i64(nums, &tokens[3], &num) < 0);
    assert(fips_json_get_i64(nums, &tokens[4], &num) < 0);
}

static void test_strings(void) {
    uint64_t u;
    int64_t i;
    assert(fips_parse_u64("18446744073709551615", 20, 10, &u) == 0 && u == UINT64_MAX);
    assert(fips_parse_u64("18446744073709551616", 20, 10, &u) < 0);
    assert(fips_parse_u64("FFFFFFFFFFFFFFFF", 16, 16, &u) == 0 && u == UINT64_MAX);
    assert(fips_parse_u64("10000000000000000", 17, 16, &u) < 0);
    assert(fips_parse_u64("-1", 2, 10, &u) < 0);
    assert(fips_parse_u64("0x1", 3, 16, &u) < 0);
    assert(fips_parse_hex_u32("1", 1, NULL) < 0);
    assert(fips_parse_i64("-9223372036854775808", 20, &i) == 0 && i == INT64_MIN);
    assert(fips_parse_i64("+9223372036854775807", 20, &i) == 0 && i == INT64_MAX);
    assert(fips_parse_i64("-9223372036854775809", 20, &i) < 0);
    assert(fips_parse_i64("9223372036854775808", 19, &i) < 0);
    assert(fips_parse_i64("+", 1, &i) < 0);
    char path[6];
    assert(fips_path_join(path, sizeof(path), "/ab", "c") == 0 && strcmp(path, "/ab/c") == 0);
    assert(fips_path_join(path, sizeof(path), "/ab/", "/c") == 0 && strcmp(path, "/ab/c") == 0);
    assert(fips_path_join(path, sizeof(path), "", "c") == 0 && strcmp(path, "c") == 0);
    assert(fips_path_join(path, sizeof(path) - 1, "/ab", "c") < 0 && path[4] == '\0');
    assert(fips_path_join(path, 0, "/", "c") < 0);
    assert(fips_path_join(path, sizeof(path), NULL, "c") < 0);
}

static void test_surface(void) {
    const uint32_t pixel = 0xff557799;
    uint32_t one = pixel, pixels[6] = {0};
    fips_surface_t empty = { &one, 0, 0, 0 }, src = { &one, 1, 1, 1 }, dst = { pixels, 2, 2, 3 };
    fips_surface_scale_bilinear(&dst, &empty, 0, 0, 2, 2);
    fips_surface_scale_bilinear(&empty, &src, 0, 0, 2, 2);
    assert(pixels[0] == 0 && one == pixel);
    fips_surface_scale_bilinear(&dst, &src, -1, -1, 5, 5);
    assert(pixels[0] == pixel && pixels[1] == pixel && pixels[3] == pixel && pixels[4] == pixel);
    assert(pixels[2] == 0 && pixels[5] == 0);
    fips_surface_fill_rect(&dst, -1, -1, 2, 2, 0xff000001);
    assert(pixels[0] == 0xff000001 && pixels[1] == pixel);
    fips_surface_blit_alpha(&dst, &src, -1, 0);
    fips_surface_blit_alpha(&dst, &src, INT_MAX, INT_MAX);
    fips_surface_fill_rect(&dst, INT_MAX, 0, INT_MAX, 1, pixel);
    fips_surface_drop_shadow(&dst, INT_MAX, INT_MAX, INT_MAX, INT_MAX, INT_MAX, 65536, INT_MAX, 255);
    fips_surface_bevel_rim(&dst, INT_MAX, INT_MAX, INT_MAX, INT_MAX, INT_MAX, pixel, pixel);
    fips_surface_scale_bilinear(&dst, &src, INT_MAX, INT_MAX, INT_MAX, INT_MAX);
    assert(pixels[0] == 0xff000001 && pixels[2] == 0 && pixels[5] == 0);
    fips_surface_rounded_rect(&dst, 0, 0, INT_MAX, INT_MAX, INT_MAX, pixel);
    assert(pixels[0] == 0xff000001 && pixels[2] == 0 && pixels[5] == 0);
    fips_surface_scale_bilinear(&dst, &src, -INT_MAX + 2, 0, INT_MAX, 1);
    assert(pixels[0] == pixel && pixels[1] == pixel);

    fips_surface_t short_stride = { &one, 2, 1, 1 };
    fips_surface_t overflow = { &one, UINT32_MAX, UINT32_MAX, UINT32_MAX };
    fips_surface_clear(&short_stride, 0);
    fips_surface_clear(&overflow, 0);
    fips_surface_scale_bilinear(&dst, &short_stride, 0, 0, 2, 2);
    assert(one == pixel);
}

static size_t descriptor_count(void) {
    DIR *dir = opendir("/proc/self/fd");
    assert(dir);
    size_t count = 0;
    while (readdir(dir)) count++;
    assert(closedir(dir) == 0);
    return count;
}

static uint16_t bind_loopback(int fd) {
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    assert(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t len = sizeof(addr);
    assert(getsockname(fd, (struct sockaddr *)&addr, &len) == 0);
    return ntohs(addr.sin_port);
}

static void serve_once(int listener, const char *wire) {
    int client = accept(listener, NULL, NULL);
    assert(client >= 0);
    char req[256] = {0};
    size_t used = 0;
    while (!strstr(req, "\r\n\r\n")) {
        assert(used < sizeof(req) - 1U);
        ssize_t n = read(client, req + used, sizeof(req) - 1U - used);
        assert(n > 0);
        used += (size_t)n;
    }
    assert(strstr(req, "X-Case: accepted\r\n") && strstr(req, "X-Other: second\r\n"));
    size_t len = strlen(wire);
    for (size_t off = 0; off < len;) {
        ssize_t n = send(client, wire + off, len - off, MSG_NOSIGNAL);
        assert(n > 0);
        off += (size_t)n;
    }
    close(client);
    close(listener);
    _exit(0);
}

static void check_http_response(const char *wire, int expected) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    assert(listener >= 0);
    uint16_t port = bind_loopback(listener);
    assert(listen(listener, 1) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) serve_once(listener, wire);
    close(listener);

    char url[80];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/test", (unsigned)port);
    fips_http_req_t req = { .url = url, .extra_headers = "X-Case: accepted\r\nX-Other: second\r\n" };
    uint8_t body[8];
    fips_http_resp_t resp = { .body = body, .body_cap = sizeof(body) };
    int rc = fips_http_request(&req, &resp);
    assert(rc == expected && resp.status_code == 200);
    if (expected == FIPS_HTTP_OK) assert(resp.body_len == 3 && memcmp(body, "abc", 3) == 0);
    if (expected == FIPS_HTTP_ERR_OVERFLOW) assert(resp.body_len == 0);
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_http(void) {
    size_t fds = descriptor_count();
    const char *paths[] = { "http://127.0.0.1/a\rb", "http://127.0.0.1/a\nb" };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        fips_http_req_t req = { .url = paths[i] };
        assert(fips_http_stream(&req, NULL, NULL, NULL, NULL) == FIPS_HTTP_ERR_ARG);
    }
    const char *bad_headers[] = { "X-Case: a\rb\r\n", "X-Case: a\nb\r\n",
                                  "X-Case: a\r\n\r\n", "Content-Length: 0\r\n", "X-Case: a" };
    fips_http_req_t req = { .url = "http://127.0.0.1/" };
    for (size_t i = 0; i < sizeof(bad_headers) / sizeof(bad_headers[0]); i++) {
        req.extra_headers = bad_headers[i];
        assert(fips_http_stream(&req, NULL, NULL, NULL, NULL) == FIPS_HTTP_ERR_ARG);
    }
    req.extra_headers = NULL;
    req.user_agent = "test\r\nother";
    assert(fips_http_stream(&req, NULL, NULL, NULL, NULL) == FIPS_HTTP_ERR_ARG);
    req.user_agent = NULL;
    req.content_type = "text/plain\nother";
    assert(fips_http_stream(&req, NULL, NULL, NULL, NULL) == FIPS_HTTP_ERR_ARG);
    req.content_type = NULL;
    req.method = "GET\r";
    assert(fips_http_stream(&req, NULL, NULL, NULL, NULL) == FIPS_HTTP_ERR_ARG);

    check_http_response("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", FIPS_HTTP_OK);
    check_http_response("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n", FIPS_HTTP_ERR_OVERFLOW);
    check_http_response("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab", FIPS_HTTP_ERR_PROTO);
    check_http_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        "3;test=1\r\nabc\r\n0\r\nX-Trailer: valid\r\n\r\n", FIPS_HTTP_OK);
    check_http_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        "3\r\nab", FIPS_HTTP_ERR_PROTO);
    check_http_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        "3\r\nabc\r\n0\r\n", FIPS_HTTP_ERR_PROTO);
    check_http_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        "ZZ\r\n", FIPS_HTTP_ERR_PROTO);
    check_http_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        "10000000000000000\r\n", FIPS_HTTP_ERR_PROTO);
    check_http_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                        "9\r\n", FIPS_HTTP_ERR_OVERFLOW);
    int closed = socket(AF_INET, SOCK_STREAM, 0);
    assert(closed >= 0);
    char url[80];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u/", (unsigned)bind_loopback(closed));
    req = (fips_http_req_t){ .url = url };
    assert(fips_http_stream(&req, NULL, NULL, NULL, NULL) == FIPS_HTTP_ERR_CONNECT);
    assert(close(closed) == 0 && descriptor_count() == fds);
}

static void test_tls(const char *ca, const char *good, const char *wrong_san) {
    size_t fds = descriptor_count();
    uint8_t body[256];
    fips_http_resp_t resp = { .body = body, .body_cap = sizeof(body) };
    fips_http_req_t req = { .url = good };
    assert(fips_http_request(&req, &resp) == FIPS_HTTP_ERR_TLS_CERT);
    req.ca_path = ca;
    assert(fips_http_request(&req, &resp) == FIPS_HTTP_OK);
    assert(resp.status_code == 200 && resp.body_len > 0);
    req.url = wrong_san;
    assert(fips_http_request(&req, &resp) == FIPS_HTTP_ERR_TLS_CERT);
    assert(descriptor_count() == fds);
}

static void *last_mapping;

void *__real_fips_mmap_anon(size_t len, int writable);

void *__wrap_fips_mmap_anon(size_t len, int writable) {
    last_mapping = __real_fips_mmap_anon(len, writable);
    return last_mapping;
}

static int unexpected_worker(void *arg) {
    (void)arg;
    abort();
}

static void test_clone_failure(void) {
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        struct sock_filter instructions[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog filter = {
            .len = sizeof(instructions) / sizeof(instructions[0]), .filter = instructions
        };
        assert(prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) == 0);
        assert(prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) == 0);
        fips_thread_t thread;
        assert(fips_thread_spawn(&thread, unexpected_worker, NULL) < 0);
        assert(thread.stack_base == NULL && thread.stack_size == 0 && last_mapping != NULL);
        unsigned char residency;
        assert(mincore(last_mapping, 1, &residency) == -1 && errno == ENOMEM);
        _exit(0);
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <CA PEM> <HTTPS URL> <wrong-SAN HTTPS URL>\n", argv[0]);
        return 2;
    }
    alarm(30);
    test_inflate();
    puts("[PASS] DEFLATE stored, fixed, dynamic and malformed streams");
    test_images();
    puts("[PASS] PNG and BMP dimensions, framing, checksums and truncated input");
    test_json();
    test_strings();
    puts("[PASS] JSON depth, token capacity, escapes, integer and path bounds");
    test_surface();
    puts("[PASS] Surface clipping, stride, area and bilinear scaling");
    test_http();
    test_tls(argv[1], argv[2], argv[3]);
    puts("[PASS] HTTP framing and limits, TLS CA/SAN defaults and descriptor cleanup");
    test_clone_failure();
    puts("[PASS] Failed clone releases the SDK thread stack");
    return 0;
}
