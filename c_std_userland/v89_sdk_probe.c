#include "fips_sys.h"
#include "fips_str.h"
#include "fips_thread.h"
#include "fips_http.h"
#include "fips_json.h"
#include "fips_png.h"
#include "fips_surface.h"

#include <linux/futex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static fips_mutex_t g_mtx = FIPS_MUTEX_INIT;
static volatile long g_counter = 0;

static int worker_fn(void *arg) {
    (void)arg;
    for (int i = 0; i < 2000; i++) {
        fips_mutex_lock(&g_mtx);
        g_counter++;
        fips_mutex_unlock(&g_mtx);
    }
    return 42;
}

static int test_c_threads(void) {
    uint64_t t0 = fips_monotonic_ms();
    fips_thread_t thrs[4];
    int started = 0, failed = 0;
    fips_mutex_lock(&g_mtx);
    while (started < 4) {
        if (fips_thread_spawn(&thrs[started], worker_fn, NULL) != 0) {
            fprintf(stderr, "FAIL fips_thread_spawn %d\n", started);
            failed = 1;
            break;
        }
        started++;
    }
    long woke = 0;
    for (int i = 0; started == 4 && woke == 0 && i < 100; i++) {
        woke = syscall(SYS_futex, &g_mtx.state, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
        if (woke == 0) fips_sleep_ms(1);
    }
    if (woke != 1 || g_counter != 0) {
        fprintf(stderr, "FAIL spurious futex wake (%ld)\n", woke);
        failed = 1;
    }
    fips_mutex_unlock(&g_mtx);
    for (int i = 0; i < started; i++) {
        int rc = 0;
        if (fips_thread_join(&thrs[i], &rc) != 0 || rc != 42 ||
            thrs[i].stack_base != NULL || thrs[i].stack_size != 0) {
            fprintf(stderr, "FAIL fips_thread_join %d rc=%d\n", i, rc);
            failed = 1;
        }
    }
    if (failed) return 1;
    uint64_t t1 = fips_monotonic_ms();
    if (g_counter != 8000L || t1 < t0) {
        fprintf(stderr, "FAIL counter=%ld t0=%llu t1=%llu\n",
                g_counter, (unsigned long long)t0, (unsigned long long)t1);
        return 1;
    }
    printf("[v89_probe] FIPS_C_THREAD_OK counter=%ld\n", g_counter);
    return 0;
}

static int test_net_json(const char *port, const char *ca_path) {
    char url[256];
    static uint8_t body_buf[8192];
    fips_http_req_t req;
    fips_http_resp_t resp;

    /* 1. Untrusted CA must fail with FIPS_HTTP_ERR_TLS_CERT */
    snprintf(url, sizeof(url), "https://10.0.2.2:%s/api/info", port);
    memset(&req, 0, sizeof(req));
    req.method = "GET";
    req.url = url;
    req.ca_path = NULL;
    req.insecure = 0;
    memset(&resp, 0, sizeof(resp));
    resp.body = body_buf;
    resp.body_cap = sizeof(body_buf);
    int rc = fips_http_request(&req, &resp);
    if (rc != FIPS_HTTP_ERR_TLS_CERT) {
        fprintf(stderr, "FAIL expected TLS_CERT without CA, got rc=%d\n", rc);
        return 1;
    }

    /* 2. Authenticated GET JSON */
    req.ca_path = ca_path;
    rc = fips_http_request(&req, &resp);
    if (rc != FIPS_HTTP_OK || resp.status_code != 200) {
        fprintf(stderr, "FAIL GET /api/info rc=%d status=%d\n", rc, resp.status_code);
        return 1;
    }
    fips_json_tok_t toks[64];
    int ntok = 0;
    if (fips_json_parse((const char *)resp.body, resp.body_len, toks, 64, &ntok) != 0) {
        fprintf(stderr, "FAIL json parse GET /api/info\n");
        return 1;
    }
    int sdk_idx = fips_json_obj_get((const char *)resp.body, toks, ntok, 0, "sdk");
    int ver_idx = fips_json_obj_get((const char *)resp.body, toks, ntok, 0, "version");
    int ok_idx  = fips_json_obj_get((const char *)resp.body, toks, ntok, 0, "ok");
    int arr_idx = fips_json_obj_get((const char *)resp.body, toks, ntok, 0, "libs");
    int lib0    = fips_json_arr_get(toks, ntok, arr_idx, 0);

    char sdk_s[32], lib0_s[32];
    int64_t ver_n = 0;
    int ok_b = 0;
    if (sdk_idx < 0 || ver_idx < 0 || ok_idx < 0 || lib0 < 0 ||
        fips_json_unescape_str((const char *)resp.body, &toks[sdk_idx], sdk_s, sizeof(sdk_s)) != 0 ||
        strcmp(sdk_s, "FipSOs") != 0 ||
        fips_json_get_i64((const char *)resp.body, &toks[ver_idx], &ver_n) != 0 || ver_n != 89 ||
        fips_json_get_bool((const char *)resp.body, &toks[ok_idx], &ok_b) != 0 || ok_b != 1 ||
        fips_json_unescape_str((const char *)resp.body, &toks[lib0], lib0_s, sizeof(lib0_s)) != 0 ||
        strcmp(lib0_s, "libfips_c") != 0) {
        fprintf(stderr, "FAIL GET /api/info JSON fields mismatch\n");
        return 1;
    }

    /* 3. POST JSON built with fips_json_w_* + Authorization Bearer */
    char post_json[256];
    fips_json_writer_t jw;
    fips_json_w_init(&jw, post_json, sizeof(post_json));
    if (fips_json_w_begin_obj(&jw) != 0 ||
        fips_json_w_key(&jw, "action") != 0 || fips_json_w_str(&jw, "ping") != 0 ||
        fips_json_w_key(&jw, "seq") != 0 || fips_json_w_i64(&jw, 89) != 0 ||
        fips_json_w_key(&jw, "ok") != 0 || fips_json_w_bool(&jw, 1) != 0 ||
        fips_json_w_end_obj(&jw) != 0) {
        fprintf(stderr, "FAIL json writer\n");
        return 1;
    }

    snprintf(url, sizeof(url), "https://10.0.2.2:%s/api/echo", port);
    memset(&req, 0, sizeof(req));
    req.method = "POST";
    req.url = url;
    req.ca_path = ca_path;
    req.content_type = "application/json";
    req.extra_headers = "Authorization: Bearer v89tok\r\n";
    req.body = jw.buf.data;
    req.body_len = jw.buf.len;
    rc = fips_http_request(&req, &resp);
    if (rc != FIPS_HTTP_OK || resp.status_code != 200 ||
        fips_json_parse((const char *)resp.body, resp.body_len, toks, 64, &ntok) != 0) {
        fprintf(stderr, "FAIL POST /api/echo rc=%d status=%d\n", rc, resp.status_code);
        return 1;
    }
    int echo_idx = fips_json_obj_get((const char *)resp.body, toks, ntok, 0, "echo_action");
    char echo_s[32];
    if (echo_idx < 0 ||
        fips_json_unescape_str((const char *)resp.body, &toks[echo_idx], echo_s, sizeof(echo_s)) != 0 ||
        strcmp(echo_s, "ping") != 0) {
        fprintf(stderr, "FAIL POST /api/echo response mismatch\n");
        return 1;
    }

    /* 4. Reject malformed & overly deep JSON */
    if (fips_json_parse("{\"a\":", 5, toks, 64, &ntok) == 0) {
        fprintf(stderr, "FAIL malformed JSON accepted\n");
        return 1;
    }
    const char *deep = "[[[[[[[[[[[[[[[[[[[[0]]]]]]]]]]]]]]]]]]]]";
    if (fips_json_parse(deep, strlen(deep), toks, 64, &ntok) == 0) {
        fprintf(stderr, "FAIL overly deep JSON accepted\n");
        return 1;
    }

    printf("[v89_probe] FIPS_NET_JSON_OK\n");
    return 0;
}

static int test_gfx_png_surface(const char *port, const char *ca_path) {
    char url[256];
    static uint8_t png_buf[8192];
    snprintf(url, sizeof(url), "https://10.0.2.2:%s/icon.png", port);

    fips_http_req_t req;
    fips_http_resp_t resp;
    memset(&req, 0, sizeof(req));
    req.method = "GET";
    req.url = url;
    req.ca_path = ca_path;
    memset(&resp, 0, sizeof(resp));
    resp.body = png_buf;
    resp.body_cap = sizeof(png_buf);
    if (fips_http_request(&req, &resp) != FIPS_HTTP_OK || resp.status_code != 200 || resp.body_len < 33U) {
        fprintf(stderr, "FAIL GET /icon.png\n");
        return 1;
    }

    static uint32_t icon_px[16 * 16];
    static uint8_t scratch[16384];
    fips_img_info_t info;
    if (fips_png_decode(png_buf, resp.body_len, icon_px, 256, scratch, sizeof(scratch), &info) != 0) {
        fprintf(stderr, "FAIL fips_png_decode\n");
        return 1;
    }
    if (info.width != 16U || info.height != 16U || info.color_type != 6U) {
        fprintf(stderr, "FAIL PNG info w=%u h=%u ct=%u\n", info.width, info.height, info.color_type);
        return 1;
    }
    /* Known 16x16 RGBA icon: top-left (0,0) = 0xFFFF9E0B, center (8,8) = 0xFF38BDF8 */
    if (icon_px[0] != 0xFFF59E0BU || icon_px[8 * 16 + 8] != 0xFF38BDF8U) {
        fprintf(stderr, "FAIL PNG pixels p0=%08x p88=%08x\n", icon_px[0], icon_px[8 * 16 + 8]);
        return 1;
    }

    static uint32_t canvas_px[64 * 64];
    fips_surface_t canvas = { canvas_px, 64U, 64U, 64U };
    fips_surface_t icon = { icon_px, 16U, 16U, 16U };
    fips_surface_clear(&canvas, 0xFF0E1017U);
    fips_surface_drop_shadow(&canvas, 8, 8, 48, 48, 8, 4, 2, 160);
    fips_surface_rounded_rect(&canvas, 8, 8, 48, 48, 8, 0xFF1F2433U);
    fips_surface_bevel_rim(&canvas, 8, 8, 48, 48, 8, 0x40FFFFFFU, 0x60000000U);
    fips_surface_scale_bilinear(&canvas, &icon, 16, 16, 32, 32);
    if (canvas_px[32 * 64 + 32] == 0xFF0E1017U) {
        fprintf(stderr, "FAIL surface composite center unchanged\n");
        return 1;
    }

    /* Reject corrupted CRC and truncated PNG */
    png_buf[resp.body_len - 16U] ^= 0xFFU;
    if (fips_png_decode(png_buf, resp.body_len, icon_px, 256, scratch, sizeof(scratch), &info) == 0) {
        fprintf(stderr, "FAIL corrupted CRC PNG accepted\n");
        return 1;
    }
    if (fips_png_decode(png_buf, 20U, icon_px, 256, scratch, sizeof(scratch), &info) == 0) {
        fprintf(stderr, "FAIL truncated PNG accepted\n");
        return 1;
    }

    printf("[v89_probe] FIPS_GFX_PNG_SURFACE_OK (16x16->32x32)\n");
    return 0;
}

int main(int argc, char **argv) {
    const char *port = NULL;
    const char *ca_path = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = argv[++i];
        else if (strcmp(argv[i], "--ca") == 0 && i + 1 < argc) ca_path = argv[++i];
    }
    if (!port || !ca_path) {
        fprintf(stderr, "Usage: v89_sdk_probe --port <port> --ca <pem>\n");
        return 2;
    }
    if (test_c_threads() != 0) return 1;
    if (test_net_json(port, ca_path) != 0) return 1;
    if (test_gfx_png_surface(port, ca_path) != 0) return 1;
    printf("[v89_probe] V89_SDK_PROBE_ALL_PASS\n");
    return 0;
}
