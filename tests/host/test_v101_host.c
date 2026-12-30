/*
 * FipSOs v10.1 Host ASan/UBSan Verification Suite (Wayland Wire, SHM, XDG FSM, XKB Keymap).
 * Uses the production Wayland modules and the system libxkbcommon parser.
 */
#define _GNU_SOURCE
#include <assert.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <unistd.h>

extern void wl_host_stream(int, int, int, int);
extern void wl_host_input(void);
extern void wl_host_popups(void);
extern void wl_host_resize(int);
extern void wl_host_destroy_attached(int);
extern const char *wl_host_keymap(void);
struct xkb_context;
struct xkb_keymap;
extern struct xkb_context *xkb_context_new(int);
extern void xkb_context_unref(struct xkb_context *);
extern struct xkb_keymap *xkb_keymap_new_from_string(struct xkb_context *, const char *, int, int);
extern void xkb_keymap_unref(struct xkb_keymap *);
#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern int wl_host_parse_header(const uint8_t *buf, size_t avail, uint32_t *id, uint16_t *op, uint16_t *sz);
extern uint32_t wl_host_encode_roundtrip(uint32_t id, uint16_t op, int32_t a, uint32_t b,
                                         const char *s, const uint8_t *arr, uint32_t arr_len,
                                         uint8_t *out_buf, uint32_t out_cap);
extern int wl_host_decode_check(const uint8_t *buf, uint32_t len, int32_t *out_a, uint32_t *out_b,
                                char *out_s, uint32_t s_cap, uint8_t *out_arr, uint32_t *out_arr_len);
extern int wl_host_validate_shm_buffer(int32_t pool_sz, int32_t off, int32_t w, int32_t h, int32_t stride, uint32_t fmt);
extern int wl_host_validate_shm_resize(int32_t cur_sz, int32_t new_sz, int64_t fd_sz);
extern int wl_host_xdg_fsm_test(void);
extern int wl_host_validate_keymap(void);
extern uint32_t wl_host_map_key(uint8_t ascii, uint32_t *out_mods);

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void test_wire_framing(void) {
    uint8_t raw[16];
    uint32_t id = 0;
    uint16_t op = 0, sz = 0;

    /* Partial header (< 8 bytes) returns 0 */
    memset(raw, 0, sizeof(raw));
    assert(wl_host_parse_header(raw, 4, &id, &op, &sz) == 0);

    /* Reject obj_id == 0 */
    put_le32(raw, 0U);
    put_le32(raw + 4, (8U << 16) | 1U);
    assert(wl_host_parse_header(raw, 8, &id, &op, &sz) == -1);

    /* Reject size < 8 */
    put_le32(raw, 1U);
    put_le32(raw + 4, (4U << 16) | 0U);
    assert(wl_host_parse_header(raw, 8, &id, &op, &sz) == -1);

    /* Reject size > 4096 */
    put_le32(raw, 1U);
    put_le32(raw + 4, (4100U << 16) | 0U);
    assert(wl_host_parse_header(raw, 8, &id, &op, &sz) == -1);

    /* Reject unaligned size (size % 4 != 0) */
    put_le32(raw, 1U);
    put_le32(raw + 4, (10U << 16) | 0U);
    assert(wl_host_parse_header(raw, 12, &id, &op, &sz) == -1);

    /* Valid header waiting for payload returns 0, full payload returns 1 */
    put_le32(raw, 7U);
    put_le32(raw + 4, (16U << 16) | 3U);
    assert(wl_host_parse_header(raw, 12, &id, &op, &sz) == 0);
    assert(wl_host_parse_header(raw, 16, &id, &op, &sz) == 1);
    assert(id == 7U && op == 3U && sz == 16U);

    /* Full encode/decode roundtrip with 4-byte padded string & array */
    uint8_t wire[256];
    const uint8_t arr_in[5] = {0x11, 0x22, 0x33, 0x44, 0x55};
    uint32_t n = wl_host_encode_roundtrip(42U, 5U, -1234, 0xCAFEBABEU, "wl_shm", arr_in, 5U, wire, sizeof(wire));
    assert(n >= 8U && (n % 4U) == 0U);
    assert(wl_host_parse_header(wire, n, &id, &op, &sz) == 1);
    assert(id == 42U && op == 5U && sz == n);

    int32_t out_a = 0;
    uint32_t out_b = 0;
    char out_s[64];
    uint8_t out_arr[16];
    uint32_t out_arr_len = sizeof(out_arr);
    assert(wl_host_decode_check(wire, n, &out_a, &out_b, out_s, sizeof(out_s), out_arr, &out_arr_len) == 1);
    assert(out_a == -1234 && out_b == 0xCAFEBABEU);
    assert(strcmp(out_s, "wl_shm") == 0);
    assert(out_arr_len == 5U && memcmp(out_arr, arr_in, 5U) == 0);

    /* Every split, including in padding, followed by another complete message. */
    uint8_t pair[512];
    for (uint32_t split = 1; split < n; ++split) {
        memcpy(pair, wire, split);
        assert(wl_host_parse_header(pair, split, NULL, NULL, NULL) == 0);
        memcpy(pair + split, wire + split, n - split);
        memcpy(pair + n, wire, n);
        assert(wl_host_parse_header(pair, n * 2, NULL, NULL, &sz) == 1 && sz == n);
        assert(wl_host_parse_header(pair + sz, n, NULL, NULL, &sz) == 1 && sz == n);
    }
    for (uint32_t i = 0; i < n; ++i)
        assert(!wl_host_decode_check(wire, i, NULL, NULL, NULL, 0, NULL, NULL));
    for (uint32_t i = 0; i < 8; ++i) {
        put_le32(pair + 16, UINT32_MAX - i);
        assert(!wl_host_decode_check(pair, n, NULL, NULL, NULL, 0, NULL, NULL));
        memcpy(pair, wire, n);
        put_le32(pair + 28, UINT32_MAX - i);
        assert(!wl_host_decode_check(pair, n, NULL, NULL, NULL, 0, NULL, NULL));
        assert(!wl_host_encode_roundtrip(1, 0, 0, 0, "x", arr_in, UINT32_MAX - i, pair, sizeof(pair)));
        memcpy(pair, wire, n);
    }
    pair[21] = 0;
    assert(!wl_host_decode_check(pair, n, NULL, NULL, NULL, 0, NULL, NULL));
    /* Corrupt string NUL terminator -> decode must fail */
    wire[20 + 6] = 'X';
    assert(wl_host_decode_check(wire, n, &out_a, &out_b, out_s, sizeof(out_s), out_arr, &out_arr_len) == 0);
}

static void test_shm_bounds_and_resize(void) {
    /* Valid 320x200 XRGB8888 and ARGB8888 buffers */
    assert(wl_host_validate_shm_buffer(320 * 200 * 4, 0, 320, 200, 320 * 4, 1U) == 1);
    assert(wl_host_validate_shm_buffer(320 * 200 * 4, 0, 320, 200, 320 * 4, 0U) == 1);
    /* Invalid format */
    assert(wl_host_validate_shm_buffer(320 * 200 * 4, 0, 320, 200, 320 * 4, 2U) == 0);
    /* Negative offset / zero dims / stride < width*4 / unaligned stride */
    assert(wl_host_validate_shm_buffer(4096, -4, 16, 16, 64, 1U) == 0);
    assert(wl_host_validate_shm_buffer(4096, 2, 16, 16, 64, 1U) == 0);
    assert(wl_host_validate_shm_buffer(4096, 0, 0, 16, 64, 1U) == 0);
    assert(wl_host_validate_shm_buffer(4096, 0, 16, 0, 64, 1U) == 0);
    assert(wl_host_validate_shm_buffer(4096, 0, 16, 16, 60, 1U) == 0);
    assert(wl_host_validate_shm_buffer(4096, 0, 16, 16, 66, 1U) == 0);
    /* Exceeds pool size and integer overflow attempts */
    assert(wl_host_validate_shm_buffer(1024, 0, 32, 32, 128, 1U) == 0);
    assert(wl_host_validate_shm_buffer(64 * 1024 * 1024, 0x7FFFFFF0, 32, 32, 128, 1U) == 0);
    assert(wl_host_validate_shm_buffer(64 * 1024 * 1024, 0, 4096, 4096, 0x40000000, 1U) == 0);
    assert(wl_host_validate_shm_buffer(128 * 1024 * 1024 + 4, 0, 16, 16, 64, 1U) == 0);

    assert(wl_host_validate_shm_buffer(84, 4, 4, 2, 64, 1U));
    assert(!wl_host_validate_shm_buffer(83, 4, 4, 2, 64, 1U));
    assert(!wl_host_validate_shm_buffer(4096, 8, 1, 3, INT32_MAX - 3, 1U));
    assert(!wl_host_validate_shm_resize(4096, -1, INT64_MAX));
    /* Pool resize validation: forbid shrink, forbid > 128 MiB, forbid > fd_size */
    assert(wl_host_validate_shm_resize(4096, 8192, 8192) == 1);
    assert(wl_host_validate_shm_resize(4096, 4096, 4096) == 1);
    assert(wl_host_validate_shm_resize(8192, 4096, 8192) == 0);
    assert(wl_host_validate_shm_resize(4096, 8192, 4096) == 0);
    assert(wl_host_validate_shm_resize(4096, 128 * 1024 * 1024 + 4096, 256LL * 1024 * 1024) == 0);
}

static void test_xdg_and_xkb(void) {
    assert(wl_host_xdg_fsm_test() == 1);
    assert(wl_host_validate_keymap() == 1);
    struct xkb_context *ctx = xkb_context_new(0);
    assert(ctx);
    struct xkb_keymap *map = xkb_keymap_new_from_string(ctx, wl_host_keymap(), 1, 0);
    assert(map);
    xkb_keymap_unref(map);
    xkb_context_unref(ctx);

    uint32_t mods = 99U;
    assert(wl_host_map_key('a', &mods) == 30U && mods == 0U);
    assert(wl_host_map_key('A', &mods) == 30U && mods == 1U);
    assert(wl_host_map_key('\n', &mods) == 28U && mods == 0U);
    assert(wl_host_map_key(' ', &mods) == 57U && mods == 0U);
    assert(wl_host_map_key(0x80U, &mods) == 103U && mods == 0U); /* KEY_UP */
}

int main(void) {
    int pair[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair));
    int a = memfd_create("a", 0), b = memfd_create("b", 0), pool = memfd_create("pool", 0);
    assert(!ftruncate(a, 4096) && !ftruncate(b, 8192) && !ftruncate(pool, 8192));
    wl_host_stream(pair[0], pair[1], a, b);
    wl_host_input();
    int frame = memfd_create("frame", 0);
    uint32_t pixel = 0x123456;
    assert(!ftruncate(frame, 4096) && write(frame, &pixel, sizeof(pixel)) == sizeof(pixel));
    wl_host_destroy_attached(frame);
    wl_host_resize(pool);
    close(pair[0]);
    close(pair[1]);
    wl_host_popups();
    test_wire_framing();
    test_shm_bounds_and_resize();
    test_xdg_and_xkb();
    puts("[PASS] test_v101_host (Wayland wire + SHM bounds + XDG FSM + XKB keymap + nested popup grabs)");
    return 0;
}
