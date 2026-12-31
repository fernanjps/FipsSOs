#include "fipsos_wm.hpp"
#include "ui_font_aa.hpp"

extern "C" {
#include "fips_png.h"
#include "fips_str.h"
#include "fips_surface.h"
#include "fips_sys.h"
}

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr int kWinW = 600;
constexpr int kWinH = 440;
constexpr int kTopBarH = 40;
constexpr int kStatusBarH = 26;
constexpr int kViewH = kWinH - kTopBarH - kStatusBarH;

// Real 8x8 RGBA PNG embedded sample (compressed with zlib + CRC32)
alignas(4) constexpr uint8_t kSamplePng[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x08,
    0x08, 0x06, 0x00, 0x00, 0x00, 0xC4, 0x0F, 0xBE,
    0x8B, 0x00, 0x00, 0x00, 0x1C, 0x49, 0x44, 0x41,
    0x54, 0x78, 0x9C, 0x63, 0xF8, 0x3A, 0x8F, 0xFB,
    0x3F, 0x3E, 0xCC, 0x40, 0xB4, 0x02, 0x8B, 0xBD,
    0x3F, 0x50, 0xF0, 0x40, 0x28, 0x20, 0xDB, 0x17,
    0x00, 0xC5, 0x68, 0xAC, 0x31, 0xF1, 0x87, 0x39,
    0x94, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
    0x44, 0xAE, 0x42, 0x60, 0x82,
};

struct ImgViewState {
    uint32_t*       pixels;
    fips_img_info_t info;
    const char*     fmt_name;
    char            path[96];
    int             zoom_pct;
    int             pan_x;
    int             pan_y;
    bool            dragging;
    int             drag_last_x;
    int             drag_last_y;
    bool            dirty;
};

void draw_glyph(fips_surface_t* s, int gx, int gy, uint32_t cp, uint32_t rgb, int clip_y0, int clip_y1) noexcept {
    const size_t idx = fipsos::ui::font_aa::sans_glyph_index(cp);
    const auto& g = fipsos::ui::font_aa::kSansGlyphs[idx];
    for (int r = 0; r < 16; ++r) {
        const int py = gy + r;
        if (py < clip_y0 || py >= clip_y1 || py >= static_cast<int>(s->height)) continue;
        const uint64_t row = g.rows[r];
        if (row == 0ULL) continue;
        uint32_t* dst = s->pixels + static_cast<size_t>(py) * s->stride;
        for (int c = 0; c < static_cast<int>(g.w); ++c) {
            const uint32_t a15 = static_cast<uint32_t>((row >> (c * 4)) & 0xFULL);
            if (a15 == 0U) continue;
            const int px = gx + g.xoff + c;
            if (px < 0 || px >= static_cast<int>(s->width)) continue;
            const uint32_t alpha = (a15 * 255U) / 15U;
            dst[px] = fips_blend_pixel(dst[px], (alpha << 24) | (rgb & 0xFFFFFFU));
        }
    }
}

void draw_text(fips_surface_t* s, const char* txt, int x, int y, uint32_t rgb, int max_x,
               int clip_y0, int clip_y1) noexcept {
    if (!txt) return;
    int cx = x;
    const char* p = txt;
    while (*p) {
        const uint32_t cp = fipsos::ui::font_aa::decode_utf8(p);
        if (cp == 0U) break;
        const size_t idx = fipsos::ui::font_aa::sans_glyph_index(cp);
        const int adv = static_cast<int>(fipsos::ui::font_aa::kSansGlyphs[idx].adv);
        if (cx + adv > max_x) break;
        draw_glyph(s, cx, y, cp, rgb, clip_y0, clip_y1);
        cx += adv;
    }
}

void apply_fit_zoom(ImgViewState& st) noexcept {
    if (st.info.width == 0U || st.info.height == 0U) {
        st.zoom_pct = 100;
        return;
    }
    int zx = ((kWinW - 32) * 100) / static_cast<int>(st.info.width);
    int zy = ((kViewH - 24) * 100) / static_cast<int>(st.info.height);
    int z = (zx < zy) ? zx : zy;
    if (z < 25) z = 25;
    if (z > 1600) z = 1600;
    st.zoom_pct = z;
    st.pan_x = 0;
    st.pan_y = 0;
}

int ppm_read_u32(const uint8_t* data, size_t len, size_t& pos, uint32_t& out) noexcept {
    while (pos < len) {
        if (data[pos] == '#') {
            while (pos < len && data[pos] != '\n') ++pos;
        } else if (data[pos] <= ' ') {
            ++pos;
        } else {
            break;
        }
    }
    if (pos >= len || data[pos] < '0' || data[pos] > '9') return -1;
    uint64_t v = 0;
    while (pos < len && data[pos] >= '0' && data[pos] <= '9') {
        v = v * 10ULL + static_cast<uint64_t>(data[pos++] - '0');
        if (v > 65535ULL) return -1;
    }
    out = static_cast<uint32_t>(v);
    return 0;
}

int decode_ppm_p6(const uint8_t* src, size_t len, uint32_t* out, size_t max_pixels, fips_img_info_t* info) noexcept {
    if (!src || !out || !info || len < 11U || src[0] != 'P' || src[1] != '6') return -1;
    size_t pos = 2U;
    uint32_t w = 0, h = 0, maxv = 0;
    if (ppm_read_u32(src, len, pos, w) != 0 || ppm_read_u32(src, len, pos, h) != 0 ||
        ppm_read_u32(src, len, pos, maxv) != 0 || pos >= len || src[pos] > ' ') return -1;
    ++pos;
    if (w == 0U || h == 0U || w > FIPS_IMG_MAX_DIM || h > FIPS_IMG_MAX_DIM || maxv != 255U) return -1;
    const size_t pixels = static_cast<size_t>(w) * static_cast<size_t>(h);
    if (pixels > max_pixels || len - pos < pixels * 3U) return -1;
    for (size_t i = 0; i < pixels; ++i) {
        const size_t off = pos + i * 3U;
        out[i] = 0xFF000000U | (static_cast<uint32_t>(src[off]) << 16) |
                 (static_cast<uint32_t>(src[off + 1]) << 8) | src[off + 2];
    }
    info->width = w;
    info->height = h;
    info->color_type = 2U;
    info->bit_depth = 8U;
    return 0;
}

bool load_image(ImgViewState& st, const char* path) noexcept {
    const uint8_t* src = kSamplePng;
    size_t src_len = sizeof(kSamplePng);
    uint8_t* heap_file = nullptr;
    if (path && path[0]) {
        constexpr size_t kMaxImg = 2U * 1024U * 1024U;
        heap_file = static_cast<uint8_t*>(malloc(kMaxImg + 1));
        size_t sz = 0U;
        if (heap_file && fips_read_file(path, heap_file, kMaxImg + 1, &sz) == 0 && sz > 8U && sz <= kMaxImg) {
            src = heap_file;
            src_len = sz;
            fips_strlcpy(st.path, path, sizeof(st.path));
        } else {
            free(heap_file);
            return false;
        }
    }
    if (!heap_file) {
        fips_strlcpy(st.path, "embedded://sample.png", sizeof(st.path));
    }
    st.pixels = static_cast<uint32_t*>(malloc(FIPS_IMG_MAX_PIXELS * sizeof(uint32_t)));
    if (!st.pixels) {
        free(heap_file);
        return false;
    }

    int rc = -1;
    if (src_len >= 2 && src[0] == 'B' && src[1] == 'M') {
        rc = fips_bmp_decode(src, src_len, st.pixels, FIPS_IMG_MAX_PIXELS, &st.info);
        st.fmt_name = "BMP";
    } else if (src_len >= 2 && src[0] == 'P' && src[1] == '6') {
        rc = decode_ppm_p6(src, src_len, st.pixels, FIPS_IMG_MAX_PIXELS, &st.info);
        st.fmt_name = "PPM";
    } else {
        constexpr size_t kScratchCap = 128U * 1024U;
        uint8_t* scratch = static_cast<uint8_t*>(malloc(kScratchCap));
        if (scratch) {
            rc = fips_png_decode(src, src_len, st.pixels, FIPS_IMG_MAX_PIXELS, scratch, kScratchCap, &st.info);
            free(scratch);
        }
        st.fmt_name = "PNG";
    }
    free(heap_file);
    if (rc != 0) {
        free(st.pixels);
        st.pixels = nullptr;
        return false;
    }
    if (st.info.width <= 32U && st.info.height <= 32U) {
        st.zoom_pct = 1600;
    } else {
        apply_fit_zoom(st);
    }
    return true;
}

void render_imgview(fips_surface_t* s, const ImgViewState& st) noexcept {
    fips_surface_clear(s, 0xFF0F172AU);

    // Checkerboard viewport
    for (int y = kTopBarH; y < kTopBarH + kViewH; y += 16) {
        for (int x = 0; x < kWinW; x += 16) {
            const bool dark = (((x >> 4) + (y >> 4)) & 1) == 0;
            const int rh = (y + 16 <= kTopBarH + kViewH) ? 16 : (kTopBarH + kViewH - y);
            const int rw = (x + 16 <= kWinW) ? 16 : (kWinW - x);
            fips_surface_fill_rect(s, x, y, rw, rh, dark ? 0xFF131B2EU : 0xFF1A2338U);
        }
    }

    // Scaled image
    const int dw = (static_cast<int>(st.info.width) * st.zoom_pct) / 100;
    const int dh = (static_cast<int>(st.info.height) * st.zoom_pct) / 100;
    const int dx = (kWinW - dw) / 2 + st.pan_x;
    const int dy = kTopBarH + (kViewH - dh) / 2 + st.pan_y;
    fips_surface_t src{st.pixels, st.info.width, st.info.height, st.info.width};
    if (dw > 0 && dh > 0) {
        fips_surface_scale_bilinear(s, &src, dx, dy, dw, dh);
    }

    // Top toolbar
    fips_surface_fill_rect(s, 0, 0, kWinW, kTopBarH, 0xFF1E293BU);
    const char* btns[4] = {"Zoom +", "Zoom -", "Ajustar", "1:1"};
    for (int i = 0; i < 4; ++i) {
        const int bx = 10 + i * 86;
        fips_surface_rounded_rect(s, bx, 7, 78, 26, 6, 0xFF334155U);
        draw_text(s, btns[i], bx + 12, 12, 0xF8FAFCU, bx + 74, 0, kTopBarH);
    }
    draw_text(s, "Flechas/Arrastre: Mover | +/-: Zoom", 364, 12, 0x94A3B8U, kWinW - 10, 0, kTopBarH);

    // Status bar
    const int sy = kWinH - kStatusBarH;
    fips_surface_fill_rect(s, 0, sy, kWinW, kStatusBarH, 0xFF1E293BU);
    char info_line[128]{};
    snprintf(info_line, sizeof(info_line), "%ux%u px | %s | Zoom %d%% | %s",
             st.info.width, st.info.height, st.fmt_name, st.zoom_pct, st.path);
    draw_text(s, info_line, 12, sy + 5, 0xE2E8F0U, kWinW - 12, sy, kWinH);
}

void change_zoom(ImgViewState& st, int delta_pct) noexcept {
    int nz = st.zoom_pct + delta_pct;
    if (nz < 25) nz = 25;
    if (nz > 1600) nz = 1600;
    st.zoom_pct = nz;
    st.dirty = true;
}

void pan_image(ImgViewState& st, int dx, int dy) noexcept {
    const int limit = FIPS_IMG_MAX_DIM * 16;
    const int x = st.pan_x + dx;
    const int y = st.pan_y + dy;
    st.pan_x = x < -limit ? -limit : (x > limit ? limit : x);
    st.pan_y = y < -limit ? -limit : (y > limit ? limit : y);
    st.dirty = true;
}

} // namespace

int main(int argc, char** argv) {
    bool auto_test = false;
    const char* img_path = nullptr;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--auto-test") == 0) auto_test = true;
        else if (argv[i][0] != '-') img_path = argv[i];
    }

    ImgViewState st{};
    st.dirty = true;
    if (!load_image(st, img_path)) {
        fprintf(stderr, "[fips_imgview.elf] Error decodificando imagen\n");
        return 1;
    }

    FipsWindow* win = fips_win_create(kWinW, kWinH, "Visor Imagenes FipSOs", 0x38BDF8U);
    for (int r = 0; !win && auto_test && r < 40; ++r) {
        fips_sleep_ms(100);
        win = fips_win_create(kWinW, kWinH, "Visor Imagenes FipSOs", 0x38BDF8U);
    }
    if (!win) {
        free(st.pixels);
        return 1;
    }
    uint32_t stride = 0U;
    uint32_t* fb = fips_win_framebuffer(win, &stride);
    if (!fb || stride < static_cast<uint32_t>(kWinW)) {
        fips_win_destroy(win);
        free(st.pixels);
        return 1;
    }
    fips_surface_t surf{fb, static_cast<uint32_t>(kWinW), static_cast<uint32_t>(kWinH), stride};

    if (auto_test) {
        st.zoom_pct = 100;
        render_imgview(&surf, st);
        st.zoom_pct = 200;
        st.pan_x = 16;
        st.pan_y = -8;
        render_imgview(&surf, st);
        st.zoom_pct = 100;
        st.pan_x = 0;
        st.pan_y = 0;
        render_imgview(&surf, st);
        (void)fips_win_commit(win, 0, 0, kWinW, kWinH);
        printf("[fips_imgview.elf] IMGVIEW_AUTOTEST_OK (w=%u h=%u zoom=%d)\n",
               st.info.width, st.info.height, st.zoom_pct);
        fflush(stdout);
        fips_sleep_ms(120);
        fips_win_destroy(win);
        free(st.pixels);
        return 0;
    }

    bool running = true;
    while (running) {
        FipsEvent ev{};
        while (true) {
            const int rc = fips_win_poll_event(win, &ev);
            if (rc < 0) { running = false; break; }
            if (rc == 0) break;
            if (ev.kind == FIPS_EV_CLOSE_REQ) { running = false; break; }
            if (ev.kind == FIPS_EV_KEY_DOWN) {
                if (ev.code == 0x1BU || ev.code == 'q' || ev.code == 'Q') { running = false; break; }
                if (ev.code == '+' || ev.code == '=') change_zoom(st, 25);
                else if (ev.code == '-') change_zoom(st, -25);
                else if (ev.code == '1') { st.zoom_pct = 100; st.pan_x = 0; st.pan_y = 0; st.dirty = true; }
                else if (ev.code == 'f' || ev.code == 'F') { apply_fit_zoom(st); st.dirty = true; }
                else if (ev.code == 0x101U) pan_image(st, 0, 24);
                else if (ev.code == 0x102U) pan_image(st, 0, -24);
                else if (ev.code == 0x103U) pan_image(st, 24, 0);
                else if (ev.code == 0x104U) pan_image(st, -24, 0);
            } else if (ev.kind == FIPS_EV_MOUSE_DOWN && (ev.buttons & 1U) != 0U) {
                if (ev.y < kTopBarH) {
                    for (int i = 0; i < 4; ++i) {
                        const int bx = 10 + i * 86;
                        if (ev.x >= bx && ev.x < bx + 78) {
                            if (i == 0) change_zoom(st, 25);
                            else if (i == 1) change_zoom(st, -25);
                            else if (i == 2) { apply_fit_zoom(st); st.dirty = true; }
                            else { st.zoom_pct = 100; st.pan_x = 0; st.pan_y = 0; st.dirty = true; }
                            break;
                        }
                    }
                } else if (ev.y < kTopBarH + kViewH) {
                    st.dragging = true;
                    st.drag_last_x = ev.x;
                    st.drag_last_y = ev.y;
                }
            } else if (ev.kind == FIPS_EV_MOUSE_UP) {
                st.dragging = false;
            } else if (ev.kind == FIPS_EV_MOUSE_MOVE && st.dragging) {
                pan_image(st, ev.x - st.drag_last_x, ev.y - st.drag_last_y);
                st.drag_last_x = ev.x;
                st.drag_last_y = ev.y;
            }
        }
        if (!running) break;
        if (st.dirty) {
            render_imgview(&surf, st);
            (void)fips_win_commit(win, 0, 0, kWinW, kWinH);
            st.dirty = false;
        }
        fips_sleep_ms(20);
    }

    fips_win_destroy(win);
    free(st.pixels);
    return 0;
}
