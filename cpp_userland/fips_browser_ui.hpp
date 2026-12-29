#pragma once

#include "fips_browser_net.hpp"
#include "ui_font_aa.hpp"

extern "C" {
#include "fips_surface.h"
}

namespace fipsos::browser {

inline int clamp_i(int v, int lo, int hi) noexcept {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

inline void draw_glyph(fips_surface_t* s, int gx, int gy, uint32_t cp, uint32_t rgb, int clip_y0, int clip_y1) noexcept {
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
            uint32_t alpha = (a15 * 255U) / 15U;
            dst[px] = fips_blend_pixel(dst[px], (alpha << 24) | (rgb & 0xFFFFFFU));
        }
    }
}

inline void draw_text_clipped(fips_surface_t* s, const char* txt, int x, int y, uint32_t rgb,
                              int max_x, int clip_y0, int clip_y1) noexcept {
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

inline void stroke_rect(fips_surface_t* s, int x, int y, int w, int h, uint32_t argb) noexcept {
    fips_surface_fill_rect(s, x, y, w, 1, argb);
    fips_surface_fill_rect(s, x, y + h - 1, w, 1, argb);
    fips_surface_fill_rect(s, x, y, 1, h, argb);
    fips_surface_fill_rect(s, x + w - 1, y, 1, h, argb);
}

inline void render_browser(fips_surface_t* s, BrowserState* st) noexcept {
    const BrowserTab* tab = &st->tabs[st->active_tab];
    fips_surface_clear(s, 0xFF0F172AU);

    // 1. Tab bar
    fips_surface_fill_rect(s, 0, 0, kWinW, kTabBarH, 0xFF1E293BU);
    int tx = 6;
    for (int i = 0; i < kMaxTabs; ++i) {
        if (!st->tabs[i].active) continue;
        const bool act = (i == st->active_tab);
        const uint32_t bg = act ? 0xFF334155U : 0xFF1E293BU;
        fips_surface_rounded_rect(s, tx, 4, 172, 24, 6, bg);
        if (act) stroke_rect(s, tx, 4, 172, 24, 0xFF38BDF8U);
        draw_text_clipped(s, st->tabs[i].title[0] ? st->tabs[i].title : "Nueva", tx + 8, 9,
                          act ? 0xF8FAFCU : 0x94A3B8U, tx + 148, 0, kTabBarH);
        draw_text_clipped(s, "x", tx + 154, 9, 0xF87171U, tx + 168, 0, kTabBarH);
        tx += 176;
    }
    fips_surface_rounded_rect(s, tx, 5, 26, 22, 6, 0xFF334155U);
    draw_text_clipped(s, "+", tx + 9, 9, 0x38BDF8U, tx + 24, 0, kTabBarH);

    // 2. Toolbar
    fips_surface_fill_rect(s, 0, kTabBarH, kWinW, kToolBarH, 0xFF334155U);
    const char* btns[5] = {"<", ">", "R", "H", "*"};
    for (int i = 0; i < 5; ++i) {
        const int bx = 8 + i * 32;
        const int by = kTabBarH + 6;
        fips_surface_rounded_rect(s, bx, by, 26, 24, 5, 0xFF1E293BU);
        stroke_rect(s, bx, by, 26, 24, 0xFF475569U);
        draw_text_clipped(s, btns[i], bx + 9, by + 4, (i == 4) ? 0xFBBF24U : 0xE2E8F0U, bx + 24, kTabBarH, kViewY);
    }
    const int url_x = 176;
    const int url_w = kWinW - url_x - 12;
    const int url_y = kTabBarH + 5;
    fips_surface_rounded_rect(s, url_x, url_y, url_w, 26, 6, 0xFF0F172AU);
    stroke_rect(s, url_x, url_y, url_w, 26, st->url_focused ? 0xFF38BDF8U : 0xFF475569U);
    draw_text_clipped(s, st->url_bar, url_x + 8, url_y + 5, 0xF8FAFCU, url_x + url_w - 8, kTabBarH, kViewY);

    // 3. Viewport
    fips_surface_fill_rect(s, 0, kViewY, kWinW, kViewH, tab->layout.page_bg);
    const int clip_y0 = kViewY;
    const int clip_y1 = kViewY + kViewH;

    for (int i = 0; i < tab->layout.box_count; ++i) {
        const web_box_t& b = tab->layout.boxes[i];
        const int bx = 8 + b.x;
        const int by = kViewY + b.y - tab->scroll_y;
        if (by + b.h < clip_y0 || by >= clip_y1) continue;

        if (b.kind == WEB_BOX_RECT) {
            const int ry0 = clamp_i(by, clip_y0, clip_y1);
            const int ry1 = clamp_i(by + b.h, clip_y0, clip_y1);
            if (ry1 > ry0 && b.color != 0U) {
                fips_surface_fill_rect(s, bx, ry0, b.w, ry1 - ry0, b.color);
            }
            if (b.border_w > 0 && by >= clip_y0 && by + b.h <= clip_y1) {
                stroke_rect(s, bx, by, b.w, b.h, b.border_color);
            }
        } else if (b.kind == WEB_BOX_TEXT) {
            const char* txt = web_layout_text(&tab->layout, b.text_off);
            draw_text_clipped(s, txt, bx, by + 2, b.color & 0xFFFFFFU, kWinW - 18, clip_y0, clip_y1);
            if (b.underline && by + 15 >= clip_y0 && by + 15 < clip_y1) {
                fips_surface_fill_rect(s, bx, by + 15, b.w, 1, 0xFF000000U | (b.color & 0xFFFFFFU));
            }
        } else if (b.kind == WEB_BOX_IMG) {
            const CachedImage* ci = browser_find_image(tab, b.node_idx);
            if (ci && ci->pixels && by >= clip_y0 && by + b.h <= clip_y1) {
                fips_surface_t src{ci->pixels, ci->width, ci->height, ci->width};
                fips_surface_scale_bilinear(s, &src, bx, by, b.w, b.h);
            } else {
                const int ry0 = clamp_i(by, clip_y0, clip_y1);
                const int ry1 = clamp_i(by + b.h, clip_y0, clip_y1);
                if (ry1 > ry0) fips_surface_fill_rect(s, bx, ry0, b.w, ry1 - ry0, 0xFFE2E8F0U);
                if (by >= clip_y0 && by + b.h <= clip_y1) stroke_rect(s, bx, by, b.w, b.h, 0xFF94A3B8U);
                draw_text_clipped(s, web_layout_text(&tab->layout, b.text_off), bx + 4, by + 24, 0x475569U, bx + b.w - 4, clip_y0, clip_y1);
            }
        } else if (b.kind == WEB_BOX_INPUT) {
            const int ry0 = clamp_i(by, clip_y0, clip_y1);
            const int ry1 = clamp_i(by + b.h, clip_y0, clip_y1);
            if (ry1 > ry0) fips_surface_fill_rect(s, bx, ry0, b.w, ry1 - ry0, 0xFFFFFFFFU);
            const bool foc = (st->focused_input == b.node_idx);
            if (by >= clip_y0 && by + b.h <= clip_y1) {
                stroke_rect(s, bx, by, b.w, b.h, foc ? 0xFF2563EBU : 0xFF94A3B8U);
            }
            const InputState* is = browser_find_input(const_cast<BrowserTab*>(tab), b.node_idx);
            const char* show = (is && is->value[0]) ? is->value : "";
            draw_text_clipped(s, show, bx + 6, by + 4, 0x0F172AU, bx + b.w - 6, clip_y0, clip_y1);
        } else if (b.kind == WEB_BOX_BUTTON) {
            const int ry0 = clamp_i(by, clip_y0, clip_y1);
            const int ry1 = clamp_i(by + b.h, clip_y0, clip_y1);
            if (ry1 > ry0) fips_surface_fill_rect(s, bx, ry0, b.w, ry1 - ry0, b.color);
            draw_text_clipped(s, web_layout_text(&tab->layout, b.text_off), bx + 8, by + 4, 0xFFFFFFU, bx + b.w - 4, clip_y0, clip_y1);
        }
    }

    // Scrollbar
    fips_surface_fill_rect(s, kWinW - 10, kViewY, 10, kViewH, 0xFFE2E8F0U);
    if (tab->layout.content_height > kViewH) {
        int thumb_h = clamp_i((kViewH * kViewH) / tab->layout.content_height, 24, kViewH);
        int max_sc = tab->layout.content_height - kViewH;
        int thumb_y = kViewY + ((tab->scroll_y * (kViewH - thumb_h)) / (max_sc > 0 ? max_sc : 1));
        fips_surface_rounded_rect(s, kWinW - 8, thumb_y, 6, thumb_h, 3, 0xFF64748BU);
    }

    // 4. Status bar
    fips_surface_fill_rect(s, 0, kWinH - kStatusBarH, kWinW, kStatusBarH, 0xFF0F172AU);
    draw_text_clipped(s, tab->status, 10, kWinH - kStatusBarH + 3, 0x94A3B8U, kWinW - 120, kWinH - kStatusBarH, kWinH);
    draw_text_clipped(s, "FipSBrowser v10.12.0", kWinW - 132, kWinH - kStatusBarH + 3, 0x38BDF8U, kWinW - 6, kWinH - kStatusBarH, kWinH);
}

} // namespace fipsos::browser
