#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

namespace icon_detail {

inline void blend_icon_px(int x, int y, uint32_t rgb, uint32_t a256) noexcept {
    if (a256 == 0U ||
        x < 0 || x >= g_ui.screen_w || y < 0 || y >= g_ui.screen_h ||
        x < g_ui.clip.x || x >= g_ui.clip.x + g_ui.clip.w ||
        y < g_ui.clip.y || y >= g_ui.clip.y + g_ui.clip.h) {
        return;
    }
    uint32_t& dst = g_ui.backbuf[y * (g_ui.fb_pitch / 4) + x];
    dst = (a256 >= 256U) ? rgb : blend_rgb(dst, rgb, a256);
}

inline void draw_squircle_badge(
    int x, int y, int sz,
    uint32_t top_rgb, uint32_t bot_rgb, uint32_t border_rgb
) noexcept {
    const int r = max_i(5, sz / 4);
    blend_round_rect(x + 1, y + 2, sz, sz, r, 0x07030D, 108);
    for (int dy = 0; dy < sz; ++dy) {
        const uint32_t t = static_cast<uint32_t>((dy * 256) / max_i(1, sz - 1));
        const uint32_t col = blend_rgb(top_rgb, bot_rgb, t);
        const int edge_d = min_i(dy, sz - 1 - dy);
        int inset = 0;
        if (edge_d < r) {
            const int d = r - 1 - edge_d;
            while ((r - inset - 1) * (r - inset - 1) + d * d > r * r && inset < r) ++inset;
        }
        fill_rect(x + inset, y + dy, sz - inset * 2, 1, col);
    }
    blend_rect(x + r, y + 1, sz - r * 2, 1, 0xFFFFFF, 46);
    stroke_round_rect(x, y, sz, sz, r, border_rgb);
}

inline void draw_aa_disc(float cx, float cy, float rad, uint32_t rgb, uint32_t max_a = 256U) noexcept {
    const int x0 = static_cast<int>(cx - rad - 1.5f);
    const int x1 = static_cast<int>(cx + rad + 1.5f);
    const int y0 = static_cast<int>(cy - rad - 1.5f);
    const int y1 = static_cast<int>(cy + rad + 1.5f);
    for (int py = y0; py <= y1; ++py) {
        for (int px = x0; px <= x1; ++px) {
            const float dx = (static_cast<float>(px) + 0.5f) - cx;
            const float dy = (static_cast<float>(py) + 0.5f) - cy;
            const float dist = sqrtf_sse2(dx * dx + dy * dy);
            const float cov = clamp01(rad + 0.55f - dist);
            if (cov > 0.0f) {
                blend_icon_px(px, py, rgb, static_cast<uint32_t>(cov * static_cast<float>(max_a)));
            }
        }
    }
}

inline void draw_aa_segment(float x0, float y0, float x1, float y1, float half_w, uint32_t rgb) noexcept {
    const int min_x = static_cast<int>(min_i(static_cast<int>(x0), static_cast<int>(x1)) - 3);
    const int max_x = static_cast<int>(max_i(static_cast<int>(x0), static_cast<int>(x1)) + 3);
    const int min_y = static_cast<int>(min_i(static_cast<int>(y0), static_cast<int>(y1)) - 3);
    const int max_y = static_cast<int>(max_i(static_cast<int>(y0), static_cast<int>(y1)) + 3);
    const float vx = x1 - x0;
    const float vy = y1 - y0;
    const float len2 = max_i(1, static_cast<int>(vx * vx + vy * vy)) > 0 ? (vx * vx + vy * vy) : 1.0f;
    for (int py = min_y; py <= max_y; ++py) {
        for (int px = min_x; px <= max_x; ++px) {
            const float wx = (static_cast<float>(px) + 0.5f) - x0;
            const float wy = (static_cast<float>(py) + 0.5f) - y0;
            const float t = clamp01((wx * vx + wy * vy) / len2);
            const float dx = wx - t * vx;
            const float dy = wy - t * vy;
            const float d = sqrtf_sse2(dx * dx + dy * dy);
            const float cov = clamp01(half_w + 0.55f - d);
            if (cov > 0.0f) {
                blend_icon_px(px, py, rgb, static_cast<uint32_t>(cov * 256.0f));
            }
        }
    }
}

} // namespace icon_detail

inline void draw_icon_folder_sized(int x, int y, int sz) noexcept {
    blend_round_rect(x + 2, y + 5, sz - 2, sz - 6, 5, 0x07030D, 96);
    fill_round_rect(x + 1, y + 3, (sz * 44) / 100, 7, 3, 0xD97706);
    fill_round_rect(x + 1, y + 6, sz - 2, sz - 9, 4, 0xB45309);
    fill_round_rect(x + 3, y + 6, sz - 6, 5, 2, 0xFEF3C7);
    for (int dy = 0; dy < sz - 10; ++dy) {
        const uint32_t t = static_cast<uint32_t>((dy * 256) / max_i(1, sz - 11));
        const uint32_t c = blend_rgb(0xFCD34D, 0xF59E0B, t);
        const int ins = (dy == sz - 11) ? 2 : ((dy == 0 || dy == sz - 12) ? 1 : 0);
        fill_rect(x + 1 + ins, y + 8 + dy, sz - 2 - ins * 2, 1, c);
    }
    blend_rect(x + 3, y + 8, sz - 6, 1, 0xFFFFFF, 90);
    stroke_round_rect(x + 1, y + 8, sz - 2, sz - 10, 4, 0xD97706);
}

inline void draw_icon_tty_sized(int x, int y, int sz) noexcept {
    icon_detail::draw_squircle_badge(x, y, sz, 0x261D35, 0x15101F, 0x5C4878);
    const float x0 = static_cast<float>(x) + static_cast<float>(sz) * 0.25f;
    const float xm = static_cast<float>(x) + static_cast<float>(sz) * 0.46f;
    const float ym = static_cast<float>(y) + static_cast<float>(sz) * 0.48f;
    const float dy = static_cast<float>(sz) * 0.16f;
    icon_detail::draw_aa_segment(x0, ym - dy, xm, ym, 1.15f, 0xFBBF24);
    icon_detail::draw_aa_segment(xm, ym, x0, ym + dy, 1.15f, 0xFBBF24);
    fill_round_rect(x + sz / 2 + 1, y + (sz * 58) / 100, sz / 4 + 1, 3, 1, 0x34D399);
}

inline void draw_icon_pulse_sized(int x, int y, int sz) noexcept {
    icon_detail::draw_squircle_badge(x, y, sz, 0x261B36, 0x161022, 0xD97706);
    const int base_y = y + sz - 5;
    const int w_bar = max_i(3, sz / 8);
    const int gap = max_i(2, (sz - 10 - w_bar * 4) / 3);
    const int x0 = x + (sz - (w_bar * 4 + gap * 3)) / 2;
    const int hs[4] = {(sz * 24) / 100, (sz * 46) / 100, (sz * 62) / 100, (sz * 38) / 100};
    const uint32_t cs[4] = {0x34D399, 0xFCD34D, 0xF59E0B, 0xFB923C};
    for (int i = 0; i < 4; ++i) {
        fill_round_rect(x0 + i * (w_bar + gap), base_y - hs[i], w_bar, hs[i], 1, cs[i]);
    }
}

inline void draw_icon_orb3d_sized(int x, int y, int sz) noexcept {
    const float cx = static_cast<float>(x) + static_cast<float>(sz) * 0.5f;
    const float cy = static_cast<float>(y) + static_cast<float>(sz) * 0.5f;
    const float rad = static_cast<float>(sz) * 0.44f;
    icon_detail::draw_aa_disc(cx + 0.8f, cy + 1.6f, rad, 0x07030D, 110U);
    for (int py = y; py < y + sz; ++py) {
        for (int px = x; px < x + sz; ++px) {
            const float dx = (static_cast<float>(px) + 0.5f) - cx;
            const float dy = (static_cast<float>(py) + 0.5f) - cy;
            const float d = sqrtf_sse2(dx * dx + dy * dy);
            const float cov = clamp01(rad + 0.55f - d);
            if (cov <= 0.0f) continue;
            const float lx = (dx / rad) + 0.35f;
            const float ly = (dy / rad) + 0.38f;
            const float ld = clamp01(sqrtf_sse2(lx * lx + ly * ly) * 0.72f);
            const uint32_t mid = blend_rgb(0xFDE68A, 0xA855F7, static_cast<uint32_t>(ld * 256.0f));
            const uint32_t col = blend_rgb(mid, 0x2E1065, static_cast<uint32_t>(clamp01(d / rad) * 190.0f));
            icon_detail::blend_icon_px(px, py, col, static_cast<uint32_t>(cov * 256.0f));
        }
    }
    icon_detail::draw_aa_disc(cx - rad * 0.30f, cy - rad * 0.32f, rad * 0.18f, 0xFFFFFF, 196U);
}

inline void draw_icon_docker_sized(int x, int y, int sz) noexcept {
    icon_detail::draw_squircle_badge(x, y, sz, 0x1A2E4C, 0x101C30, 0x38BDF8);
    const int cw = max_i(3, sz / 7);
    const int bx = x + 5;
    const int by = y + sz / 4 + 1;
    fill_round_rect(bx,              by + cw + 1, cw, cw, 1, 0x7DD3FC);
    fill_round_rect(bx + cw + 1,     by + cw + 1, cw, cw, 1, 0x38BDF8);
    fill_round_rect(bx + cw * 2 + 2, by + cw + 1, cw, cw, 1, 0x7DD3FC);
    fill_round_rect(bx + cw + 1,     by,          cw, cw, 1, 0xBAE6FD);
    fill_round_rect(x + 4, by + cw * 2 + 3, sz - 8, max_i(4, sz / 5), 3, 0x38BDF8);
    blend_rect(x + 6, by + cw * 2 + 4, sz - 12, 1, 0xE0F2FE, 180);
}

inline void draw_icon_editor_sized(int x, int y, int sz) noexcept {
    icon_detail::draw_squircle_badge(x, y, sz, 0x281E3B, 0x181226, 0x8B5CF6);
    const int lx = x + 5;
    fill_round_rect(lx, y + 6,  sz - 11, 2, 1, 0xFBBF24);
    fill_round_rect(lx, y + 10, sz - 13, 2, 1, 0xC4B5FD);
    fill_round_rect(lx, y + 14, sz - 10, 2, 1, 0x34D399);
    fill_round_rect(lx, y + 18, sz - 15, 2, 1, 0x94A3B8);
    icon_detail::draw_aa_segment(
        static_cast<float>(x + sz - 6), static_cast<float>(y + sz - 11),
        static_cast<float>(x + sz - 10), static_cast<float>(y + sz - 5),
        1.4f, 0xF59E0B
    );
}

inline void draw_icon_settings_sized(int x, int y, int sz) noexcept {
    icon_detail::draw_squircle_badge(x, y, sz, 0x2B213A, 0x191324, 0x7E6A99);
    const float cx = static_cast<float>(x) + static_cast<float>(sz) * 0.5f;
    const float cy = static_cast<float>(y) + static_cast<float>(sz) * 0.5f;
    const float r_body = static_cast<float>(sz) * 0.25f;
    for (int i = 0; i < 8; ++i) {
        const float ang = static_cast<float>(i) * (kPi * 0.25f);
        const float tx = cx + cosf_fast(ang) * (r_body + 1.8f);
        const float ty = cy + sinf_fast(ang) * (r_body + 1.8f);
        icon_detail::draw_aa_disc(tx, ty, 1.8f, 0xCBD5E1);
    }
    icon_detail::draw_aa_disc(cx, cy, r_body, 0xE2E8F0);
    icon_detail::draw_aa_disc(cx, cy, r_body * 0.58f, 0x1E162B);
    icon_detail::draw_aa_disc(cx, cy, r_body * 0.34f, 0xF59E0B);
}

inline void draw_icon_shield_sized(int x, int y, int sz) noexcept {
    icon_detail::draw_squircle_badge(x, y, sz, 0x361527, 0x1F0C18, 0xF43F5E);
    const int sx = x + 6;
    const int sw = sz - 12;
    fill_round_rect(sx, y + 5, sw, sz / 2 - 2, 3, 0xE11D48);
    const float cx = static_cast<float>(x) + static_cast<float>(sz) * 0.5f;
    icon_detail::draw_aa_segment(static_cast<float>(sx + 1), static_cast<float>(y + sz / 2 + 2), cx, static_cast<float>(y + sz - 5), 2.2f, 0xE11D48);
    icon_detail::draw_aa_segment(static_cast<float>(sx + sw - 1), static_cast<float>(y + sz / 2 + 2), cx, static_cast<float>(y + sz - 5), 2.2f, 0xE11D48);
    fill_rect(x + sz / 2 - 1, y + 8, 2, sz / 3, 0xFFE4E6);
    fill_rect(x + sz / 2 - 4, y + 11, 8, 2, 0xFFE4E6);
}

inline void draw_icon_trash_sized(int x, int y, int sz) noexcept {
    blend_round_rect(x + 4, y + 5, sz - 8, sz - 5, 4, 0x07030D, 96);
    fill_round_rect(x + sz / 2 - 4, y + 2, 8, 3, 1, 0xCBD5E1);
    fill_round_rect(x + 3, y + 4, sz - 6, 3, 1, 0xE2E8F0);
    fill_round_rect(x + 5, y + 8, sz - 10, sz - 10, 3, 0x64748B);
    stroke_round_rect(x + 5, y + 8, sz - 10, sz - 10, 3, 0x94A3B8);
    const int fy = y + 11;
    const int fh = sz - 16;
    fill_rect(x + sz / 2 - 4, fy, 2, fh, 0x334155);
    fill_rect(x + sz / 2,     fy, 2, fh, 0x334155);
    fill_rect(x + sz / 2 + 3, fy, 1, fh, 0x475569);
}

inline void draw_icon_globe_sized(int x, int y, int sz) noexcept {
    const float cx = static_cast<float>(x) + static_cast<float>(sz) * 0.5f;
    const float cy = static_cast<float>(y) + static_cast<float>(sz) * 0.5f;
    const float rad = static_cast<float>(sz) * 0.44f;
    icon_detail::draw_aa_disc(cx + 0.8f, cy + 1.6f, rad, 0x07030D, 108U);
    icon_detail::draw_aa_disc(cx, cy, rad, 0x1D4ED8);
    icon_detail::draw_aa_disc(cx - 1.0f, cy - 1.0f, rad * 0.84f, 0x0284C7);
    icon_detail::draw_aa_disc(cx - rad * 0.25f, cy - rad * 0.18f, rad * 0.34f, 0x34D399, 220U);
    icon_detail::draw_aa_disc(cx + rad * 0.28f, cy + rad * 0.22f, rad * 0.28f, 0x4ADE80, 210U);
    blend_rect(x + 4, y + sz / 2, sz - 8, 1, 0xBAE6FD, 150);
    blend_rect(x + sz / 2, y + 4, 1, sz - 8, 0xBAE6FD, 150);
}

inline void draw_icon_calc_sized(int x, int y, int sz) noexcept {
    icon_detail::draw_squircle_badge(x, y, sz, 0x332014, 0x1D110A, 0xF59E0B);
    const int px = x + 5;
    const int pw = sz - 10;
    fill_round_rect(px, y + 5, pw, max_i(4, sz / 5), 2, 0xFEF3C7);
    const int cell = max_i(3, (pw - 2) / 3);
    const int gy = y + 7 + max_i(4, sz / 5);
    for (int r = 0; r < 2; ++r) {
        for (int c = 0; c < 3; ++c) {
            const uint32_t col = (c == 2) ? 0xF59E0B : 0xCBD5E1;
            fill_round_rect(px + c * (cell + 1), gy + r * (cell + 1), cell, cell, 1, col);
        }
    }
}

inline void draw_icon_ext_app_sized(int x, int y, int sz) noexcept {
    icon_detail::draw_squircle_badge(x, y, sz, 0x1C283E, 0x101829, 0x38BDF8);
    const float cx = static_cast<float>(x) + static_cast<float>(sz) * 0.5f;
    const float cy = static_cast<float>(y) + static_cast<float>(sz) * 0.5f;
    icon_detail::draw_aa_disc(cx, cy, static_cast<float>(sz) * 0.25f, 0x38BDF8, 196U);
    icon_detail::draw_aa_disc(cx - 1.5f, cy - 1.5f, static_cast<float>(sz) * 0.14f, 0xE0F2FE, 240U);
}

} // namespace fipsos::ui
