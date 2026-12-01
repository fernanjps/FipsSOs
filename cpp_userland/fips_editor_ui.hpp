#pragma once
#include <stdint.h>
#include <stddef.h>
#include "ui_font_aa.hpp"

namespace fipsos::edui {

struct Canvas {
    uint32_t* fb;
    int       w;
    int       h;
    int       stride;
};

inline int clamp_i(int v, int lo, int hi) noexcept {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

inline int min_i(int a, int b) noexcept { return (a < b) ? a : b; }
inline int max_i(int a, int b) noexcept { return (a > b) ? a : b; }

inline uint32_t blend_rgb(uint32_t dst, uint32_t src, uint32_t a15) noexcept {
    if (a15 == 0U) return dst;
    if (a15 >= 15U) return src;
    const uint32_t inv = 15U - a15;
    const uint32_t r = (((dst >> 16) & 0xFFU) * inv + ((src >> 16) & 0xFFU) * a15) / 15U;
    const uint32_t g = (((dst >> 8)  & 0xFFU) * inv + ((src >> 8)  & 0xFFU) * a15) / 15U;
    const uint32_t b = ((dst         & 0xFFU) * inv + (src         & 0xFFU) * a15) / 15U;
    return (r << 16) | (g << 8) | b;
}

inline void fill_rect(const Canvas& c, int x, int y, int rw, int rh, uint32_t rgb) noexcept {
    const int x0 = clamp_i(x, 0, c.w);
    const int y0 = clamp_i(y, 0, c.h);
    const int x1 = clamp_i(x + rw, 0, c.w);
    const int y1 = clamp_i(y + rh, 0, c.h);
    for (int py = y0; py < y1; ++py) {
        uint32_t* row = c.fb + py * c.stride;
        for (int px = x0; px < x1; ++px) row[px] = rgb;
    }
}

inline void stroke_rect(const Canvas& c, int x, int y, int rw, int rh, uint32_t rgb) noexcept {
    fill_rect(c, x, y, rw, 1, rgb);
    fill_rect(c, x, y + rh - 1, rw, 1, rgb);
    fill_rect(c, x, y, 1, rh, rgb);
    fill_rect(c, x + rw - 1, y, 1, rh, rgb);
}

inline int draw_char(const Canvas& c, char ch, int x, int y, uint32_t fg, int max_x, bool mono) noexcept {
    const uint8_t u = static_cast<uint8_t>(ch);
    const int adv = mono ? 8 : 7;
    if (u < 0x20U || u > 0x7EU) return adv;
    const auto& g = fipsos::ui::font_aa::kSansGlyphs[u - 0x20U];
    const int gx = x + g.xoff;
    const int gy = y - 2;
    for (int row = 0; row < 16; ++row) {
        const int py = gy + row;
        if (py < 0 || py >= c.h) continue;
        uint64_t bits = g.rows[row];
        if (bits == 0ULL) continue;
        uint32_t* dst = c.fb + py * c.stride;
        for (int col = 0; col < static_cast<int>(g.w); ++col) {
            const uint32_t a15 = static_cast<uint32_t>((bits >> (col * 4)) & 0xFULL);
            const int px = gx + col;
            if (a15 > 0U && px >= 0 && px < c.w && px < max_x) {
                dst[px] = blend_rgb(dst[px], fg, a15);
            }
        }
    }
    return mono ? 8 : static_cast<int>(g.adv);
}

inline void draw_text(const Canvas& c, const char* s, int x, int y, uint32_t fg, int max_x) noexcept {
    if (s == nullptr) return;
    int cx = x;
    for (size_t i = 0; s[i] != '\0' && cx + 6 <= max_x; ++i) {
        cx += draw_char(c, s[i], cx, y, fg, max_x, true);
    }
}

inline void draw_button(const Canvas& c, int x, int y, int rw, int rh,
                        const char* label, uint32_t bg, uint32_t border, uint32_t fg) noexcept {
    fill_rect(c, x, y, rw, rh, bg);
    stroke_rect(c, x, y, rw, rh, border);
    size_t len = 0;
    while (label[len] != '\0') ++len;
    const int tx = x + max_i(4, (rw - static_cast<int>(len) * 8) / 2);
    const int ty = y + max_i(4, (rh - 10) / 2);
    draw_text(c, label, tx, ty, fg, x + rw - 3);
}

inline bool pt_in_rect(int px, int py, int rx, int ry, int rw, int rh) noexcept {
    return px >= rx && px < rx + rw && py >= ry && py < ry + rh;
}

} // namespace fipsos::edui
