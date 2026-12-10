#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

namespace theme_metrics {
constexpr int kRadiusWindow = 12;
constexpr int kRadiusPanel  = 12;
constexpr int kRadiusCard   = 9;
constexpr int kRadiusInput  = 8;
constexpr int kRadiusBtn    = 7;
constexpr int kRadiusPill   = 6;
constexpr int kHeaderH      = 34;
constexpr int kSidebarW     = 136;
constexpr int kRowH         = 22;
} // namespace theme_metrics

struct UnifiedThemeTokens {
    uint32_t bg_canvas;
    uint32_t bg_panel;
    uint32_t bg_sidebar;
    uint32_t bg_card;
    uint32_t bg_input;
    uint32_t bg_row_alt;
    uint32_t bg_hover;
    uint32_t bg_active;
    uint32_t border_subtle;
    uint32_t border_focus;
    uint32_t divider;
    uint32_t text_primary;
    uint32_t text_secondary;
    uint32_t text_muted;
    uint32_t accent;
    uint32_t accent_soft;
    uint32_t accent_text;
    bool     is_light;
};

inline UnifiedThemeTokens unified_theme() noexcept {
    const UiThemePalette& pal = current_theme();
    if (pal.is_light) {
        return UnifiedThemeTokens{
            0xEEF2F8U, 0xF8FAFCU, 0xE6ECF5U, 0xFFFFFFU, 0xFFFFFFU,
            0xF1F5F9U, 0xE2E8F0U, 0xDBEAFEU,
            0xCBD5E1U, 0x2563EBU, 0xCBD5E1U,
            0x0F172AU, 0x475569U, 0x64748BU,
            0x2563EBU, 0xEFF6FFU, 0x1D4ED8U, true
        };
    }
    return UnifiedThemeTokens{
        0x111520U, 0x161B26U, 0x121722U, 0x1B2230U, 0x0F141EU,
        0x171D2AU, 0x232C3EU, 0x1F324AU,
        0x2A3447U, pal.accent, 0x263042U,
        0xF1F5F9U, 0x94A3B8U, 0x64748BU,
        pal.accent, pal.accent_soft_bg, pal.accent_bright, false
    };
}

inline void draw_unified_pill(int x, int y, int w, int h, const char* label,
                              bool active, bool hovered, const UnifiedThemeTokens& t) noexcept {
    const uint32_t bg = active ? t.bg_active : (hovered ? t.bg_hover : t.bg_card);
    const uint32_t brd = active ? t.accent : (hovered ? t.border_focus : t.border_subtle);
    const uint32_t fg = active ? t.accent_text : (hovered ? t.text_primary : t.text_secondary);
    fill_round_rect(x, y, w, h, theme_metrics::kRadiusPill, bg);
    stroke_round_rect(x, y, w, h, theme_metrics::kRadiusPill, brd);
    draw_text_centered(label, x, y, w, h, fg);
}

inline void draw_search_box(int x, int y, int w, int h, const char* query,
                            const char* placeholder, bool focused, const UnifiedThemeTokens& t) noexcept {
    fill_round_rect(x, y, w, h, theme_metrics::kRadiusInput, t.bg_input);
    stroke_round_rect(x, y, w, h, theme_metrics::kRadiusInput, focused ? t.border_focus : t.border_subtle);
    const bool empty = (query == nullptr || query[0] == '\0');
    if (empty) {
        draw_text(placeholder, x + 12, y + (h - 8) / 2, t.text_muted, x + w - 12);
        if (focused) fill_rect(x + 12, y + h - 8, 7, 2, t.accent);
        return;
    }
    char disp[64];
    size_t p = fmt_str_cap(disp, sizeof(disp), 0, query);
    if (focused) fmt_str_cap(disp, sizeof(disp), p, "_");
    draw_text(disp, x + 12, y + (h - 8) / 2, t.text_primary, x + w - 12);
}

inline void fmt_human_size(uint32_t bytes, char* out, size_t cap) noexcept {
    if (cap == 0) return;
    if (bytes >= 1048576U) {
        const uint32_t whole = bytes / 1048576U;
        const uint32_t tenths = ((bytes % 1048576U) * 10U) / 1048576U;
        size_t p = fmt_u32(out, 0, whole, cap);
        p = fmt_str_cap(out, cap, p, ".");
        p = fmt_u32(out, p, tenths, cap);
        fmt_str_cap(out, cap, p, " MB");
    } else if (bytes >= 1024U) {
        size_t p = fmt_u32(out, 0, (bytes + 512U) / 1024U, cap);
        fmt_str_cap(out, cap, p, " KB");
    } else {
        size_t p = fmt_u32(out, 0, bytes, cap);
        fmt_str_cap(out, cap, p, " B");
    }
}

} // namespace fipsos::ui
