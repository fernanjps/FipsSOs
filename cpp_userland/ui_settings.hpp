#pragma once
#include "ui_renderer.hpp"
#include "ui_split_dock.hpp"
#include "ui_wm.hpp"

namespace fipsos::ui {

namespace settings_detail {

constexpr const char* kPrimaryConfPath  = "/mnt/ext2/fipsos_ui.conf";
constexpr const char* kFallbackConfPath = "/tmp/fipsos_ui.conf";
constexpr const char* kLegacyConfPath   = "/mnt/fat0/fipsos.cfg";

inline bool starts_with_kv(const char* s, const char* pfx) noexcept {
    while (*pfx != '\0') {
        if (*s++ != *pfx++) return false;
    }
    return true;
}

inline void log_conf_msg(const char* tag, const char* path) noexcept {
    fipsos::print_literal("[ui_settings] ");
    fipsos::sys_write(fipsos::FD_STDOUT, tag, str_len(tag));
    fipsos::print_literal(" ");
    fipsos::sys_write(fipsos::FD_STDOUT, path, str_len(path));
    fipsos::print_literal("\n");
}

inline void draw_choice_pill(
    int x, int y, int w, int h,
    const char* label, bool selected, uint32_t swatch_rgb, bool show_swatch
) noexcept {
    const UiThemePalette& pal = current_theme();
    const bool hov = pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, x, y, w, h);
    const uint32_t bg = selected ? pal.accent_soft_bg
                      : (hov ? pal.hover_fill : pal.card_alt_bg);
    const uint32_t brd = selected ? pal.accent
                       : (hov ? pal.accent_bright : pal.card_border);
    const uint32_t fg = selected ? (pal.is_light ? pal.text_primary : pal.accent_bright)
                      : pal.text_primary;

    fill_round_rect(x, y, w, h, 7, bg);
    stroke_round_rect(x, y, w, h, 7, brd);
    if (show_swatch) {
        fill_round_rect(x + 10, y + (h - 10) / 2, 10, 10, 5, swatch_rgb);
        stroke_round_rect(x + 10, y + (h - 10) / 2, 10, 10, 5, pal.glass_border);
        draw_text_centered(label, x + 22, y, w - 26, h, fg);
    } else {
        draw_text_centered(label, x, y, w, h, fg);
    }
}

} // namespace settings_detail

inline void save_ui_preferences() noexcept {
    char buf[224];
    size_t p = 0;
    const char* dstr = (g_ui.dock_size == 0U) ? "compact\n"
                     : (g_ui.dock_size == 2U) ? "large\n" : "normal\n";
    const char* tstr = (g_ui.theme_id == 1U) ? "graphite\n"
                     : (g_ui.theme_id == 2U) ? "light\n" : "sunset\n";
    const char* wstr = (g_ui.wp_anim_mode == 1U) ? "animated_ac\n" : "static\n";

    p = fmt_str_cap(buf, sizeof(buf), p, "dock_size=");
    p = fmt_str_cap(buf, sizeof(buf), p, dstr);
    p = fmt_str_cap(buf, sizeof(buf), p, "theme=");
    p = fmt_str_cap(buf, sizeof(buf), p, tstr);
    p = fmt_str_cap(buf, sizeof(buf), p, "wallpaper=");
    p = fmt_str_cap(buf, sizeof(buf), p, wstr);
    p = fmt_str_cap(buf, sizeof(buf), p, "exp_dir=");
    p = fmt_str_cap(buf, sizeof(buf), p, g_ui.exp_dir[0] ? g_ui.exp_dir : "/mnt/ext2");
    p = fmt_str_cap(buf, sizeof(buf), p, "\n");

    const char* target = settings_detail::kPrimaryConfPath;
    int64_t fd = fipsos::sys_openat(
        fipsos::AT_FDCWD, target,
        fipsos::O_CREAT | fipsos::O_TRUNC | fipsos::O_WRONLY, 0644
    );
    if (fd < 0) {
        target = settings_detail::kFallbackConfPath;
        fd = fipsos::sys_openat(
            fipsos::AT_FDCWD, target,
            fipsos::O_CREAT | fipsos::O_TRUNC | fipsos::O_WRONLY, 0644
        );
    }
    if (fd >= 0) {
        fipsos::sys_write(static_cast<uint64_t>(fd), buf, p);
        fipsos::sys_close(static_cast<uint64_t>(fd));
        size_t sp = fmt_str_cap(g_ui.cfg_status, sizeof(g_ui.cfg_status), 0, "Guardado: ");
        fmt_str_cap(g_ui.cfg_status, sizeof(g_ui.cfg_status), sp, target);
        settings_detail::log_conf_msg("saved", target);
    } else {
        set_cstr(g_ui.cfg_status, sizeof(g_ui.cfg_status), "Error guardando fipsos_ui.conf");
    }
}

inline void load_ui_preferences() noexcept {
    g_ui.theme_id     = 0U;
    g_ui.dock_size    = 1U;
    g_ui.wp_anim_mode = 0U;
    set_cstr(g_ui.cfg_status, sizeof(g_ui.cfg_status), "Perfil por defecto (Atardecer | Normal)");

    const char* paths[3] = {
        settings_detail::kPrimaryConfPath,
        settings_detail::kFallbackConfPath,
        settings_detail::kLegacyConfPath
    };
    int64_t fd = -1;
    const char* used_path = nullptr;
    for (int i = 0; i < 3; ++i) {
        fd = fipsos::sys_openat(fipsos::AT_FDCWD, paths[i], fipsos::O_RDONLY, 0);
        if (fd >= 0) {
            used_path = paths[i];
            break;
        }
    }
    if (fd < 0) {
        apply_dock_size_metrics();
        return;
    }

    char buf[256];
    const int64_t n = fipsos::sys_read(static_cast<uint64_t>(fd), buf, sizeof(buf) - 1);
    fipsos::sys_close(static_cast<uint64_t>(fd));
    if (n <= 0) {
        apply_dock_size_metrics();
        return;
    }
    buf[n] = '\0';

    size_t pos = 0;
    while (pos < static_cast<size_t>(n)) {
        char line[96];
        size_t lp = 0;
        while (pos < static_cast<size_t>(n) && buf[pos] != '\n' && buf[pos] != '\r') {
            if (lp + 1 < sizeof(line)) line[lp++] = buf[pos];
            ++pos;
        }
        line[lp] = '\0';
        while (pos < static_cast<size_t>(n) && (buf[pos] == '\n' || buf[pos] == '\r')) ++pos;

        if (str_eq(line, "dock_size=compact"))       g_ui.dock_size = 0U;
        else if (str_eq(line, "dock_size=normal"))   g_ui.dock_size = 1U;
        else if (str_eq(line, "dock_size=large"))    g_ui.dock_size = 2U;
        else if (str_eq(line, "theme=sunset") || str_eq(line, "theme=aurora"))   g_ui.theme_id = 0U;
        else if (str_eq(line, "theme=graphite") || str_eq(line, "theme=slate"))  g_ui.theme_id = 1U;
        else if (str_eq(line, "theme=light"))        g_ui.theme_id = 2U;
        else if (str_eq(line, "wallpaper=static"))   g_ui.wp_anim_mode = 0U;
        else if (str_eq(line, "wallpaper=animated_ac")) g_ui.wp_anim_mode = 1U;
        else if (settings_detail::starts_with_kv(line, "exp_dir=") && line[8] == '/') {
            set_cstr(g_ui.exp_dir, sizeof(g_ui.exp_dir), line + 8);
        }
    }

    apply_dock_size_metrics();
    size_t sp = fmt_str_cap(g_ui.cfg_status, sizeof(g_ui.cfg_status), 0, "Cargado: ");
    fmt_str_cap(g_ui.cfg_status, sizeof(g_ui.cfg_status), sp, used_path);
    settings_detail::log_conf_msg("loaded", used_path);
}

inline void draw_win_settings(const FloatingWindow& w, bool focused) noexcept {
    draw_window_chrome(w, focused);
    const UiThemePalette& pal = current_theme();
    const int cx = w.x + 16;
    const int cy = w.y + 42;
    const int cw = w.w - 32;
    const int clip_r = cx + cw - 8;

    // 1. Tamaño del Dock
    fill_round_rect(cx, cy, cw, 86, 8, pal.card_bg);
    stroke_round_rect(cx, cy, cw, 86, 8, pal.card_border);
    draw_text("Tama\xC3\xB1" "o del Split Dock", cx + 12, cy + 9, pal.is_light ? pal.accent_bright : pal.accent_bright, clip_r);
    draw_text("Escala en vivo la altura de ambas c\xC3\xA1" "psulas, iconos y sigilo FPS:", cx + 12, cy + 27, pal.text_secondary, clip_r);

    const int bw3 = (cw - 24 - 20) / 3;
    constexpr const char* kDockNames[3] = {"Compacto", "Normal (Defecto)", "Grande"};
    for (int i = 0; i < 3; ++i) {
        settings_detail::draw_choice_pill(
            cx + 12 + i * (bw3 + 10), cy + 47, bw3, 29,
            kDockNames[i], g_ui.dock_size == static_cast<uint32_t>(i), 0U, false
        );
    }

    // 2. Tema de Interfaz
    const int ty = cy + 96;
    fill_round_rect(cx, ty, cw, 90, 8, pal.card_bg);
    stroke_round_rect(cx, ty, cw, 90, 8, pal.card_border);
    draw_text("Tema de Interfaz (Cristal & Ventanas)", cx + 12, ty + 9, pal.accent_bright, clip_r);
    draw_text("Selecciona el tinte transl\xC3\xBA" "cido del dock, men\xC3\xBA" "s y marcos de ventana:", cx + 12, ty + 27, pal.text_secondary, clip_r);

    constexpr const char* kThemeNames[3] = {"Atardecer", "Grafito", "Claro"};
    constexpr uint32_t kSwatches[3] = {0xF59E0BU, 0x94A3B8U, 0xF4EFFAU};
    for (int i = 0; i < 3; ++i) {
        settings_detail::draw_choice_pill(
            cx + 12 + i * (bw3 + 10), ty + 49, bw3, 30,
            kThemeNames[i], g_ui.theme_id == static_cast<uint32_t>(i), kSwatches[i], true
        );
    }

    // 3. Fondo de Pantalla
    const int wy = ty + 100;
    fill_round_rect(cx, wy, cw, 108, 8, pal.card_bg);
    stroke_round_rect(cx, wy, cw, 108, 8, pal.card_border);
    draw_text("Fondo de Pantalla Poligonal", cx + 12, wy + 9, pal.accent_bright, clip_r);
    draw_text("Modulaci\xC3\xB3" "n suave de facetas (~15 FPS) activa solo con energ\xC3\xAD" "a AC:", cx + 12, wy + 27, pal.text_secondary, clip_r);

    const int bw2 = (cw - 24 - 12) / 2;
    settings_detail::draw_choice_pill(cx + 12,            wy + 48, bw2, 30, "Est\xC3\xA1" "tico (0% CPU)", g_ui.wp_anim_mode == 0U, 0U, false);
    settings_detail::draw_choice_pill(cx + 12 + bw2 + 12, wy + 48, bw2, 30, "Atardecer Animado (Solo AC)", g_ui.wp_anim_mode == 1U, 0U, false);

    const char* wp_state = (g_ui.wp_anim_mode == 0U)
        ? "Estado: Rasterizado fijo en mmap (reposo absoluto)"
        : (g_ui.bat_ac_online
            ? "Estado: Animaci\xC3\xB3" "n 15 FPS ACTIVA (Alimentaci\xC3\xB3" "n AC detectada)"
            : "Estado: En pausa autom\xC3\xA1" "tica (Modo Bater\xC3\xAD" "a)");
    const uint32_t st_col = (g_ui.wp_anim_mode == 1U && g_ui.bat_ac_online)
        ? (pal.is_light ? 0x059669U : 0x34D399U)
        : pal.text_secondary;
    draw_text(wp_state, cx + 12, wy + 86, st_col, clip_r);

    // 4. Barra inferior de persistencia
    const int fy = w.y + w.h - 38;
    draw_text(g_ui.cfg_status, cx + 4, fy + 8, pal.text_secondary, cx + cw - 160);
    draw_button(cx + cw - 152, fy, 152, 26, "Restaurar Defecto", 0x2B1D3AU, pal.accent, 0xF8FAFCU);
}

inline bool settings_handle_window_click(const FloatingWindow& w, int mx, int my) noexcept {
    const int cx = w.x + 16;
    const int cy = w.y + 42;
    const int cw = w.w - 32;
    const int bw3 = (cw - 24 - 20) / 3;
    const int ty = cy + 96;
    const int wy = ty + 100;
    const int bw2 = (cw - 24 - 12) / 2;

    for (int i = 0; i < 3; ++i) {
        if (pt_in_rect(mx, my, cx + 12 + i * (bw3 + 10), cy + 47, bw3, 29)) {
            g_ui.dock_size = static_cast<uint32_t>(i);
            apply_dock_size_metrics();
            save_ui_preferences();
            return true;
        }
    }
    for (int i = 0; i < 3; ++i) {
        if (pt_in_rect(mx, my, cx + 12 + i * (bw3 + 10), ty + 49, bw3, 30)) {
            g_ui.theme_id = static_cast<uint32_t>(i);
            init_wallpaper_luts();
            save_ui_preferences();
            return true;
        }
    }
    if (pt_in_rect(mx, my, cx + 12, wy + 48, bw2, 30)) {
        g_ui.wp_anim_mode = 0U;
        save_ui_preferences();
        return true;
    }
    if (pt_in_rect(mx, my, cx + 12 + bw2 + 12, wy + 48, bw2, 30)) {
        g_ui.wp_anim_mode = 1U;
        save_ui_preferences();
        return true;
    }
    if (pt_in_rect(mx, my, cx + cw - 152, w.y + w.h - 38, 152, 26)) {
        g_ui.dock_size    = 1U;
        g_ui.theme_id     = 0U;
        g_ui.wp_anim_mode = 0U;
        apply_dock_size_metrics();
        init_wallpaper_luts();
        save_ui_preferences();
        return true;
    }
    return false;
}

} // namespace fipsos::ui
