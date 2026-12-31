#include "ui_start_menu.hpp"
#include "ui_launcher_search.hpp"
#include "ui_theme.hpp"
#include "ui_app_manifest.hpp"
#include "ui_apps.hpp"
#include "ui_split_dock.hpp"
#include "ui_live_monitor.hpp"
#include "ui_explorer.hpp"
#include "ui_explorer_policy.hpp"
#include "ui_terminal.hpp"
#include "ui_wm.hpp"
#include "ui_quick_carousel.hpp"

namespace fipsos::ui {

namespace {

bool str_starts_with_rec(const char* s, const char* pfx) noexcept {
    while (*pfx != '\0') {
        if (*s++ != *pfx++) return false;
    }
    return true;
}

void quick_menu_rect(int& qx, int& qy, int& qw, int& qh) noexcept {
    qw = 268;
    qh = 212;
    qx = (g_ui.screen_w - qw) / 2;
    qy = (g_ui.taskbar_y + 6) - qh - 12;
}

void scan_dir_for_recents(const char* dir) noexcept {
    const int64_t dfd = fipsos::sys_openat(fipsos::AT_FDCWD, dir, fipsos::O_RDONLY, 0);
    if (dfd < 0) return;
    uint8_t dbuf[1024];
    while (g_ui.recent_count < CompositorState::kMaxRecents) {
        const int64_t nb = fipsos::sys_getdents64(static_cast<uint64_t>(dfd), dbuf, sizeof(dbuf));
        if (nb <= 0 || static_cast<size_t>(nb) > sizeof(dbuf)) break;
        size_t pos = 0;
        while (pos + 20 <= static_cast<size_t>(nb) && g_ui.recent_count < CompositorState::kMaxRecents) {
            const uint16_t reclen = static_cast<uint16_t>(dbuf[pos + 16]) |
                                    (static_cast<uint16_t>(dbuf[pos + 17]) << 8);
            if (reclen < 20 || pos + reclen > static_cast<size_t>(nb)) break;
            const uint8_t d_type = dbuf[pos + 18];
            const char* name = reinterpret_cast<const char*>(dbuf + pos + 19);
            char full[sizeof(g_ui.recents[0].path)];
            if (d_type == fipsos::DT_REG && name[0] != '.' && explorer_valid_name(name, reclen - 19) &&
                explorer_build_child_path(full, sizeof(full), dir, name)) {
                bool dup = false;
                for (int k = 0; k < g_ui.recent_count; ++k) {
                    if (str_eq(g_ui.recents[k].path, full)) { dup = true; break; }
                }
                if (!dup) {
                    CompositorState::RecentFile& rf = g_ui.recents[g_ui.recent_count++];
                    set_cstr(rf.name, sizeof(rf.name), name);
                    set_cstr(rf.path, sizeof(rf.path), full);
                    rf.is_dir = false;
                }
            }
            pos += reclen;
        }
    }
    fipsos::sys_close(static_cast<uint64_t>(dfd));
}

bool any_ws_win_visible() noexcept {
    for (int i = 0; i < CompositorState::kWinCount; ++i) {
        if (g_ui.wins[i].open && !g_ui.wins[i].minimized && g_ui.wins[i].workspace == g_ui.current_ws) {
            return true;
        }
    }
    return false;
}

} // namespace

void record_recent_file(const char* path, const char* name) noexcept {
    if (!explorer_valid_path(path) || str_len(path) >= sizeof(g_ui.recents[0].path) || str_starts_with_rec(path, "/tmp/")) return;
    const char* label = (name != nullptr && name[0] != '\0') ? name : path;
    int existing = -1;
    for (int i = 0; i < g_ui.recent_count; ++i) {
        if (str_eq(g_ui.recents[i].path, path)) { existing = i; break; }
    }
    const int limit = (existing >= 0) ? existing : min_i(g_ui.recent_count, CompositorState::kMaxRecents - 1);
    for (int i = limit; i > 0; --i) g_ui.recents[i] = g_ui.recents[i - 1];
    set_cstr(g_ui.recents[0].path, sizeof(g_ui.recents[0].path), path);
    set_cstr(g_ui.recents[0].name, sizeof(g_ui.recents[0].name), label);
    g_ui.recents[0].is_dir = false;
    if (existing < 0 && g_ui.recent_count < CompositorState::kMaxRecents) g_ui.recent_count++;
}

void start_menu_refresh_recents() noexcept {
    constexpr const char* kDirs[3] = {"/mnt/ext2", "/mnt/fat0", "/disk"};
    for (int i = 0; i < 3 && g_ui.recent_count < CompositorState::kMaxRecents; ++i) {
        scan_dir_for_recents(kDirs[i]);
    }
    g_ui.recents_loaded = true;
}

void start_menu_toggle() noexcept {
    quick_carousel_close();
    const bool had_other = g_ui.quick_menu_open || g_ui.tray_open;
    g_ui.quick_menu_open = false;
    g_ui.tray_open = false;
    g_ui.start_open = !g_ui.start_open;
    if (g_ui.start_open) app_manifest_reload();
    launcher_reset_on_open();
    if (g_ui.start_open && !g_ui.recents_loaded) start_menu_refresh_recents();
    if (had_other || any_ws_win_visible()) {
        compose_all_to_backbuf();
        flip_full();
    } else {
        int sx = 0, sy = 0, sw = 0, sh = 0;
        launcher_rect(sx, sy, sw, sh);
        repaint_and_flip(Rect{sx - 8, sy - 8, sw + 18, sh + 20});
        repaint_and_flip(Rect{g_ui.screen_w / 2 - 44, g_ui.taskbar_y - 4, 88, g_ui.taskbar_h + 4});
    }
}

void quick_menu_toggle() noexcept {
    quick_carousel_close();
    const bool had_other = g_ui.start_open || g_ui.tray_open;
    g_ui.start_open = false;
    g_ui.tray_open = false;
    g_ui.quick_menu_open = !g_ui.quick_menu_open;
    g_ui.hover_quick_item = -1;
    if (had_other || any_ws_win_visible()) {
        compose_all_to_backbuf();
        flip_full();
    } else {
        int qx = 0, qy = 0, qw = 0, qh = 0;
        quick_menu_rect(qx, qy, qw, qh);
        repaint_and_flip(Rect{qx - 8, qy - 8, qw + 18, qh + 20});
        repaint_and_flip(Rect{g_ui.screen_w / 2 - 44, g_ui.taskbar_y - 4, 88, g_ui.taskbar_h + 4});
    }
}

void draw_start_menu() noexcept {
    launcher_draw();
}

void draw_quick_menu() noexcept {
    if (!g_ui.quick_menu_open) return;
    const UnifiedThemeTokens t = unified_theme();
    int qx = 0, qy = 0, qw = 0, qh = 0;
    quick_menu_rect(qx, qy, qw, qh);
    draw_glass_panel(qx, qy, qw, qh, theme_metrics::kRadiusPanel, t.bg_panel, 242U, t.accent);
    draw_text("Menu Tecnico (FPS)", qx + 14, qy + 12, t.accent_text);
    fill_rect(qx + 12, qy + 28, qw - 24, 1, t.divider);

    constexpr const char* kItems[6] = {
        "Terminal TTY", "Monitor Kernel en Vivo", "Contenedores (docker ps)",
        "Explorador VFS (/home/user)", "Volver a TTY", "Apagar (ACPI S5)"
    };
    for (int i = 0; i < 6; ++i) {
        const int iy = qy + 34 + i * 28;
        const bool hov = (g_ui.hover_quick_item == i) || pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, qx + 8, iy, qw - 16, 25);
        if (hov) {
            fill_round_rect(qx + 8, iy, qw - 16, 25, theme_metrics::kRadiusPill, t.bg_hover);
            stroke_round_rect(qx + 8, iy, qw - 16, 25, theme_metrics::kRadiusPill, t.accent);
        }
        draw_text(kItems[i], qx + 16, iy + 9, (i == 5) ? 0xF87171U : t.text_primary, qx + qw - 14);
    }
}

bool start_menu_handle_key(uint8_t key) noexcept { return launcher_handle_key(key); }
bool start_menu_handle_arrow(char dir) noexcept { return launcher_handle_arrow(dir); }
bool start_menu_handle_left_click(int mx, int my) noexcept { return launcher_handle_left_click(mx, my); }

bool quick_menu_handle_left_click(int mx, int my) noexcept {
    if (!g_ui.quick_menu_open) return false;
    int qx = 0, qy = 0, qw = 0, qh = 0;
    quick_menu_rect(qx, qy, qw, qh);
    if (!pt_in_rect(mx, my, qx, qy, qw, qh)) {
        g_ui.quick_menu_open = false;
        compose_all_to_backbuf();
        flip_full();
        return false;
    }
    for (int i = 0; i < 6; ++i) {
        const int iy = qy + 34 + i * 28;
        if (pt_in_rect(mx, my, qx + 8, iy, qw - 16, 25)) {
            g_ui.quick_menu_open = false;
            if (i == 0)      open_window_instant(4);
            else if (i == 1) open_window_instant(0);
            else if (i == 2) {
                refresh_live_containers();
                terminal_exec_command("/bin/docker ps");
                open_window_instant(4);
            } else if (i == 3) open_explorer_at("/home/user");
            else if (i == 4)   g_ui.should_exit = true;
            else fipsos::sys_reboot(fipsos::LINUX_REBOOT_MAGIC1, fipsos::LINUX_REBOOT_MAGIC2, fipsos::LINUX_REBOOT_CMD_POWER_OFF);
            return true;
        }
    }
    return true;
}

void start_menu_update_hover(int mx, int my) noexcept {
    if (g_ui.start_open) launcher_update_hover(mx, my);
    if (g_ui.quick_menu_open) {
        int qx = 0, qy = 0, qw = 0, qh = 0;
        quick_menu_rect(qx, qy, qw, qh);
        int nq = -1;
        for (int i = 0; i < 6; ++i) {
            if (pt_in_rect(mx, my, qx + 8, qy + 34 + i * 28, qw - 16, 25)) { nq = i; break; }
        }
        if (nq != g_ui.hover_quick_item) {
            g_ui.hover_quick_item = nq;
            repaint_and_flip(Rect{qx - 6, qy - 6, qw + 14, qh + 16});
        }
    }
}

} // namespace fipsos::ui
