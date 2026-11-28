#include "ui_start_menu.hpp"
#include "ui_split_dock.hpp"
#include "ui_apps.hpp"
#include "ui_editor.hpp"
#include "ui_explorer.hpp"
#include "ui_live_monitor.hpp"
#include "ui_terminal.hpp"
#include "ui_wm.hpp"

namespace fipsos::ui {

namespace {

struct StartAppEntry {
    const char* title;
    const char* keywords;
    int         wid;
    int         kind;
};

constexpr int kStartAppCount = 8;
constexpr StartAppEntry kStartApps[kStartAppCount] = {
    {"Terminal",  "terminal tty consola shell sh",    4, 0},
    {"Archivos",  "archivos explorador ext2 fat0 vfs", 2, 1},
    {"Monitor",   "monitor kernel hw cpu perf ram",   0, 2},
    {"Docker",    "docker contenedores network red",  3, 3},
    {"Editor",    "editor codigo c lua txt",          5, 4},
    {"Esfera 3D", "esfera 3d phong sse2 visor",       1, 5},
    {"Seguridad", "seguridad ia firewall guard",      6, 6},
    {"Ajustes",   "ajustes tema config prefs",        6, 7},
};

char to_low(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

bool contains_ci(const char* hay, const char* needle) noexcept {
    if (needle[0] == '\0') return true;
    for (int i = 0; hay[i] != '\0'; ++i) {
        int j = 0;
        while (needle[j] != '\0' && hay[i + j] != '\0' && to_low(hay[i + j]) == to_low(needle[j])) {
            ++j;
        }
        if (needle[j] == '\0') return true;
    }
    return false;
}

bool str_starts_with_rec(const char* s, const char* pfx) noexcept {
    while (*pfx != '\0') {
        if (*s++ != *pfx++) return false;
    }
    return true;
}

bool has_recent_suffix(const char* name, const char* suf) noexcept {
    const size_t n = str_len(name);
    const size_t m = str_len(suf);
    return (n >= m) && str_eq(name + n - m, suf);
}

bool recent_matches_query(int idx) noexcept {
    if (g_ui.start_query_len == 0) return true;
    return contains_ci(g_ui.recents[idx].name, g_ui.start_query) ||
           contains_ci(g_ui.recents[idx].path, g_ui.start_query);
}

bool app_matches_query(int idx) noexcept {
    if (g_ui.start_query_len == 0) return true;
    return contains_ci(kStartApps[idx].title, g_ui.start_query) ||
           contains_ci(kStartApps[idx].keywords, g_ui.start_query);
}

void draw_start_app_icon(int kind, int x, int y) noexcept {
    if (kind == 0)      draw_icon_tty(x, y);
    else if (kind == 1) draw_icon_folder(x, y);
    else if (kind == 2) draw_icon_pulse(x, y);
    else if (kind == 3) draw_icon_docker(x, y);
    else if (kind == 4) draw_icon_editor(x, y);
    else if (kind == 5) draw_icon_orb3d(x, y);
    else if (kind == 6) draw_icon_shield(x, y);
    else                draw_icon_settings(x, y);
}

void start_menu_rect(int& sx, int& sy, int& sw, int& sh) noexcept {
    sw = 440;
    sh = 420;
    sx = (g_ui.screen_w - sw) / 2;
    sy = (g_ui.taskbar_y + 6) - sh - 12;
}

void quick_menu_rect(int& qx, int& qy, int& qw, int& qh) noexcept {
    qw = 248;
    qh = 204;
    qx = (g_ui.screen_w - qw) / 2;
    qy = (g_ui.taskbar_y + 6) - qh - 12;
}

void launch_start_app(int app_idx) noexcept {
    g_ui.start_open = false;
    g_ui.start_query[0] = '\0';
    g_ui.start_query_len = 0;
    if (app_idx == 1) {
        open_explorer_at("/mnt/ext2");
    } else if (app_idx == 3) {
        refresh_live_containers();
        open_window_instant(3);
    } else if (app_idx == 7) {
        toggle_desktop_theme();
        open_window_instant(6);
    } else {
        open_window_instant(kStartApps[app_idx].wid);
    }
}

void open_recent_entry(int rec_idx) noexcept {
    if (rec_idx < 0 || rec_idx >= g_ui.recent_count) return;
    char path_copy[72];
    char name_copy[36];
    set_cstr(path_copy, sizeof(path_copy), g_ui.recents[rec_idx].path);
    set_cstr(name_copy, sizeof(name_copy), g_ui.recents[rec_idx].name);
    g_ui.start_open = false;
    g_ui.start_query[0] = '\0';
    g_ui.start_query_len = 0;

    if (has_recent_suffix(name_copy, ".txt") || has_recent_suffix(name_copy, ".lua") ||
        has_recent_suffix(name_copy, ".c")   || has_recent_suffix(name_copy, ".h")   ||
        has_recent_suffix(name_copy, ".cfg") || has_recent_suffix(name_copy, ".log")) {
        editor_open_file(path_copy, name_copy);
        open_window_instant(5);
    } else {
        open_explorer_at("/mnt/ext2");
    }
}

void scan_dir_for_recents(const char* dir) noexcept {
    const int64_t dfd = fipsos::sys_openat(fipsos::AT_FDCWD, dir, fipsos::O_RDONLY, 0);
    if (dfd < 0) return;
    uint8_t dbuf[1024];
    while (g_ui.recent_count < CompositorState::kMaxRecents) {
        const int64_t nb = fipsos::sys_getdents64(static_cast<uint64_t>(dfd), dbuf, sizeof(dbuf));
        if (nb <= 0) break;
        size_t pos = 0;
        while (pos + 20 <= static_cast<size_t>(nb) && g_ui.recent_count < CompositorState::kMaxRecents) {
            const uint16_t reclen = static_cast<uint16_t>(dbuf[pos + 16]) |
                                    (static_cast<uint16_t>(dbuf[pos + 17]) << 8);
            if (reclen < 20 || pos + reclen > static_cast<size_t>(nb)) break;
            const uint8_t d_type = dbuf[pos + 18];
            const char* name = reinterpret_cast<const char*>(dbuf + pos + 19);
            if (d_type == fipsos::DT_REG && !str_eq(name, ".") && !str_eq(name, "..") && name[0] != '.') {
                char full[72];
                size_t fp = fmt_str_cap(full, sizeof(full), 0, dir);
                fp = fmt_str_cap(full, sizeof(full), fp, "/");
                fmt_str_cap(full, sizeof(full), fp, name);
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

} // namespace

void record_recent_file(const char* path, const char* name) noexcept {
    if (path == nullptr || path[0] == '\0' || str_starts_with_rec(path, "/tmp/")) return;
    const char* label = (name != nullptr && name[0] != '\0') ? name : path;
    int existing = -1;
    for (int i = 0; i < g_ui.recent_count; ++i) {
        if (str_eq(g_ui.recents[i].path, path)) { existing = i; break; }
    }
    const int limit = (existing >= 0) ? existing : min_i(g_ui.recent_count, CompositorState::kMaxRecents - 1);
    for (int i = limit; i > 0; --i) {
        g_ui.recents[i] = g_ui.recents[i - 1];
    }
    set_cstr(g_ui.recents[0].path, sizeof(g_ui.recents[0].path), path);
    set_cstr(g_ui.recents[0].name, sizeof(g_ui.recents[0].name), label);
    g_ui.recents[0].is_dir = false;
    if (existing < 0 && g_ui.recent_count < CompositorState::kMaxRecents) {
        g_ui.recent_count++;
    }
}

void start_menu_refresh_recents() noexcept {
    constexpr const char* kDirs[3] = {"/mnt/ext2", "/mnt/fat0", "/disk"};
    for (int i = 0; i < 3 && g_ui.recent_count < CompositorState::kMaxRecents; ++i) {
        scan_dir_for_recents(kDirs[i]);
    }
    g_ui.recents_loaded = true;
}

void start_menu_toggle() noexcept {
    g_ui.quick_menu_open = false;
    g_ui.start_open = !g_ui.start_open;
    g_ui.start_query[0] = '\0';
    g_ui.start_query_len = 0;
    g_ui.hover_start_tile = -1;
    if (g_ui.start_open && !g_ui.recents_loaded) {
        start_menu_refresh_recents();
    }
    compose_all_to_backbuf();
    flip_full();
}

void quick_menu_toggle() noexcept {
    g_ui.start_open = false;
    g_ui.quick_menu_open = !g_ui.quick_menu_open;
    g_ui.hover_quick_item = -1;
    compose_all_to_backbuf();
    flip_full();
}

void draw_start_menu() noexcept {
    if (!g_ui.start_open) return;
    int sx = 0, sy = 0, sw = 0, sh = 0;
    start_menu_rect(sx, sy, sw, sh);

    draw_shadow(sx, sy, sw, sh);
    blend_round_rect(sx, sy, sw, sh, 14, 0x1A1024U, 236);
    stroke_round_rect(sx, sy, sw, sh, 14, 0x62426EU);

    // Search bar
    fill_round_rect(sx + 18, sy + 14, sw - 36, 30, 8, 0x100816U);
    stroke_round_rect(sx + 18, sy + 14, sw - 36, 30, 8, (g_ui.start_query_len > 0) ? 0xF59E0BU : 0x4A3656U);
    if (g_ui.start_query_len > 0) {
        size_t qp = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), 0, "> ");
        qp = fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), qp, g_ui.start_query);
        fmt_str_cap(g_ui.fmt, sizeof(g_ui.fmt), qp, "_");
        draw_text(g_ui.fmt, sx + 28, sy + 25, 0xFDE68AU, sx + sw - 26);
    } else {
        draw_text("> Buscar apps o archivos reales...", sx + 28, sy + 25, 0x94A3B8U, sx + sw - 26);
    }

    draw_text("Aplicaciones de Inicio", sx + 20, sy + 54, 0xF8FAFCU);
    int grid_pos = 0;
    for (int i = 0; i < kStartAppCount; ++i) {
        if (!app_matches_query(i)) continue;
        const int tx = sx + 18 + (grid_pos % 4) * 102;
        const int ty = sy + 72 + (grid_pos / 4) * 74;
        const bool hov = (g_ui.hover_start_tile == grid_pos) || pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, tx, ty, 94, 66);
        fill_round_rect(tx, ty, 94, 66, 9, hov ? 0x3C2342U : 0x24162DU);
        stroke_round_rect(tx, ty, 94, 66, 9, hov ? 0xF59E0BU : 0x463152U);
        draw_start_app_icon(kStartApps[i].kind, tx + 37, ty + 11);
        draw_text_centered(kStartApps[i].title, tx, ty + 40, 94, 18, 0xF8FAFCU);
        ++grid_pos;
    }

    fill_rect(sx + 18, sy + 224, sw - 36, 1, 0x3D2948U);
    draw_text("Recientes", sx + 20, sy + 232, 0xF8FAFCU);

    int row_pos = 0;
    for (int i = 0; i < g_ui.recent_count && row_pos < CompositorState::kMaxRecents; ++i) {
        if (!recent_matches_query(i)) continue;
        const int ry = sy + 250 + row_pos * 23;
        const bool hov = pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, sx + 16, ry, sw - 32, 21);
        if (hov) {
            fill_round_rect(sx + 16, ry, sw - 32, 21, 6, 0x3B2340U);
            stroke_round_rect(sx + 16, ry, sw - 32, 21, 6, 0xF59E0BU);
        }
        fill_round_rect(sx + 24, ry + 5, 11, 11, 2, 0xF59E0BU);
        draw_text(g_ui.recents[i].name, sx + 42, ry + 7, 0xF8FAFCU, sx + 230);
        draw_text(g_ui.recents[i].path, sx + 236, ry + 7, 0x94A3B8U, sx + sw - 22);
        ++row_pos;
    }
    if (row_pos == 0) {
        draw_text("(Sin archivos coincidentes en /mnt/ext2 /fat0 /disk)", sx + 24, sy + 258, 0x94A3B8U);
    }

    fill_rect(sx + 18, sy + sh - 48, sw - 36, 1, 0x3D2948U);
    draw_text("FipSOs v7.2", sx + 18, sy + sh - 30, 0xFCD34DU);
    draw_button(sx + 114, sy + sh - 39, 102, 27, "Volver TTY", 0x2B193DU, 0xA855F7U, 0xF8FAFCU);
    draw_button(sx + 222, sy + sh - 39, 94,  27, "Reiniciar",  0x3D2414U, 0xF59E0BU, 0xFEF3C7U);
    draw_button(sx + 322, sy + sh - 39, 100, 27, "Apagar",     0x45121EU, 0xF43F5EU, 0xFFE4E6U);
}

void draw_quick_menu() noexcept {
    if (!g_ui.quick_menu_open) return;
    int qx = 0, qy = 0, qw = 0, qh = 0;
    quick_menu_rect(qx, qy, qw, qh);
    draw_shadow(qx, qy, qw, qh);
    blend_round_rect(qx, qy, qw, qh, 12, 0x1A1024U, 240);
    stroke_round_rect(qx, qy, qw, qh, 12, 0xD97706U);
    draw_text("Menu Tecnico (FPS)", qx + 14, qy + 11, 0xFCD34DU);
    fill_rect(qx + 10, qy + 26, qw - 20, 1, 0x4A3656U);

    constexpr const char* kItems[6] = {
        "Terminal TTY", "Monitor Kernel en Vivo", "Contenedores (docker ps)",
        "Explorador VFS (/mnt/ext2)", "Volver a TTY", "Apagar (ACPI S5)"
    };
    for (int i = 0; i < 6; ++i) {
        const int iy = qy + 32 + i * 27;
        const bool hov = (g_ui.hover_quick_item == i) || pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, qx + 8, iy, qw - 16, 24);
        if (hov) {
            fill_round_rect(qx + 8, iy, qw - 16, 24, 6, 0x3C2342U);
            stroke_round_rect(qx + 8, iy, qw - 16, 24, 6, 0xF59E0BU);
        }
        draw_text(kItems[i], qx + 16, iy + 8, (i == 5) ? 0xFDA4AFU : 0xF8FAFCU, qx + qw - 14);
    }
}

bool start_menu_handle_key(uint8_t key) noexcept {
    if (!g_ui.start_open) return false;
    if (key == '\n' || key == '\r') {
        for (int i = 0; i < kStartAppCount; ++i) {
            if (app_matches_query(i)) { launch_start_app(i); return true; }
        }
        for (int i = 0; i < g_ui.recent_count; ++i) {
            if (recent_matches_query(i)) { open_recent_entry(i); return true; }
        }
        g_ui.start_open = false;
        compose_all_to_backbuf();
        flip_full();
        return true;
    }
    if (key == 0x08U || key == 0x7FU) {
        if (g_ui.start_query_len > 0) {
            g_ui.start_query[--g_ui.start_query_len] = '\0';
        }
    } else if (key >= 0x20U && key <= 0x7EU && g_ui.start_query_len + 1 < 32) {
        g_ui.start_query[g_ui.start_query_len++] = static_cast<char>(key);
        g_ui.start_query[g_ui.start_query_len] = '\0';
    } else {
        return false;
    }
    int sx = 0, sy = 0, sw = 0, sh = 0;
    start_menu_rect(sx, sy, sw, sh);
    repaint_and_flip(Rect{sx - 4, sy - 4, sw + 8, sh + 8});
    return true;
}

bool start_menu_handle_left_click(int mx, int my) noexcept {
    if (!g_ui.start_open) return false;
    int sx = 0, sy = 0, sw = 0, sh = 0;
    start_menu_rect(sx, sy, sw, sh);
    if (!pt_in_rect(mx, my, sx, sy, sw, sh)) {
        g_ui.start_open = false;
        compose_all_to_backbuf();
        flip_full();
        return false;
    }
    if (pt_in_rect(mx, my, sx + 114, sy + sh - 39, 102, 27)) { g_ui.should_exit = true; return true; }
    if (pt_in_rect(mx, my, sx + 222, sy + sh - 39, 94, 27)) {
        fipsos::sys_reboot(fipsos::LINUX_REBOOT_MAGIC1, fipsos::LINUX_REBOOT_MAGIC2, fipsos::LINUX_REBOOT_CMD_RESTART);
        return true;
    }
    if (pt_in_rect(mx, my, sx + 322, sy + sh - 39, 100, 27)) {
        fipsos::sys_reboot(fipsos::LINUX_REBOOT_MAGIC1, fipsos::LINUX_REBOOT_MAGIC2, fipsos::LINUX_REBOOT_CMD_POWER_OFF);
        return true;
    }
    int grid_pos = 0;
    for (int i = 0; i < kStartAppCount; ++i) {
        if (!app_matches_query(i)) continue;
        const int tx = sx + 18 + (grid_pos % 4) * 102;
        const int ty = sy + 72 + (grid_pos / 4) * 74;
        if (pt_in_rect(mx, my, tx, ty, 94, 66)) { launch_start_app(i); return true; }
        ++grid_pos;
    }
    int row_pos = 0;
    for (int i = 0; i < g_ui.recent_count && row_pos < CompositorState::kMaxRecents; ++i) {
        if (!recent_matches_query(i)) continue;
        const int ry = sy + 250 + row_pos * 23;
        if (pt_in_rect(mx, my, sx + 16, ry, sw - 32, 21)) { open_recent_entry(i); return true; }
        ++row_pos;
    }
    return true;
}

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
        const int iy = qy + 32 + i * 27;
        if (pt_in_rect(mx, my, qx + 8, iy, qw - 16, 24)) {
            g_ui.quick_menu_open = false;
            if (i == 0)      open_window_instant(4);
            else if (i == 1) open_window_instant(0);
            else if (i == 2) {
                refresh_live_containers();
                terminal_exec_command("/bin/docker ps");
                open_window_instant(4);
            } else if (i == 3) open_explorer_at("/mnt/ext2");
            else if (i == 4)   g_ui.should_exit = true;
            else fipsos::sys_reboot(fipsos::LINUX_REBOOT_MAGIC1, fipsos::LINUX_REBOOT_MAGIC2, fipsos::LINUX_REBOOT_CMD_POWER_OFF);
            return true;
        }
    }
    return true;
}

void start_menu_update_hover(int mx, int my) noexcept {
    if (g_ui.start_open) {
        int sx = 0, sy = 0, sw = 0, sh = 0;
        start_menu_rect(sx, sy, sw, sh);
        int nt = -1;
        int grid_pos = 0;
        for (int i = 0; i < kStartAppCount; ++i) {
            if (!app_matches_query(i)) continue;
            const int tx = sx + 18 + (grid_pos % 4) * 102;
            const int ty = sy + 72 + (grid_pos / 4) * 74;
            if (pt_in_rect(mx, my, tx, ty, 94, 66)) { nt = grid_pos; break; }
            ++grid_pos;
        }
        if (nt != g_ui.hover_start_tile) {
            g_ui.hover_start_tile = nt;
            repaint_and_flip(Rect{sx - 4, sy - 4, sw + 8, sh + 8});
        }
    }
    if (g_ui.quick_menu_open) {
        int qx = 0, qy = 0, qw = 0, qh = 0;
        quick_menu_rect(qx, qy, qw, qh);
        int nq = -1;
        for (int i = 0; i < 6; ++i) {
            if (pt_in_rect(mx, my, qx + 8, qy + 32 + i * 27, qw - 16, 24)) { nq = i; break; }
        }
        if (nq != g_ui.hover_quick_item) {
            g_ui.hover_quick_item = nq;
            repaint_and_flip(Rect{qx - 4, qy - 4, qw + 8, qh + 8});
        }
    }
}

} // namespace fipsos::ui
