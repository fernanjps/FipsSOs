#include "ui_launcher_search.hpp"
#include "ui_clipboard.hpp"
#include "ui_theme.hpp"
#include "ui_app_manifest.hpp"
#include "ui_start_menu.hpp"
#include "ui_relief_fx.hpp"
#include "ui_wm.hpp"
#include "ui_explorer.hpp"
#include "ui_explorer_sidebar.hpp"
#include "ui_split_dock.hpp"
#include "ui_apps.hpp"
#include "ui_live_monitor.hpp"
#include "ui_ipc_server.hpp"
#include "ui_fb_handover.hpp"

namespace fipsos::ui {

namespace {

constexpr int kCatCount = 5;
constexpr const char* kCatNames[kCatCount] = {"Todos", "Sistema", "Dev", "Red", "Media"};
constexpr int kMaxShowItems = 10;
constexpr int kMaxMatches = kMaxStartApps + CompositorState::kMaxRecents;

int s_active_cat = 0;
int s_selected_idx = 0;

struct MatchItem {
    bool is_recent;
    int  idx;
};

char to_low_ch(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

bool contains_ci(const char* hay, const char* needle) noexcept {
    if (needle == nullptr || needle[0] == '\0') return true;
    if (hay == nullptr) return false;
    for (int i = 0; hay[i] != '\0'; ++i) {
        int j = 0;
        while (needle[j] != '\0' && hay[i + j] != '\0' && to_low_ch(hay[i + j]) == to_low_ch(needle[j])) ++j;
        if (needle[j] == '\0') return true;
    }
    return false;
}

int app_category(const StartAppEntry& e) noexcept {
    if (contains_ci(e.exec_path, "browser") || contains_ci(e.keywords, "red") || contains_ci(e.keywords, "http")) {
        return 3; // Red
    }
    if (e.wid == 1 || contains_ci(e.exec_path, "player") || contains_ci(e.exec_path, "imgview") ||
        contains_ci(e.exec_path, "emu")) {
        return 4; // Media
    }
    if (e.wid == 5 || contains_ci(e.exec_path, "editor") || contains_ci(e.exec_path, "calc") ||
        contains_ci(e.exec_path, "sdk")) {
        return 2; // Dev
    }
    return 1; // Sistema
}

bool matches_app(int app_idx) noexcept {
    const StartAppEntry& e = app_manifest_get(app_idx);
    const int category = app_category(e);
    if (s_active_cat != 0 && category != s_active_cat) return false;
    if (g_ui.start_query_len == 0) return true;
    return contains_ci(e.title, g_ui.start_query) ||
           contains_ci(e.keywords, g_ui.start_query) ||
           contains_ci(e.exec_path, g_ui.start_query) ||
           contains_ci(kCatNames[category], g_ui.start_query);
}

int collect_matches(MatchItem* out, int cap) noexcept {
    int n = 0;
    const int app_cnt = app_manifest_count();
    for (int i = 0; i < app_cnt && n < cap; ++i) {
        if (matches_app(i)) out[n++] = MatchItem{false, i};
    }
    if (s_active_cat == 0) {
        for (int i = 0; i < g_ui.recent_count && n < cap; ++i) {
            if (g_ui.start_query_len == 0 || contains_ci(g_ui.recents[i].name, g_ui.start_query) ||
                contains_ci(g_ui.recents[i].path, g_ui.start_query)) {
                out[n++] = MatchItem{true, i};
            }
        }
    }
    return n;
}

void log_filter_trace(int match_count) noexcept {
    char msg[128];
    size_t p = fmt_str_cap(msg, sizeof(msg), 0, "[ui_launcher] filter=");
    p = fmt_str_cap(msg, sizeof(msg), p, (g_ui.start_query_len > 0) ? g_ui.start_query : "*");
    p = fmt_str_cap(msg, sizeof(msg), p, " cat=");
    p = fmt_str_cap(msg, sizeof(msg), p, kCatNames[clamp_i(s_active_cat, 0, kCatCount - 1)]);
    p = fmt_str_cap(msg, sizeof(msg), p, " matches=");
    p = fmt_u32(msg, p, static_cast<uint32_t>(match_count), sizeof(msg));
    p = fmt_str_cap(msg, sizeof(msg), p, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, msg, p);
}

bool is_pkg_app_path(const char* p) noexcept {
    constexpr const char kUsb[] = "/mnt/usb0/fips_apps/";
    constexpr const char kRam[] = "/tmp/fips_apps/";
    size_t i = 0;
    for (; kUsb[i] != '\0' && p[i] == kUsb[i]; ++i) {}
    if (kUsb[i] == '\0') return true;
    for (i = 0; kRam[i] != '\0' && p[i] == kRam[i]; ++i) {}
    return kRam[i] == '\0';
}

void launch_app_entry(int app_idx) noexcept {
    if (app_idx < 0 || app_idx >= app_manifest_count()) return;
    g_ui.start_open = false;
    g_ui.start_query[0] = '\0';
    g_ui.start_query_len = 0;
    const StartAppEntry& e = app_manifest_get(app_idx);
    if (e.wid < 0 && e.exec_path[0] != '\0') {
        uint64_t sflags = 0;
        const char* pkg_argv[4] = {"/bin/fips_pkg", "run", e.exec_path, nullptr};
        const char* pkg_envp[3] = {"XDG_RUNTIME_DIR=/run/user/0", "WAYLAND_DISPLAY=wayland-0", nullptr};
        const bool is_pkg = is_pkg_app_path(e.exec_path);
        if (!app_manifest_spawn_flags_for_path(e.exec_path, sflags)) {
            set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Perfil de capacidades invalido");
            constexpr char rejected[] = "[ui_start_menu] Perfil de capacidades invalido\n";
            fipsos::sys_write(fipsos::FD_STDOUT, rejected, sizeof(rejected) - 1);
        } else if ((e.cap_mask & fipsos::CAP_RAW_FB) != 0) {
            (void)fb_handover_run(e.title, e.exec_path, sflags);
            return;
        } else if ((is_pkg ? fipsos::sys_fips_spawn("/bin/fips_pkg", pkg_argv, pkg_envp, sflags)
                           : fipsos::sys_fips_spawn(e.exec_path, nullptr, nullptr, sflags)) > 0) {
            g_ui.app_launches += 1U;
            size_t p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), 0, "IPC Spawn: ");
            fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, e.title);
        } else {
            set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "No se pudo iniciar la aplicacion");
        }
        compose_all_to_backbuf();
        flip_full();
        return;
    }
    if (e.wid == 2) open_explorer_at("/home/user");
    else if (e.wid == 3) { refresh_live_containers(); open_window_instant(3); }
    else open_window_instant(e.wid);
}

void launch_match(const MatchItem& m) noexcept {
    if (!m.is_recent) {
        launch_app_entry(m.idx);
        return;
    }
    if (m.idx < 0 || m.idx >= g_ui.recent_count) return;
    char path_copy[72];
    set_cstr(path_copy, sizeof(path_copy), g_ui.recents[m.idx].path);
    const char* name = path_copy;
    for (const char* p = path_copy; *p != '\0'; ++p) {
        if (*p == '/') name = p + 1;
    }
    g_ui.start_open = false;
    g_ui.start_query[0] = '\0';
    g_ui.start_query_len = 0;
    if (!explorer_open_associated(path_copy, name)) ipc_server_spawn_editor(path_copy, false);
    compose_all_to_backbuf();
    flip_full();
}

void repaint_launcher() noexcept {
    int sx = 0, sy = 0, sw = 0, sh = 0;
    launcher_rect(sx, sy, sw, sh);
    repaint_and_flip(Rect{sx - 6, sy - 6, sw + 14, sh + 16});
}

int first_visible_match(int count) noexcept {
    if (count == 0) return 0;
    s_selected_idx = clamp_i(s_selected_idx, 0, count - 1);
    return (s_selected_idx / kMaxShowItems) * kMaxShowItems;
}

} // namespace

void launcher_reset_on_open() noexcept {
    s_active_cat = 0;
    s_selected_idx = 0;
    g_ui.start_query[0] = '\0';
    g_ui.start_query_len = 0;
    g_ui.hover_start_tile = -1;
}

void launcher_rect(int& sx, int& sy, int& sw, int& sh) noexcept {
    sw = 560;
    sh = 442;
    sx = (g_ui.screen_w - sw) / 2;
    sy = (g_ui.taskbar_y + 6) - sh - 12;
}

void launcher_draw() noexcept {
    if (!g_ui.start_open) return;
    const UnifiedThemeTokens t = unified_theme();
    int sx = 0, sy = 0, sw = 0, sh = 0;
    launcher_rect(sx, sy, sw, sh);

    draw_glass_panel(sx, sy, sw, sh, theme_metrics::kRadiusPanel, t.bg_panel, 242U, t.border_subtle);
    draw_search_box(sx + 16, sy + 14, sw - 32, 32, g_ui.start_query,
                    "Buscar aplicaciones o archivos (escriba para filtrar)...", true, t);

    const int cat_w = (sw - 32 - (kCatCount - 1) * 6) / kCatCount;
    for (int c = 0; c < kCatCount; ++c) {
        const int cx = sx + 16 + c * (cat_w + 6);
        const bool hov = pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, cx, sy + 54, cat_w, 24);
        draw_unified_pill(cx, sy + 54, cat_w, 24, kCatNames[c], s_active_cat == c, hov, t);
    }

    MatchItem items[kMaxMatches];
    const int n = collect_matches(items, kMaxMatches);
    const int first = first_visible_match(n);
    const int last = min_i(n, first + kMaxShowItems);

    const int grid_y = sy + 88;
    const int col_w = (sw - 40) / 2;
    const int row_h = 52;
    for (int i = first; i < last; ++i) {
        const int col = (i - first) % 2;
        const int row = (i - first) / 2;
        const int rx = sx + 16 + col * (col_w + 8);
        const int ry = grid_y + row * (row_h + 6);
        const bool sel = (i == s_selected_idx);
        const bool hov = (g_ui.hover_start_tile == i) || pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, rx, ry, col_w, row_h);
        const uint32_t bg = sel ? t.bg_active : (hov ? t.bg_hover : t.bg_card);
        const uint32_t brd = sel ? t.accent : (hov ? t.border_focus : t.border_subtle);
        fill_round_rect(rx, ry, col_w, row_h, theme_metrics::kRadiusCard, bg);
        stroke_round_rect(rx, ry, col_w, row_h, theme_metrics::kRadiusCard, brd);

        if (!items[i].is_recent) {
            const StartAppEntry& e = app_manifest_get(items[i].idx);
            relief_fx_draw_icon_by_kind(e.kind, rx + 10, ry + 12, 28);
            draw_text(e.title, rx + 46, ry + 11, t.text_primary, rx + col_w - 8);
            draw_text(kCatNames[app_category(e)], rx + 46, ry + 29,
                      sel ? t.accent_text : t.text_secondary, rx + col_w - 8);
        } else {
            const CompositorState::RecentFile& rf = g_ui.recents[items[i].idx];
            fill_round_rect(rx + 12, ry + 14, 24, 24, 5, t.accent_soft);
            draw_text("DOC", rx + 14, ry + 22, t.accent_text, rx + 36);
            draw_text(rf.name, rx + 46, ry + 11, t.text_primary, rx + col_w - 8);
            draw_text(rf.path, rx + 46, ry + 29, t.text_muted, rx + col_w - 8);
        }
    }
    if (n == 0) {
        draw_text_centered("Sin coincidencias para este filtro", sx + 16, grid_y + 80, sw - 32, 24, t.text_secondary);
    }

    fill_rect(sx + 16, sy + sh - 48, sw - 32, 1, t.divider);
    draw_text("FipSOs v10.18.0", sx + 18, sy + sh - 30, t.accent_text);
    if (n > kMaxShowItems) {
        const int py = sy + sh - 39;
        const bool hover_prev = pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, sx + 146, py, 34, 27);
        const bool hover_next = pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, sx + 184, py, 34, 27);
        if (first > 0) draw_unified_pill(sx + 146, py, 34, 27, "<", false, hover_prev, t);
        if (last < n) draw_unified_pill(sx + 184, py, 34, 27, ">", false, hover_next, t);
    }
    draw_button(sx + 234, sy + sh - 39, 102, 27, "Volver TTY", t.bg_card, t.border_subtle, t.text_primary);
    draw_button(sx + 342, sy + sh - 39, 96,  27, "Reiniciar",  0x332418U, 0xF59E0BU, 0xFEF3C7U);
    draw_button(sx + 444, sy + sh - 39, 98,  27, "Apagar",     0x3A1722U, 0xF43F5EU, 0xFFE4E6U);
}

bool launcher_handle_key(uint8_t key) noexcept {
    if (!g_ui.start_open) return false;
    MatchItem items[kMaxMatches];
    if (key == '\n' || key == '\r') {
        const int n = collect_matches(items, kMaxMatches);
        if (n > 0) launch_match(items[clamp_i(s_selected_idx, 0, n - 1)]);
        return true;
    }
    if (key == 0x03U) { // Ctrl+C: copy launcher search query to unified clipboard
        if (g_ui.start_query_len > 0) {
            clipboard_set(g_ui.start_query, static_cast<size_t>(g_ui.start_query_len));
        }
        return true;
    }
    if (key == 0x16U) { // Ctrl+V: paste sanitized text from unified clipboard into search query
        size_t clen = 0;
        const char* clip = clipboard_get_logged(&clen);
        if (clip && clen > 0) {
            const size_t cap = sizeof(g_ui.start_query) - 1U;
            bool trunc = false;
            for (size_t i = 0; i < clen; ++i) {
                const uint8_t ch = static_cast<uint8_t>(clip[i]);
                if (ch == '\r' || ch == '\n') break;
                if (ch < 0x20U || ch == 0x7FU) continue;
                if (static_cast<size_t>(g_ui.start_query_len) >= cap) { trunc = true; break; }
                g_ui.start_query[g_ui.start_query_len++] = static_cast<char>(ch);
            }
            if (trunc) {
                g_ui.start_query_len = static_cast<int>(
                    clipboard_utf8_trim_len(g_ui.start_query, static_cast<size_t>(g_ui.start_query_len))
                );
            }
            g_ui.start_query[g_ui.start_query_len] = '\0';
        }
    } else if (key == 0x08U || key == 0x7FU) {
        if (g_ui.start_query_len > 0) g_ui.start_query[--g_ui.start_query_len] = '\0';
    } else if (key == '\t') {
        s_active_cat = (s_active_cat + 1) % kCatCount;
    } else if (key >= 0x20U && key <= 0x7EU) {
        if (g_ui.start_query_len + 1 >= static_cast<int>(sizeof(g_ui.start_query))) return true;
        g_ui.start_query[g_ui.start_query_len++] = static_cast<char>(key);
        g_ui.start_query[g_ui.start_query_len] = '\0';
    } else {
        return false;
    }
    s_selected_idx = 0;
    g_ui.hover_start_tile = -1;
    const int next_n = collect_matches(items, kMaxMatches);
    log_filter_trace(next_n);
    repaint_launcher();
    return true;
}

bool launcher_handle_arrow(char dir) noexcept {
    if (!g_ui.start_open || dir < 'A' || dir > 'D') return false;
    MatchItem items[kMaxMatches];
    const int n = collect_matches(items, kMaxMatches);
    if (n == 0) return true;
    const int prev = clamp_i(s_selected_idx, 0, n - 1);
    const int col = prev % 2;
    const int last_in_col = n - 1 - ((n - 1 - col) % 2);
    if (dir == 'A') s_selected_idx = (prev >= 2) ? (prev - 2) : last_in_col;
    else if (dir == 'B') s_selected_idx = (prev + 2 < n) ? (prev + 2) : col;
    else if (dir == 'D') s_selected_idx = (prev + n - 1) % n;
    else s_selected_idx = (prev + 1) % n;
    g_ui.hover_start_tile = -1;
    repaint_launcher();
    return true;
}

bool launcher_handle_left_click(int mx, int my) noexcept {
    if (!g_ui.start_open) return false;
    int sx = 0, sy = 0, sw = 0, sh = 0;
    launcher_rect(sx, sy, sw, sh);
    if (!pt_in_rect(mx, my, sx, sy, sw, sh)) {
        g_ui.start_open = false;
        compose_all_to_backbuf();
        flip_full();
        return false;
    }
    if (pt_in_rect(mx, my, sx + 234, sy + sh - 39, 102, 27)) { g_ui.should_exit = true; return true; }
    if (pt_in_rect(mx, my, sx + 342, sy + sh - 39, 96, 27)) {
        fipsos::sys_reboot(fipsos::LINUX_REBOOT_MAGIC1, fipsos::LINUX_REBOOT_MAGIC2, fipsos::LINUX_REBOOT_CMD_RESTART);
        return true;
    }
    if (pt_in_rect(mx, my, sx + 444, sy + sh - 39, 98, 27)) {
        fipsos::sys_reboot(fipsos::LINUX_REBOOT_MAGIC1, fipsos::LINUX_REBOOT_MAGIC2, fipsos::LINUX_REBOOT_CMD_POWER_OFF);
        return true;
    }
    const int cat_w = (sw - 32 - (kCatCount - 1) * 6) / kCatCount;
    for (int c = 0; c < kCatCount; ++c) {
        if (pt_in_rect(mx, my, sx + 16 + c * (cat_w + 6), sy + 54, cat_w, 24)) {
            s_active_cat = c;
            s_selected_idx = 0;
            g_ui.hover_start_tile = -1;
            MatchItem items[kMaxMatches];
            log_filter_trace(collect_matches(items, kMaxMatches));
            repaint_launcher();
            return true;
        }
    }
    MatchItem items[kMaxMatches];
    const int n = collect_matches(items, kMaxMatches);
    const int first = first_visible_match(n);
    const int last = min_i(n, first + kMaxShowItems);
    int page = first;
    if (first > 0 && pt_in_rect(mx, my, sx + 146, sy + sh - 39, 34, 27)) page -= kMaxShowItems;
    if (last < n && pt_in_rect(mx, my, sx + 184, sy + sh - 39, 34, 27)) page += kMaxShowItems;
    if (page != first) {
        s_selected_idx = page;
        g_ui.hover_start_tile = -1;
        repaint_launcher();
        return true;
    }
    const int grid_y = sy + 88;
    const int col_w = (sw - 40) / 2;
    for (int i = first; i < last; ++i) {
        const int rx = sx + 16 + ((i - first) % 2) * (col_w + 8);
        const int ry = grid_y + ((i - first) / 2) * 58;
        if (pt_in_rect(mx, my, rx, ry, col_w, 52)) {
            launch_match(items[i]);
            return true;
        }
    }
    return true;
}

void launcher_update_hover(int mx, int my) noexcept {
    if (!g_ui.start_open) return;
    int sx = 0, sy = 0, sw = 0, sh = 0;
    launcher_rect(sx, sy, sw, sh);
    MatchItem items[kMaxMatches];
    const int n = collect_matches(items, kMaxMatches);
    const int first = first_visible_match(n);
    const int last = min_i(n, first + kMaxShowItems);
    int nt = -1;
    const int col_w = (sw - 40) / 2;
    for (int i = first; i < last; ++i) {
        const int rx = sx + 16 + ((i - first) % 2) * (col_w + 8);
        const int ry = sy + 88 + ((i - first) / 2) * 58;
        if (pt_in_rect(mx, my, rx, ry, col_w, 52)) { nt = i; break; }
    }
    if (nt != g_ui.hover_start_tile) {
        g_ui.hover_start_tile = nt;
        repaint_launcher();
    }
}

} // namespace fipsos::ui
