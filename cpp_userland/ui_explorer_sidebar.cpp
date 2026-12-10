#include "ui_explorer_sidebar.hpp"
#include "ui_theme.hpp"
#include "ui_explorer.hpp"
#include "ui_img_preview.hpp"
#include "ui_ipc_server.hpp"
#include "ui_app_manifest.hpp"
#include "ui_wm.hpp"

namespace fipsos::ui {

namespace {

constexpr int kSidebarCount = 6;
constexpr const char* kSidebarPaths[kSidebarCount] = {
    "/home/user",
    "/mnt/ext2",
    "/mnt/fat0",
    "/mnt/usb0",
    "/tmp",
    "/usr/share/examples",
};
constexpr const char* kSidebarLabels[kSidebarCount] = {
    "Inicio",
    "Disco",
    "ESP",
    "USB",
    "Temp",
    "Ejemplos",
};

constexpr int kTableRows = 6;

bool ends_ci(const char* name, const char* suf) noexcept {
    const size_t n = str_len(name);
    const size_t m = str_len(suf);
    if (n < m) return false;
    for (size_t i = 0; i < m; ++i) {
        char a = name[n - m + i];
        char b = suf[i];
        if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
        if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + 32);
        if (a != b) return false;
    }
    return true;
}

void log_explorer_tag(const char* prefix, const char* arg1, const char* mid = nullptr, const char* arg2 = nullptr) noexcept {
    char buf[192];
    size_t p = fmt_str_cap(buf, sizeof(buf), 0, prefix);
    p = fmt_str_cap(buf, sizeof(buf), p, arg1);
    if (mid != nullptr) {
        p = fmt_str_cap(buf, sizeof(buf), p, mid);
        if (arg2 != nullptr) p = fmt_str_cap(buf, sizeof(buf), p, arg2);
    }
    p = fmt_str_cap(buf, sizeof(buf), p, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, buf, p);
}

const char* type_badge_and_color(const VfsEntry& e, uint32_t& out_col) noexcept {
    if (e.type == fipsos::DT_DIR) { out_col = 0xFBBF24U; return "DIR"; }
    if (e.type == fipsos::DT_LNK) { out_col = 0xC084FCU; return "LNK"; }
    if (e.type == fipsos::DT_CHR) { out_col = 0xF472B6U; return "DEV"; }
    if (ends_ci(e.name, ".png") || ends_ci(e.name, ".bmp")) { out_col = 0x38BDF8U; return "IMG"; }
    if (ends_ci(e.name, ".wav")) { out_col = 0x34D399U; return "WAV"; }
    if (ends_ci(e.name, ".gb"))  { out_col = 0xA855F7U; return "ROM"; }
    if (ends_ci(e.name, ".elf")) { out_col = 0xFB923CU; return "ELF"; }
    if (ends_ci(e.name, ".c") || ends_ci(e.name, ".h") || ends_ci(e.name, ".cfg")) { out_col = 0x60A5FAU; return "SRC"; }
    out_col = 0x94A3B8U;
    return "FIL";
}

void spawn_app_with_file(const char* app_path, const char* label, const char* file_path) noexcept {
    uint64_t sflags = 0;
    if (!app_manifest_spawn_flags_for_path(app_path, sflags)) {
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "App sin perfil de capacidades valido");
        return;
    }
    const char* argv[3] = {app_path, file_path, nullptr};
    const int64_t pid = fipsos::sys_fips_spawn(app_path, argv, nullptr, sflags);
    if (pid <= 0) {
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "No se pudo abrir el archivo con la aplicacion asociada");
        return;
    }
    g_ui.app_launches += 1U;
    log_explorer_tag("[ui_explorer] open_assoc=", label, " path=", file_path);
    size_t p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), 0, label);
    p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, ": ");
    fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, file_path);
}

struct BreadcrumbSeg {
    char label[24];
    char target[64];
    int  x;
    int  w;
};

int parse_breadcrumbs(BreadcrumbSeg* out, int cap, int start_x, int max_w) noexcept {
    if (cap <= 0) return 0;
    int cnt = 0;
    int x = start_x;
    out[0] = BreadcrumbSeg{"/", "/", x, 24};
    x += 28;
    cnt = 1;

    const char* dir = g_ui.exp_dir;
    int i = (dir[0] == '/') ? 1 : 0;
    while (dir[i] != '\0' && cnt < cap) {
        while (dir[i] == '/') ++i;
        if (dir[i] == '\0') break;
        const int start = i;
        while (dir[i] != '\0' && dir[i] != '/') ++i;
        BreadcrumbSeg seg{};
        const int s = min_i(i - start, static_cast<int>(sizeof(seg.label) - 1));
        for (int k = 0; k < s; ++k) seg.label[k] = dir[start + k];
        for (int k = 0; k < i; ++k) seg.target[k] = dir[k];
        seg.w = clamp_i(s * 8 + 14, 34, 118);
        if (x + seg.w > start_x + max_w) break;
        seg.x = x;
        out[cnt++] = seg;
        x += seg.w + 4;
    }
    return cnt;
}

} // namespace

int explorer_sidebar_count() noexcept { return kSidebarCount; }
const char* explorer_sidebar_path(int idx) noexcept {
    return (idx >= 0 && idx < kSidebarCount) ? kSidebarPaths[idx] : "/";
}
const char* explorer_sidebar_label(int idx) noexcept {
    return (idx >= 0 && idx < kSidebarCount) ? kSidebarLabels[idx] : "";
}

void explorer_sidebar_draw(const FloatingWindow& w, int cx, int cy, int cw, int ph) noexcept {
    (void)w;
    const UnifiedThemeTokens t = unified_theme();

    // 1. Toolbar: Subir button + clickable breadcrumbs
    const bool hov_up = pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, cx, cy, 56, 24);
    draw_unified_pill(cx, cy, 56, 24, "Subir", false, hov_up, t);

    const int bc_x = cx + 62;
    const int bc_w = cw - 62;
    fill_round_rect(bc_x, cy, bc_w, 24, theme_metrics::kRadiusPill, t.bg_input);
    stroke_round_rect(bc_x, cy, bc_w, 24, theme_metrics::kRadiusPill, t.border_subtle);
    BreadcrumbSeg segs[6];
    const int nseg = parse_breadcrumbs(segs, 6, bc_x + 4, bc_w - 8);
    for (int s = 0; s < nseg; ++s) {
        const bool last = (s == nseg - 1);
        const bool hov = pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, segs[s].x, cy + 2, segs[s].w, 20);
        draw_unified_pill(segs[s].x, cy + 2, segs[s].w, 20, segs[s].label, last, hov, t);
    }

    const int py = cy + 30;
    const int sw = theme_metrics::kSidebarW;
    fill_round_rect(cx, py, sw, ph, theme_metrics::kRadiusCard, t.bg_sidebar);
    stroke_round_rect(cx, py, sw, ph, theme_metrics::kRadiusCard, t.border_subtle);
    draw_text("Ubicaciones", cx + 10, py + 8, t.text_muted, cx + sw - 6);
    for (int i = 0; i < kSidebarCount; ++i) {
        const int sy = py + 24 + i * 26;
        if (sy + 24 > py + ph) break;
        const bool active = str_eq(g_ui.exp_dir, kSidebarPaths[i]);
        const bool hov = pt_in_rect(g_ui.mouse_x, g_ui.mouse_y, cx + 6, sy, sw - 12, 22);
        draw_unified_pill(cx + 6, sy, sw - 12, 22, kSidebarLabels[i], active, hov, t);
    }

    // 2. Main Tabular List + Compact Bottom Preview
    const int tx = cx + sw + 8;
    const int tw = cw - sw - 8;
    const int tbl_h = 22 + kTableRows * theme_metrics::kRowH + 6;
    fill_round_rect(tx, py, tw, tbl_h, theme_metrics::kRadiusCard, t.bg_card);
    stroke_round_rect(tx, py, tw, tbl_h, theme_metrics::kRadiusCard, t.border_subtle);

    fill_rect(tx + 1, py + 21, tw - 2, 1, t.divider);
    draw_text("Tipo", tx + 10, py + 7, t.text_muted);
    draw_text("Nombre", tx + 52, py + 7, t.text_muted);
    draw_text("Tamano", tx + tw - 76, py + 7, t.text_muted);
    if (g_ui.exp_count == 0) {
        draw_text(g_ui.exp_status, tx + 10, py + 34, t.text_secondary, tx + tw - 8);
    }

    for (int r = 0; r < kTableRows; ++r) {
        const int idx = g_ui.exp_scroll + r;
        if (idx >= g_ui.exp_count) break;
        const int ry = py + 25 + r * theme_metrics::kRowH;
        const bool sel = (idx == g_ui.exp_selected);
        if (sel) {
            fill_round_rect(tx + 4, ry, tw - 8, 20, 5, t.bg_active);
            stroke_round_rect(tx + 4, ry, tw - 8, 20, 5, t.accent);
        } else if ((r & 1) == 1) {
            fill_round_rect(tx + 4, ry, tw - 8, 20, 5, t.bg_row_alt);
        }
        const VfsEntry& e = g_ui.exp_entries[idx];
        uint32_t bcol = t.text_secondary;
        const char* badge = type_badge_and_color(e, bcol);
        fill_round_rect(tx + 8, ry + 3, 34, 14, 3, t.bg_panel);
        draw_mono_text(badge, tx + 12, ry + 6, bcol, tx + 42);
        draw_text(e.name, tx + 52, ry + 6, sel ? t.text_primary : t.text_secondary, tx + tw - 82);
        if (e.type == fipsos::DT_DIR) {
            draw_mono_text("<DIR>", tx + tw - 74, ry + 6, t.text_muted, tx + tw - 8);
        } else {
            char sbuf[16];
            fmt_human_size(e.size, sbuf, sizeof(sbuf));
            draw_mono_text(sbuf, tx + tw - 74, ry + 6, t.text_secondary, tx + tw - 8);
        }
    }

    const int pvy = py + tbl_h + 6;
    const int pvh = (py + ph) - pvy;
    if (pvh >= 36) {
        fill_round_rect(tx, pvy, tw, pvh, theme_metrics::kRadiusCard, t.bg_input);
        stroke_round_rect(tx, pvy, tw, pvh, theme_metrics::kRadiusCard, t.border_subtle);
        draw_text(g_ui.exp_preview_title, tx + 10, pvy + 7, t.accent_text, tx + tw - 10);
        if (g_img_prev.active) {
            draw_image_preview(tx + 8, pvy + 20, tw - 16, pvh - 24);
        } else {
            for (int i = 0; i < g_ui.exp_preview_line_count && 24 + i * 16 + 8 <= pvh; ++i) {
                draw_mono_text(g_ui.exp_preview_lines[i], tx + 10, pvy + 24 + i * 16, t.text_secondary, tx + tw - 10);
            }
        }
    }
}

bool explorer_sidebar_handle_click(const FloatingWindow& w, int mx, int my) noexcept {
    const int cx = w.x + 14;
    const int cy = w.y + 40;
    const int cw = w.w - 28;
    const int by = w.y + w.h - 36;
    const int ph = max_i(96, by - (cy + 30) - 6);

    if (pt_in_rect(mx, my, cx, cy, 56, 24)) {
        explorer_go_up();
        return true;
    }
    const int bc_x = cx + 62;
    BreadcrumbSeg segs[6];
    const int nseg = parse_breadcrumbs(segs, 6, bc_x + 4, (cw - 62) - 8);
    for (int s = 0; s < nseg; ++s) {
        if (pt_in_rect(mx, my, segs[s].x, cy + 2, segs[s].w, 20)) {
            log_explorer_tag("[ui_explorer] sidebar=", segs[s].target);
            explorer_load_directory(segs[s].target);
            return true;
        }
    }

    const int py = cy + 30;
    const int sw = theme_metrics::kSidebarW;
    for (int i = 0; i < kSidebarCount; ++i) {
        const int sy = py + 24 + i * 26;
        if (sy + 24 > py + ph) break;
        if (pt_in_rect(mx, my, cx + 6, sy, sw - 12, 22)) {
            log_explorer_tag("[ui_explorer] sidebar=", kSidebarPaths[i]);
            explorer_load_directory(kSidebarPaths[i]);
            return true;
        }
    }

    const int tx = cx + sw + 8;
    const int tw = cw - sw - 8;
    if (pt_in_rect(mx, my, tx, py + 25, tw, kTableRows * theme_metrics::kRowH)) {
        const int r = (my - (py + 25)) / theme_metrics::kRowH;
        const int idx = g_ui.exp_scroll + r;
        if (r >= 0 && r < kTableRows && idx < g_ui.exp_count) {
            const bool already_sel = (g_ui.exp_selected == idx) && (g_ui.exp_entries[idx].type == fipsos::DT_REG);
            explorer_select_entry(idx);
            if (already_sel) explorer_execute_selected();
            return true;
        }
    }
    return false;
}

bool explorer_open_associated(const char* full_path, const char* name) noexcept {
    if (full_path == nullptr || name == nullptr) return false;
    if (ends_ci(name, ".png") || ends_ci(name, ".bmp")) {
        spawn_app_with_file("/bin/fips_imgview.elf", "fips_imgview", full_path);
    } else if (ends_ci(name, ".wav")) {
        spawn_app_with_file("/bin/fips_player.elf", "fips_player", full_path);
    } else if (ends_ci(name, ".gb")) {
        spawn_app_with_file("/bin/fips_emu.elf", "fips_emu", full_path);
    } else if (ends_ci(name, ".c") || ends_ci(name, ".h") || ends_ci(name, ".cpp") || ends_ci(name, ".hpp") ||
               ends_ci(name, ".txt") || ends_ci(name, ".cfg") || ends_ci(name, ".conf") || ends_ci(name, ".md") ||
               ends_ci(name, ".log")) {
        spawn_app_with_file("/bin/fips_editor.elf", "fips_editor", full_path);
    } else {
        return false;
    }
    return true;
}

} // namespace fipsos::ui
