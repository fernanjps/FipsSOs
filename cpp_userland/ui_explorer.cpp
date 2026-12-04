#include "ui_explorer.hpp"
#include "ui_wm.hpp"
#include "ui_start_menu.hpp"
#include "ui_apps.hpp"
#include "ui_ipc_server.hpp"
#include "ui_img_preview.hpp"

namespace fipsos::ui {

namespace {

constexpr int kDirTabCount = 6;
constexpr const char* kDirTabs[kDirTabCount] = {
    "/mnt/ext2",
    "/mnt/fat0",
    "/mnt/usb0",
    "/etc/fipsos",
    "/disk",
    "/bin",
};
constexpr const char* kDirTabLabels[kDirTabCount] = {
    "ext2",
    "fat0",
    "usb0",
    "etc",
    "disk",
    "bin",
};
bool s_tab_present[kDirTabCount] = {true, true, false, true, true, true};

void probe_mounted_tabs() noexcept {
    for (int t = 0; t < kDirTabCount; ++t) {
        const int64_t dfd = fipsos::sys_openat(fipsos::AT_FDCWD, kDirTabs[t], fipsos::O_RDONLY, 0);
        if (dfd >= 0) {
            fipsos::sys_close(static_cast<uint64_t>(dfd));
            s_tab_present[t] = true;
        } else {
            s_tab_present[t] = false;
        }
    }
}

bool has_suffix(const char* name, const char* suf) noexcept {
    const size_t n = str_len(name);
    const size_t m = str_len(suf);
    return (n >= m) && str_eq(name + n - m, suf);
}

bool has_text_ext(const char* name) noexcept {
    return has_suffix(name, ".txt") || has_suffix(name, ".lua")
        || has_suffix(name, ".c")   || has_suffix(name, ".h");
}

void write_stdout_str(const char* s) noexcept {
    fipsos::sys_write(fipsos::FD_STDOUT, s, str_len(s));
}

void sanitize_copy_line(char* dst, size_t cap, const char* src, size_t len) noexcept {
    size_t j = 0;
    for (size_t i = 0; i < len && j + 1 < cap; ++i) {
        const uint8_t c = static_cast<uint8_t>(src[i]);
        if (c == '\t') {
            dst[j++] = ' ';
        } else if (c >= 0x20U && c <= 0x7EU) {
            dst[j++] = static_cast<char>(c);
        } else {
            dst[j++] = '.';
        }
    }
    dst[j] = '\0';
}

void preview_vfs_file(const char* full_path, const char* display_name) noexcept {
    record_recent_file(full_path, display_name);
    set_cstr(g_ui.exp_preview_title, sizeof(g_ui.exp_preview_title), display_name);
    g_ui.exp_preview_line_count = 0;
    clear_image_preview();
    if (try_load_image_preview(full_path, display_name)) {
        size_t p = fmt_str_cap(g_ui.exp_preview_title, sizeof(g_ui.exp_preview_title), 0, display_name);
        p = fmt_str_cap(g_ui.exp_preview_title, sizeof(g_ui.exp_preview_title), p, " [");
        p = fmt_u32(g_ui.exp_preview_title, p, static_cast<uint32_t>(g_img_prev.w), sizeof(g_ui.exp_preview_title));
        p = fmt_str_cap(g_ui.exp_preview_title, sizeof(g_ui.exp_preview_title), p, "x");
        p = fmt_u32(g_ui.exp_preview_title, p, static_cast<uint32_t>(g_img_prev.h), sizeof(g_ui.exp_preview_title));
        fmt_str_cap(g_ui.exp_preview_title, sizeof(g_ui.exp_preview_title), p, "]");
        return;
    }

    const int64_t fd = fipsos::sys_openat(fipsos::AT_FDCWD, full_path, fipsos::O_RDONLY, 0);
    if (fd < 0) {
        set_cstr(g_ui.exp_preview_lines[0], sizeof(g_ui.exp_preview_lines[0]), "(No se pudo abrir archivo)");
        g_ui.exp_preview_line_count = 1;
        return;
    }

    char raw[512];
    const int64_t nread = fipsos::sys_read(static_cast<uint64_t>(fd), raw, sizeof(raw) - 1);
    fipsos::sys_close(static_cast<uint64_t>(fd));

    if (nread <= 0) {
        set_cstr(g_ui.exp_preview_lines[0], sizeof(g_ui.exp_preview_lines[0]), "(Archivo vacio - 0 bytes)");
        g_ui.exp_preview_line_count = 1;
        return;
    }

    const size_t total = static_cast<size_t>(nread);
    raw[total] = '\0';

    size_t start = 0;
    while (start < total && g_ui.exp_preview_line_count < CompositorState::kMaxPreviewLines) {
        size_t end = start;
        while (end < total && raw[end] != '\n' && raw[end] != '\r') {
            ++end;
        }
        const size_t line_len = end - start;
        const int idx = g_ui.exp_preview_line_count++;
        sanitize_copy_line(g_ui.exp_preview_lines[idx], sizeof(g_ui.exp_preview_lines[idx]), raw + start, line_len);
        start = end;
        if (start < total && raw[start] == '\r') ++start;
        if (start < total && raw[start] == '\n') ++start;
    }

    char log_buf[160];
    size_t lp = 0;
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, "[ui_explorer::preview] ");
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, full_path);
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, log_buf, lp);
}

bool build_child_path(char* dst, size_t cap, const char* dir, const char* name) noexcept {
    size_t p = 0;
    if (str_len(dir) + 1 + str_len(name) >= cap) return false;
    p = fmt_str_cap(dst, cap, p, dir);
    if (p > 1 && dst[p - 1] != '/') {
        p = fmt_str_cap(dst, cap, p, "/");
    }
    fmt_str_cap(dst, cap, p, name);
    return true;
}

void log_exec_preview(const char* kind, const char* full_path) noexcept {
    char log_buf[192];
    size_t lp = 0;
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, "[ui_explorer::exec] ");
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, kind);
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, " ");
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, full_path);
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, " -> ");
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp,
                     (g_ui.exp_preview_line_count > 0) ? g_ui.exp_preview_lines[0] : "(sin salida)");
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, log_buf, lp);
}

} // namespace

void explorer_load_directory(const char* path) noexcept {
    if (str_len(path) >= sizeof(g_ui.exp_dir)) return;
    set_cstr(g_ui.exp_dir, sizeof(g_ui.exp_dir), path);
    size_t tp = 0;
    tp = fmt_str_cap(g_ui.exp_win_title, sizeof(g_ui.exp_win_title), tp, "Explorador VFS Real (");
    tp = fmt_str_cap(g_ui.exp_win_title, sizeof(g_ui.exp_win_title), tp, g_ui.exp_dir);
    fmt_str_cap(g_ui.exp_win_title, sizeof(g_ui.exp_win_title), tp, ")");
    probe_mounted_tabs();
    g_ui.exp_active_tab = -1;
    for (int t = 0; t < kDirTabCount; ++t) {
        if (str_eq(g_ui.exp_dir, kDirTabs[t])) {
            g_ui.exp_active_tab = t;
            break;
        }
    }

    g_ui.exp_count = 0;
    g_ui.exp_selected = -1;
    g_ui.exp_scroll = 0;
    g_ui.exp_preview_line_count = 0;
    set_cstr(g_ui.exp_preview_title, sizeof(g_ui.exp_preview_title), "(Sin archivo seleccionado)");

    const int64_t dfd = fipsos::sys_openat(fipsos::AT_FDCWD, g_ui.exp_dir, fipsos::O_RDONLY, 0);
    if (dfd < 0) {
        set_cstr(g_ui.exp_status, sizeof(g_ui.exp_status), "No montado / Directorio no encontrado");
        return;
    }

    uint8_t dbuf[1024];
    while (g_ui.exp_count < CompositorState::kMaxDirEntries) {
        const int64_t nbytes = fipsos::sys_getdents64(static_cast<uint64_t>(dfd), dbuf, sizeof(dbuf));
        if (nbytes <= 0) break;

        size_t pos = 0;
        while (pos + 20 <= static_cast<size_t>(nbytes) && g_ui.exp_count < CompositorState::kMaxDirEntries) {
            const uint16_t reclen = static_cast<uint16_t>(dbuf[pos + 16]) |
                                    (static_cast<uint16_t>(dbuf[pos + 17]) << 8);
            if (reclen < 20 || pos + reclen > static_cast<size_t>(nbytes)) break;

            const uint8_t d_type = dbuf[pos + 18];
            const char* d_name   = reinterpret_cast<const char*>(dbuf + pos + 19);
            size_t length = 0;
            const size_t available = reclen - 19;
            while (length < available && d_name[length] && d_name[length] != '/') ++length;
            if (length && length < available && !d_name[length] &&
                length < sizeof(g_ui.exp_entries[0].name) && !str_eq(d_name, ".") && !str_eq(d_name, "..")) {
                VfsEntry& e = g_ui.exp_entries[g_ui.exp_count++];
                set_cstr(e.name, sizeof(e.name), d_name);
                e.type = d_type;
                e.size = 0;
            }
            pos += reclen;
        }
    }
    fipsos::sys_close(static_cast<uint64_t>(dfd));

    size_t sp = 0;
    sp = fmt_str_cap(g_ui.exp_status, sizeof(g_ui.exp_status), sp, g_ui.exp_dir);
    sp = fmt_str_cap(g_ui.exp_status, sizeof(g_ui.exp_status), sp, " [");
    char nbuf[16];
    fmt_u32(nbuf, 0, static_cast<uint32_t>(g_ui.exp_count), sizeof(nbuf));
    sp = fmt_str_cap(g_ui.exp_status, sizeof(g_ui.exp_status), sp, nbuf);
    fmt_str_cap(g_ui.exp_status, sizeof(g_ui.exp_status), sp, " entradas reales]");

    write_stdout_str("[ui_explorer] dir=");
    write_stdout_str(g_ui.exp_dir);
    write_stdout_str(" entries=");
    write_stdout_str(nbuf);
    for (int i = 0; i < g_ui.exp_count; ++i) {
        write_stdout_str(i == 0 ? ": " : ", ");
        write_stdout_str(g_ui.exp_entries[i].name);
    }
    write_stdout_str("\n");

    int first_reg = -1;
    int first_txt = -1;
    for (int i = 0; i < g_ui.exp_count; ++i) {
        if (g_ui.exp_entries[i].type == fipsos::DT_REG) {
            if (first_reg < 0) first_reg = i;
            if (first_txt < 0 && has_text_ext(g_ui.exp_entries[i].name)) first_txt = i;
        }
    }
    if (first_txt >= 0) explorer_select_entry(first_txt);
    else if (first_reg >= 0) explorer_select_entry(first_reg);
}

void explorer_switch_dir_tab(int tab_idx) noexcept {
    if (tab_idx < 0 || tab_idx >= kDirTabCount) return;
    explorer_load_directory(kDirTabs[tab_idx]);
}

void explorer_select_entry(int idx) noexcept {
    if (idx < 0 || idx >= g_ui.exp_count) return;
    const VfsEntry& e = g_ui.exp_entries[idx];
    char full_path[128];
    if (!build_child_path(full_path, sizeof(full_path), g_ui.exp_dir, e.name)) return;

    if (e.type == fipsos::DT_DIR) {
        explorer_load_directory(full_path);
        return;
    }

    g_ui.exp_selected = idx;
    if (idx < g_ui.exp_scroll) {
        g_ui.exp_scroll = idx;
    } else if (idx >= g_ui.exp_scroll + CompositorState::kVisibleDirRows) {
        g_ui.exp_scroll = idx - (CompositorState::kVisibleDirRows - 1);
    }

    if (e.type == fipsos::DT_CHR) {
        clear_image_preview();
        set_cstr(g_ui.exp_preview_title, sizeof(g_ui.exp_preview_title), e.name);
        set_cstr(g_ui.exp_preview_lines[0], sizeof(g_ui.exp_preview_lines[0]), "[Dispositivo de Caracter / VMO Kernel]");
        g_ui.exp_preview_line_count = 1;
        return;
    }
    preview_vfs_file(full_path, e.name);
}

void explorer_step(int delta) noexcept {
    if (g_ui.exp_count <= 0) return;
    int next = g_ui.exp_selected;
    if (next < 0) next = 0;
    else next = (next + delta + g_ui.exp_count) % g_ui.exp_count;

    if (next < g_ui.exp_scroll) {
        g_ui.exp_scroll = next;
    } else if (next >= g_ui.exp_scroll + CompositorState::kVisibleDirRows) {
        g_ui.exp_scroll = next - (CompositorState::kVisibleDirRows - 1);
    }

    if (g_ui.exp_entries[next].type == fipsos::DT_DIR) {
        clear_image_preview();
        g_ui.exp_selected = next;
        set_cstr(g_ui.exp_preview_title, sizeof(g_ui.exp_preview_title), g_ui.exp_entries[next].name);
        set_cstr(g_ui.exp_preview_lines[0], sizeof(g_ui.exp_preview_lines[0]), "[Directorio VFS - Clic/Enter para abrir]");
        g_ui.exp_preview_line_count = 1;
        return;
    }
    explorer_select_entry(next);
}

void explorer_cycle_file() noexcept {
    explorer_step(1);
}

void explorer_scroll(int delta) noexcept {
    if (g_ui.exp_count <= CompositorState::kVisibleDirRows) {
        g_ui.exp_scroll = 0;
    } else {
        const int max_scroll = g_ui.exp_count - CompositorState::kVisibleDirRows;
        int next = g_ui.exp_scroll + delta;
        if (delta > 0 && g_ui.exp_scroll >= max_scroll) {
            next = 0;
        } else if (delta < 0 && g_ui.exp_scroll <= 0) {
            next = max_scroll;
        } else {
            next = clamp_i(next, 0, max_scroll);
        }
        g_ui.exp_scroll = next;
    }

    char nscroll[16];
    char ncount[16];
    fmt_u32(nscroll, 0, static_cast<uint32_t>(g_ui.exp_scroll), sizeof(nscroll));
    fmt_u32(ncount, 0, static_cast<uint32_t>(g_ui.exp_count), sizeof(ncount));
    char log_buf[192];
    size_t lp = 0;
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, "[ui_explorer::scroll] dir=");
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, g_ui.exp_dir);
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, " scroll=");
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, nscroll);
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, " count=");
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, ncount);
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, log_buf, lp);
}

void explorer_execute_selected() noexcept {
    if (g_ui.exp_selected < 0 || g_ui.exp_selected >= g_ui.exp_count) return;
    const VfsEntry& e = g_ui.exp_entries[g_ui.exp_selected];
    char full_path[128];
    if (!build_child_path(full_path, sizeof(full_path), g_ui.exp_dir, e.name)) return;

    if (e.type == fipsos::DT_DIR) {
        explorer_load_directory(full_path);
        return;
    }
    if (e.type != fipsos::DT_REG) return;

    if (has_suffix(e.name, ".lua")) {
        const char* argv[] = {"/bin/lua", full_path, nullptr};
        const int64_t rc = exec_child_capturing("/bin/lua", argv, "/tmp/ui_exec.log", false);
        preview_vfs_file("/tmp/ui_exec.log", e.name);
        log_exec_preview("lua", full_path);
        g_ui.app_launches += 1U;
        size_t p = 0;
        p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, "Lua ");
        p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, e.name);
        p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, " rc=");
        fmt_u32(g_ui.last_action, p, rc >= 0 ? static_cast<uint32_t>(rc) : 1U, sizeof(g_ui.last_action));
    } else if (has_suffix(e.name, ".c")) {
        const char* c_argv[] = {"/bin/tcc", full_path, "-o", "/tmp/ui_out.elf", nullptr};
        const int64_t c_rc = exec_child_capturing("/bin/tcc", c_argv, "/tmp/ui_exec.log", false);
        if (c_rc == 0) {
            const char* r_argv[] = {"/tmp/ui_out.elf", nullptr};
            const int64_t r_rc = exec_child_capturing("/tmp/ui_out.elf", r_argv, "/tmp/ui_exec.log", true);
            preview_vfs_file("/tmp/ui_exec.log", e.name);
            log_exec_preview("tcc", full_path);
            g_ui.app_launches += 1U;
            size_t p = 0;
            p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, "TCC ");
            p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, e.name);
            p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, " rc=");
            fmt_u32(g_ui.last_action, p, r_rc >= 0 ? static_cast<uint32_t>(r_rc) : 1U, sizeof(g_ui.last_action));
        } else {
            log_exec_preview("tcc_err", full_path);
            preview_vfs_file("/tmp/ui_exec.log", e.name);
            set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "TCC fallo compilacion C");
        }
    } else if (!has_text_ext(e.name)) {
        action_launch_elf(full_path, e.name);
    }
    refresh_kernel_telemetry();
}

void explorer_edit_selected() noexcept {
    if (g_ui.exp_selected < 0 || g_ui.exp_selected >= g_ui.exp_count) return;
    const VfsEntry& e = g_ui.exp_entries[g_ui.exp_selected];
    if (e.type != fipsos::DT_REG) return;
    char full_path[128];
    if (!build_child_path(full_path, sizeof(full_path), g_ui.exp_dir, e.name)) return;
    ipc_server_spawn_editor(full_path, false);
}

void draw_win_explorer(const FloatingWindow& w, bool focused) noexcept {
    draw_window_chrome(w, focused);
    const int cx = w.x + 14;
    const int cy = w.y + 40;
    const int cw = w.w - 28;

    const int tab_gap = 4;
    const int tab_w = (cw - tab_gap * (kDirTabCount - 1)) / kDirTabCount;
    for (int t = 0; t < kDirTabCount; ++t) {
        const int tx = cx + t * (tab_w + tab_gap);
        const bool active = (g_ui.exp_active_tab == t);
        const bool avail  = s_tab_present[t];
        draw_button(tx, cy, tab_w, 22, kDirTabLabels[t],
                    active ? 0x362417 : (avail ? 0x1D1628 : 0x14101C),
                    active ? 0xF59E0B : (avail ? 0x5B4575 : 0x2E243C),
                    active ? 0xFEF3C7 : (avail ? 0xE2E8F0 : 0x64748B));
    }

    const int bar_y = cy + 26;
    fill_round_rect(cx, bar_y, cw, 22, 5, 0x1D1628);
    stroke_round_rect(cx, bar_y, cw, 22, 5, 0x3A2C4D);
    draw_text(g_ui.exp_status, cx + 8, bar_y + 7, 0xFCD34D, cx + cw - 8);

    const int by = w.y + w.h - 36;
    const int py = cy + 52;
    const int ph = min_i(200, max_i(96, by - py - 6));
    const int list_w = min_i(212, (cw - 8) / 2);
    const int prev_x = cx + list_w + 8;
    const int prev_w = cw - list_w - 8;

    fill_round_rect(cx, py, list_w, ph, 6, 0x130E1C);
    stroke_round_rect(cx, py, list_w, ph, 6, 0x3A2C4D);
    char lhdr[36];
    size_t hp = fmt_str_cap(lhdr, sizeof(lhdr), 0, "Entradas VFS ");
    if (g_ui.exp_count > 0) {
        const int end_i = min_i(g_ui.exp_count, g_ui.exp_scroll + CompositorState::kVisibleDirRows);
        hp = fmt_str_cap(lhdr, sizeof(lhdr), hp, "[");
        hp = fmt_u32(lhdr, hp, static_cast<uint32_t>(g_ui.exp_scroll + 1), sizeof(lhdr));
        hp = fmt_str_cap(lhdr, sizeof(lhdr), hp, "-");
        hp = fmt_u32(lhdr, hp, static_cast<uint32_t>(end_i), sizeof(lhdr));
        hp = fmt_str_cap(lhdr, sizeof(lhdr), hp, "/");
        hp = fmt_u32(lhdr, hp, static_cast<uint32_t>(g_ui.exp_count), sizeof(lhdr));
        fmt_str_cap(lhdr, sizeof(lhdr), hp, "]");
    }
    draw_text(lhdr, cx + 8, py + 7, 0xFBBF24, cx + list_w - 6);

    for (int row = 0; row < CompositorState::kVisibleDirRows; ++row) {
        const int idx = g_ui.exp_scroll + row;
        if (idx >= g_ui.exp_count) break;
        const int ry = py + 24 + row * 19;
        const bool sel = (idx == g_ui.exp_selected);
        if (sel) {
            fill_round_rect(cx + 4, ry - 2, list_w - 8, 17, 4, 0x332238);
            stroke_round_rect(cx + 4, ry - 2, list_w - 8, 17, 4, 0xF59E0B);
        }
        const VfsEntry& e = g_ui.exp_entries[idx];
        const char* tag = (e.type == fipsos::DT_DIR) ? "[D] " :
                          (e.type == fipsos::DT_LNK) ? "[L] " :
                          (e.type == fipsos::DT_CHR) ? "[C] " : "[F] ";
        const uint32_t col = (e.type == fipsos::DT_DIR) ? 0xFBBF24 :
                             (e.type == fipsos::DT_LNK) ? 0xC084FC :
                             (e.type == fipsos::DT_CHR) ? 0xF472B6 :
                             sel ? 0xFEF3C7 : 0xE2E8F0;
        draw_mono_text(tag, cx + 8, ry + 2, col, cx + list_w - 8);
        draw_text(e.name, cx + 38, ry + 2, col, cx + list_w - 8);
    }

    fill_round_rect(prev_x, py, prev_w, ph, 6, 0x130E1C);
    stroke_round_rect(prev_x, py, prev_w, ph, 6, 0x3A2C4D);
    draw_text("Vista Previa:", prev_x + 8, py + 7, 0xE9D5FF, prev_x + prev_w - 8);
    draw_text(g_ui.exp_preview_title, prev_x + 98, py + 7, 0xFBBF24, prev_x + prev_w - 8);

    if (g_img_prev.active) {
        draw_image_preview(prev_x + 8, py + 26, prev_w - 16, ph - 32);
    } else {
        for (int i = 0; i < g_ui.exp_preview_line_count && i < 9; ++i) {
            draw_mono_text(g_ui.exp_preview_lines[i], prev_x + 8, py + 26 + i * 19, 0xE2E8F0, prev_x + prev_w - 8);
        }
    }

    const int avail = cw - 20;
    constexpr int kWeights[6] = {14, 15, 16, 21, 18, 16};
    int bx = cx;
    for (int i = 0; i < 6; ++i) {
        const int bw = (i == 5) ? (cx + cw - bx) : (avail * kWeights[i] / 100);
        const char* lbl = nullptr;
        uint32_t bg = 0x251C36, bdr = 0x6E5690, fg = 0xF8FAFC;
        if (i == 0)      { lbl = (bw >= 76) ? "Refrescar" : "Refresc."; bg = 0x192B25; bdr = 0x34D399; fg = 0xECFDF5; }
        else if (i == 1) { lbl = (bw >= 78) ? "Sig. Arch." : "Sig.";     bg = 0x251C36; bdr = 0x6E5690; fg = 0xF8FAFC; }
        else if (i == 2) { lbl = (bw >= 80) ? "P\xC3\xA1" "g. Abajo" : "P\xC3\xA1" "g. v"; bg = 0x2A1D3D; bdr = 0xA855F7; fg = 0xF5F3FF; }
        else if (i == 3) { lbl = (bw >= 106) ? "Ejecutar [ENT]" : "Ejec [ENT]"; bg = 0x362315; bdr = 0xF59E0B; fg = 0xFEF3C7; }
        else if (i == 4) { lbl = (bw >= 84) ? "Editar [E]" : "Edit [E]"; bg = 0x251C36; bdr = 0xD97706; fg = 0xFDE68A; }
        else             { lbl = (bw >= 72) ? "Nuevo [N]" : "Nuevo";     bg = 0x251C36; bdr = 0x8B5CF6; fg = 0xF8FAFC; }
        draw_button(bx, by, bw, 26, lbl, bg, bdr, fg);
        bx += bw + 4;
    }
}

bool explorer_handle_window_click(const FloatingWindow& w, int mx, int my) noexcept {
    const int by = w.y + w.h - 36;
    const int cx = w.x + 14;
    const int cy = w.y + 40;
    const int cw = w.w - 28;
    const int tab_gap = 4;
    const int tab_w = (cw - tab_gap * (kDirTabCount - 1)) / kDirTabCount;
    for (int t = 0; t < kDirTabCount; ++t) {
        if (pt_in_rect(mx, my, cx + t * (tab_w + tab_gap), cy, tab_w, 22)) {
            explorer_switch_dir_tab(t);
            return true;
        }
    }
    const int py = cy + 52;
    const int list_w = min_i(212, (cw - 8) / 2);
    if (pt_in_rect(mx, my, cx, py + 22, list_w, CompositorState::kVisibleDirRows * 19)) {
        const int row = (my - (py + 22)) / 19;
        if (row >= 0 && row < CompositorState::kVisibleDirRows && (g_ui.exp_scroll + row) < g_ui.exp_count) {
            explorer_select_entry(g_ui.exp_scroll + row);
            return true;
        }
    }
    const int avail = cw - 20;
    constexpr int kWeights[6] = {14, 15, 16, 21, 18, 16};
    int bx = cx;
    for (int i = 0; i < 6; ++i) {
        const int bw = (i == 5) ? (cx + cw - bx) : (avail * kWeights[i] / 100);
        if (pt_in_rect(mx, my, bx, by, bw, 26)) {
            if (i == 0) explorer_load_directory(g_ui.exp_dir);
            else if (i == 1) explorer_cycle_file();
            else if (i == 2) explorer_scroll(CompositorState::kVisibleDirRows);
            else if (i == 3) explorer_execute_selected();
            else if (i == 4) explorer_edit_selected();
            else ipc_server_spawn_editor(g_ui.exp_dir, true);
            return true;
        }
        bx += bw + 4;
    }
    return false;
}

} // namespace fipsos::ui
