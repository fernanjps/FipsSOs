#include "ui_explorer.hpp"
#include "ui_explorer_policy.hpp"
#include "ui_explorer_sidebar.hpp"
#include "ui_theme.hpp"
#include "ui_wm.hpp"
#include "ui_start_menu.hpp"
#include "ui_apps.hpp"
#include "ui_ipc_server.hpp"
#include "ui_img_preview.hpp"

namespace fipsos::ui {

namespace {

bool has_suffix(const char* name, const char* suf) noexcept {
    const size_t n = str_len(name);
    const size_t m = str_len(suf);
    return (n >= m) && str_eq(name + n - m, suf);
}

bool has_text_ext(const char* name) noexcept {
    return has_suffix(name, ".txt") || has_suffix(name, ".lua")
        || has_suffix(name, ".c")   || has_suffix(name, ".h")
        || has_suffix(name, ".md")  || has_suffix(name, ".conf")
        || has_suffix(name, ".log") || has_suffix(name, ".cfg");
}

ExplorerMountState s_mounts = explorer_default_mounts();

void refresh_mount_flags() noexcept {
    char buf[1024]{};
    const int64_t fd = fipsos::sys_openat(fipsos::AT_FDCWD, "/proc/mounts", fipsos::O_RDONLY, 0);
    if (fd >= 0) {
        size_t total = 0;
        while (total + 1 < sizeof(buf)) {
            const int64_t n = fipsos::sys_read(static_cast<uint64_t>(fd), buf + total, sizeof(buf) - 1 - total);
            if (n <= 0) break;
            total += static_cast<size_t>(n);
        }
        buf[total] = '\0';
        fipsos::sys_close(static_cast<uint64_t>(fd));
        explorer_parse_mounts(buf, s_mounts);
    } else {
        s_mounts = explorer_default_mounts();
    }
    g_ui.exp_usb_mounted = s_mounts.usb0_mounted;
    g_ui.exp_current_ro = explorer_path_is_readonly(g_ui.exp_dir, s_mounts);
}

void write_stdout_str(const char* s) noexcept {
    fipsos::sys_write(fipsos::FD_STDOUT, s, str_len(s));
}

void sanitize_copy_line(char* dst, size_t cap, const char* src, size_t len) noexcept {
    size_t j = 0;
    for (size_t i = 0; i < len && j + 1 < cap; ++i) {
        const uint8_t c = static_cast<uint8_t>(src[i]);
        dst[j++] = (c == '\t') ? ' ' : ((c >= 0x20U && c <= 0x7EU) ? static_cast<char>(c) : '.');
    }
    dst[j] = '\0';
}

bool build_child_path(char* dst, size_t cap, const char* dir, const char* name) noexcept {
    return explorer_build_child_path(dst, cap, dir, name);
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
        while (end < total && raw[end] != '\n' && raw[end] != '\r') ++end;
        const int idx = g_ui.exp_preview_line_count++;
        sanitize_copy_line(g_ui.exp_preview_lines[idx], sizeof(g_ui.exp_preview_lines[idx]), raw + start, end - start);
        start = end;
        if (start < total && raw[start] == '\r') ++start;
        if (start < total && raw[start] == '\n') ++start;
    }

    char log_buf[160];
    size_t lp = fmt_str_cap(log_buf, sizeof(log_buf), 0, "[ui_explorer::preview] ");
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, full_path);
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, log_buf, lp);
}

void log_exec_preview(const char* kind, const char* full_path) noexcept {
    char log_buf[192];
    size_t lp = fmt_str_cap(log_buf, sizeof(log_buf), 0, "[ui_explorer::exec] ");
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, kind);
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, " ");
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, full_path);
    lp = fmt_str_cap(log_buf, sizeof(log_buf), lp, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, log_buf, lp);
}

} // namespace

void explorer_load_directory(const char* path) noexcept {
    if (path == nullptr || path[0] != '/' || explorer_has_traversal(path) || str_len(path) >= sizeof(g_ui.exp_dir)) return;
    set_cstr(g_ui.exp_dir, sizeof(g_ui.exp_dir), path);
    refresh_mount_flags();
    size_t tp = fmt_str_cap(g_ui.exp_win_title, sizeof(g_ui.exp_win_title), 0, "Explorador (");
    tp = fmt_str_cap(g_ui.exp_win_title, sizeof(g_ui.exp_win_title), tp, g_ui.exp_dir);
    fmt_str_cap(g_ui.exp_win_title, sizeof(g_ui.exp_win_title), tp, g_ui.exp_current_ro ? ") [RO]" : ") [RW]");

    g_ui.exp_active_tab = -1;
    for (int t = 0; t < explorer_sidebar_count(); ++t) {
        if (str_eq(g_ui.exp_dir, explorer_sidebar_path(t))) { g_ui.exp_active_tab = t; break; }
    }

    g_ui.exp_count = 0;
    g_ui.exp_selected = -1;
    g_ui.exp_scroll = 0;
    g_ui.exp_preview_line_count = 0;
    clear_image_preview();
    set_cstr(g_ui.exp_preview_title, sizeof(g_ui.exp_preview_title), "(Sin archivo seleccionado)");

    if (explorer_path_is_prefix(g_ui.exp_dir, "/mnt/usb0") && !g_ui.exp_usb_mounted) {
        set_cstr(g_ui.exp_status, sizeof(g_ui.exp_status), "USB desconectado (/mnt/usb0 no montado)");
        write_stdout_str("[ui_explorer] dir=");
        write_stdout_str(g_ui.exp_dir);
        write_stdout_str(" (usb-disconnected)\n");
        return;
    }

    const int64_t dfd = fipsos::sys_openat(fipsos::AT_FDCWD, g_ui.exp_dir, fipsos::O_RDONLY, 0);
    if (dfd < 0) {
        if (str_eq(g_ui.exp_dir, "/mnt/usb0/Downloads") && g_ui.exp_usb_mounted) {
            set_cstr(g_ui.exp_status, sizeof(g_ui.exp_status), "Sin descargas aun (/mnt/usb0/Downloads)");
        } else {
            set_cstr(g_ui.exp_status, sizeof(g_ui.exp_status), "No montado / Directorio no encontrado");
        }
        write_stdout_str("[ui_explorer] dir=");
        write_stdout_str(g_ui.exp_dir);
        write_stdout_str(" (unavailable)\n");
        return;
    }

    uint8_t dbuf[1024];
    bool read_ok = true;
    while (g_ui.exp_count < CompositorState::kMaxDirEntries) {
        const int64_t nbytes = fipsos::sys_getdents64(static_cast<uint64_t>(dfd), dbuf, sizeof(dbuf));
        if (nbytes == 0) break;
        if (nbytes < 0 || static_cast<uint64_t>(nbytes) > sizeof(dbuf)) { read_ok = false; break; }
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
                if (d_type == fipsos::DT_REG) {
                    char full[256];
                    if (build_child_path(full, sizeof(full), g_ui.exp_dir, e.name)) {
                        (void)fipsos::sys_stat_size(full, &e.size);
                    }
                }
            }
            pos += reclen;
        }
    }
    fipsos::sys_close(static_cast<uint64_t>(dfd));
    if (!read_ok && g_ui.exp_count == 0) {
        set_cstr(g_ui.exp_status, sizeof(g_ui.exp_status), "No se pudo leer el directorio");
        write_stdout_str("[ui_explorer] dir=");
        write_stdout_str(g_ui.exp_dir);
        write_stdout_str(" (unreadable)\n");
        return;
    }

    char nbuf[16];
    fmt_u32(nbuf, 0, static_cast<uint32_t>(g_ui.exp_count), sizeof(nbuf));
    size_t sp = fmt_str_cap(g_ui.exp_status, sizeof(g_ui.exp_status), 0, g_ui.exp_dir);
    sp = fmt_str_cap(g_ui.exp_status, sizeof(g_ui.exp_status), sp, " [");
    sp = fmt_str_cap(g_ui.exp_status, sizeof(g_ui.exp_status), sp, nbuf);
    fmt_str_cap(g_ui.exp_status, sizeof(g_ui.exp_status), sp, " entradas]");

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
    if (tab_idx < 0 || tab_idx >= explorer_sidebar_count()) return;
    explorer_load_directory(explorer_sidebar_path(tab_idx));
}

void explorer_go_up() noexcept {
    if (str_eq(g_ui.exp_dir, "/") || g_ui.exp_dir[0] == '\0') return;
    char parent[128];
    set_cstr(parent, sizeof(parent), g_ui.exp_dir);
    size_t len = str_len(parent);
    while (len > 1 && parent[len - 1] == '/') parent[--len] = '\0';
    while (len > 1 && parent[len - 1] != '/') parent[--len] = '\0';
    if (len > 1 && parent[len - 1] == '/') parent[--len] = '\0';
    explorer_load_directory(parent[0] != '\0' ? parent : "/");
}

void explorer_select_entry(int idx) noexcept {
    if (idx < 0 || idx >= g_ui.exp_count) return;
    const VfsEntry& e = g_ui.exp_entries[idx];
    char full_path[256];
    if (!build_child_path(full_path, sizeof(full_path), g_ui.exp_dir, e.name)) return;
    if (e.type == fipsos::DT_DIR) {
        explorer_load_directory(full_path);
        return;
    }
    g_ui.exp_selected = idx;
    if (idx < g_ui.exp_scroll) g_ui.exp_scroll = idx;
    else if (idx >= g_ui.exp_scroll + 6) g_ui.exp_scroll = idx - 5;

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
    int next = (g_ui.exp_selected < 0) ? 0 : (g_ui.exp_selected + delta + g_ui.exp_count) % g_ui.exp_count;
    if (next < g_ui.exp_scroll) g_ui.exp_scroll = next;
    else if (next >= g_ui.exp_scroll + 6) g_ui.exp_scroll = next - 5;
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

void explorer_cycle_file() noexcept { explorer_step(1); }

void explorer_scroll(int delta) noexcept {
    if (g_ui.exp_count <= 6) g_ui.exp_scroll = 0;
    else g_ui.exp_scroll = clamp_i(g_ui.exp_scroll + delta, 0, g_ui.exp_count - 6);
}

void explorer_execute_selected() noexcept {
    if (g_ui.exp_selected < 0 || g_ui.exp_selected >= g_ui.exp_count) return;
    const VfsEntry& e = g_ui.exp_entries[g_ui.exp_selected];
    char full_path[256];
    if (!build_child_path(full_path, sizeof(full_path), g_ui.exp_dir, e.name)) return;
    if (e.type == fipsos::DT_DIR) { explorer_load_directory(full_path); return; }
    if (e.type != fipsos::DT_REG) return;

    if (explorer_open_associated(full_path, e.name)) {
        refresh_kernel_telemetry();
        return;
    }
    if (has_suffix(e.name, ".lua")) {
        const char* argv[] = {"/bin/lua", full_path, nullptr};
        const int64_t rc = exec_child_capturing("/bin/lua", argv, "/tmp/ui_exec.log", false);
        preview_vfs_file("/tmp/ui_exec.log", e.name);
        log_exec_preview("lua", full_path);
        g_ui.app_launches += 1U;
        size_t p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), 0, "Lua ");
        p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, e.name);
        p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, " rc=");
        fmt_u32(g_ui.last_action, p, rc >= 0 ? static_cast<uint32_t>(rc) : 1U, sizeof(g_ui.last_action));
    } else if (!has_text_ext(e.name)) {
        action_launch_elf(full_path, e.name);
    }
    refresh_kernel_telemetry();
}

void explorer_edit_selected() noexcept {
    if (g_ui.exp_selected < 0 || g_ui.exp_selected >= g_ui.exp_count) return;
    const VfsEntry& e = g_ui.exp_entries[g_ui.exp_selected];
    if (e.type != fipsos::DT_REG) return;
    char full_path[256];
    if (!build_child_path(full_path, sizeof(full_path), g_ui.exp_dir, e.name)) return;
    ipc_server_spawn_editor(full_path, false);
}

void explorer_new_file() noexcept {
    if (g_ui.exp_current_ro) {
        set_cstr(g_ui.exp_status, sizeof(g_ui.exp_status), "Bloqueado: volumen en modo solo lectura (RO)");
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Explorador RO: escritura bloqueada");
        write_stdout_str("[ui_explorer] blocked_ro action=new dir=");
        write_stdout_str(g_ui.exp_dir);
        write_stdout_str("\n");
        return;
    }
    ipc_server_spawn_editor(g_ui.exp_dir, true);
}

void explorer_delete_selected() noexcept {
    if (g_ui.exp_current_ro) {
        set_cstr(g_ui.exp_status, sizeof(g_ui.exp_status), "Bloqueado: borrado prohibido en ruta RO");
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Explorador RO: borrado bloqueado");
        write_stdout_str("[ui_explorer] blocked_ro action=delete dir=");
        write_stdout_str(g_ui.exp_dir);
        write_stdout_str("\n");
        return;
    }
    if (g_ui.exp_selected < 0 || g_ui.exp_selected >= g_ui.exp_count) return;
    const VfsEntry& e = g_ui.exp_entries[g_ui.exp_selected];
    if (e.type != fipsos::DT_REG) return;
    char full_path[256];
    if (!build_child_path(full_path, sizeof(full_path), g_ui.exp_dir, e.name)) return;
    if (fipsos::sys_unlink(full_path) == 0) {
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Archivo borrado");
        explorer_load_directory(g_ui.exp_dir);
    } else {
        set_cstr(g_ui.exp_status, sizeof(g_ui.exp_status), "No se pudo borrar el archivo");
    }
}

void draw_win_explorer(const FloatingWindow& w, bool focused) noexcept {
    draw_window_chrome(w, focused);
    const UnifiedThemeTokens t = unified_theme();
    const int cx = w.x + 14;
    const int cy = w.y + 40;
    const int cw = w.w - 28;
    const int by = w.y + w.h - 36;
    const int ph = max_i(96, by - (cy + 30) - 6);

    explorer_sidebar_draw(w, cx, cy, cw, ph);

    const int avail = cw - 20;
    constexpr int kWeights[6] = {15, 15, 19, 17, 17, 17};
    int bx = cx;
    for (int i = 0; i < 6; ++i) {
        const int bw = (i == 5) ? (cx + cw - bx) : (avail * kWeights[i] / 100);
        const char* lbl = (i == 0) ? "Refrescar" : (i == 1) ? "Siguiente" : (i == 2) ? "Abrir [ENT]" :
                          (i == 3) ? "Editar [E]" : (i == 4) ? "Nuevo [N]" : "Borrar";
        const bool ro_dis = g_ui.exp_current_ro && (i == 4 || i == 5);
        const uint32_t bg  = ro_dis ? t.bg_input : ((i == 2) ? t.bg_active : (i == 5 ? 0x361C29U : t.bg_card));
        const uint32_t brd = ro_dis ? t.divider : ((i == 2) ? t.accent : (i == 5 ? 0xF43F5EU : t.border_subtle));
        const uint32_t fg  = ro_dis ? t.text_muted : ((i == 2) ? t.accent_text : (i == 5 ? 0xFFE4E6U : t.text_primary));
        draw_button(bx, by, bw, 26, lbl, bg, brd, fg);
        bx += bw + 4;
    }
}

bool explorer_handle_window_click(const FloatingWindow& w, int mx, int my) noexcept {
    if (explorer_sidebar_handle_click(w, mx, my)) return true;
    const int by = w.y + w.h - 36;
    const int cx = w.x + 14;
    const int cw = w.w - 28;
    const int avail = cw - 20;
    constexpr int kWeights[6] = {15, 15, 19, 17, 17, 17};
    int bx = cx;
    for (int i = 0; i < 6; ++i) {
        const int bw = (i == 5) ? (cx + cw - bx) : (avail * kWeights[i] / 100);
        if (pt_in_rect(mx, my, bx, by, bw, 26)) {
            if (i == 0) explorer_load_directory(g_ui.exp_dir);
            else if (i == 1) explorer_cycle_file();
            else if (i == 2) explorer_execute_selected();
            else if (i == 3) explorer_edit_selected();
            else if (i == 4) explorer_new_file();
            else explorer_delete_selected();
            return true;
        }
        bx += bw + 4;
    }
    return false;
}

} // namespace fipsos::ui
