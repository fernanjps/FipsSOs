#include "ui_terminal.hpp"
#include "ui_pty_term.hpp"
#include "ui_wm.hpp"
#include "ui_explorer.hpp"
#include "ui_apps.hpp"
#include "ui_clipboard.hpp"

namespace fipsos::ui {

namespace {

constexpr const char* kTermLog = "/tmp/ui_term.log";
constexpr int kTermVisibleRows = 16;

void join_path(char* dst, size_t cap, const char* base, const char* name) noexcept {
    if (name[0] == '/') {
        set_cstr(dst, cap, name);
        return;
    }
    size_t p = 0;
    p = fmt_str_cap(dst, cap, p, base);
    if (p > 0 && dst[p - 1] != '/' && p + 1 < cap) {
        dst[p++] = '/';
        dst[p]   = '\0';
    }
    fmt_str_cap(dst, cap, p, name);
}

bool file_exists_readable(const char* path) noexcept {
    const int64_t fd = fipsos::sys_openat(fipsos::AT_FDCWD, path, fipsos::O_RDONLY, 0);
    if (fd >= 0) {
        fipsos::sys_close(static_cast<uint64_t>(fd));
        return true;
    }
    return false;
}

void append_text_block(const char* buf, size_t len) noexcept {
    char line[76];
    size_t lp = 0;
    for (size_t i = 0; i < len; ++i) {
        const char ch = buf[i];
        if (ch == '\r') continue;
        if (ch == '\n') {
            line[lp] = '\0';
            terminal_append_line(line);
            lp = 0;
        } else {
            if (lp + 1 >= sizeof(line)) {
                line[lp] = '\0';
                terminal_append_line(line);
                lp = 0;
            }
            line[lp++] = (ch >= 0x20 && ch < 0x7F) ? ch : '.';
        }
    }
    if (lp > 0) {
        line[lp] = '\0';
        terminal_append_line(line);
    }
}

void cmd_ls_dir(const char* dir) noexcept {
    const int64_t fd = fipsos::sys_openat(fipsos::AT_FDCWD, dir, fipsos::O_RDONLY, 0);
    if (fd < 0) {
        terminal_append_line("ls: directorio no accesible");
        return;
    }
    uint8_t dbuf[1024];
    int shown = 0;
    while (true) {
        const int64_t nread = fipsos::sys_getdents64(static_cast<uint64_t>(fd), dbuf, sizeof(dbuf));
        if (nread <= 0) break;
        size_t pos = 0;
        while (pos + 19 <= static_cast<size_t>(nread)) {
            const uint16_t reclen = static_cast<uint16_t>(dbuf[pos + 16]) |
                                    (static_cast<uint16_t>(dbuf[pos + 17]) << 8);
            if (reclen < 19 || pos + reclen > static_cast<size_t>(nread)) break;
            const uint8_t dtype = dbuf[pos + 18];
            const char* name    = reinterpret_cast<const char*>(dbuf + pos + 19);
            if (!str_eq(name, ".") && !str_eq(name, "..")) {
                char row[76];
                size_t p = 0;
                p = fmt_str_cap(row, sizeof(row), p, (dtype == fipsos::DT_DIR) ? "[DIR] " : "[FIL] ");
                fmt_str_cap(row, sizeof(row), p, name);
                terminal_append_line(row);
                ++shown;
            }
            pos += reclen;
        }
    }
    fipsos::sys_close(static_cast<uint64_t>(fd));
    if (shown == 0) terminal_append_line("(directorio vacio)");
}

void cmd_cat_file(const char* path) noexcept {
    const int64_t fd = fipsos::sys_openat(fipsos::AT_FDCWD, path, fipsos::O_RDONLY, 0);
    if (fd < 0) {
        terminal_append_line("cat: no se pudo abrir archivo");
        return;
    }
    char buf[1024];
    const int64_t n = fipsos::sys_read(static_cast<uint64_t>(fd), buf, sizeof(buf) - 1);
    fipsos::sys_close(static_cast<uint64_t>(fd));
    if (n > 0) {
        append_text_block(buf, static_cast<size_t>(n));
    } else {
        terminal_append_line("(archivo vacio)");
    }
}

void print_cstr(const char* s) noexcept {
    fipsos::sys_write(fipsos::FD_STDOUT, s, str_len(s));
}

void log_term_serial(const char* cmdline) noexcept {
    fipsos::print_literal("[ui_terminal::exec] ");
    print_cstr(cmdline);
    fipsos::print_literal("\n");
}

} // namespace

void terminal_append_line(const char* line) noexcept {
    if (g_ui.term_line_count < CompositorState::kTermMaxLines) {
        set_cstr(g_ui.term_lines[g_ui.term_line_count], 76, line);
        g_ui.term_line_count += 1;
    } else {
        for (int i = 1; i < CompositorState::kTermMaxLines; ++i) {
            set_cstr(g_ui.term_lines[i - 1], 76, g_ui.term_lines[i]);
        }
        set_cstr(g_ui.term_lines[CompositorState::kTermMaxLines - 1], 76, line);
    }
    if (g_ui.term_line_count > kTermVisibleRows) {
        g_ui.term_scroll = g_ui.term_line_count - kTermVisibleRows;
    } else {
        g_ui.term_scroll = 0;
    }
}

void terminal_init() noexcept {
    set_cstr(g_ui.term_cwd, sizeof(g_ui.term_cwd), "/mnt/fat0");
    g_ui.term_input[0]   = '\0';
    g_ui.term_input_len  = 0;
    g_ui.term_line_count = 0;
    g_ui.term_scroll     = 0;
    terminal_append_line("FipSOs v10.17.0 Terminal Integrada (PTY /dev/ptmx | fips-cc | /mnt/fat0 | /mnt/ext2)");
    terminal_append_line("Escribe 'help' para comandos o 'lua'/'tcc'/'ls'/'theme'.");
}

void terminal_flush_keys() noexcept {
    if (g_ui.fb_fd < 0) return;
    for (int i = 0; i < 32; ++i) {
        if (fipsos::sys_ioctl(static_cast<uint64_t>(g_ui.fb_fd), fipsos::FB_IOCTL_POLL_KEY, 0ULL) <= 0) {
            break;
        }
    }
}

void terminal_scroll(int delta) noexcept {
    if (pty_term_is_active()) {
        pty_term_scroll(delta);
        return;
    }
    const int max_scroll = max_i(0, g_ui.term_line_count - kTermVisibleRows);
    g_ui.term_scroll = clamp_i(g_ui.term_scroll + delta, 0, max_scroll);
}

void terminal_exec_command(const char* cmdline) noexcept {
    char prompt_line[76];
    size_t pp = 0;
    pp = fmt_str_cap(prompt_line, sizeof(prompt_line), pp, "$ ");
    fmt_str_cap(prompt_line, sizeof(prompt_line), pp, cmdline);
    terminal_append_line(prompt_line);

    char work[96];
    set_cstr(work, sizeof(work), cmdline);
    const char* argv[16];
    int argc = 0;
    size_t i = 0;
    while (work[i] != '\0' && argc < 14) {
        while (work[i] == ' ' || work[i] == '\t') ++i;
        if (work[i] == '\0') break;
        argv[argc++] = work + i;
        while (work[i] != '\0' && work[i] != ' ' && work[i] != '\t') ++i;
        if (work[i] != '\0') work[i++] = '\0';
    }
    if (argc == 0) return;

    bool bg = (argc >= 2 && str_eq(argv[argc - 1], "&"));
    if (bg) --argc;

    const char* cmd = argv[0];
    log_term_serial(cmdline);

    if (str_eq(cmd, "help")) {
        terminal_append_line("Comandos: help, clear, pwd, cd <dir>, ls [dir], cat <arch>");
        terminal_append_line("  theme <aurora|slate>, savecfg, sensors, lua, tcc, uname, ps");
        return;
    }
    if (str_eq(cmd, "clear")) {
        g_ui.term_line_count = 0;
        g_ui.term_scroll     = 0;
        return;
    }
    if (str_eq(cmd, "pwd")) {
        terminal_append_line(g_ui.term_cwd);
        return;
    }
    if (str_eq(cmd, "cd")) {
        if (argc < 2) {
            set_cstr(g_ui.term_cwd, sizeof(g_ui.term_cwd), "/mnt/fat0");
        } else {
            char target[64];
            join_path(target, sizeof(target), g_ui.term_cwd, argv[1]);
            const int64_t dfd = fipsos::sys_openat(fipsos::AT_FDCWD, target, fipsos::O_RDONLY, 0);
            if (dfd >= 0) {
                fipsos::sys_close(static_cast<uint64_t>(dfd));
                set_cstr(g_ui.term_cwd, sizeof(g_ui.term_cwd), target);
            } else {
                terminal_append_line("cd: directorio invalido");
            }
        }
        return;
    }
    if (str_eq(cmd, "ls")) {
        char target[64];
        if (argc >= 2) join_path(target, sizeof(target), g_ui.term_cwd, argv[1]);
        else           set_cstr(target, sizeof(target), g_ui.term_cwd);
        cmd_ls_dir(target);
        return;
    }
    if (str_eq(cmd, "cat") && argc >= 2) {
        char target[64];
        join_path(target, sizeof(target), g_ui.term_cwd, argv[1]);
        cmd_cat_file(target);
        return;
    }
    if (str_eq(cmd, "sensors")) {
        cmd_cat_file("/sys/fipsos/hwmon");
        return;
    }
    if (str_eq(cmd, "theme")) {
        if (argc >= 2 && (str_eq(argv[1], "graphite") || str_eq(argv[1], "slate"))) g_ui.theme_id = 1U;
        else if (argc >= 2 && str_eq(argv[1], "light")) g_ui.theme_id = 2U;
        else if (argc >= 2 && (str_eq(argv[1], "sunset") || str_eq(argv[1], "aurora"))) g_ui.theme_id = 0U;
        else g_ui.theme_id = (g_ui.theme_id + 1U) % 3U;
        init_wallpaper_luts();
        save_desktop_config();
        terminal_append_line(g_ui.cfg_status);
        return;
    }
    if (str_eq(cmd, "savecfg")) {
        save_desktop_config();
        terminal_append_line(g_ui.cfg_status);
        return;
    }

    char prog[80];
    const char* run_argv[16];
    bool resolved = false;
    if (cmd[0] == '/' && file_exists_readable(cmd)) {
        set_cstr(prog, sizeof(prog), cmd);
        resolved = true;
    } else {
        join_path(prog, sizeof(prog), "/bin", cmd);
        if (file_exists_readable(prog)) {
            resolved = true;
        } else {
            size_t lp = str_len(prog);
            fmt_str_cap(prog, sizeof(prog), lp, ".elf");
            if (file_exists_readable(prog)) resolved = true;
        }
        if (!resolved) {
            join_path(prog, sizeof(prog), "/mnt/fat0", cmd);
            if (file_exists_readable(prog)) resolved = true;
        }
    }

    if (resolved) {
        run_argv[0] = prog;
        for (int a = 1; a < argc; ++a) run_argv[a] = argv[a];
        run_argv[argc] = nullptr;
    } else {
        set_cstr(prog, sizeof(prog), "/bin/busybox");
        run_argv[0] = prog;
        for (int a = 0; a < argc; ++a) run_argv[a + 1] = argv[a];
        run_argv[argc + 1] = nullptr;
    }

    if (bg) {
        const int64_t pid = fipsos::sys_fips_spawn(prog, run_argv, nullptr, fipsos::SPAWN_AUTO_REAP);
        terminal_append_line((pid > 0) ? "Proceso lanzado en segundo plano" : "Error al lanzar en segundo plano");
        refresh_kernel_telemetry();
        return;
    }

    const int64_t rc = exec_child_capturing(prog, run_argv, kTermLog, false);
    const int64_t lfd = fipsos::sys_openat(fipsos::AT_FDCWD, kTermLog, fipsos::O_RDONLY, 0);
    if (lfd >= 0) {
        char out[1024];
        const int64_t n = fipsos::sys_read(static_cast<uint64_t>(lfd), out, sizeof(out) - 1);
        fipsos::sys_close(static_cast<uint64_t>(lfd));
        if (n > 0) {
            append_text_block(out, static_cast<size_t>(n));
        } else if (rc != 0) {
            terminal_append_line("Comando finalizado con error");
        }
    }
    refresh_kernel_telemetry();
}

void terminal_clipboard_copy() noexcept {
    if (pty_term_is_active()) {
        char buf[128]{};
        const size_t n = pty_term_copy_last_line(buf, sizeof(buf));
        clipboard_set(buf, n);
    } else if (g_ui.term_input_len > 0) {
        clipboard_set_cstr(g_ui.term_input);
    } else if (g_ui.term_line_count > 0) {
        clipboard_set_cstr(g_ui.term_lines[g_ui.term_line_count - 1]);
    } else {
        clipboard_clear();
    }
    set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Terminal: copiado (Ctrl+Shift+C)");
}

void terminal_clipboard_paste() noexcept {
    size_t clen = 0;
    const char* clip = clipboard_get_logged(&clen);
    if (clip == nullptr || clen == 0) return;
    static char paste_buf[4096];
    size_t plen = 0;
    bool truncated = false;
    for (size_t i = 0; i < clen; ++i) {
        const uint8_t ch = static_cast<uint8_t>(clip[i]);
        char out_ch = 0;
        if (ch >= 0x20U && ch != 0x7FU) {
            out_ch = static_cast<char>(ch);
        } else if (ch == '\t' || ch == '\n') {
            out_ch = (ch == '\n' && !pty_term_is_active()) ? ' ' : static_cast<char>(ch);
        } else {
            continue;
        }
        if (plen + 1 >= sizeof(paste_buf)) { truncated = true; break; }
        paste_buf[plen++] = out_ch;
    }
    if (truncated) plen = clipboard_utf8_trim_len(paste_buf, plen);
    paste_buf[plen] = '\0';
    if (plen == 0) return;
    if (pty_term_is_active()) {
        pty_term_send_str(paste_buf);
    } else {
        for (size_t i = 0; i < plen; ++i) {
            if (g_ui.term_input_len + 1 < static_cast<int>(sizeof(g_ui.term_input))) {
                g_ui.term_input[g_ui.term_input_len++] = paste_buf[i];
                g_ui.term_input[g_ui.term_input_len] = '\0';
            }
        }
    }
    set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Terminal: pegado (Ctrl+Shift+V)");
}

void terminal_handle_key(uint8_t key) noexcept {
    if (pty_term_is_active()) {
        if (key == 0x03U) terminal_clipboard_copy(); // Keep PTY SIGINT as well.
        if (key == 0x16U) { // Ctrl+V: pegar en el PTY
            terminal_clipboard_paste();
            return;
        }
        if (key >= 0xa0U) {
            char utf8[] = {static_cast<char>(0xc0 | (key >> 6)), static_cast<char>(0x80 | (key & 63)), 0};
            pty_term_send_str(utf8);
        } else pty_term_send_key(key);
        return;
    }
    if (key == 0x03U) { // Ctrl+C (fallback sin PTY): copiar entrada/linea
        terminal_clipboard_copy();
        return;
    }
    if (key == 0x16U) { // Ctrl+V: pegar en la entrada
        terminal_clipboard_paste();
        return;
    }
    if (key == '\n' || key == '\r') {
        if (g_ui.term_input_len > 0) {
            char cmd[96];
            set_cstr(cmd, sizeof(cmd), g_ui.term_input);
            g_ui.term_input[0]  = '\0';
            g_ui.term_input_len = 0;
            terminal_exec_command(cmd);
        }
        return;
    }
    if (key == 0x08U || key == 0x7FU) {
        if (g_ui.term_input_len > 0) {
            g_ui.term_input_len -= 1;
            g_ui.term_input[g_ui.term_input_len] = '\0';
        }
        return;
    }
    if (key >= 0x20U && key < 0x7FU) {
        if (g_ui.term_input_len + 1 < static_cast<int>(sizeof(g_ui.term_input))) {
            g_ui.term_input[g_ui.term_input_len++] = static_cast<char>(key);
            g_ui.term_input[g_ui.term_input_len]   = '\0';
        }
    }
}

void draw_win_terminal(const FloatingWindow& w, bool focused) noexcept {
    if (pty_term_is_active()) {
        pty_term_draw(w, focused);
        return;
    }
    draw_window_chrome(w, focused);
    const int bx     = w.x + 14;
    const int by     = w.y + 42;
    const int bw     = w.w - 28;
    const int bh     = w.h - 118;
    const int clip_r = w.x + w.w - 14;

    fill_round_rect(bx, by, bw, bh, 7, 0x110C19);
    stroke_round_rect(bx, by, bw, bh, 7, 0x3A2C4D);

    const int start = clamp_i(g_ui.term_scroll, 0, max_i(0, g_ui.term_line_count - kTermVisibleRows));
    for (int r = 0; r < kTermVisibleRows; ++r) {
        const int idx = start + r;
        if (idx >= g_ui.term_line_count) break;
        const uint32_t col = (g_ui.term_lines[idx][0] == '$') ? 0xFBBF24 : 0xE2E8F0;
        draw_mono_text(g_ui.term_lines[idx], bx + 10, by + 10 + r * 17, col, clip_r - 8);
    }

    const int py = by + bh + 8;
    fill_round_rect(bx, py, bw, 28, 6, 0x1D1628);
    stroke_round_rect(bx, py, bw, 28, 6, focused ? 0xF59E0B : 0x3A2C4D);

    char prompt_buf[128];
    size_t p = 0;
    p = fmt_str_cap(prompt_buf, sizeof(prompt_buf), p, g_ui.term_cwd);
    p = fmt_str_cap(prompt_buf, sizeof(prompt_buf), p, "> ");
    p = fmt_str_cap(prompt_buf, sizeof(prompt_buf), p, g_ui.term_input);
    fmt_str_cap(prompt_buf, sizeof(prompt_buf), p, "_");
    draw_mono_text(prompt_buf, bx + 8, py + 10, 0xFEF3C7, clip_r - 6);

    const int btn_y = w.y + w.h - 34;
    draw_button(w.x + 14,  btn_y, 68,  24, "Ejecutar",           0x192B25, 0x34D399, 0xECFDF5);
    draw_button(w.x + 88,  btn_y, 68,  24, "Copiar",             0x291E3B, 0xF59E0B, 0xFEF3C7);
    draw_button(w.x + 162, btn_y, 64,  24, "Pegar",              0x1D2B44, 0x38BDF8, 0xE0F2FE);
    draw_button(w.x + 232, btn_y, 70,  24, "Limpiar",            0x251C36, 0x6E5690, 0xF8FAFC);
    draw_button(w.x + 308, btn_y, 58,  24, "Subir",              0x251C36, 0x5B4575, 0xE2E8F0);
    draw_button(w.x + 372, btn_y, 58,  24, "Bajar",              0x251C36, 0x5B4575, 0xE2E8F0);
    draw_button(w.x + 436, btn_y, 72,  24, "Tema",               0x291C3B, 0xA855F7, 0xF5F3FF);
    draw_button(w.x + 514, btn_y, 152, 24, "Guardar fipsos.cfg", 0x332416, 0xF59E0B, 0xFEF3C7);
}

bool terminal_handle_window_click(const FloatingWindow& w, int mx, int my) noexcept {
    const int btn_y = w.y + w.h - 34;
    if (pt_in_rect(mx, my, w.x + 14, btn_y, 68, 24)) {
        if (pty_term_is_active()) pty_term_send_key(0x03U);
        else                      terminal_handle_key('\n');
        return true;
    }
    if (pt_in_rect(mx, my, w.x + 88, btn_y, 68, 24)) {
        terminal_clipboard_copy();
        return true;
    }
    if (pt_in_rect(mx, my, w.x + 162, btn_y, 64, 24)) {
        terminal_clipboard_paste();
        return true;
    }
    if (pt_in_rect(mx, my, w.x + 232, btn_y, 70, 24)) {
        if (pty_term_is_active()) pty_term_clear();
        else                      terminal_exec_command("clear");
        return true;
    }
    if (pt_in_rect(mx, my, w.x + 308, btn_y, 58, 24)) {
        terminal_scroll(-4);
        return true;
    }
    if (pt_in_rect(mx, my, w.x + 372, btn_y, 58, 24)) {
        terminal_scroll(4);
        return true;
    }
    if (pt_in_rect(mx, my, w.x + 436, btn_y, 72, 24)) {
        toggle_desktop_theme();
        return true;
    }
    if (pt_in_rect(mx, my, w.x + 514, btn_y, 152, 24)) {
        save_desktop_config();
        return true;
    }
    return false;
}

} // namespace fipsos::ui
