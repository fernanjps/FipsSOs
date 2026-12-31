#include "fipsos_wm.hpp"
#include "fipsos_abi.hpp"
#include "fips_editor_ui.hpp"
#include "fips_editor_run.hpp"

namespace {

using namespace fipsos::edui;

constexpr uint16_t kInitW = 540U;
constexpr uint16_t kInitH = 340U;
constexpr int      kMaxLines = 128;
constexpr int      kMaxCols  = 96;

struct EditorApp {
    FipsWindow* win;
    char path[256];
    char status[80];
    char lines[kMaxLines][kMaxCols];
    int  line_count;
    int  cur_row;
    int  cur_col;
    int  scroll_row;
    bool dirty;
};

EditorApp g_ed{};
fipsos::edrun::RunResult g_run{};
char      g_io_buf[kMaxLines * (kMaxCols + 1)]{};
char      g_clip_buf[FIPS_WM_CLIP_MAX + 1U]{};

size_t slen(const char* s) noexcept {
    if (s == nullptr) return 0;
    size_t n = 0;
    while (s[n] != '\0') ++n;
    return n;
}

bool seq(const char* a, const char* b) noexcept {
    if (a == nullptr || b == nullptr) return false;
    while (*a != '\0' && *b != '\0') {
        if (*a++ != *b++) return false;
    }
    return *a == *b;
}

void set_str(char* dst, size_t cap, const char* src) noexcept {
    if (cap == 0) return;
    size_t i = 0;
    if (src != nullptr) {
        while (src[i] != '\0' && i + 1 < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

size_t cat_str(char* dst, size_t cap, size_t pos, const char* src) noexcept {
    if (src == nullptr || pos >= cap) return pos;
    for (size_t i = 0; src[i] != '\0' && pos + 1 < cap; ++i) dst[pos++] = src[i];
    dst[pos] = '\0';
    return pos;
}

size_t cat_u32(char* dst, size_t cap, size_t pos, uint32_t v) noexcept {
    char tmp[16];
    size_t n = 0;
    if (v == 0U) tmp[n++] = '0';
    else while (v > 0U && n < sizeof(tmp)) { tmp[n++] = static_cast<char>('0' + (v % 10U)); v /= 10U; }
    while (n > 0 && pos + 1 < cap) dst[pos++] = tmp[--n];
    dst[pos] = '\0';
    return pos;
}

int visible_rows() noexcept {
    const int extra = g_run.has_output ? 26 : 0;
    const int vp_h = max_i(40, static_cast<int>(g_ed.win->height) - 96 - extra);
    return max_i(2, (vp_h - 12) / 16);
}

void clamp_scroll() noexcept {
    const int vr = visible_rows();
    if (g_ed.cur_row < g_ed.scroll_row) g_ed.scroll_row = g_ed.cur_row;
    else if (g_ed.cur_row >= g_ed.scroll_row + vr) g_ed.scroll_row = g_ed.cur_row - (vr - 1);
    if (g_ed.scroll_row < 0) g_ed.scroll_row = 0;
}

void ed_reset_document() noexcept {
    g_ed.path[0] = '\0';
    g_ed.line_count = 1;
    g_ed.lines[0][0] = '\0';
    g_ed.cur_row = 0;
    g_ed.cur_col = 0;
    g_ed.scroll_row = 0;
    g_ed.dirty = false;
}

bool ed_decode_file(size_t bytes) noexcept {
    int r = 0, c = 0;
    for (size_t i = 0; i < bytes; ++i) {
        const char ch = g_io_buf[i];
        if (ch == '\r' && i + 1 < bytes && g_io_buf[i + 1] == '\n') continue;
        if (ch == '\n') {
            if (r + 1 == kMaxLines) return false;
            g_ed.lines[r++][c] = '\0';
            c = 0;
        } else {
            if (c + 1 == kMaxCols || (static_cast<uint8_t>(ch) < 0x20U && ch != '\t')) return false;
            g_ed.lines[r][c++] = ch;
        }
    }
    g_ed.lines[r][c] = '\0';
    g_ed.line_count = r + 1;
    return true;
}

// Returns true when the file is absent and a new document can be initialized.
bool ed_open_file(const char* path) noexcept {
    const size_t len = slen(path);
    if (len == 0 || len >= sizeof(g_ed.path)) {
        set_str(g_ed.status, sizeof(g_ed.status), "Ruta vacia o demasiado larga");
        return false;
    }
    const int64_t fd = fipsos::sys_open(path, fipsos::O_RDONLY);
    if (fd == -2) {
        ed_reset_document();
        set_str(g_ed.path, sizeof(g_ed.path), path);
        set_str(g_ed.status, sizeof(g_ed.status), "Nuevo documento listo");
        return true;
    }
    if (fd < 0) {
        set_str(g_ed.status, sizeof(g_ed.status), "Error al abrir archivo");
        return false;
    }
    size_t bytes = 0;
    bool eof = false;
    while (bytes < sizeof(g_io_buf)) {
        const size_t remaining = sizeof(g_io_buf) - bytes;
        const int64_t n = fipsos::sys_read(fd, g_io_buf + bytes, remaining);
        if (n == -4) continue;
        if (n <= 0 || static_cast<uint64_t>(n) > remaining) {
            eof = n == 0;
            break;
        }
        bytes += static_cast<size_t>(n);
    }
    const int64_t closed = fipsos::sys_close(fd);
    if (!eof || closed < 0) {
        set_str(g_ed.status, sizeof(g_ed.status), bytes == sizeof(g_io_buf) ? "Archivo demasiado grande" : "Error de lectura");
        return false;
    }
    ed_reset_document();
    if (!ed_decode_file(bytes)) {
        g_ed.lines[0][0] = '\0';
        set_str(g_ed.status, sizeof(g_ed.status), "Archivo excede los limites de texto del editor");
        return false;
    }
    set_str(g_ed.path, sizeof(g_ed.path), path);
    set_str(g_ed.status, sizeof(g_ed.status), "Cargado");
    return false;
}

bool ed_save_file() noexcept {
    if (g_ed.path[0] == '\0') {
        set_str(g_ed.status, sizeof(g_ed.status), "No hay una ruta para guardar");
        return false;
    }
    size_t total = 0;
    for (int r = 0; r < g_ed.line_count; ++r) {
        const size_t len = slen(g_ed.lines[r]);
        for (size_t c = 0; c < len; ++c) g_io_buf[total++] = g_ed.lines[r][c];
        if (r + 1 < g_ed.line_count) g_io_buf[total++] = '\n';
    }

    const int64_t fd = fipsos::sys_openat(fipsos::AT_FDCWD, g_ed.path,
                                          fipsos::O_WRONLY | fipsos::O_CREAT | fipsos::O_TRUNC, 0644);
    if (fd < 0) {
        set_str(g_ed.status, sizeof(g_ed.status), (fd == -30) ? "Solo lectura (RO)" : "Error al guardar");
        return false;
    }
    size_t written = 0;
    while (written < total) {
        const size_t remaining = total - written;
        const int64_t n = fipsos::sys_write(fd, g_io_buf + written, remaining);
        if (n == -4) continue;
        if (n <= 0 || static_cast<uint64_t>(n) > remaining) break;
        written += static_cast<size_t>(n);
    }
    const int64_t closed = fipsos::sys_close(fd);
    if (written != total || closed < 0) {
        set_str(g_ed.status, sizeof(g_ed.status), "Error de escritura");
        return false;
    }
    g_ed.dirty = false;
    size_t p = cat_str(g_ed.status, sizeof(g_ed.status), 0, "Guardado OK (");
    p = cat_u32(g_ed.status, sizeof(g_ed.status), p, static_cast<uint32_t>(written));
    cat_str(g_ed.status, sizeof(g_ed.status), p, " B)");

    fips_log_str("[fips_editor.elf] SAVE path=");
    fips_log_str(g_ed.path);
    fips_log_str(" bytes=");
    fips_log_u64(written);
    fips_log_str("\n");
    return true;
}

const char* ed_default_directory() noexcept {
    const int64_t fd = fipsos::sys_open("/mnt/fat0", fipsos::O_RDONLY);
    if (fd < 0) return "/tmp";
    fipsos::sys_close(fd);
    return "/mnt/fat0";
}

void ed_new_file(const char* dir) noexcept {
    const char* base = (dir && dir[0]) ? dir : ed_default_directory();
    char cand[sizeof(g_ed.path)]{};
    const size_t bl = slen(base);
    constexpr char filename[] = "nota_v76.txt";
    const bool needs_slash = base[bl - 1] != '/';
    if (bl >= sizeof(cand) || bl + needs_slash + sizeof(filename) > sizeof(cand)) {
        set_str(g_ed.status, sizeof(g_ed.status), "Ruta de directorio demasiado larga");
        return;
    }
    size_t p = cat_str(cand, sizeof(cand), 0, base);
    if (needs_slash) p = cat_str(cand, sizeof(cand), p, "/");
    cat_str(cand, sizeof(cand), p, filename);
    if (!ed_open_file(cand)) return;
    set_str(g_ed.lines[0], kMaxCols, "FipSOs v10.17.1 Editor Externo");
    g_ed.cur_col = static_cast<int>(slen(g_ed.lines[0]));
    g_ed.scroll_row = 0;
    g_ed.dirty = true;
    set_str(g_ed.status, sizeof(g_ed.status), "Nuevo documento listo");
}

void ed_copy_line() noexcept {
    const char* ln = g_ed.lines[g_ed.cur_row];
    const size_t n = slen(ln);
    if (fips_clipboard_set(ln, n) == 0) {
        set_str(g_ed.status, sizeof(g_ed.status), "Copiado via IPC");
        fips_log_str("[fips_editor.elf] CLIP_SET text=");
        fips_log_str(ln);
        fips_log_str("\n");
    }
}

void ed_paste_clip() noexcept {
    const int n = fips_clipboard_get(g_clip_buf, sizeof(g_clip_buf));
    if (n < 0) return;
    char* ln = g_ed.lines[g_ed.cur_row];
    const int cur_len = static_cast<int>(slen(ln));
    int ins = 0;
    while (ins < n && cur_len + ins + 1 < kMaxCols) {
        const auto ch = static_cast<uint8_t>(g_clip_buf[ins]);
        if (ch < 0x20U && ch != '\t') break;
        ++ins;
    }
    if (ins > 0 && ins < n) {
        int start = ins - 1;
        int back = 0;
        while (start > 0 && back < 3 && (static_cast<uint8_t>(g_clip_buf[start]) & 0xC0U) == 0x80U) {
            --start; ++back;
        }
        const uint8_t lead = static_cast<uint8_t>(g_clip_buf[start]);
        const int exp = (lead & 0x80U) == 0U ? 1 : (lead & 0xE0U) == 0xC0U ? 2 :
                        (lead & 0xF0U) == 0xE0U ? 3 : (lead & 0xF8U) == 0xF0U ? 4 : 99;
        if (ins - start < exp) ins = start;
    }
    if (ins > 0) {
        for (int i = cur_len; i >= g_ed.cur_col; --i) ln[i + ins] = ln[i];
        for (int i = 0; i < ins; ++i) ln[g_ed.cur_col + i] = g_clip_buf[i];
        g_ed.cur_col += ins;
        g_ed.dirty = true;
        set_str(g_ed.status, sizeof(g_ed.status), "Pegado via IPC");
    }
    fips_log_str("[fips_editor.elf] CLIP_GET text=");
    fips_log_str(g_clip_buf);
    fips_log_str("\n");
}

void ed_compile_and_run() noexcept {
    g_run = {};
    if (g_ed.path[0] == '\0') {
        set_str(g_ed.path, sizeof(g_ed.path), "/tmp/user_app.c");
        g_ed.dirty = true;
    }
    if (g_ed.dirty && !ed_save_file()) return;
    fipsos::edrun::run_c_file(g_ed.path, &g_run);
    set_str(g_ed.status, sizeof(g_ed.status), g_run.ok ? "F5 OK" : "F5 Error");
    clamp_scroll();
}

void ed_handle_key(uint8_t key) noexcept {
    if (key == 0x85U) { ed_compile_and_run(); return; }
    if (key == 0x03U) { ed_copy_line(); return; }
    if (key == 0x16U) { ed_paste_clip(); return; }
    if (key == 0x13U) { ed_save_file(); return; }
    if (key == 0x80U || key == 0x81U) {
        g_ed.cur_row = clamp_i(g_ed.cur_row + (key == 0x80U ? -1 : 1), 0, g_ed.line_count - 1);
        g_ed.cur_col = min_i(g_ed.cur_col, static_cast<int>(slen(g_ed.lines[g_ed.cur_row])));
        clamp_scroll();
        return;
    }
    if (key == 0x82U) {
        const int len = static_cast<int>(slen(g_ed.lines[g_ed.cur_row]));
        if (g_ed.cur_col < len) g_ed.cur_col++;
        return;
    }
    if (key == 0x83U && g_ed.cur_col > 0) { g_ed.cur_col--; return; }

    if (key == '\n' || key == '\r') {
        if (g_ed.line_count < kMaxLines) {
            for (int r = g_ed.line_count; r > g_ed.cur_row + 1; --r) set_str(g_ed.lines[r], kMaxCols, g_ed.lines[r - 1]);
            g_ed.line_count++;
            set_str(g_ed.lines[g_ed.cur_row + 1], kMaxCols, &g_ed.lines[g_ed.cur_row][g_ed.cur_col]);
            g_ed.lines[g_ed.cur_row][g_ed.cur_col] = '\0';
            g_ed.cur_row++;
            g_ed.cur_col = 0;
            g_ed.dirty = true;
            clamp_scroll();
        }
        return;
    }
    if (key == 0x08U || key == 0x7FU) {
        if (g_ed.cur_col > 0) {
            char* ln = g_ed.lines[g_ed.cur_row];
            const int len = static_cast<int>(slen(ln));
            for (int i = g_ed.cur_col - 1; i < len; ++i) ln[i] = ln[i + 1];
            g_ed.cur_col--;
            g_ed.dirty = true;
        } else if (g_ed.cur_row > 0) {
            char* prev = g_ed.lines[g_ed.cur_row - 1];
            char* curr = g_ed.lines[g_ed.cur_row];
            const int pl = static_cast<int>(slen(prev));
            const int cl = static_cast<int>(slen(curr));
            if (pl + cl >= kMaxCols) return;
            for (int i = 0; i <= cl; ++i) prev[pl + i] = curr[i];
            for (int r = g_ed.cur_row; r + 1 < g_ed.line_count; ++r) set_str(g_ed.lines[r], kMaxCols, g_ed.lines[r + 1]);
            g_ed.line_count--;
            g_ed.cur_row--;
            g_ed.cur_col = pl;
            g_ed.dirty = true;
            clamp_scroll();
        }
        return;
    }
    if (key == '\t') { ed_handle_key(' '); ed_handle_key(' '); return; }
    if (key >= 0x20U && key <= 0x7EU) {
        char* ln = g_ed.lines[g_ed.cur_row];
        const int len = static_cast<int>(slen(ln));
        if (len + 1 < kMaxCols) {
            for (int i = len; i >= g_ed.cur_col; --i) ln[i + 1] = ln[i];
            ln[g_ed.cur_col] = static_cast<char>(key);
            g_ed.cur_col++;
            g_ed.dirty = true;
        }
    }
}

void ed_render() noexcept {
    uint32_t stride = 0;
    uint32_t* fb = fips_win_framebuffer(g_ed.win, &stride);
    if (fb == nullptr) return;
    const Canvas c{fb, static_cast<int>(g_ed.win->width), static_cast<int>(g_ed.win->height), static_cast<int>(stride)};

    fill_rect(c, 0, 0, c.w, c.h, 0x140E1EU);

    // Header bar
    const int pad = 10;
    const int cw = max_i(40, c.w - pad * 2);
    fill_rect(c, pad, 8, cw, 22, 0x1D1628U);
    stroke_rect(c, pad, 8, cw, 22, 0x3A2C4DU);
    char hdr[128]{};
    size_t hp = cat_str(hdr, sizeof(hdr), 0, g_ed.path);
    if (g_ed.dirty) hp = cat_str(hdr, sizeof(hdr), hp, " [*]");
    hp = cat_str(hdr, sizeof(hdr), hp, " | ");
    hp = cat_str(hdr, sizeof(hdr), hp, g_ed.status);
    hp = cat_str(hdr, sizeof(hdr), hp, " [");
    hp = cat_u32(hdr, sizeof(hdr), hp, g_ed.win->width);
    hp = cat_str(hdr, sizeof(hdr), hp, "x");
    hp = cat_u32(hdr, sizeof(hdr), hp, g_ed.win->height);
    cat_str(hdr, sizeof(hdr), hp, "]");
    draw_text(c, hdr, pad + 6, 15, g_ed.dirty ? 0xFBBF24U : 0xE9D5FFU, pad + cw - 6);

    // Text viewport
    const int vp_y = 36;
    const int out_h = g_run.has_output ? 26 : 0;
    const int vp_h = max_i(40, c.h - 76 - out_h);
    fill_rect(c, pad, vp_y, cw, vp_h, 0x0F0A17U);
    stroke_rect(c, pad, vp_y, cw, vp_h, 0x3A2C4DU);

    const int vr = visible_rows();
    for (int row = 0; row < vr; ++row) {
        const int idx = g_ed.scroll_row + row;
        if (idx >= g_ed.line_count) break;
        const int ry = vp_y + 6 + row * 16;
        if (ry + 14 > vp_y + vp_h) break;
        if (idx == g_ed.cur_row) fill_rect(c, pad + 3, ry - 1, cw - 6, 14, 0x231934U);
        char lnum[8]{};
        const uint32_t ln = static_cast<uint32_t>(idx + 1);
        lnum[0] = static_cast<char>('0' + ((ln / 10U) % 10U));
        lnum[1] = static_cast<char>('0' + (ln % 10U));
        lnum[2] = '\0';
        draw_text(c, lnum, pad + 6, ry + 2, 0x8E83A6U, pad + 26);
        draw_text(c, g_ed.lines[idx], pad + 30, ry + 2, 0xF1F5F9U, pad + cw - 6);
        if (idx == g_ed.cur_row) {
            const int cur_x = pad + 30 + g_ed.cur_col * 8;
            if (cur_x + 7 < pad + cw - 4) fill_rect(c, cur_x, ry + 11, 7, 2, 0xFBBF24U);
        }
    }

    if (g_run.has_output) {
        const int oy = vp_y + vp_h + 4;
        fill_rect(c, pad, oy, cw, 20, g_run.ok ? 0x10281EU : 0x2D131AU);
        stroke_rect(c, pad, oy, cw, 20, g_run.ok ? 0x34D399U : 0xF87171U);
        draw_text(c, g_run.text, pad + 6, oy + 6, g_run.ok ? 0xA7F3D0U : 0xFECACAU, pad + cw - 6);
    }

    // Bottom toolbar (adaptive width)
    const int by = c.h - 32;
    const int bw = max_i(42, (cw - 30) / 7);
    const char* labels[7] = {"Nuevo", "Guardar", "Run F5", "Copiar", "Pegar", "Subir", "Bajar"};
    const uint32_t bgs[7]  = {0x251C36U, 0x192B25U, 0x1D2B44U, 0x291E3BU, 0x291E3BU, 0x251C36U, 0x251C36U};
    const uint32_t brds[7] = {0x6E5690U, 0x34D399U, 0x38BDF8U, 0xF59E0BU, 0x38BDF8U, 0x5B4575U, 0x5B4575U};
    for (int i = 0; i < 7; ++i) {
        draw_button(c, pad + i * (bw + 5), by, bw, 24, labels[i], bgs[i], brds[i], 0xF8FAFCU);
    }
}

void ed_handle_click(int mx, int my) noexcept {
    const int pad = 10;
    const int cw = max_i(40, static_cast<int>(g_ed.win->width) - pad * 2);
    const int by = static_cast<int>(g_ed.win->height) - 32;
    const int bw = max_i(42, (cw - 30) / 7);
    for (int i = 0; i < 7; ++i) {
        if (pt_in_rect(mx, my, pad + i * (bw + 5), by, bw, 24)) {
            if (i == 0)      ed_new_file(nullptr);
            else if (i == 1) ed_save_file();
            else if (i == 2) ed_compile_and_run();
            else if (i == 3) ed_copy_line();
            else if (i == 4) ed_paste_clip();
            else if (i == 5) { g_ed.scroll_row = max_i(0, g_ed.scroll_row - 4); }
            else             { g_ed.scroll_row = min_i(max_i(0, g_ed.line_count - 1), g_ed.scroll_row + 4); }
            return;
        }
    }
    const int vp_y = 36;
    const int out_h = g_run.has_output ? 26 : 0;
    const int vp_h = max_i(40, static_cast<int>(g_ed.win->height) - 76 - out_h);
    if (pt_in_rect(mx, my, pad, vp_y, cw, vp_h)) {
        const int idx = g_ed.scroll_row + (my - (vp_y + 6)) / 16;
        if (idx >= 0 && idx < g_ed.line_count) {
            g_ed.cur_row = idx;
            g_ed.cur_col = clamp_i((mx - (pad + 30)) / 8, 0, static_cast<int>(slen(g_ed.lines[idx])));
        }
    }
}

} // namespace

extern "C" int editor_main(int argc, char** argv) noexcept {
    const int64_t pid = fips_get_pid();
    g_ed.win = fips_win_create(kInitW, kInitH, "Editor FipSOs (IPC v2)", 0xFBBF24U);
    if (g_ed.win == nullptr) {
        fips_log_str("[fips_editor.elf] Error conectando con servidor IPC\n");
        return 1;
    }

    ed_reset_document();
    if (argc > 2 && seq(argv[1], "--new")) {
        ed_new_file(argv[2]);
    } else if (argc > 1 && argv[1][0] != '\0') {
        ed_open_file(argv[1]);
    } else {
        ed_open_file(seq(ed_default_directory(), "/tmp") ? "/tmp/nota.txt" : "/mnt/fat0/nota.txt");
    }

    ed_render();
    fips_win_commit(g_ed.win, 0, 0, g_ed.win->width, g_ed.win->height);

    fips_log_str("[fips_editor.elf] PID=");
    fips_log_i64(pid);
    fips_log_str(" ventana lista path=");
    fips_log_str(g_ed.path);
    fips_log_str("\n");

    bool running = true;
    while (running) {
        bool dirty = false;
        FipsEvent ev{};
        while (true) {
            const int rc = fips_win_poll_event(g_ed.win, &ev);
            if (rc < 0) { running = false; break; }
            if (rc == 0) break;
            if (ev.kind == FIPS_EV_CLOSE_REQ) { running = false; break; }
            if (ev.kind == FIPS_EV_CONFIGURE) {
                const uint16_t nw = static_cast<uint16_t>(ev.x);
                const uint16_t nh = static_cast<uint16_t>(ev.y);
                if (fips_win_resize(g_ed.win, nw, nh) == 0) {
                    clamp_scroll();
                    dirty = true;
                    fips_log_str("[fips_editor.elf] RESIZE ");
                    fips_log_u64(nw);
                    fips_log_str("x");
                    fips_log_u64(nh);
                    fips_log_str(" OK\n");
                }
            } else if (ev.kind == FIPS_EV_KEY_DOWN) {
                ed_handle_key(static_cast<uint8_t>(ev.code & 0xFFU));
                dirty = true;
            } else if (ev.kind == FIPS_EV_MOUSE_DOWN) {
                ed_handle_click(ev.x, ev.y);
                dirty = true;
            }
        }
        if (!running) break;
        if (dirty) {
            ed_render();
            if (fips_win_commit(g_ed.win, 0, 0, g_ed.win->width, g_ed.win->height) < 0) break;
        }
        fips_sleep_ms(12);
    }

    fips_win_destroy(g_ed.win);
    fips_log_str("[fips_editor.elf] Cerrado limpiamente\n");
    return 0;
}

extern "C" [[noreturn]] __attribute__((naked, section(".text._start"))) void _start() noexcept {
    asm volatile(
        "movq (%%rsp), %%rdi\n\t"
        "leaq 8(%%rsp), %%rsi\n\t"
        "andq $-16, %%rsp\n\t"
        "call editor_main\n\t"
        "movl %%eax, %%edi\n\t"
        "movl $60, %%eax\n\t"
        "syscall\n\t"
        ::: "memory"
    );
}
