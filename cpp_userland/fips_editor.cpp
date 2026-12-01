#include "fipsos_wm.hpp"
#include "fipsos_abi.hpp"
#include "fips_editor_ui.hpp"

namespace {

using namespace fipsos::edui;

constexpr uint16_t kInitW = 540U;
constexpr uint16_t kInitH = 340U;
constexpr int      kMaxLines = 128;
constexpr int      kMaxCols  = 96;

struct EditorApp {
    FipsWindow* win;
    char path[128];
    char status[80];
    char lines[kMaxLines][kMaxCols];
    int  line_count;
    int  cur_row;
    int  cur_col;
    int  scroll_row;
    bool dirty;
};

EditorApp g_ed{};
char      g_io_buf[12288]{};
char      g_clip_buf[4065]{};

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
    const int vp_h = max_i(40, static_cast<int>(g_ed.win->height) - 96);
    return max_i(2, (vp_h - 12) / 16);
}

void clamp_scroll() noexcept {
    const int vr = visible_rows();
    if (g_ed.cur_row < g_ed.scroll_row) g_ed.scroll_row = g_ed.cur_row;
    else if (g_ed.cur_row >= g_ed.scroll_row + vr) g_ed.scroll_row = g_ed.cur_row - (vr - 1);
    if (g_ed.scroll_row < 0) g_ed.scroll_row = 0;
}

void ed_open_file(const char* path) noexcept {
    set_str(g_ed.path, sizeof(g_ed.path), (path && path[0]) ? path : "/mnt/fat0/nota.txt");
    g_ed.line_count = 1;
    g_ed.lines[0][0] = '\0';
    g_ed.cur_row = 0;
    g_ed.cur_col = 0;
    g_ed.scroll_row = 0;
    g_ed.dirty = false;

    const int64_t fd = fipsos::sys_open(g_ed.path, fipsos::O_RDONLY);
    if (fd >= 0) {
        const int64_t n = fipsos::sys_read(static_cast<uint64_t>(fd), g_io_buf, sizeof(g_io_buf) - 1U);
        fipsos::sys_close(static_cast<uint64_t>(fd));
        if (n > 0) {
            int r = 0, c = 0;
            for (int64_t i = 0; i < n && r < kMaxLines; ++i) {
                const char ch = g_io_buf[i];
                if (ch == '\r') continue;
                if (ch == '\n') {
                    g_ed.lines[r][c] = '\0';
                    if (r + 1 < kMaxLines) { r++; c = 0; g_ed.lines[r][0] = '\0'; }
                    else break;
                } else if (c + 1 < kMaxCols && static_cast<uint8_t>(ch) >= 0x20U) {
                    g_ed.lines[r][c++] = ch;
                }
            }
            g_ed.lines[r][c] = '\0';
            g_ed.line_count = r + 1;
        }
        size_t p = cat_str(g_ed.status, sizeof(g_ed.status), 0, "Cargado: ");
        cat_str(g_ed.status, sizeof(g_ed.status), p, g_ed.path);
    } else {
        size_t p = cat_str(g_ed.status, sizeof(g_ed.status), 0, "Nuevo: ");
        cat_str(g_ed.status, sizeof(g_ed.status), p, g_ed.path);
    }
}

void ed_save_file() noexcept {
    size_t total = 0;
    for (int r = 0; r < g_ed.line_count; ++r) {
        const size_t len = slen(g_ed.lines[r]);
        for (size_t c = 0; c < len && total + 2 < sizeof(g_io_buf); ++c) g_io_buf[total++] = g_ed.lines[r][c];
        if (r + 1 < g_ed.line_count && total + 2 < sizeof(g_io_buf)) g_io_buf[total++] = '\n';
    }
    if (total > 0 && g_io_buf[total - 1] != '\n' && total + 1 < sizeof(g_io_buf)) g_io_buf[total++] = '\n';

    const int64_t fd = fipsos::sys_openat(fipsos::AT_FDCWD, g_ed.path,
                                          fipsos::O_WRONLY | fipsos::O_CREAT | fipsos::O_TRUNC, 0644);
    if (fd < 0) {
        set_str(g_ed.status, sizeof(g_ed.status), "Error al guardar");
        return;
    }
    const int64_t wr = (total > 0) ? fipsos::sys_write(static_cast<uint64_t>(fd), g_io_buf, total) : 0;
    fipsos::sys_close(static_cast<uint64_t>(fd));
    if (wr < 0) {
        set_str(g_ed.status, sizeof(g_ed.status), "Error de escritura");
        return;
    }
    g_ed.dirty = false;
    size_t p = cat_str(g_ed.status, sizeof(g_ed.status), 0, "Guardado OK (");
    p = cat_u32(g_ed.status, sizeof(g_ed.status), p, static_cast<uint32_t>(wr));
    cat_str(g_ed.status, sizeof(g_ed.status), p, " B)");

    fips_log_str("[fips_editor.elf] SAVE path=");
    fips_log_str(g_ed.path);
    fips_log_str(" bytes=");
    fips_log_i64(wr);
    fips_log_str("\n");
}

void ed_new_file(const char* dir) noexcept {
    const char* base = (dir && dir[0]) ? dir : "/mnt/fat0";
    char cand[128]{};
    const size_t bl = slen(base);
    size_t p = cat_str(cand, sizeof(cand), 0, base);
    if (bl > 0 && base[bl - 1] != '/') p = cat_str(cand, sizeof(cand), p, "/");
    cat_str(cand, sizeof(cand), p, "nota_v76.txt");
    set_str(g_ed.path, sizeof(g_ed.path), cand);
    set_str(g_ed.lines[0], kMaxCols, "FipSOs v7.6 Editor Externo");
    g_ed.line_count = 1;
    g_ed.cur_row = 0;
    g_ed.cur_col = static_cast<int>(slen(g_ed.lines[0]));
    g_ed.scroll_row = 0;
    g_ed.dirty = true;
    set_str(g_ed.status, sizeof(g_ed.status), "Nuevo documento listo");
}

void ed_copy_line() noexcept {
    const char* ln = g_ed.lines[g_ed.cur_row];
    const uint32_t n = static_cast<uint32_t>(slen(ln));
    if (fips_clipboard_set(g_ed.win, ln, n) == 0) {
        set_str(g_ed.status, sizeof(g_ed.status), "Copiado via IPC");
        fips_log_str("[fips_editor.elf] CLIP_SET text=");
        fips_log_str(ln);
        fips_log_str("\n");
    }
}

void ed_paste_clip() noexcept {
    const int n = fips_clipboard_get(g_ed.win, g_clip_buf, sizeof(g_clip_buf));
    if (n < 0) return;
    char* ln = g_ed.lines[g_ed.cur_row];
    const int cur_len = static_cast<int>(slen(ln));
    int ins = 0;
    while (ins < n && g_clip_buf[ins] != '\n' && g_clip_buf[ins] != '\r' &&
           cur_len + ins + 1 < kMaxCols) {
        ++ins;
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

void ed_handle_key(uint8_t key) noexcept {
    if (key == 0x03U) { ed_copy_line(); return; }
    if (key == 0x16U) { ed_paste_clip(); return; }
    if (key == 0x13U) { ed_save_file(); return; }
    if (key == 0x80U && g_ed.cur_row > 0) { g_ed.cur_row--; clamp_scroll(); return; }
    if (key == 0x81U && g_ed.cur_row + 1 < g_ed.line_count) { g_ed.cur_row++; clamp_scroll(); return; }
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
            const int cn = min_i(cl, (kMaxCols - 1) - pl);
            for (int i = 0; i < cn; ++i) prev[pl + i] = curr[i];
            prev[pl + cn] = '\0';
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
    const int vp_h = max_i(40, c.h - 76);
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

    // Bottom toolbar (adaptive width)
    const int by = c.h - 32;
    const int bw = max_i(48, (cw - 25) / 6);
    const char* labels[6] = {"Nuevo", "Guardar", "Copiar", "Pegar", "Subir", "Bajar"};
    const uint32_t bgs[6]  = {0x251C36U, 0x192B25U, 0x291E3BU, 0x291E3BU, 0x251C36U, 0x251C36U};
    const uint32_t brds[6] = {0x6E5690U, 0x34D399U, 0xF59E0BU, 0x38BDF8U, 0x5B4575U, 0x5B4575U};
    for (int i = 0; i < 6; ++i) {
        draw_button(c, pad + i * (bw + 5), by, bw, 24, labels[i], bgs[i], brds[i], 0xF8FAFCU);
    }
}

void ed_handle_click(int mx, int my) noexcept {
    const int pad = 10;
    const int cw = max_i(40, static_cast<int>(g_ed.win->width) - pad * 2);
    const int by = static_cast<int>(g_ed.win->height) - 32;
    const int bw = max_i(48, (cw - 25) / 6);
    for (int i = 0; i < 6; ++i) {
        if (pt_in_rect(mx, my, pad + i * (bw + 5), by, bw, 24)) {
            if (i == 0)      ed_new_file("/mnt/fat0");
            else if (i == 1) ed_save_file();
            else if (i == 2) ed_copy_line();
            else if (i == 3) ed_paste_clip();
            else if (i == 4) { g_ed.scroll_row = max_i(0, g_ed.scroll_row - 4); }
            else             { g_ed.scroll_row = min_i(max_i(0, g_ed.line_count - 1), g_ed.scroll_row + 4); }
            return;
        }
    }
    const int vp_y = 36;
    const int vp_h = max_i(40, static_cast<int>(g_ed.win->height) - 76);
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

    if (argc > 2 && seq(argv[1], "--new")) {
        ed_new_file(argv[2]);
    } else if (argc > 1 && argv[1][0] != '\0') {
        ed_open_file(argv[1]);
    } else {
        ed_open_file("/mnt/fat0/nota.txt");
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
