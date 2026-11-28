#include "fipsos_wm.hpp"

namespace {

constexpr int kW = 280;
constexpr int kH = 356;

constexpr int kPadX = 14;
constexpr int kGap  = 8;
constexpr int kBtnW = 57;
constexpr int kBtnH = 54;
constexpr int kGridY = 100;

constexpr uint32_t kColBg        = 0x16111FU;
constexpr uint32_t kColDispBg    = 0x1D1628U;
constexpr uint32_t kColDispBdr   = 0x4C3966U;
constexpr uint32_t kColNumBg     = 0x241B33U;
constexpr uint32_t kColNumHover  = 0x36284CU;
constexpr uint32_t kColNumBdr    = 0x45355DU;
constexpr uint32_t kColOpBg      = 0x362417U;
constexpr uint32_t kColOpHover   = 0x4D321FU;
constexpr uint32_t kColOpBdr     = 0xF59E0BU;
constexpr uint32_t kColEqBg      = 0xD97706U;
constexpr uint32_t kColEqHover   = 0xF59E0BU;
constexpr uint32_t kColClrBg     = 0x401420U;
constexpr uint32_t kColClrHover  = 0x621B2EU;
constexpr uint32_t kColClrBdr    = 0xF43F5EU;
constexpr uint32_t kColText      = 0xF8FAFCU;
constexpr uint32_t kColSubText   = 0xFBBF24U;

constexpr char kButtons[16] = {
    '7', '8', '9', '/',
    '4', '5', '6', '*',
    '1', '2', '3', '-',
    'C', '0', '=', '+',
};

struct Glyph5x7 {
    char ch;
    uint8_t rows[7];
};

constexpr Glyph5x7 kFont[] = {
    {'0', {0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E}},
    {'1', {0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E}},
    {'2', {0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F}},
    {'3', {0x1F, 0x02, 0x04, 0x06, 0x01, 0x11, 0x0E}},
    {'4', {0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02}},
    {'5', {0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E}},
    {'6', {0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E}},
    {'7', {0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08}},
    {'8', {0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E}},
    {'9', {0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C}},
    {'+', {0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00}},
    {'-', {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00}},
    {'*', {0x00, 0x11, 0x0A, 0x1F, 0x0A, 0x11, 0x00}},
    {'/', {0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10}},
    {'=', {0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00}},
    {'C', {0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E}},
    {'E', {0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F}},
    {'R', {0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11}},
    {'O', {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E}},
    {'P', {0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10}},
    {'I', {0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E}},
    {'D', {0x1E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1E}},
    {':', {0x00, 0x04, 0x04, 0x00, 0x04, 0x04, 0x00}},
    {' ', {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
};

const uint8_t* find_glyph(char c) noexcept {
    for (const auto& g : kFont) {
        if (g.ch == c) return g.rows;
    }
    return kFont[sizeof(kFont) / sizeof(kFont[0]) - 1].rows;
}

void fill_rect(uint32_t* fb, uint32_t stride, int x, int y, int w, int h, uint32_t col) noexcept {
    for (int py = y; py < y + h; ++py) {
        if (py < 0 || py >= kH) continue;
        uint32_t* row = fb + py * stride;
        for (int px = x; px < x + w; ++px) {
            if (px >= 0 && px < kW) row[px] = col;
        }
    }
}

void draw_round_box(uint32_t* fb, uint32_t stride, int x, int y, int w, int h, uint32_t bg, uint32_t bdr) noexcept {
    fill_rect(fb, stride, x + 2, y, w - 4, h, bg);
    fill_rect(fb, stride, x, y + 2, w, h - 4, bg);
    fill_rect(fb, stride, x + 1, y + 1, w - 2, h - 2, bg);
    fill_rect(fb, stride, x + 2, y, w - 4, 1, bdr);
    fill_rect(fb, stride, x + 2, y + h - 1, w - 4, 1, bdr);
    fill_rect(fb, stride, x, y + 2, 1, h - 4, bdr);
    fill_rect(fb, stride, x + w - 1, y + 2, 1, h - 4, bdr);
}

void draw_glyph(uint32_t* fb, uint32_t stride, char c, int x, int y, int scale, uint32_t col) noexcept {
    const uint8_t* rows = find_glyph(c);
    for (int r = 0; r < 7; ++r) {
        for (int b = 0; b < 5; ++b) {
            if ((rows[r] & (1U << (4 - b))) != 0U) {
                fill_rect(fb, stride, x + b * scale, y + r * scale, scale, scale, col);
            }
        }
    }
}

int str_len_c(const char* s) noexcept {
    int n = 0;
    while (s[n] != '\0') ++n;
    return n;
}

void draw_str(uint32_t* fb, uint32_t stride, const char* s, int x, int y, int scale, uint32_t col) noexcept {
    const int adv = 6 * scale;
    for (int i = 0; s[i] != '\0'; ++i) {
        draw_glyph(fb, stride, s[i], x + i * adv, y, scale, col);
    }
}

void fmt_i64(int64_t val, char* out, int cap) noexcept {
    if (cap < 2) return;
    int pos = 0;
    uint64_t u = 0ULL;
    if (val < 0) {
        out[pos++] = '-';
        u = static_cast<uint64_t>(-(val + 1)) + 1ULL;
    } else {
        u = static_cast<uint64_t>(val);
    }
    char tmp[24];
    int n = 0;
    if (u == 0ULL) tmp[n++] = '0';
    else {
        while (u > 0ULL && n < 22) {
            tmp[n++] = static_cast<char>('0' + (u % 10ULL));
            u /= 10ULL;
        }
    }
    while (n > 0 && pos + 1 < cap) out[pos++] = tmp[--n];
    out[pos] = '\0';
}

struct CalcState {
    int64_t lhs;
    int64_t cur;
    char    op;
    bool    entering;
    bool    has_lhs;
    bool    err;
    char    expr[32];
    int     hover_btn;
    int     pressed_btn;
};

void set_expr(CalcState& st, const char* s) noexcept {
    int i = 0;
    while (i + 1 < 32 && s[i] != '\0') {
        st.expr[i] = s[i];
        ++i;
    }
    st.expr[i] = '\0';
}

void reset_calc(CalcState& st) noexcept {
    st.lhs = 0;
    st.cur = 0;
    st.op = '\0';
    st.entering = false;
    st.has_lhs = false;
    st.err = false;
    set_expr(st, "");
}

void apply_op(CalcState& st, int64_t a, char op, int64_t b) noexcept {
    int64_t res = b;
    if (op == '+') res = a + b;
    else if (op == '-') res = a - b;
    else if (op == '*') res = a * b;
    else if (op == '/') {
        if (b == 0) {
            st.err = true;
            st.cur = 0;
            set_expr(st, "ERR");
            return;
        }
        res = a / b;
    }
    char eb[32];
    fmt_i64(a, eb, 14);
    int p = str_len_c(eb);
    eb[p++] = ' ';
    eb[p++] = op;
    eb[p++] = ' ';
    fmt_i64(b, eb + p, 32 - p);
    set_expr(st, eb);

    fipsos::wm::log_str("[fips_calc.elf] EVAL: ");
    fipsos::wm::log_i64(a);
    char opbuf[4] = {' ', op, ' ', '\0'};
    fipsos::wm::log_str(opbuf);
    fipsos::wm::log_i64(b);
    fipsos::wm::log_str(" = ");
    fipsos::wm::log_i64(res);
    fipsos::wm::log_str("\n");

    st.cur = res;
    st.lhs = res;
}

void press_key(CalcState& st, char key) noexcept {
    if (key == 'C' || key == 'c') {
        reset_calc(st);
        return;
    }
    if (st.err) reset_calc(st);

    if (key >= '0' && key <= '9') {
        const int64_t d = static_cast<int64_t>(key - '0');
        if (!st.entering) {
            st.cur = d;
            st.entering = true;
        } else if (st.cur < 99999999LL && st.cur > -99999999LL) {
            st.cur = (st.cur >= 0) ? (st.cur * 10 + d) : (st.cur * 10 - d);
        }
        return;
    }
    if (key == '+' || key == '-' || key == '*' || key == '/') {
        if (st.has_lhs && st.op != '\0' && st.entering) {
            apply_op(st, st.lhs, st.op, st.cur);
        } else {
            st.lhs = st.cur;
            st.has_lhs = true;
        }
        st.op = key;
        st.entering = false;
        char eb[24];
        fmt_i64(st.lhs, eb, 20);
        const int p = str_len_c(eb);
        eb[p] = ' ';
        eb[p + 1] = key;
        eb[p + 2] = '\0';
        set_expr(st, eb);
        return;
    }
    if (key == '=' || key == '\n' || key == '\r') {
        if (st.has_lhs && st.op != '\0') {
            apply_op(st, st.lhs, st.op, st.cur);
            st.op = '\0';
            st.has_lhs = false;
            st.entering = false;
        }
    }
}

int hit_test_btn(int mx, int my) noexcept {
    for (int i = 0; i < 16; ++i) {
        const int col = i % 4;
        const int row = i / 4;
        const int bx = kPadX + col * (kBtnW + kGap);
        const int by = kGridY + row * (kBtnH + kGap);
        if (mx >= bx && mx < bx + kBtnW && my >= by && my < by + kBtnH) return i;
    }
    return -1;
}

void render_calc(uint32_t* fb, uint32_t stride, const CalcState& st, int64_t pid) noexcept {
    fill_rect(fb, stride, 0, 0, kW, kH, kColBg);
    draw_round_box(fb, stride, 14, 14, kW - 28, 72, kColDispBg, kColDispBdr);

    char hdr[24] = "PID:";
    fmt_i64(pid, hdr + 4, 20);
    draw_str(fb, stride, hdr, 22, 22, 1, 0x94A3B8U);
    if (st.expr[0] != '\0') {
        const int ew = str_len_c(st.expr) * 6;
        draw_str(fb, stride, st.expr, kW - 24 - ew, 22, 1, kColSubText);
    }

    char disp[24];
    if (st.err) {
        disp[0] = 'E'; disp[1] = 'R'; disp[2] = 'R'; disp[3] = '\0';
    } else {
        fmt_i64(st.cur, disp, sizeof(disp));
    }
    const int dw = str_len_c(disp) * 18;
    draw_str(fb, stride, disp, kW - 24 - dw, 46, 3, kColText);

    for (int i = 0; i < 16; ++i) {
        const int col = i % 4;
        const int row = i / 4;
        const int bx = kPadX + col * (kBtnW + kGap);
        const int by = kGridY + row * (kBtnH + kGap);
        const char ch = kButtons[i];
        const bool hov = (st.hover_btn == i);
        const bool prs = (st.pressed_btn == i);

        uint32_t bg = kColNumBg;
        uint32_t bdr = kColNumBdr;
        if (ch == 'C') {
            bg = (hov || prs) ? kColClrHover : kColClrBg;
            bdr = kColClrBdr;
        } else if (ch == '=') {
            bg = (hov || prs) ? kColEqHover : kColEqBg;
            bdr = 0xFBBF24U;
        } else if (col == 3) {
            bg = (hov || prs) ? kColOpHover : kColOpBg;
            bdr = kColOpBdr;
        } else if (hov || prs) {
            bg = kColNumHover;
            bdr = 0xF59E0BU;
        }
        draw_round_box(fb, stride, bx, by, kBtnW, kBtnH, bg, bdr);
        draw_glyph(fb, stride, ch, bx + (kBtnW - 10) / 2, by + (kBtnH - 14) / 2, 2, kColText);
    }
}

} // namespace

extern "C" void calc_main() noexcept {
    const int64_t pid = fipsos::wm::get_pid();
    FipsWindow* win = fips_win_create(kW, kH, "Calculadora FipSOs", 0xF59E0BU);
    if (win == nullptr) {
        fipsos::wm::log_str("[fips_calc.elf] Error conectando con servidor de ventanas\n");
        return;
    }

    uint32_t stride = 0U;
    uint32_t* fb = fips_win_framebuffer(win, &stride);
    CalcState st{};
    st.hover_btn = -1;
    st.pressed_btn = -1;
    reset_calc(st);

    render_calc(fb, stride, st, pid);
    fips_win_commit(win, 0, 0, kW, kH);

    fipsos::wm::log_str("[fips_calc.elf] PID=");
    fipsos::wm::log_i64(pid);
    fipsos::wm::log_str(" ventana externa lista\n");

    bool running = true;
    while (running) {
        bool dirty = false;
        FipsEvent ev{};
        while (true) {
            const int rc = fips_win_poll_event(win, &ev);
            if (rc < 0) {
                running = false;
                break;
            }
            if (rc == 0) break;
            if (ev.kind == FIPS_EV_CLOSE_REQ) {
                running = false;
                break;
            }
            if (ev.kind == FIPS_EV_MOUSE_MOVE) {
                const int nh = hit_test_btn(ev.x, ev.y);
                if (nh != st.hover_btn) {
                    st.hover_btn = nh;
                    dirty = true;
                }
            } else if (ev.kind == FIPS_EV_MOUSE_DOWN) {
                const int hit = hit_test_btn(ev.x, ev.y);
                st.hover_btn = hit;
                st.pressed_btn = hit;
                if (hit >= 0) press_key(st, kButtons[hit]);
                dirty = true;
            } else if (ev.kind == FIPS_EV_MOUSE_UP) {
                if (st.pressed_btn != -1) {
                    st.pressed_btn = -1;
                    dirty = true;
                }
            } else if (ev.kind == FIPS_EV_KEY_DOWN) {
                const uint8_t k = static_cast<uint8_t>(ev.code & 0xFFU);
                if (k == 0x1BU || k == 'q' || k == 'Q') {
                    running = false;
                    break;
                }
                press_key(st, static_cast<char>(k));
                dirty = true;
            }
        }
        if (dirty && running) {
            render_calc(fb, stride, st, pid);
            if (fips_win_commit(win, 0, 0, kW, kH) < 0) break;
        }
        fipsos::wm::sleep_ms(12);
    }

    fips_win_destroy(win);
    fipsos::wm::log_str("[fips_calc.elf] Cerrado limpiamente\n");
}

extern "C" [[noreturn]] __attribute__((naked, section(".text._start"))) void _start() noexcept {
    asm volatile(
        "andq $-16, %%rsp\n\t"
        "call calc_main\n\t"
        "xorl %%edi, %%edi\n\t"
        "movl $60, %%eax\n\t"
        "syscall\n\t"
        ::: "memory"
    );
}
