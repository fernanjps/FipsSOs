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

struct CalcBtn {
    char ch;
    int x;
    int y;
    int w;
    int h;
    bool is_op;
};

constexpr int kBtnCount = 17;
constexpr CalcBtn kButtons[kBtnCount] = {
    {'7', kPadX + 0 * (kBtnW + kGap), kGridY + 0 * (kBtnH + kGap), kBtnW, kBtnH, false},
    {'8', kPadX + 1 * (kBtnW + kGap), kGridY + 0 * (kBtnH + kGap), kBtnW, kBtnH, false},
    {'9', kPadX + 2 * (kBtnW + kGap), kGridY + 0 * (kBtnH + kGap), kBtnW, kBtnH, false},
    {'/', kPadX + 3 * (kBtnW + kGap), kGridY + 0 * (kBtnH + kGap), kBtnW, kBtnH, true},
    {'4', kPadX + 0 * (kBtnW + kGap), kGridY + 1 * (kBtnH + kGap), kBtnW, kBtnH, false},
    {'5', kPadX + 1 * (kBtnW + kGap), kGridY + 1 * (kBtnH + kGap), kBtnW, kBtnH, false},
    {'6', kPadX + 2 * (kBtnW + kGap), kGridY + 1 * (kBtnH + kGap), kBtnW, kBtnH, false},
    {'*', kPadX + 3 * (kBtnW + kGap), kGridY + 1 * (kBtnH + kGap), kBtnW, kBtnH, true},
    {'1', kPadX + 0 * (kBtnW + kGap), kGridY + 2 * (kBtnH + kGap), kBtnW, kBtnH, false},
    {'2', kPadX + 1 * (kBtnW + kGap), kGridY + 2 * (kBtnH + kGap), kBtnW, kBtnH, false},
    {'3', kPadX + 2 * (kBtnW + kGap), kGridY + 2 * (kBtnH + kGap), kBtnW, kBtnH, false},
    {'-', kPadX + 3 * (kBtnW + kGap), kGridY + 2 * (kBtnH + kGap), kBtnW, kBtnH, true},
    {'C', 14,                         kGridY + 3 * (kBtnH + kGap), 37,    kBtnH, false},
    {'0', 57,                         kGridY + 3 * (kBtnH + kGap), 37,    kBtnH, false},
    {'.', 100,                        kGridY + 3 * (kBtnH + kGap), 36,    kBtnH, false},
    {'=', kPadX + 2 * (kBtnW + kGap), kGridY + 3 * (kBtnH + kGap), kBtnW, kBtnH, false},
    {'+', kPadX + 3 * (kBtnW + kGap), kGridY + 3 * (kBtnH + kGap), kBtnW, kBtnH, true},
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
    {'.', {0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C}},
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

void copy_cstr(char* dst, int cap, const char* src) noexcept {
    int i = 0;
    while (i + 1 < cap && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

void draw_str(uint32_t* fb, uint32_t stride, const char* s, int x, int y, int scale, uint32_t col) noexcept {
    const int adv = 6 * scale;
    for (int i = 0; s[i] != '\0'; ++i) {
        draw_glyph(fb, stride, s[i], x + i * adv, y, scale, col);
    }
}

void fmt_u64(uint64_t u, char* out, int cap) noexcept {
    if (cap < 2) return;
    char tmp[24];
    int n = 0;
    if (u == 0ULL) tmp[n++] = '0';
    else {
        while (u > 0ULL && n < 22) {
            tmp[n++] = static_cast<char>('0' + (u % 10ULL));
            u /= 10ULL;
        }
    }
    int pos = 0;
    while (n > 0 && pos + 1 < cap) out[pos++] = tmp[--n];
    out[pos] = '\0';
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
    fmt_u64(u, out + pos, cap - pos);
}

void fmt_double(double val, char* out, int cap) noexcept {
    if (cap < 4) return;
    if (val != val || val > 1e12 || val < -1e12) {
        copy_cstr(out, cap, "ERR");
        return;
    }
    if (val > -5e-10 && val < 5e-10) {
        out[0] = '0';
        out[1] = '\0';
        return;
    }
    int pos = 0;
    if (val < 0.0) {
        out[pos++] = '-';
        val = -val;
    }
    constexpr uint64_t kScale = 1000000ULL;
    const uint64_t scaled = static_cast<uint64_t>(val * 1000000.0 + 0.5);
    const uint64_t int_part = scaled / kScale;
    const uint64_t frac_part = scaled % kScale;

    fmt_u64(int_part, out + pos, cap - pos);
    pos = str_len_c(out);
    if (frac_part == 0ULL || pos + 2 >= cap) return;

    char fbuf[8];
    uint64_t rem = frac_part;
    for (int i = 5; i >= 0; --i) {
        fbuf[i] = static_cast<char>('0' + (rem % 10ULL));
        rem /= 10ULL;
    }
    int flen = 6;
    while (flen > 0 && fbuf[flen - 1] == '0') --flen;
    if (flen <= 0) return;

    out[pos++] = '.';
    for (int i = 0; i < flen && pos + 1 < cap; ++i) {
        out[pos++] = fbuf[i];
    }
    out[pos] = '\0';
}

double parse_double(const char* s) noexcept {
    int i = 0;
    double sign = 1.0;
    if (s[i] == '-') {
        sign = -1.0;
        ++i;
    }
    double val = 0.0;
    while (s[i] >= '0' && s[i] <= '9') {
        val = val * 10.0 + static_cast<double>(s[i] - '0');
        ++i;
    }
    if (s[i] == '.') {
        ++i;
        double place = 0.1;
        while (s[i] >= '0' && s[i] <= '9') {
            val += static_cast<double>(s[i] - '0') * place;
            place *= 0.1;
            ++i;
        }
    }
    return sign * val;
}

struct CalcState {
    double lhs;
    double cur;
    char   op;
    bool   entering;
    bool   has_lhs;
    bool   has_dot;
    bool   err;
    char   input[20];
    int    input_len;
    char   expr[36];
    int    hover_btn;
    int    pressed_btn;
};

void set_input_from_cur(CalcState& st) noexcept {
    fmt_double(st.cur, st.input, sizeof(st.input));
    st.input_len = str_len_c(st.input);
    st.has_dot = false;
    for (int i = 0; i < st.input_len; ++i) {
        if (st.input[i] == '.') st.has_dot = true;
    }
}

void reset_calc(CalcState& st) noexcept {
    st.lhs = 0.0;
    st.cur = 0.0;
    st.op = '\0';
    st.entering = false;
    st.has_lhs = false;
    st.has_dot = false;
    st.err = false;
    copy_cstr(st.input, sizeof(st.input), "0");
    st.input_len = 1;
    copy_cstr(st.expr, sizeof(st.expr), "");
}

void apply_op(CalcState& st, double a, char op, double b) noexcept {
    double res = b;
    if (op == '+') res = a + b;
    else if (op == '-') res = a - b;
    else if (op == '*') res = a * b;
    else if (op == '/') {
        if (b > -1e-15 && b < 1e-15) {
            st.err = true;
            st.cur = 0.0;
            copy_cstr(st.expr, sizeof(st.expr), "ERR");
            return;
        }
        res = a / b;
    }
    if (res != res || res > 1e12 || res < -1e12) {
        st.err = true;
        st.cur = 0.0;
        copy_cstr(st.expr, sizeof(st.expr), "ERR");
        return;
    }

    char sa[20], sb[20], sr[24];
    fmt_double(a, sa, sizeof(sa));
    fmt_double(b, sb, sizeof(sb));
    fmt_double(res, sr, sizeof(sr));

    char eb[36];
    copy_cstr(eb, 16, sa);
    int p = str_len_c(eb);
    if (p + 3 < 36) {
        eb[p++] = ' ';
        eb[p++] = op;
        eb[p++] = ' ';
        eb[p] = '\0';
        copy_cstr(eb + p, 36 - p, sb);
    }
    copy_cstr(st.expr, sizeof(st.expr), eb);

    char log_line[96];
    copy_cstr(log_line, sizeof(log_line), "[fips_calc.elf] EVAL: ");
    int lp = str_len_c(log_line);
    copy_cstr(log_line + lp, sizeof(log_line) - lp, sa);
    lp = str_len_c(log_line);
    if (lp + 3 < 96) {
        log_line[lp++] = ' ';
        log_line[lp++] = op;
        log_line[lp++] = ' ';
        log_line[lp] = '\0';
    }
    copy_cstr(log_line + lp, sizeof(log_line) - lp, sb);
    lp = str_len_c(log_line);
    copy_cstr(log_line + lp, sizeof(log_line) - lp, " = ");
    lp = str_len_c(log_line);
    copy_cstr(log_line + lp, sizeof(log_line) - lp, sr);
    lp = str_len_c(log_line);
    copy_cstr(log_line + lp, sizeof(log_line) - lp, "\n");
    fipsos::wm::log_str(log_line);

    st.cur = res;
    st.lhs = res;
    set_input_from_cur(st);
}

void press_key(CalcState& st, char key) noexcept {
    if (key == 'C' || key == 'c') {
        reset_calc(st);
        return;
    }
    if (st.err) reset_calc(st);

    if (key == '.' || key == ',') {
        if (!st.entering) {
            copy_cstr(st.input, sizeof(st.input), "0.");
            st.input_len = 2;
            st.has_dot = true;
            st.entering = true;
            st.cur = 0.0;
        } else if (!st.has_dot && st.input_len + 1 < 15) {
            st.input[st.input_len++] = '.';
            st.input[st.input_len] = '\0';
            st.has_dot = true;
        }
        return;
    }
    if (key == 0x08 || key == 0x7F) {
        if (st.entering && st.input_len > 0) {
            if (st.input[st.input_len - 1] == '.') st.has_dot = false;
            st.input[--st.input_len] = '\0';
            if (st.input_len == 0) {
                copy_cstr(st.input, sizeof(st.input), "0");
                st.input_len = 1;
                st.entering = false;
            }
            st.cur = parse_double(st.input);
        }
        return;
    }
    if (key >= '0' && key <= '9') {
        if (!st.entering) {
            st.input[0] = key;
            st.input[1] = '\0';
            st.input_len = 1;
            st.has_dot = false;
            st.entering = true;
        } else if (st.input_len == 1 && st.input[0] == '0' && !st.has_dot) {
            st.input[0] = key;
        } else if (st.input_len < 14) {
            st.input[st.input_len++] = key;
            st.input[st.input_len] = '\0';
        }
        st.cur = parse_double(st.input);
        return;
    }
    if (key == '+' || key == '-' || key == '*' || key == '/') {
        if (st.has_lhs && st.op != '\0' && st.entering) {
            apply_op(st, st.lhs, st.op, st.cur);
            if (st.err) return;
        } else {
            st.lhs = st.cur;
            st.has_lhs = true;
        }
        st.op = key;
        st.entering = false;
        st.has_dot = false;
        char eb[28];
        fmt_double(st.lhs, eb, 22);
        const int p = str_len_c(eb);
        eb[p] = ' ';
        eb[p + 1] = key;
        eb[p + 2] = '\0';
        copy_cstr(st.expr, sizeof(st.expr), eb);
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
    for (int i = 0; i < kBtnCount; ++i) {
        const CalcBtn& b = kButtons[i];
        if (mx >= b.x && mx < b.x + b.w && my >= b.y && my < b.y + b.h) return i;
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
        copy_cstr(disp, sizeof(disp), "ERR");
    } else if (st.entering) {
        copy_cstr(disp, sizeof(disp), st.input);
    } else {
        fmt_double(st.cur, disp, sizeof(disp));
    }
    const int dlen = str_len_c(disp);
    const int scale = (dlen <= 12) ? 3 : 2;
    const int dw = dlen * 6 * scale;
    const int dx = (kW - 24 - dw > 20) ? (kW - 24 - dw) : 20;
    const int dy = (scale == 3) ? 46 : 51;
    draw_str(fb, stride, disp, dx, dy, scale, kColText);

    for (int i = 0; i < kBtnCount; ++i) {
        const CalcBtn& b = kButtons[i];
        const bool hov = (st.hover_btn == i);
        const bool prs = (st.pressed_btn == i);

        uint32_t bg = kColNumBg;
        uint32_t bdr = kColNumBdr;
        if (b.ch == 'C') {
            bg = (hov || prs) ? kColClrHover : kColClrBg;
            bdr = kColClrBdr;
        } else if (b.ch == '=') {
            bg = (hov || prs) ? kColEqHover : kColEqBg;
            bdr = 0xFBBF24U;
        } else if (b.is_op) {
            bg = (hov || prs) ? kColOpHover : kColOpBg;
            bdr = kColOpBdr;
        } else if (hov || prs) {
            bg = kColNumHover;
            bdr = 0xF59E0BU;
        }
        draw_round_box(fb, stride, b.x, b.y, b.w, b.h, bg, bdr);
        draw_glyph(fb, stride, b.ch, b.x + (b.w - 10) / 2, b.y + (b.h - 14) / 2, 2, kColText);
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

    char ready[64] = "[fips_calc.elf] PID=";
    const int prefix_len = str_len_c(ready);
    fmt_i64(pid, ready + prefix_len, 21);
    const int ready_len = str_len_c(ready);
    copy_cstr(ready + ready_len, sizeof(ready) - ready_len, " ventana externa lista\n");
    fipsos::wm::log_str(ready);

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
                if (hit >= 0) press_key(st, kButtons[hit].ch);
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
