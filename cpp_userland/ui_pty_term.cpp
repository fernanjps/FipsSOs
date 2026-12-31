#include "ui_pty_term.hpp"
#include "ui_wm.hpp"

namespace fipsos::ui {

namespace {

constexpr uint64_t SYS_POLL   = 7;
constexpr uint64_t SYS_FORK   = 57;
constexpr uint64_t SYS_WAIT4  = 61;
constexpr uint64_t SYS_SETSID = 112;

constexpr uint64_t O_NOCTTY   = 0x100ULL;
constexpr uint64_t O_NONBLOCK = 0x800ULL;

constexpr uint64_t TIOCGPTN   = 0x80045430ULL;
constexpr uint64_t TIOCSPTLCK = 0x40045431ULL;
constexpr uint64_t TIOCSCTTY  = 0x0000540EULL;
constexpr uint64_t TIOCSWINSZ = 0x00005414ULL;

constexpr int16_t  kPollIn    = 0x0001;
constexpr int16_t  kPollHup   = 0x0010;
constexpr uint64_t kWnohang   = 1ULL;
constexpr uint64_t kSigKill   = 9ULL;

struct PollFd {
    int32_t fd;
    int16_t events;
    int16_t revents;
};

struct Winsize {
    uint16_t ws_row;
    uint16_t ws_col;
    uint16_t ws_xpixel;
    uint16_t ws_ypixel;
};

constexpr int kPtyMaxLines   = 64;
constexpr int kPtyMaxCols    = 78;
constexpr int kPtyVisibleMax = 18;
constexpr uint32_t kDefaultFg = 0xE2E8F0U;

struct PtyTermState {
    int64_t  master_fd;
    int64_t  child_pid;
    uint32_t ptn;
    bool     active;
    int      cols;
    int      rows;
    int      cur_row;
    int      cur_col;
    int      line_count;
    int      scroll_top;
    int      esc_state;
    int      csi_params[4];
    int      csi_count;
    bool     bold;
    uint32_t fg;
    char     cmd_track[96];
    int      cmd_track_len;
    char     lines[kPtyMaxLines][kPtyMaxCols + 1];
    uint32_t colors[kPtyMaxLines][kPtyMaxCols];
};

PtyTermState s_pty = {
    -1, -1, 0U, false, 78, 18, 0, 0, 1, 0, 0, {0, 0, 0, 0}, 0, false, kDefaultFg,
    {0}, 0, {{0}}, {{0}}
};

inline int64_t sys_fork_raw() noexcept {
    return fipsos::syscall3(SYS_FORK, 0, 0, 0);
}

inline int64_t sys_setsid_raw() noexcept {
    return fipsos::syscall3(SYS_SETSID, 0, 0, 0);
}

inline int64_t sys_poll_raw(PollFd* fds, uint64_t nfds, int64_t timeout_ms) noexcept {
    return fipsos::syscall3(SYS_POLL, reinterpret_cast<uint64_t>(fds), nfds, static_cast<uint64_t>(timeout_ms));
}

inline int64_t sys_wait4_raw(int64_t pid, int32_t* status, uint64_t options) noexcept {
    return fipsos::syscall6(SYS_WAIT4, static_cast<uint64_t>(pid), reinterpret_cast<uint64_t>(status), options, 0, 0, 0);
}

void log_pty_cstr(const char* prefix, const char* msg) noexcept {
    char buf[160];
    size_t p = 0;
    p = fmt_str_cap(buf, sizeof(buf), p, prefix);
    p = fmt_str_cap(buf, sizeof(buf), p, msg);
    p = fmt_str_cap(buf, sizeof(buf), p, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, buf, p);
}

void clear_row(int r) noexcept {
    if (r < 0 || r >= kPtyMaxLines) return;
    for (int c = 0; c < kPtyMaxCols; ++c) {
        s_pty.lines[r][c]  = ' ';
        s_pty.colors[r][c] = kDefaultFg;
    }
    s_pty.lines[r][kPtyMaxCols] = '\0';
}

void reset_screen_buf() noexcept {
    for (int r = 0; r < kPtyMaxLines; ++r) clear_row(r);
    s_pty.cur_row    = 0;
    s_pty.cur_col    = 0;
    s_pty.line_count = 1;
    s_pty.scroll_top = 0;
    s_pty.esc_state  = 0;
    s_pty.csi_count  = 0;
    s_pty.bold       = false;
    s_pty.fg         = kDefaultFg;
}

void advance_newline() noexcept {
    s_pty.cur_col = 0;
    if (s_pty.cur_row + 1 < kPtyMaxLines) {
        s_pty.cur_row += 1;
        if (s_pty.cur_row >= s_pty.line_count) {
            s_pty.line_count = s_pty.cur_row + 1;
            clear_row(s_pty.cur_row);
        }
    } else {
        for (int r = 1; r < kPtyMaxLines; ++r) {
            for (int c = 0; c <= kPtyMaxCols; ++c) s_pty.lines[r - 1][c] = s_pty.lines[r][c];
            for (int c = 0; c < kPtyMaxCols; ++c) s_pty.colors[r - 1][c] = s_pty.colors[r][c];
        }
        clear_row(kPtyMaxLines - 1);
        s_pty.cur_row    = kPtyMaxLines - 1;
        s_pty.line_count = kPtyMaxLines;
    }
    const int vis = min_i(s_pty.rows, kPtyVisibleMax);
    if (s_pty.line_count > vis) {
        s_pty.scroll_top = s_pty.line_count - vis;
    } else {
        s_pty.scroll_top = 0;
    }
}

uint32_t sgr_color(int code, bool bright) noexcept {
    static constexpr uint32_t kNorm[8] = {
        0x1E293BU, 0xF87171U, 0x34D399U, 0xFBBF24U,
        0x60A5FAU, 0xC084FCU, 0x22D3EEU, 0xE2E8F0U
    };
    static constexpr uint32_t kBright[8] = {
        0x64748BU, 0xFCA5A5U, 0x6EE7B7U, 0xFDE68AU,
        0x93C5FDU, 0xD8B4FEU, 0x67E8F9U, 0xFFFFFFU
    };
    const int idx = clamp_i(code, 0, 7);
    return bright ? kBright[idx] : kNorm[idx];
}

void apply_csi(char final_ch) noexcept {
    if (final_ch == 'm') {
        if (s_pty.csi_count == 0) {
            s_pty.bold = false;
            s_pty.fg   = kDefaultFg;
            return;
        }
        for (int i = 0; i < s_pty.csi_count; ++i) {
            const int v = s_pty.csi_params[i];
            if (v == 0) {
                s_pty.bold = false;
                s_pty.fg   = kDefaultFg;
            } else if (v == 1) {
                s_pty.bold = true;
            } else if (v >= 30 && v <= 37) {
                s_pty.fg = sgr_color(v - 30, s_pty.bold);
            } else if (v >= 90 && v <= 97) {
                s_pty.fg = sgr_color(v - 90, true);
            }
        }
    } else if (final_ch == 'C') {
        s_pty.cur_col = min_i(s_pty.cols - 1, s_pty.cur_col + max_i(1, s_pty.csi_params[0]));
    } else if (final_ch == 'D') {
        s_pty.cur_col = max_i(0, s_pty.cur_col - max_i(1, s_pty.csi_params[0]));
    } else if (final_ch == 'G') {
        const int col = (s_pty.csi_count >= 1 && s_pty.csi_params[0] > 0) ? (s_pty.csi_params[0] - 1) : 0;
        s_pty.cur_col = clamp_i(col, 0, s_pty.cols - 1);
    } else if (final_ch == 'J') {
        const int mode = (s_pty.csi_count > 0) ? s_pty.csi_params[0] : 0;
        if (mode == 2 || mode == 3) {
            reset_screen_buf();
        } else {
            for (int c = s_pty.cur_col; c < kPtyMaxCols; ++c) {
                s_pty.lines[s_pty.cur_row][c]  = ' ';
                s_pty.colors[s_pty.cur_row][c] = kDefaultFg;
            }
        }
    } else if (final_ch == 'K') {
        const int mode = (s_pty.csi_count > 0) ? s_pty.csi_params[0] : 0;
        const int start_c = (mode == 1 || mode == 2) ? 0 : s_pty.cur_col;
        const int end_c   = (mode == 1) ? min_i(kPtyMaxCols, s_pty.cur_col + 1) : kPtyMaxCols;
        for (int c = start_c; c < end_c; ++c) {
            s_pty.lines[s_pty.cur_row][c]  = ' ';
            s_pty.colors[s_pty.cur_row][c] = kDefaultFg;
        }
    } else if (final_ch == 'H' || final_ch == 'f') {
        const int row = (s_pty.csi_count >= 1 && s_pty.csi_params[0] > 0) ? (s_pty.csi_params[0] - 1) : 0;
        const int col = (s_pty.csi_count >= 2 && s_pty.csi_params[1] > 0) ? (s_pty.csi_params[1] - 1) : 0;
        s_pty.cur_row = clamp_i(s_pty.scroll_top + row, 0, kPtyMaxLines - 1);
        s_pty.cur_col = clamp_i(col, 0, s_pty.cols - 1);
        if (s_pty.cur_row >= s_pty.line_count) s_pty.line_count = s_pty.cur_row + 1;
    }
}

void feed_byte(uint8_t b) noexcept {
    if (b == 0x1B) { s_pty.esc_state = 1; return; }
    if (s_pty.esc_state == 0) {
        if (b == '\r') {
            s_pty.cur_col = 0;
            return;
        }
        if (b == '\n') {
            advance_newline();
            return;
        }
        if (b == 0x08U) {
            if (s_pty.cur_col > 0) s_pty.cur_col -= 1;
            return;
        }
        if (b == '\t') {
            int next_tab = (s_pty.cur_col + 4) & ~3;
            if (next_tab >= s_pty.cols) next_tab = s_pty.cols - 1;
            s_pty.cur_col = next_tab;
            return;
        }
        if (b >= 0x20U && b < 0x7FU) {
            if (s_pty.cur_col >= s_pty.cols) advance_newline();
            s_pty.lines[s_pty.cur_row][s_pty.cur_col]  = static_cast<char>(b);
            s_pty.colors[s_pty.cur_row][s_pty.cur_col] = s_pty.fg;
            s_pty.cur_col += 1;
        }
        return;
    }
    if (s_pty.esc_state == 1) {
        if (b == '[') {
            s_pty.esc_state     = 2;
            s_pty.csi_count     = 0;
            s_pty.csi_params[0] = 0;
        } else {
            s_pty.esc_state = 0;
        }
        return;
    }
    if (s_pty.esc_state == 3) {
        if (b < 0x20U || (b >= 0x40U && b <= 0x7EU)) s_pty.esc_state = 0;
        return;
    }
    // esc_state == 2 (CSI)
    if (b >= '0' && b <= '9') {
        if (s_pty.csi_count == 0) s_pty.csi_count = 1;
        int& cur = s_pty.csi_params[s_pty.csi_count - 1];
        cur = min_i(9999, cur * 10 + static_cast<int>(b - '0'));
        return;
    }
    if (b == ';') {
        if (s_pty.csi_count == 0) s_pty.csi_count = 1;
        if (s_pty.csi_count < 4) {
            s_pty.csi_params[s_pty.csi_count++] = 0;
        } else {
            s_pty.esc_state = 3;
        }
        return;
    }
    if (b >= 0x40U && b <= 0x7EU) {
        apply_csi(static_cast<char>(b));
        s_pty.esc_state = 0;
    } else {
        s_pty.esc_state = b < 0x20U ? 0 : 3;
    }
}

void compute_dims(int win_w, int win_h, int& out_cols, int& out_rows) noexcept {
    const int inner_w = max_i(160, win_w - 44);
    const int inner_h = max_i(96, win_h - 90);
    out_cols = clamp_i(inner_w / 8, 20, kPtyMaxCols);
    out_rows = clamp_i(inner_h / 16, 6, kPtyVisibleMax);
}

void reap_child_blocking_bounded() noexcept {
    if (s_pty.child_pid <= 0) return;
    int32_t st = 0;
    fipsos::sys_kill(static_cast<uint64_t>(s_pty.child_pid), 15);
    for (int i = 0; i < 20; ++i) {
        const int64_t r = sys_wait4_raw(s_pty.child_pid, &st, kWnohang);
        if (r == s_pty.child_pid || r == -10) {
            s_pty.child_pid = -1;
            return;
        }
        fipsos::yield_sleep_ms(10);
    }
    fipsos::sys_kill(static_cast<uint64_t>(s_pty.child_pid), kSigKill);
    int64_t result;
    do { result = sys_wait4_raw(s_pty.child_pid, &st, 0); } while (result == -4);
    if (result == s_pty.child_pid || result == -10) s_pty.child_pid = -1;
}

} // namespace

bool pty_term_is_active() noexcept {
    return s_pty.active && s_pty.master_fd >= 0;
}

bool pty_term_start(int win_w, int win_h) noexcept {
    if (pty_term_is_active()) return true;
    pty_term_shutdown();
    if (s_pty.child_pid > 0) return false;
    reset_screen_buf();
    s_pty.cmd_track[0]  = '\0';
    s_pty.cmd_track_len = 0;

    const int64_t mfd = fipsos::sys_open("/dev/ptmx", fipsos::O_RDWR | O_NOCTTY | O_NONBLOCK);
    if (mfd < 0) return false;

    uint32_t ptn = 0U;
    if (fipsos::sys_ioctl(static_cast<uint64_t>(mfd), TIOCGPTN, reinterpret_cast<uint64_t>(&ptn)) < 0) {
        fipsos::sys_close(static_cast<uint64_t>(mfd));
        return false;
    }
    int32_t unlock = 0;
    if (fipsos::sys_ioctl(static_cast<uint64_t>(mfd), TIOCSPTLCK, reinterpret_cast<uint64_t>(&unlock)) < 0) {
        fipsos::sys_close(static_cast<uint64_t>(mfd));
        return false;
    }

    int cols = 78, rows = 18;
    compute_dims(win_w, win_h, cols, rows);
    s_pty.cols = cols;
    s_pty.rows = rows;
    Winsize ws{static_cast<uint16_t>(rows), static_cast<uint16_t>(cols), 0, 0};
    if (fipsos::sys_ioctl(mfd, TIOCSWINSZ, reinterpret_cast<uint64_t>(&ws)) < 0) {
        fipsos::sys_close(mfd);
        return false;
    }

    char pts_path[32];
    size_t pp = fmt_str_cap(pts_path, sizeof(pts_path), 0, "/dev/pts/");
    fmt_u32(pts_path, pp, ptn, sizeof(pts_path));

    const int64_t pid = sys_fork_raw();
    if (pid < 0) {
        fipsos::sys_close(static_cast<uint64_t>(mfd));
        return false;
    }
    if (pid == 0) {
        if (sys_setsid_raw() < 0) fipsos::sys_exit(126);
        const int64_t sfd = fipsos::sys_open(pts_path, fipsos::O_RDWR);
        if (sfd < 0) fipsos::sys_exit(126);
        if (fipsos::sys_ioctl(sfd, TIOCSCTTY, 0) < 0 ||
            fipsos::sys_dup2(sfd, fipsos::FD_STDIN) < 0 ||
            fipsos::sys_dup2(sfd, fipsos::FD_STDOUT) < 0 ||
            fipsos::sys_dup2(sfd, fipsos::FD_STDERR) < 0) fipsos::sys_exit(126);
        if (sfd > 2) fipsos::sys_close(static_cast<uint64_t>(sfd));
        fipsos::sys_close(static_cast<uint64_t>(mfd));
        if (g_ui.fb_fd >= 0)    fipsos::sys_close(static_cast<uint64_t>(g_ui.fb_fd));
        if (g_ui.mouse_fd >= 0) fipsos::sys_close(static_cast<uint64_t>(g_ui.mouse_fd));
        if (g_ui.net_fd >= 0)   fipsos::sys_close(static_cast<uint64_t>(g_ui.net_fd));
        if (g_ui.accel_fd >= 0) fipsos::sys_close(static_cast<uint64_t>(g_ui.accel_fd));
        if (g_ui.model_fd >= 0) fipsos::sys_close(static_cast<uint64_t>(g_ui.model_fd));
        const char* sh_argv[] = {"/bin/fipsos_sh.elf", "--pty", nullptr};
        const char* sh_envp[] = {"TERM=xterm", "PATH=/bin:/usr/bin", "HOME=/mnt/fat0", nullptr};
        fipsos::syscall3(
            fipsos::SYS_EXECVE,
            reinterpret_cast<uint64_t>("/bin/fipsos_sh.elf"),
            reinterpret_cast<uint64_t>(sh_argv),
            reinterpret_cast<uint64_t>(sh_envp)
        );
        fipsos::sys_exit(127);
    }

    s_pty.master_fd = mfd;
    s_pty.child_pid = pid;
    s_pty.ptn       = ptn;
    s_pty.active    = true;
    log_pty_cstr("[ui_pty_term] PTY active on ", pts_path);
    return true;
}

void pty_term_shutdown() noexcept {
    if (s_pty.master_fd >= 0) {
        fipsos::sys_close(static_cast<uint64_t>(s_pty.master_fd));
        s_pty.master_fd = -1;
    }
    reap_child_blocking_bounded();
    if (s_pty.active) {
        s_pty.active = false;
        if (s_pty.child_pid < 0) fipsos::print_literal("[ui_pty_term] PTY closed and child reaped cleanly\n");
    }
}

bool pty_term_poll() noexcept {
    if (!pty_term_is_active()) return false;
    bool changed = false;
    PollFd pfd{static_cast<int32_t>(s_pty.master_fd), kPollIn, 0};
    const int64_t pr = sys_poll_raw(&pfd, 1, 0);
    if (pr < 0) return false;
    if (pr > 0 && (pfd.revents & kPollIn) != 0) {
        char buf[512];
        for (int iter = 0; iter < 4; ++iter) {
            const int64_t n = fipsos::sys_read(static_cast<uint64_t>(s_pty.master_fd), buf, sizeof(buf));
            if (n == -4) continue;
            if (n <= 0) break;
            changed = true;
            for (int64_t i = 0; i < n; ++i) {
                feed_byte(static_cast<uint8_t>(buf[i]));
            }
            if (n < static_cast<int64_t>(sizeof(buf))) break;
        }
    }
    if (pr > 0 && (pfd.revents & kPollHup) != 0) {
        pty_term_shutdown();
        changed = true;
    } else if (s_pty.child_pid > 0) {
        int32_t st = 0;
        const int64_t w = sys_wait4_raw(s_pty.child_pid, &st, kWnohang);
        if (w == s_pty.child_pid) {
            s_pty.child_pid = -1;
            pty_term_shutdown();
            changed = true;
        }
    }
    return changed;
}

void pty_term_send_key(uint8_t key) noexcept {
    if (!pty_term_is_active()) return;
    if (key == 0x03U) {
        const char ch = 0x03;
        fipsos::sys_write(static_cast<uint64_t>(s_pty.master_fd), &ch, 1);
        s_pty.cmd_track_len = 0;
        s_pty.cmd_track[0]  = '\0';
        fipsos::print_literal("[ui_pty_term] sent Ctrl+C (SIGINT)\n");
        return;
    }
    if (key == 0x01U || key == 0x04U || key == 0x05U || key == '\t' || key == 0x0cU || key == 0x1BU) {
        const char ch = static_cast<char>(key);
        fipsos::sys_write(static_cast<uint64_t>(s_pty.master_fd), &ch, 1);
        return;
    }
    if (key == '\n' || key == '\r') {
        if (s_pty.cmd_track_len > 0) {
            log_pty_cstr("[ui_terminal::exec] ", s_pty.cmd_track);
            s_pty.cmd_track_len = 0;
            s_pty.cmd_track[0]  = '\0';
        }
        const char cr = '\r';
        fipsos::sys_write(static_cast<uint64_t>(s_pty.master_fd), &cr, 1);
        return;
    }
    if (key == 0x08U || key == 0x7FU) {
        if (s_pty.cmd_track_len > 0) {
            s_pty.cmd_track[--s_pty.cmd_track_len] = '\0';
        }
        const char del = 0x7F;
        fipsos::sys_write(static_cast<uint64_t>(s_pty.master_fd), &del, 1);
        return;
    }
    if (key >= 0x20U && key < 0x7FU) {
        if (s_pty.cmd_track_len + 1 < static_cast<int>(sizeof(s_pty.cmd_track))) {
            s_pty.cmd_track[s_pty.cmd_track_len++] = static_cast<char>(key);
            s_pty.cmd_track[s_pty.cmd_track_len]   = '\0';
        }
        const char c = static_cast<char>(key);
        fipsos::sys_write(static_cast<uint64_t>(s_pty.master_fd), &c, 1);
    }
}

void pty_term_send_arrow(char dir) noexcept {
    if (!pty_term_is_active()) return;
    if ((dir < 'A' || dir > 'D') && dir != 'H' && dir != 'F') return;
    const char seq[3] = {0x1B, '[', dir};
    fipsos::sys_write(static_cast<uint64_t>(s_pty.master_fd), seq, 3);
}

void pty_term_send_str(const char* s) noexcept {
    if (!pty_term_is_active() || s == nullptr) return;
    fipsos::sys_write(static_cast<uint64_t>(s_pty.master_fd), s, str_len(s));
}

size_t pty_term_copy_last_line(char* out, size_t cap) noexcept {
    if (!s_pty.active || out == nullptr || cap == 0) return 0;
    out[0] = '\0';
    const int hi = min_i(s_pty.line_count - 1, kPtyMaxLines - 1);
    int fallback_row = -1;
    size_t fallback_end = 0;
    for (int r = hi; r >= 0; --r) {
        int end = s_pty.cols;
        while (end > 0 && (s_pty.lines[r][end - 1] == ' ' || s_pty.lines[r][end - 1] == '\0')) --end;
        if (end == 0) continue;
        if (fallback_row < 0) { fallback_row = r; fallback_end = static_cast<size_t>(end); }
        const char last_ch = s_pty.lines[r][end - 1];
        if ((last_ch == '$' || last_ch == '#') && end <= 24 && r > 0) continue;
        const size_t n = (static_cast<size_t>(end) < cap - 1) ? static_cast<size_t>(end) : (cap - 1);
        for (size_t i = 0; i < n; ++i) out[i] = s_pty.lines[r][i];
        out[n] = '\0';
        return n;
    }
    if (fallback_row >= 0) {
        const size_t n = (fallback_end < cap - 1) ? fallback_end : (cap - 1);
        for (size_t i = 0; i < n; ++i) out[i] = s_pty.lines[fallback_row][i];
        out[n] = '\0';
        return n;
    }
    return 0;
}

void pty_term_update_winsize(int win_w, int win_h) noexcept {
    int cols = 78, rows = 18;
    compute_dims(win_w, win_h, cols, rows);
    if (cols == s_pty.cols && rows == s_pty.rows) return;
    s_pty.cols = cols;
    s_pty.rows = rows;
    if (pty_term_is_active()) {
        Winsize ws{static_cast<uint16_t>(rows), static_cast<uint16_t>(cols), 0, 0};
        fipsos::sys_ioctl(static_cast<uint64_t>(s_pty.master_fd), TIOCSWINSZ, reinterpret_cast<uint64_t>(&ws));
    }
}

void pty_term_scroll(int delta) noexcept {
    const int vis = min_i(s_pty.rows, kPtyVisibleMax);
    const int max_s = max_i(0, s_pty.line_count - vis);
    s_pty.scroll_top = clamp_i(s_pty.scroll_top + delta, 0, max_s);
}

void pty_term_clear() noexcept {
    reset_screen_buf();
}

void pty_term_draw(const FloatingWindow& w, bool focused) noexcept {
    draw_window_chrome(w, focused);
    const int bx     = w.x + 14;
    const int by     = w.y + 42;
    const int bw     = w.w - 28;
    const int bh     = w.h - 84;
    const int clip_r = w.x + w.w - 18;

    fill_round_rect(bx, by, bw, bh, 7, 0x0F0B17);
    stroke_round_rect(bx, by, bw, bh, 7, focused ? 0xF59E0B : 0x3A2C4D);

    const int vis   = min_i(s_pty.rows, kPtyVisibleMax);
    const int start = clamp_i(s_pty.scroll_top, 0, max_i(0, s_pty.line_count - vis));
    for (int r = 0; r < vis; ++r) {
        const int idx = start + r;
        if (idx >= s_pty.line_count) break;
        const int ry = by + 10 + r * 16;
        if (ry + 14 > by + bh) break;
        for (int c = 0; c < s_pty.cols; ++c) {
            const char ch = s_pty.lines[idx][c];
            if (ch > ' ') {
                draw_mono_char(ch, bx + 10 + c * 8, ry, s_pty.colors[idx][c], clip_r);
            }
        }
        if (focused && idx == s_pty.cur_row) {
            const int cx = bx + 10 + clamp_i(s_pty.cur_col, 0, s_pty.cols - 1) * 8;
            if (cx + 7 <= clip_r) {
                fill_rect(cx, ry + 12, 7, 2, 0xF59E0B);
            }
        }
    }

    const int btn_y = w.y + w.h - 34;
    draw_button(w.x + 14,  btn_y, 68,  24, "Ctrl+C",            0x361C29, 0xF43F5E, 0xFFE4E6);
    draw_button(w.x + 88,  btn_y, 68,  24, "Copiar",            0x291E3B, 0xF59E0B, 0xFEF3C7);
    draw_button(w.x + 162, btn_y, 64,  24, "Pegar",             0x1D2B44, 0x38BDF8, 0xE0F2FE);
    draw_button(w.x + 232, btn_y, 70,  24, "Limpiar",           0x251C36, 0x6E5690, 0xF8FAFC);
    draw_button(w.x + 308, btn_y, 58,  24, "Subir",             0x251C36, 0x5B4575, 0xE2E8F0);
    draw_button(w.x + 372, btn_y, 58,  24, "Bajar",             0x251C36, 0x5B4575, 0xE2E8F0);
    draw_button(w.x + 436, btn_y, 72,  24, "Tema",              0x291C3B, 0xA855F7, 0xF5F3FF);
    draw_button(w.x + 514, btn_y, 152, 24, "Guardar fipsos.cfg",0x332416, 0xF59E0B, 0xFEF3C7);
}

} // namespace fipsos::ui
