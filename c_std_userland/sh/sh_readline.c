/* Interactive TTY and PTY line editor. Restore the slave's line discipline
 * before executing any command (including interactive children). */
#include "sh_readline.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

enum { UP = 256, DOWN, LEFT, RIGHT, HOME, END, DELETE_KEY };

static int get_byte(void) {
    unsigned char ch;
    ssize_t n = read(STDIN_FILENO, &ch, 1);
    if (n < 0 && errno == EINTR) return 3;
    return n == 1 ? ch : EOF;
}

static int get_key(void) {
    int ch = get_byte();
    if (ch != 27) return ch;
    int intro = get_byte();
    if (intro != '[' && intro != 'O') return intro;
    int param = 0;
    while ((ch = get_byte()) >= 0x20 && ch < 0x40) {
        if (ch >= '0' && ch <= '9' && param < 100) param = param * 10 + ch - '0';
    }
    switch (ch) {
    case 'A': return UP;
    case 'B': return DOWN;
    case 'C': return RIGHT;
    case 'D': return LEFT;
    case 'H': return HOME;
    case 'F': return END;
    case '~':
        if (param == 1 || param == 7) return HOME;
        if (param == 4 || param == 8) return END;
        if (param == 3) return DELETE_KEY;
        return 0;
    default: return ch < 32 ? ch : 0;
    }
}

static size_t visible_width(const char *prompt) {
    size_t width = 0;
    for (; *prompt; ++prompt) {
        if (*prompt == 27) {
            while (prompt[1] && *prompt != 'm') ++prompt;
        } else ++width;
    }
    return width;
}

static int edit(char *buf, size_t cap, const char *prompt) {
    struct winsize ws = {0};
    if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) || !ws.ws_col) ws.ws_col = 80;
    size_t cols = ws.ws_col, width = visible_width(prompt);
    if (width + 4 >= cols) { prompt = "# "; width = 2; }
    size_t room = cols > width + 1 ? cols - width - 1 : 1;
    size_t pos = 0, len = 0, depth = 0, saved_pos = 0, left = 0;
    char draft[CMD_HISTORY_LINE_LEN] = {0};
    struct tab_cycle cycle = {0};
    buf[0] = 0;
    fputs(prompt, stdout);
    fflush(stdout);
    for (;;) {
        int key = get_key();
        if (key == EOF || (key == 4 && !len)) {
            tab_cycle_reset(&cycle);
            return len ? (int)len : -1;
        }
        if (key == '\n' || key == '\r') {
            tab_cycle_reset(&cycle);
            putchar('\n');
            fflush(stdout);
            return (int)len;
        }
        if (key != '\t') tab_cycle_reset(&cycle);
        if (key == 3) {
            fputs("^C\n", stdout);
            pos = len = depth = left = 0;
            buf[0] = 0;
        } else if (key == 12) {
            fputs("\033[2J\033[H", stdout);
        } else if (key == UP || key == DOWN) {
            if (key == UP) {
                if (!depth) {
                    history_load();
                    memcpy(draft, buf, len + 1);
                    saved_pos = pos;
                }
                if (depth >= history_count()) continue;
                ++depth;
            } else {
                if (!depth) continue;
                --depth;
            }
            const char *src = depth ? history_at(history_count() - depth) : draft;
            len = strlen(src);
            if (len >= cap) len = cap - 1;
            memcpy(buf, src, len);
            buf[len] = 0;
            pos = depth ? len : saved_pos;
        } else if (key == LEFT) {
            if (pos) --pos;
        } else if (key == RIGHT) {
            if (pos < len) ++pos;
        } else if (key == HOME || key == 1) {
            pos = 0;
        } else if (key == END || key == 5) {
            pos = len;
        } else if (key == 8 || key == 127 || key == DELETE_KEY || key == 4) {
            if (key == 8 || key == 127) {
                if (!pos) continue;
                --pos;
            }
            if (pos == len) continue;
            memmove(buf + pos, buf + pos + 1, len - pos);
            --len;
        } else if (key == '\t') {
            (void)shell_complete_cycle(buf, cap, &pos, &cycle);
            len = strlen(buf);
        } else if (key >= 32 && key <= 126 && len + 1 < cap) {
            memmove(buf + pos + 1, buf + pos, len - pos + 1);
            buf[pos++] = (char)key;
            ++len;
            if (pos == len && pos <= left + room) {
                putchar(key);
                fflush(stdout);
                continue;
            }
        } else continue;

        /* Keep one editable screen row even for a 511-byte command. */
        if (len <= room) left = 0;
        if (pos < left) left = pos;
        if (pos > left + room) left = pos - room;
        size_t shown = len - left < room ? len - left : room;
        printf("\r\033[K%s%.*s", prompt, (int)shown, buf + left);
        if (left + shown > pos) printf("\033[%zuD", left + shown - pos);
        fflush(stdout);
    }
}

int read_shell_line(char *buf, size_t cap, const char *prompt) {
    if (!buf || !cap || !prompt) return -1;
    if (cap > CMD_HISTORY_LINE_LEN) cap = CMD_HISTORY_LINE_LEN;
    struct termios saved;
    int restore = 0;
    if (!tcgetattr(STDIN_FILENO, &saved) &&
        ((saved.c_lflag & (ICANON | ECHO | ISIG)) ||
         saved.c_cc[VMIN] != 1 || saved.c_cc[VTIME] != 0)) {
        struct termios mode = saved;
        mode.c_lflag &= ~(ICANON | ECHO | ISIG);
        mode.c_cc[VMIN] = 1;
        mode.c_cc[VTIME] = 0;
        if (tcsetattr(STDIN_FILENO, TCSANOW, &mode)) return -1;
        restore = 1;
    }
    int n = edit(buf, cap, prompt);
    if (restore) {
        int rc;
        do { rc = tcsetattr(STDIN_FILENO, TCSANOW, &saved); } while (rc && errno == EINTR);
        if (rc) return -1;
    }
    if (n > 0) history_save(buf);
    return n;
}
