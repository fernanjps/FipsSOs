#include "sdl12_fbdev.h"

static const uint16_t k_linux_sdlk[128] = {
    [1] = SDLK_ESCAPE, [2] = '1', [3] = '2', [4] = '3', [5] = '4', [6] = '5',
    [7] = '6', [8] = '7', [9] = '8', [10] = '9', [11] = '0', [12] = '-', [13] = '=',
    [14] = SDLK_BACKSPACE, [15] = SDLK_TAB, [16] = 'q', [17] = 'w', [18] = 'e', [19] = 'r',
    [20] = 't', [21] = 'y', [22] = 'u', [23] = 'i', [24] = 'o', [25] = 'p',
    [26] = '[', [27] = ']', [28] = SDLK_RETURN, [29] = SDLK_LCTRL,
    [30] = 'a', [31] = 's', [32] = 'd', [33] = 'f', [34] = 'g', [35] = 'h',
    [36] = 'j', [37] = 'k', [38] = 'l', [39] = ';', [40] = '\'', [41] = '`',
    [42] = SDLK_LSHIFT, [43] = '\\', [44] = 'z', [45] = 'x', [46] = 'c', [47] = 'v',
    [48] = 'b', [49] = 'n', [50] = 'm', [51] = ',', [52] = '.', [53] = '/',
    [54] = SDLK_RSHIFT, [55] = '*', [56] = SDLK_LALT, [57] = ' ',
    [58] = SDLK_CAPSLOCK, [59] = SDLK_F1, [60] = SDLK_F1 + 1, [61] = SDLK_F1 + 2,
    [62] = SDLK_F4, [63] = SDLK_F1 + 4, [64] = SDLK_F1 + 5, [65] = SDLK_F1 + 6,
    [66] = SDLK_F1 + 7, [67] = SDLK_F1 + 8, [68] = SDLK_F10,
    [87] = 292, [88] = 293, [96] = SDLK_RETURN, [97] = SDLK_RCTRL,
    [98] = '/', [100] = SDLK_RALT, [102] = SDLK_HOME, [103] = SDLK_UP,
    [104] = SDLK_PAGEUP, [105] = SDLK_LEFT, [106] = SDLK_RIGHT, [107] = SDLK_END,
    [108] = SDLK_DOWN, [109] = SDLK_PAGEDOWN, [110] = SDLK_INSERT, [111] = SDLK_DELETE,
};

enum {
    KMOD_SHIFT = 0x0003, KMOD_CTRL = 0x00c0, KMOD_ALT = 0x0300, KMOD_CAPS = 0x2000
};

static uint16_t translate_unicode(uint32_t sym, uint32_t mods) {
    if (sym >= 'a' && sym <= 'z') {
        if (mods & KMOD_CTRL) return (uint16_t)(sym - 'a' + 1);
        int uppercase = !(mods & KMOD_SHIFT) != !(mods & KMOD_CAPS);
        return (uint16_t)(uppercase ? (sym - 'a' + 'A') : sym);
    }
    if (mods & KMOD_SHIFT) {
        switch (sym) {
            case '1': return '!'; case '2': return '@'; case '3': return '#';
            case '4': return '$'; case '5': return '%'; case '6': return '^';
            case '7': return '&'; case '8': return '*'; case '9': return '(';
            case '0': return ')'; case '-': return '_'; case '=': return '+';
            case '[': return '{'; case ']': return '}'; case '\\': return '|';
            case ';': return ':'; case '\'': return '"'; case ',': return '<';
            case '.': return '>'; case '/': return '?'; case '`': return '~';
            default: break;
        }
    }
    if (sym == '\r' || sym == '\t' || sym == '\b' || sym == 27 || (sym >= 32 && sym <= 126)) {
        return (uint16_t)sym;
    }
    return 0;
}

int sdl12_key_event(SdlInputState *state, uint16_t code, int32_t value, SDL_Event *event) {
    if (code >= sizeof(k_linux_sdlk) / sizeof(k_linux_sdlk[0]) || value < 0 || value > 2) return 0;
    uint32_t sym = k_linux_sdlk[code];
    if (!sym) return 0;
    uint32_t bit = 0;
    switch (sym) {
        case SDLK_LSHIFT: bit = 0x001; break;
        case SDLK_RSHIFT: bit = 0x002; break;
        case SDLK_LCTRL: bit = 0x040; break;
        case SDLK_RCTRL: bit = 0x080; break;
        case SDLK_LALT: bit = 0x100; break;
        case SDLK_RALT: bit = 0x200; break;
        case SDLK_CAPSLOCK:
            if (value == 1) state->modifiers ^= KMOD_CAPS;
            break;
        default: break;
    }
    if (value) state->modifiers |= bit;
    else state->modifiers &= ~bit;

    *event = (SDL_Event){0};
    uint32_t mods = state->modifiers;
    if (value == 1 && (sym == SDLK_F10 || (mods & KMOD_CTRL && sym == 'q')
                   || (mods & KMOD_ALT && sym == SDLK_F4))) {
        event->type = SDL_QUIT;
        return 1;
    }

    event->type = value ? SDL_KEYDOWN : SDL_KEYUP;
    event->key.state = value ? 1 : 0;
    event->key.keysym.scancode = (uint8_t)code;
    event->key.keysym.sym = sym;
    event->key.keysym.mod = mods;
    event->key.keysym.unicode = value ? translate_unicode(sym, mods) : 0;
    return 1;
}

static int packet_delta(uint8_t value, int negative, int overflow) {
    if (overflow) return negative ? -256 : 255;
    return (int)value - (negative ? 256 : 0);
}

static uint16_t clamp_axis(int value, uint16_t max) {
    if (value < 0) return 0;
    if (value > max) return max;
    return (uint16_t)value;
}

unsigned sdl12_mouse_byte(SdlInputState *state, uint8_t byte, uint16_t max_x, uint16_t max_y,
                          SDL_Event events[4]) {
    if (state->packet_len == 0 && !(byte & 0x08)) return 0;
    state->packet[state->packet_len++] = byte;
    if (state->packet_len < sizeof(state->packet)) return 0;
    state->packet_len = 0;

    uint8_t status = state->packet[0];
    int dx = packet_delta(state->packet[1], status & 0x10, status & 0x40);
    int dy = -packet_delta(state->packet[2], status & 0x20, status & 0x80);
    uint16_t old_x = clamp_axis(state->x, max_x), old_y = clamp_axis(state->y, max_y);
    state->x = clamp_axis(old_x + dx, max_x);
    state->y = clamp_axis(old_y + dy, max_y);
    /* PS/2 orders left, right, middle. SDL orders left, middle, right. */
    uint8_t buttons = (status & 1) | ((status & 4) >> 1) | ((status & 2) << 1);
    unsigned count = 0;
    if (state->x != old_x || state->y != old_y) {
        SDL_Event event = {0};
        event.type = SDL_MOUSEMOTION;
        event.motion.state = buttons;
        event.motion.x = state->x;
        event.motion.y = state->y;
        event.motion.xrel = (int16_t)(state->x - old_x);
        event.motion.yrel = (int16_t)(state->y - old_y);
        events[count++] = event;
    }
    uint8_t changed = buttons ^ state->buttons;
    for (unsigned i = 0; i < 3; i++) {
        if (!(changed & (1U << i))) continue;
        int pressed = (buttons & (1U << i)) != 0;
        SDL_Event event = {0};
        event.type = pressed ? SDL_MOUSEBUTTONDOWN : SDL_MOUSEBUTTONUP;
        event.button.button = (uint8_t)(i + 1U);
        event.button.state = (uint8_t)pressed;
        event.button.x = state->x;
        event.button.y = state->y;
        events[count++] = event;
    }
    state->buttons = buttons;
    return count;
}

