#pragma once

#include <stddef.h>
#include "fipsos_wm.h"
#include "fipsos_abi.hpp"

// Portapapeles compartido entre compositor (Terminal) y apps externas IPC (FIPS_WM_PROTO_V2)
constexpr size_t UI_CLIPBOARD_MAX = FIPS_WM_CLIP_MAX + 1U;

struct UiClipboard {
    char     buf[UI_CLIPBOARD_MAX];
    size_t   len;
    uint32_t seq;
};

inline UiClipboard& ui_clipboard_state() noexcept {
    static UiClipboard clip = {{0}, 0, 0};
    return clip;
}

inline void log_clipboard_op(const char* verb, size_t len) noexcept {
    char msg[64];
    constexpr char pfx[] = "[ui_clipboard] ";
    size_t pos = 0;
    for (size_t i = 0; pfx[i] != '\0' && pos + 1 < sizeof(msg); ++i) msg[pos++] = pfx[i];
    for (size_t i = 0; verb != nullptr && verb[i] != '\0' && pos + 1 < sizeof(msg); ++i) msg[pos++] = verb[i];
    constexpr char mid[] = " len=";
    for (size_t i = 0; mid[i] != '\0' && pos + 1 < sizeof(msg); ++i) msg[pos++] = mid[i];
    char digits[24];
    size_t dc = 0;
    size_t v = len;
    do {
        digits[dc++] = static_cast<char>('0' + (v % 10U));
        v /= 10U;
    } while (v > 0U && dc < sizeof(digits));
    while (dc > 0 && pos + 2 < sizeof(msg)) msg[pos++] = digits[--dc];
    msg[pos++] = '\n';
    msg[pos] = '\0';
    fipsos::sys_write(fipsos::FD_STDOUT, msg, pos);
}

inline void clipboard_clear() noexcept {
    UiClipboard& clip = ui_clipboard_state();
    clip.len = 0;
    clip.buf[0] = '\0';
    clip.seq += 1U;
}

inline void clipboard_set(const char* text, size_t len) noexcept {
    UiClipboard& clip = ui_clipboard_state();
    if (!text || len == 0) {
        clipboard_clear();
        log_clipboard_op("set", 0);
        return;
    }
    const size_t n = (len >= UI_CLIPBOARD_MAX) ? (UI_CLIPBOARD_MAX - 1) : len;
    for (size_t i = 0; i < n; ++i) {
        clip.buf[i] = text[i];
    }
    clip.buf[n] = '\0';
    clip.len = n;
    clip.seq += 1U;
    log_clipboard_op("set", n);
}

inline void clipboard_set_cstr(const char* text) noexcept {
    if (!text) {
        clipboard_clear();
        return;
    }
    size_t len = 0;
    while (len < FIPS_WM_CLIP_MAX && text[len] != '\0') {
        ++len;
    }
    clipboard_set(text, len);
}

inline const char* clipboard_get() noexcept {
    return ui_clipboard_state().buf;
}

inline const char* clipboard_get_logged(size_t* out_len = nullptr) noexcept {
    const UiClipboard& clip = ui_clipboard_state();
    if (out_len != nullptr) *out_len = clip.len;
    log_clipboard_op("get", clip.len);
    return clip.buf;
}

inline size_t clipboard_len() noexcept {
    return ui_clipboard_state().len;
}

inline uint32_t clipboard_seq() noexcept {
    return ui_clipboard_state().seq;
}
