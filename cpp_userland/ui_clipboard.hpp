#pragma once

#include <stddef.h>
#include <stdint.h>

// Portapapeles compartido entre compositor (Terminal) y apps externas IPC (FIPS_WM_PROTO_V2)
constexpr size_t UI_CLIPBOARD_MAX = 4065; // Hasta 4064 bytes UTF-8 + NUL

struct UiClipboard {
    char     buf[UI_CLIPBOARD_MAX];
    size_t   len;
    uint32_t seq;
};

inline UiClipboard& ui_clipboard_state() noexcept {
    static UiClipboard clip = {{0}, 0, 0};
    return clip;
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
        return;
    }
    const size_t n = (len >= UI_CLIPBOARD_MAX) ? (UI_CLIPBOARD_MAX - 1) : len;
    for (size_t i = 0; i < n; ++i) {
        clip.buf[i] = text[i];
    }
    clip.buf[n] = '\0';
    clip.len = n;
    clip.seq += 1U;
}

inline void clipboard_set_cstr(const char* text) noexcept {
    if (!text) {
        clipboard_clear();
        return;
    }
    size_t len = 0;
    while (text[len] != '\0' && len < UI_CLIPBOARD_MAX - 1) {
        ++len;
    }
    clipboard_set(text, len);
}

inline const char* clipboard_get() noexcept {
    return ui_clipboard_state().buf;
}

inline size_t clipboard_len() noexcept {
    return ui_clipboard_state().len;
}

inline uint32_t clipboard_seq() noexcept {
    return ui_clipboard_state().seq;
}
