#pragma once

#include <stddef.h>
#include "fipsos_wm.h"
#include "fipsos_abi.hpp"

// Portapapeles unificado (64 KiB) entre Wayland (wl_data_device), compositor (Terminal, Lanzador)
// y apps externas IPC (FIPS_WM_PROTO_V2, acotado al wire de 16 KiB en frontera IPC).
constexpr size_t UI_CLIPBOARD_CAP = 64U * 1024U;
constexpr size_t UI_CLIPBOARD_MAX = UI_CLIPBOARD_CAP + 1U;

struct UiClipboard {
    char     buf[UI_CLIPBOARD_MAX];
    size_t   len;
    uint32_t seq;
};

inline UiClipboard& ui_clipboard_state() noexcept {
    static UiClipboard clip = {{0}, 0, 0};
    return clip;
}

inline size_t clipboard_utf8_trim_len(const char* buf, size_t len) noexcept {
    if (!buf || len == 0U) return 0U;
    size_t start = len - 1U;
    size_t back = 0U;
    while (start > 0U && back < 3U && (static_cast<uint8_t>(buf[start]) & 0xC0U) == 0x80U) {
        --start;
        ++back;
    }
    const uint8_t lead = static_cast<uint8_t>(buf[start]);
    size_t expected = 1U;
    if ((lead & 0x80U) == 0x00U)      expected = 1U;
    else if ((lead & 0xE0U) == 0xC0U) expected = 2U;
    else if ((lead & 0xF0U) == 0xE0U) expected = 3U;
    else if ((lead & 0xF8U) == 0xF0U) expected = 4U;
    else                              return start; // trailing invalid continuation/overlong lead
    return (len - start < expected) ? start : len;
}

inline void log_clipboard_op(const char* verb, size_t len) noexcept {
#ifndef FIPSOS_WL_HOST_TEST
    char msg[64];
    constexpr char pfx[] = "[ui_clipboard] ";
    size_t pos = 0;
    for (size_t i = 0; pfx[i] != '\0'; ++i) msg[pos++] = pfx[i];
    for (size_t i = 0; verb != nullptr && verb[i] != '\0' && pos + 2 < sizeof(msg); ++i) msg[pos++] = verb[i];
    constexpr char mid[] = " len=";
    for (size_t i = 0; mid[i] != '\0' && pos + 2 < sizeof(msg); ++i) msg[pos++] = mid[i];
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
#else
    (void)verb;
    (void)len;
#endif
}

inline void clipboard_clear() noexcept {
    UiClipboard& clip = ui_clipboard_state();
    clip.len = 0;
    clip.buf[0] = '\0';
    clip.seq += 1U;
}

inline void clipboard_set(const char* text, size_t len) noexcept {
    UiClipboard& clip = ui_clipboard_state();
    if (!text || len == 0U) {
        clipboard_clear();
        log_clipboard_op("set", 0);
        return;
    }
    size_t out = 0U;
    bool truncated = false;
    for (size_t i = 0; i < len; ++i) {
        if (text[i] == '\0') continue;
        if (out >= UI_CLIPBOARD_CAP) {
            truncated = true;
            break;
        }
        clip.buf[out++] = text[i];
    }
    if (truncated || out >= UI_CLIPBOARD_CAP) {
        out = clipboard_utf8_trim_len(clip.buf, out);
    }
    clip.buf[out] = '\0';
    clip.len = out;
    clip.seq += 1U;
    log_clipboard_op("set", out);
}

inline char* clipboard_stage_buf() noexcept {
    return ui_clipboard_state().buf + 1U;
}

inline void clipboard_commit_staged(size_t raw_len, bool truncated_hint) noexcept {
    UiClipboard& clip = ui_clipboard_state();
    if (raw_len == 0U) {
        clipboard_clear();
        log_clipboard_op("set", 0);
        return;
    }
    const size_t n = (raw_len > UI_CLIPBOARD_CAP) ? UI_CLIPBOARD_CAP : raw_len;
    size_t out = 0U;
    for (size_t i = 0; i < n; ++i) {
        const char ch = clip.buf[1U + i];
        if (ch == '\0') continue;
        clip.buf[out++] = ch;
    }
    if (truncated_hint || raw_len >= UI_CLIPBOARD_CAP || out >= UI_CLIPBOARD_CAP) {
        out = clipboard_utf8_trim_len(clip.buf, out);
    }
    clip.buf[out] = '\0';
    clip.len = out;
    clip.seq += 1U;
    log_clipboard_op("set", out);
}

inline void clipboard_set_cstr(const char* text) noexcept {
    if (!text) {
        clipboard_clear();
        return;
    }
    size_t len = 0U;
    while (len < UI_CLIPBOARD_CAP && text[len] != '\0') {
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
