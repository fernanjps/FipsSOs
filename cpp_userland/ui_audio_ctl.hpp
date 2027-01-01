#pragma once
#include "ui_renderer.hpp"
#include "ui_icons.hpp"

namespace fipsos::ui {

inline void log_audio_ctl_state() noexcept {
#ifndef FIPSOS_WL_HOST_TEST
    char buf[64]{};
    size_t p = fmt_str_cap(buf, sizeof(buf), 0, "[ui_audio] vol=");
    p = fmt_u32(buf, p, g_ui.audio_volume, sizeof(buf));
    p = fmt_str_cap(buf, sizeof(buf), p, " mute=");
    p = fmt_u32(buf, p, g_ui.audio_muted ? 1U : 0U, sizeof(buf));
    p = fmt_str_cap(buf, sizeof(buf), p, "\n");
    fipsos::sys_write(fipsos::FD_STDOUT, buf, p);
#endif
}

inline void update_audio_last_action() noexcept {
    if (g_ui.audio_muted) {
        set_cstr(g_ui.last_action, sizeof(g_ui.last_action), "Audio: MUTE");
    } else {
        size_t p = fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), 0, "Audio: VOL ");
        p = fmt_u32(g_ui.last_action, p, g_ui.audio_volume, sizeof(g_ui.last_action));
        fmt_str_cap(g_ui.last_action, sizeof(g_ui.last_action), p, "%");
    }
}

inline bool audio_ctl_apply_readback(int64_t rc, const uint8_t* state) noexcept {
    const bool valid = rc >= 0 && state && state[0] <= 100U && state[1] <= 1U;
    const bool changed = g_ui.audio_present != valid ||
        (valid && (g_ui.audio_volume != state[0] || g_ui.audio_muted != (state[1] != 0)));
    g_ui.audio_present = valid;
    if (valid) {
        g_ui.audio_volume = state[0];
        g_ui.audio_muted = state[1] != 0;
    }
    return changed;
}

namespace audio_io {
#if defined(FIPSOS_AUDIO_MOCK_IO)
int64_t sys_open(const char*, uint64_t) noexcept;
int64_t sys_ioctl(uint64_t, uint64_t, uint64_t) noexcept;
int64_t sys_close(uint64_t) noexcept;
#elif defined(FIPSOS_WL_HOST_TEST)
inline int64_t sys_open(const char*, uint64_t) noexcept { return 0; }
inline int64_t sys_ioctl(uint64_t, uint64_t req, uint64_t arg) noexcept {
    if (req != FIPSOS_IOCTL_AUDIO_GET_VOL) return static_cast<int64_t>(arg);
    auto* state = reinterpret_cast<uint8_t*>(arg);
    state[0] = g_ui.audio_volume;
    state[1] = g_ui.audio_muted;
    return 0;
}
inline int64_t sys_close(uint64_t) noexcept { return 0; }
#else
using fipsos::sys_open;
using fipsos::sys_ioctl;
using fipsos::sys_close;
#endif

class Device {
    const int64_t fd;
public:
    explicit Device(uint64_t mode) noexcept : fd(sys_open("/dev/audio", mode)) {}
    Device(const Device&) = delete;
    Device& operator=(const Device&) = delete;
    ~Device() { if (fd >= 0) sys_close(static_cast<uint64_t>(fd)); }

    int64_t control(uint64_t request, uint64_t arg) const noexcept {
        return fd < 0 ? fd : sys_ioctl(static_cast<uint64_t>(fd), request, arg);
    }

    bool refresh() const noexcept {
        uint8_t state[4]{255U, 255U, 0U, 0U};
        const int64_t rc = control(FIPSOS_IOCTL_AUDIO_GET_VOL, reinterpret_cast<uint64_t>(state));
        return audio_ctl_apply_readback(rc, state);
    }
};
} // namespace audio_io

inline bool audio_ctl_refresh() noexcept {
    return audio_io::Device(O_RDONLY).refresh();
}

inline bool audio_ctl_change(int delta, bool toggle) noexcept {
    const audio_io::Device device(O_RDWR);
    device.refresh(); // The return value indicates change, not validity.
    if (!g_ui.audio_present) return false;
    const int next = clamp_i(static_cast<int>(g_ui.audio_volume) + clamp_i(delta, -100, 100), 0, 100);
    const int64_t rc = toggle
        ? device.control(FIPSOS_IOCTL_AUDIO_SET_MUTE, g_ui.audio_muted ? 0U : 1U)
        : device.control(FIPSOS_IOCTL_AUDIO_SET_VOL, static_cast<uint64_t>(next));
    if (rc < 0 || rc > (toggle ? 1 : 100)) return false;
    if (toggle) g_ui.audio_muted = rc != 0;
    else g_ui.audio_volume = static_cast<uint8_t>(rc);
    update_audio_last_action();
    log_audio_ctl_state();
    return true;
}

inline bool audio_ctl_step_volume(int delta) noexcept { return audio_ctl_change(delta, false); }
inline bool audio_ctl_toggle_mute() noexcept { return audio_ctl_change(0, true); }

inline void draw_speaker_glyph(int x, int y, uint8_t vol, bool muted, uint32_t fg) noexcept {
    const uint32_t cone = muted ? 0xF87171U : fg;
    fill_rect(x, y + 3, 3, 4, cone);
    fill_rect(x + 3, y + 2, 2, 6, cone);
    fill_rect(x + 5, y + 1, 2, 8, cone);
    if (muted || vol == 0U) {
        icon_detail::draw_aa_segment(static_cast<float>(x + 9), static_cast<float>(y + 2),
                                     static_cast<float>(x + 13), static_cast<float>(y + 8), 1.2f, 0xF87171U);
        icon_detail::draw_aa_segment(static_cast<float>(x + 13), static_cast<float>(y + 2),
                                     static_cast<float>(x + 9), static_cast<float>(y + 8), 1.2f, 0xF87171U);
    } else {
        const uint32_t wcol = (vol >= 50U) ? 0x34D399U : 0xFBBF24U;
        fill_rect(x + 9, y + 3, 1, 4, wcol);
        if (vol >= 40U) fill_rect(x + 11, y + 2, 1, 6, wcol);
        if (vol >= 75U) fill_rect(x + 13, y + 1, 1, 8, wcol);
    }
}

inline void draw_dock_volume_widget(int bx, int by, int bw, int bh, bool hov,
                                    const UiThemePalette& pal) noexcept {
    const uint32_t bg = g_ui.audio_muted ? 0x3A1722U : (hov ? pal.hover_fill : pal.card_bg);
    const uint32_t brd = g_ui.audio_muted ? 0xF87171U : (hov ? pal.accent : pal.glass_border);
    blend_round_rect(bx, by, bw, bh, 7, bg, g_ui.audio_muted ? 220U : (hov ? 196U : 112U));
    stroke_round_rect(bx, by, bw, bh, 7, brd);
    draw_speaker_glyph(bx + 6, by + (bh - 10) / 2, g_ui.audio_volume, g_ui.audio_muted, pal.text_primary);
    char lbl[16]{};
    if (g_ui.audio_muted) {
        set_cstr(lbl, sizeof(lbl), "MUTE");
    } else {
        size_t p = fmt_str_cap(lbl, sizeof(lbl), 0, "VOL ");
        p = fmt_u32(lbl, p, g_ui.audio_volume, sizeof(lbl));
        fmt_str_cap(lbl, sizeof(lbl), p, "%");
    }
    const uint32_t fg = g_ui.audio_muted ? 0xFCA5A5U : pal.text_primary;
    draw_text(lbl, bx + 22, by + (bh - 8) / 2, fg, bx + bw - 4);
}

} // namespace fipsos::ui
