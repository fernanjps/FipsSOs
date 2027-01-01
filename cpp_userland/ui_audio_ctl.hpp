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

inline bool audio_ctl_read_fd(int64_t fd) noexcept {
#ifdef FIPSOS_WL_HOST_TEST
    (void)fd;
    return false;
#else
    if (fd < 0) return false;
    uint8_t vbuf[4]{100U, 0U, 0U, 0U};
    const int64_t rc = fipsos::sys_ioctl(
        static_cast<uint64_t>(fd), fipsos::FIPSOS_IOCTL_AUDIO_GET_VOL, reinterpret_cast<uint64_t>(vbuf)
    );
    return audio_ctl_apply_readback(rc, vbuf);
#endif
}

inline bool audio_ctl_refresh() noexcept {
#ifdef FIPSOS_WL_HOST_TEST
    return false;
#else
    const int64_t fd = fipsos::sys_open("/dev/audio", fipsos::O_RDONLY);
    if (fd < 0) {
        const bool chg = g_ui.audio_present;
        g_ui.audio_present = false;
        return chg;
    }
    const bool chg = audio_ctl_read_fd(fd);
    fipsos::sys_close(static_cast<uint64_t>(fd));
    return chg;
#endif
}

inline bool audio_ctl_set_volume(int target) noexcept {
    const uint8_t next = static_cast<uint8_t>(clamp_i(target, 0, 100));
#ifdef FIPSOS_WL_HOST_TEST
    g_ui.audio_present = true;
    g_ui.audio_volume = next;
    update_audio_last_action();
    return true;
#else
    const int64_t fd = fipsos::sys_open("/dev/audio", fipsos::O_RDWR);
    if (fd < 0) return false;
    const int64_t rc = fipsos::sys_ioctl(
        static_cast<uint64_t>(fd), fipsos::FIPSOS_IOCTL_AUDIO_SET_VOL, static_cast<uint64_t>(next)
    );
    fipsos::sys_close(static_cast<uint64_t>(fd));
    if (rc < 0) return false;
    g_ui.audio_present = true;
    g_ui.audio_volume = static_cast<uint8_t>(rc <= 100 ? rc : 100);
    update_audio_last_action();
    log_audio_ctl_state();
    return true;
#endif
}

inline bool audio_ctl_step_volume(int delta) noexcept {
    const int step = clamp_i(delta, -100, 100);
#ifdef FIPSOS_WL_HOST_TEST
    return audio_ctl_set_volume(static_cast<int>(g_ui.audio_volume) + step);
#else
    const int64_t fd = fipsos::sys_open("/dev/audio", fipsos::O_RDWR);
    if (fd < 0) return false;
    audio_ctl_read_fd(fd);
    const uint8_t next = static_cast<uint8_t>(clamp_i(static_cast<int>(g_ui.audio_volume) + step, 0, 100));
    const int64_t rc = fipsos::sys_ioctl(
        static_cast<uint64_t>(fd), fipsos::FIPSOS_IOCTL_AUDIO_SET_VOL, static_cast<uint64_t>(next)
    );
    fipsos::sys_close(static_cast<uint64_t>(fd));
    if (rc < 0) return false;
    g_ui.audio_present = true;
    g_ui.audio_volume = static_cast<uint8_t>(rc <= 100 ? rc : 100);
    update_audio_last_action();
    log_audio_ctl_state();
    return true;
#endif
}

inline bool audio_ctl_toggle_mute() noexcept {
#ifdef FIPSOS_WL_HOST_TEST
    g_ui.audio_present = true;
    g_ui.audio_muted = !g_ui.audio_muted;
    update_audio_last_action();
    return true;
#else
    const int64_t fd = fipsos::sys_open("/dev/audio", fipsos::O_RDWR);
    if (fd < 0) return false;
    audio_ctl_read_fd(fd);
    const bool next = !g_ui.audio_muted;
    const int64_t rc = fipsos::sys_ioctl(
        static_cast<uint64_t>(fd), fipsos::FIPSOS_IOCTL_AUDIO_SET_MUTE, next ? 1ULL : 0ULL
    );
    fipsos::sys_close(static_cast<uint64_t>(fd));
    if (rc < 0) return false;
    g_ui.audio_present = true;
    g_ui.audio_muted = (rc != 0);
    update_audio_last_action();
    log_audio_ctl_state();
    return true;
#endif
}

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
