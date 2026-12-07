#include "fipsos_wm.hpp"
#include "ui_font_aa.hpp"

extern "C" {
#include "fips_str.h"
#include "fips_surface.h"
#include "fips_sys.h"
#include "wav_pcm.h"
}

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace {

constexpr int kWinW = 520;
constexpr int kWinH = 300;
constexpr unsigned long FIPSOS_IOCTL_AUDIO_GET_VOL  = 0xC0105013UL;
constexpr unsigned long FIPSOS_IOCTL_AUDIO_SET_VOL  = 0xC0105014UL;
constexpr unsigned long FIPSOS_IOCTL_AUDIO_SET_MUTE = 0xC0105015UL;

struct PlayerState {
    uint8_t*       wav_buf;
    size_t         wav_len;
    fips_wav_info_t info;
    uint64_t       phase;
    bool           playing;
    int            dsp_fd;
    int            volume;
    bool           muted;
    bool           dirty;
    char           title[96];
    int16_t        pcm_chunk[2048 * 2];
};

void draw_glyph(fips_surface_t* s, int gx, int gy, uint32_t cp, uint32_t rgb) noexcept {
    const size_t idx = fipsos::ui::font_aa::sans_glyph_index(cp);
    const auto& g = fipsos::ui::font_aa::kSansGlyphs[idx];
    for (int r = 0; r < 16; ++r) {
        const int py = gy + r;
        if (py < 0 || py >= static_cast<int>(s->height)) continue;
        const uint64_t row = g.rows[r];
        if (row == 0ULL) continue;
        uint32_t* dst = s->pixels + static_cast<size_t>(py) * s->stride;
        for (int c = 0; c < static_cast<int>(g.w); ++c) {
            const uint32_t a15 = static_cast<uint32_t>((row >> (c * 4)) & 0xFULL);
            if (a15 == 0U) continue;
            const int px = gx + g.xoff + c;
            if (px < 0 || px >= static_cast<int>(s->width)) continue;
            const uint32_t alpha = (a15 * 255U) / 15U;
            dst[px] = fips_blend_pixel(dst[px], (alpha << 24) | (rgb & 0xFFFFFFU));
        }
    }
}

void draw_text(fips_surface_t* s, const char* txt, int x, int y, uint32_t rgb, int max_x) noexcept {
    if (!txt) return;
    int cx = x;
    const char* p = txt;
    while (*p) {
        const uint32_t cp = fipsos::ui::font_aa::decode_utf8(p);
        if (cp == 0U) break;
        const size_t idx = fipsos::ui::font_aa::sans_glyph_index(cp);
        const int adv = static_cast<int>(fipsos::ui::font_aa::kSansGlyphs[idx].adv);
        if (cx + adv > max_x) break;
        draw_glyph(s, cx, y, cp, rgb);
        cx += adv;
    }
}

void sync_mixer_to_dsp(PlayerState& st) noexcept {
    if (st.dsp_fd < 0) return;
    (void)ioctl(st.dsp_fd, FIPSOS_IOCTL_AUDIO_SET_VOL, static_cast<unsigned long>(st.volume));
    (void)ioctl(st.dsp_fd, FIPSOS_IOCTL_AUDIO_SET_MUTE, st.muted ? 1UL : 0UL);
}

void read_mixer_from_dsp(PlayerState& st) noexcept {
    if (st.dsp_fd < 0) return;
    uint8_t buf[4]{100, 0, 0, 0};
    if (ioctl(st.dsp_fd, FIPSOS_IOCTL_AUDIO_GET_VOL, buf) >= 0) {
        st.volume = (buf[0] <= 100) ? static_cast<int>(buf[0]) : 100;
        st.muted = (buf[1] != 0);
    }
}

void render_player(fips_surface_t* s, const PlayerState& st) noexcept {
    fips_surface_clear(s, 0xFF0F172AU);
    fips_surface_drop_shadow(s, 14, 14, kWinW - 28, kWinH - 28, 12, 6, 3, 160U);
    fips_surface_rounded_rect(s, 14, 14, kWinW - 28, kWinH - 28, 12, 0xFF1E293BU);
    fips_surface_bevel_rim(s, 14, 14, kWinW - 28, kWinH - 28, 12, 0x35FFFFFFU, 0x60000000U);

    draw_text(s, st.title, 28, 24, 0xF8FAFCU, kWinW - 28);
    char meta[96]{};
    snprintf(meta, sizeof(meta), "WAV PCM %uHz %uch %u-bit -> HDA 48kHz | %s",
             st.info.sample_rate, st.info.channels, st.info.bits_per_sample,
             st.playing ? "REPRODUCIENDO" : "PAUSADO");
    draw_text(s, meta, 28, 46, 0x94A3B8U, kWinW - 28);

    // Waveform / spectrum box
    const int wx = 28, wy = 74, ww = kWinW - 56, wh = 94;
    fips_surface_rounded_rect(s, wx, wy, ww, wh, 8, 0xFF0F172AU);
    const uint32_t cur_frame = static_cast<uint32_t>(st.phase / FIPS_PCM_RATE);
    const int bars = 36;
    const int bar_w = (ww - 20) / bars;
    for (int i = 0; i < bars; ++i) {
        uint32_t f_idx = (st.info.total_frames > 0)
            ? static_cast<uint32_t>((static_cast<uint64_t>(i) * st.info.total_frames) / bars)
            : 0U;
        int amp = 14 + ((static_cast<int>(f_idx * 7U + i * 19U) & 0x3F));
        if (st.wav_buf && f_idx < st.info.total_frames && st.info.bits_per_sample == 16) {
            const size_t off = st.info.data_offset + static_cast<size_t>(f_idx) * st.info.channels * 2U;
            if (off + 2U <= st.wav_len) {
                int16_t v = static_cast<int16_t>(st.wav_buf[off] | (st.wav_buf[off + 1] << 8));
                int a = (v < 0 ? -v : v) / 420;
                amp = (a < 8) ? 8 : (a > wh - 16 ? wh - 16 : a);
            }
        }
        const bool passed = (f_idx <= cur_frame);
        const uint32_t col = st.muted ? 0xFF475569U : (passed ? 0xFFF59E0BU : 0xFF38BDF8U);
        const int bx = wx + 10 + i * bar_w;
        const int by = wy + (wh - amp) / 2;
        fips_surface_rounded_rect(s, bx, by, bar_w - 3, amp, 2, col);
    }

    // Progress bar
    const int px = 28, py = 180, pw = kWinW - 56;
    fips_surface_rounded_rect(s, px, py, pw, 8, 4, 0xFF0F172AU);
    int fill_w = 0;
    if (st.info.total_frames > 0) {
        fill_w = static_cast<int>((static_cast<uint64_t>(cur_frame) * pw) / st.info.total_frames);
        if (fill_w > pw) fill_w = pw;
    }
    if (fill_w > 0) fips_surface_rounded_rect(s, px, py, fill_w, 8, 4, 0xFFF59E0BU);

    // Transport buttons: Play, Pausa, Stop, Mute
    const char* labels[4] = {"Play", "Pausa", "Stop", st.muted ? "Unmute" : "Mute"};
    const uint32_t cols[4] = {0xFF22C55EU, 0xFF38BDF8U, 0xFFEF4444U, st.muted ? 0xFFF59E0BU : 0xFF475569U};
    for (int i = 0; i < 4; ++i) {
        const int bx = 28 + i * 74;
        const int by = 204;
        fips_surface_rounded_rect(s, bx, by, 66, 30, 6, cols[i]);
        draw_text(s, labels[i], bx + 10, by + 7, 0x0F172AU, bx + 62);
    }

    // Volume slider (x = 340..492)
    char vtxt[32]{};
    snprintf(vtxt, sizeof(vtxt), "Vol %d%%", st.volume);
    draw_text(s, vtxt, 340, 202, 0xE2E8F0U, 492);
    fips_surface_rounded_rect(s, 340, 224, 152, 10, 5, 0xFF0F172AU);
    const int vw = (152 * st.volume) / 100;
    if (vw > 0) fips_surface_rounded_rect(s, 340, 224, vw, 10, 5, st.muted ? 0xFF64748BU : 0xFF38BDF8U);

    draw_text(s, "Espacio: Play/Pausa | +/-: Volumen | M: Mute | Q/Esc: Salir",
              28, 254, 0x94A3B8U, kWinW - 28);
}

void step_audio(PlayerState& st) noexcept {
    if (!st.playing || st.dsp_fd < 0) return;
    const uint64_t start = st.phase;
    size_t frames = fips_wav_resample_s16_48k_bounded(st.wav_buf, st.wav_len, &st.info, &st.phase, st.pcm_chunk, 1024U);
    if (frames == 0U) {
        st.phase = 0;
        st.playing = false;
        st.dirty = true;
        return;
    }
    ssize_t wr = write(st.dsp_fd, st.pcm_chunk, frames * 4U);
    if (wr < 0) {
        st.phase = start;
        st.playing = false;
    } else {
        st.phase = start + static_cast<uint64_t>(wr / 4) * st.info.sample_rate;
    }
    st.dirty = true;
}

void handle_click(PlayerState& st, int mx, int my) noexcept {
    if (my >= 204 && my <= 234) {
        for (int i = 0; i < 4; ++i) {
            const int bx = 28 + i * 74;
            if (mx >= bx && mx < bx + 66) {
                if (i == 0) st.playing = true;
                else if (i == 1) st.playing = false;
                else if (i == 2) { st.playing = false; st.phase = 0; }
                else { st.muted = !st.muted; sync_mixer_to_dsp(st); }
                st.dirty = true;
                return;
            }
        }
        if (mx >= 340 && mx <= 492) {
            int v = ((mx - 340) * 100) / 152;
            if (v < 0) v = 0; else if (v > 100) v = 100;
            st.volume = v;
            sync_mixer_to_dsp(st);
            st.dirty = true;
        }
    }
}

bool load_audio_source(PlayerState& st, const char* path) noexcept {
    if (path && path[0]) {
        constexpr size_t kMaxWav = 2U * 1024U * 1024U;
        uint8_t* raw = static_cast<uint8_t*>(malloc(kMaxWav + 1));
        size_t sz = 0U;
        if (raw && fips_read_file(path, raw, kMaxWav + 1, &sz) == 0 && sz <= kMaxWav &&
            fips_wav_parse(raw, sz, &st.info) == 0) {
            st.wav_buf = raw;
            st.wav_len = sz;
            fips_strlcpy(st.title, path, sizeof(st.title));
            return true;
        }
        free(raw);
        return false;
    }
    st.wav_buf = static_cast<uint8_t*>(malloc(32768U));
    if (!st.wav_buf) return false;
    if (fips_wav_build_demo(st.wav_buf, 32768U, &st.wav_len) != 0 ||
        fips_wav_parse(st.wav_buf, st.wav_len, &st.info) != 0) {
        free(st.wav_buf);
        st.wav_buf = nullptr;
        return false;
    }
    fips_strlcpy(st.title, "Pista Demo Sintetizada (Arpegio C5-C6)", sizeof(st.title));
    return true;
}

} // namespace

int main(int argc, char** argv) {
    bool auto_test = false;
    const char* wav_path = nullptr;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--auto-test") == 0) auto_test = true;
        else if (argv[i][0] != '-') wav_path = argv[i];
    }

    PlayerState st{};
    st.dsp_fd = open("/dev/dsp", O_RDWR);
    st.volume = 100;
    st.dirty = true;
    read_mixer_from_dsp(st);
    if (!load_audio_source(st, wav_path)) {
        if (st.dsp_fd >= 0) close(st.dsp_fd);
        fprintf(stderr, "[fips_player.elf] Error cargando WAV\n");
        return 1;
    }

    FipsWindow* win = fips_win_create(kWinW, kWinH, "Reproductor WAV FipSOs", 0xF59E0BU);
    for (int r = 0; !win && auto_test && r < 40; ++r) {
        fips_sleep_ms(100);
        win = fips_win_create(kWinW, kWinH, "Reproductor WAV FipSOs", 0xF59E0BU);
    }
    if (!win) {
        free(st.wav_buf);
        if (st.dsp_fd >= 0) close(st.dsp_fd);
        return 1;
    }
    uint32_t stride = 0U;
    uint32_t* fb = fips_win_framebuffer(win, &stride);
    if (!fb || stride < static_cast<uint32_t>(kWinW)) {
        fips_win_destroy(win);
        free(st.wav_buf);
        if (st.dsp_fd >= 0) close(st.dsp_fd);
        return 1;
    }
    fips_surface_t surf{fb, static_cast<uint32_t>(kWinW), static_cast<uint32_t>(kWinH), stride};

    if (auto_test) {
        st.volume = 75;
        st.muted = true;
        sync_mixer_to_dsp(st);
        st.muted = false;
        sync_mixer_to_dsp(st);
        read_mixer_from_dsp(st);
        st.playing = true;
        step_audio(st);
        render_player(&surf, st);
        (void)fips_win_commit(win, 0, 0, kWinW, kWinH);
        const bool passed = st.phase != 0 && st.volume == 75 && !st.muted;
        printf("[fips_player.elf] %s (vol=%d mute=%d frames=%u)\n",
               passed ? "PLAYER_AUTOTEST_OK" : "PLAYER_AUTOTEST_FAIL",
               st.volume, st.muted ? 1 : 0, static_cast<unsigned>(st.phase / FIPS_PCM_RATE));
        fflush(stdout);
        fips_sleep_ms(120);
        fips_win_destroy(win);
        free(st.wav_buf);
        if (st.dsp_fd >= 0) close(st.dsp_fd);
        return passed ? 0 : 1;
    }

    bool running = true;
    while (running) {
        FipsEvent ev{};
        while (true) {
            const int rc = fips_win_poll_event(win, &ev);
            if (rc < 0) { running = false; break; }
            if (rc == 0) break;
            if (ev.kind == FIPS_EV_CLOSE_REQ) { running = false; break; }
            if (ev.kind == FIPS_EV_KEY_DOWN) {
                if (ev.code == 0x1BU || ev.code == 'q' || ev.code == 'Q') { running = false; break; }
                if (ev.code == ' ') { st.playing = !st.playing; st.dirty = true; }
                else if (ev.code == 'm' || ev.code == 'M') { st.muted = !st.muted; sync_mixer_to_dsp(st); st.dirty = true; }
                else if (ev.code == '+' || ev.code == '=') {
                    st.volume = (st.volume + 5 <= 100) ? st.volume + 5 : 100;
                    sync_mixer_to_dsp(st); st.dirty = true;
                } else if (ev.code == '-') {
                    st.volume = (st.volume >= 5) ? st.volume - 5 : 0;
                    sync_mixer_to_dsp(st); st.dirty = true;
                }
            } else if (ev.kind == FIPS_EV_MOUSE_DOWN && (ev.buttons & 1U) != 0U) {
                handle_click(st, ev.x, ev.y);
            }
        }
        if (!running) break;
        if (st.playing) step_audio(st);
        if (st.dirty) {
            render_player(&surf, st);
            (void)fips_win_commit(win, 0, 0, kWinW, kWinH);
            st.dirty = false;
        }
        fips_sleep_ms(20);
    }

    fips_win_destroy(win);
    free(st.wav_buf);
    if (st.dsp_fd >= 0) close(st.dsp_fd);
    return 0;
}
