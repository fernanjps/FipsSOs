#include "fipsos_wm.hpp"
#include "ui_font_aa.hpp"

extern "C" {
#include "fips_str.h"
#include "fips_surface.h"
#include "fips_sys.h"
#include "gb_apu.h"
#include "gb_cpu.h"
#include "gb_mmu.h"
}

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

namespace {

constexpr int kWinW = 520;
constexpr int kWinH = 488;
constexpr int kBarH = 48;
constexpr int kFbX  = 20;
constexpr int kFbY  = 52;
constexpr int kFbW  = 480; /* 160 * 3 */
constexpr int kFbH  = 432; /* 144 * 3 */
constexpr uint32_t kAudioHz = 48000;
constexpr uint32_t kSamplesNumerator = GB_FRAME_CYCLES * kAudioHz;
constexpr size_t kMaxSamples = (kSamplesNumerator + GB_CLOCK_HZ - 1U) / GB_CLOCK_HZ;

struct JsState {
    uint16_t buttons_mask;
    uint8_t  dpad;
    uint8_t  connected;
    int16_t  axis_lx;
    int16_t  axis_ly;
    int16_t  axis_rx;
    int16_t  axis_ry;
    uint32_t seq;
};

struct EmuState {
    gb_t     gb;
    uint8_t* rom_buf;
    size_t   rom_len;
    int      js_fd;
    int      dsp_fd;
    bool     audio_on;
    uint8_t  kbd_dpad;
    uint8_t  kbd_btns;
    uint8_t  kbd_hold;
    uint64_t last_fps_ms;
    uint32_t fps_frames;
    uint32_t fps_val;
    char     rom_name[64];
    uint32_t audio_remainder;
    int16_t  audio_buf[kMaxSamples * 2];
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

void render_emu(fips_surface_t* s, EmuState& st) noexcept {
    fips_surface_clear(s, 0xFF0F172AU);
    fips_surface_fill_rect(s, 0, 0, kWinW, kBarH, 0xFF1E293BU);

    static const char* kPalNames[3] = {"Verde", "Gris", "Ambar"};
    char info[96]{};
    snprintf(info, sizeof(info), "DMG-01 | %s | %u FPS", st.rom_name, st.fps_val);
    draw_text(s, info, 14, 15, 0xF8FAFCU, 300);

    fips_surface_rounded_rect(s, 308, 10, 96, 28, 6, 0xFF334155U);
    char pal_lbl[32]{};
    snprintf(pal_lbl, sizeof(pal_lbl), "Pal: %s", kPalNames[st.gb.palette_id % 3U]);
    draw_text(s, pal_lbl, 316, 16, 0xFBBF24U, 400);

    fips_surface_rounded_rect(s, 412, 10, 94, 28, 6, st.audio_on ? 0xFF22C55EU : 0xFF475569U);
    draw_text(s, st.audio_on ? "Audio: ON" : "Audio: OFF", 420, 16, 0x0F172AU, 502);

    fips_surface_rounded_rect(s, kFbX - 4, kFbY - 2, kFbW + 8, kFbH + 4, 8, 0xFF1E293BU);
    fips_surface_t src{st.gb.fb, GB_SCREEN_W, GB_SCREEN_H, GB_SCREEN_W};
    fips_surface_scale_bilinear(s, &src, kFbX, kFbY, kFbW, kFbH);
}

void poll_gamepad(EmuState& st, uint8_t& dpad_out, uint8_t& btns_out) noexcept {
    dpad_out = st.kbd_dpad;
    btns_out = st.kbd_btns;
    if (st.js_fd < 0) return;
    JsState js{};
    if (read(st.js_fd, &js, sizeof(js)) == static_cast<ssize_t>(sizeof(js)) && js.connected) {
        if (js.dpad & 0x01U) dpad_out |= GB_JOY_UP;
        if (js.dpad & 0x02U) dpad_out |= GB_JOY_DOWN;
        if (js.dpad & 0x04U) dpad_out |= GB_JOY_LEFT;
        if (js.dpad & 0x08U) dpad_out |= GB_JOY_RIGHT;
        if (js.axis_lx < -8192) dpad_out |= GB_JOY_LEFT;
        if (js.axis_lx > 8192)  dpad_out |= GB_JOY_RIGHT;
        if (js.axis_ly < -8192) dpad_out |= GB_JOY_UP;
        if (js.axis_ly > 8192)  dpad_out |= GB_JOY_DOWN;
        if (js.buttons_mask & (1U << 0)) btns_out |= GB_JOY_A;
        if (js.buttons_mask & (1U << 1)) btns_out |= GB_JOY_B;
        if (js.buttons_mask & (1U << 6)) btns_out |= GB_JOY_SELECT;
        if (js.buttons_mask & (1U << 7)) btns_out |= GB_JOY_START;
    }
}

void apply_key(EmuState& st, uint16_t code, bool down) noexcept {
    auto set_bit = [down](uint8_t& mask, uint8_t bit) {
        if (down) mask |= bit;
        else mask = static_cast<uint8_t>(mask & ~bit);
    };
    if (code == 0x101U || code == 'w' || code == 'W') set_bit(st.kbd_dpad, GB_JOY_UP);
    else if (code == 0x102U || code == 's' || code == 'S') set_bit(st.kbd_dpad, GB_JOY_DOWN);
    else if (code == 0x103U || code == 'a' || code == 'A') set_bit(st.kbd_dpad, GB_JOY_LEFT);
    else if (code == 0x104U || code == 'd' || code == 'D') set_bit(st.kbd_dpad, GB_JOY_RIGHT);
    else if (code == 'z' || code == 'Z' || code == 'j' || code == 'J') set_bit(st.kbd_btns, GB_JOY_A);
    else if (code == 'x' || code == 'X' || code == 'k' || code == 'K') set_bit(st.kbd_btns, GB_JOY_B);
    else if (code == '\n' || code == '\r') set_bit(st.kbd_btns, GB_JOY_START);
    else if (code == '\t' || code == ' ') set_bit(st.kbd_btns, GB_JOY_SELECT);
    else if (down && (code == 'p' || code == 'P')) st.gb.palette_id = (st.gb.palette_id + 1U) % 3U;
    else if (down && (code == 'm' || code == 'M')) st.audio_on = !st.audio_on;
}

bool load_rom(EmuState& st, const char* cli_path) noexcept {
    const char* path = cli_path ? cli_path : "/usr/share/roms/fips_pong.gb";
    uint8_t* data = static_cast<uint8_t*>(malloc(GB_MAX_ROM_SIZE + 1U));
    size_t size = 0;
    if (!data || fips_read_file(path, data, GB_MAX_ROM_SIZE + 1U, &size) != 0 ||
        gb_init(&st.gb, data, size) != 0) {
        free(data);
        return false;
    }
    st.rom_buf = data;
    st.rom_len = size;
    const char* slash = strrchr(path, '/');
    fips_strlcpy(st.rom_name, slash ? slash + 1 : path, sizeof(st.rom_name));
    return true;
}

} // namespace

int main(int argc, char** argv) {
    bool auto_test = false;
    const char* rom_path = nullptr;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--auto-test") == 0) auto_test = true;
        else if (argv[i][0] != '-') rom_path = argv[i];
    }

    EmuState* st = static_cast<EmuState*>(calloc(1U, sizeof(EmuState)));
    if (!st) return 1;
    st->js_fd = open("/dev/js0", O_RDONLY);
    st->dsp_fd = open("/dev/dsp", O_WRONLY);
    st->audio_on = false;
    st->fps_val = 60U;
    if (!load_rom(*st, rom_path)) {
        if (st->js_fd >= 0) close(st->js_fd);
        if (st->dsp_fd >= 0) close(st->dsp_fd);
        free(st);
        fprintf(stderr, "[fips_emu.elf] Error cargando ROM Game Boy\n");
        return 1;
    }

    FipsWindow* win = fips_win_create(kWinW, kWinH, "Emulador Game Boy FipSOs", 0x22C55EU);
    for (int r = 0; !win && auto_test && r < 40; ++r) {
        fips_sleep_ms(100);
        win = fips_win_create(kWinW, kWinH, "Emulador Game Boy FipSOs", 0x22C55EU);
    }
    if (!win) {
        free(st->rom_buf);
        if (st->js_fd >= 0) close(st->js_fd);
        if (st->dsp_fd >= 0) close(st->dsp_fd);
        free(st);
        return 1;
    }
    uint32_t stride = 0U;
    uint32_t* fb = fips_win_framebuffer(win, &stride);
    if (!fb || stride < static_cast<uint32_t>(kWinW)) {
        fips_win_destroy(win);
        free(st->rom_buf);
        if (st->js_fd >= 0) close(st->js_fd);
        if (st->dsp_fd >= 0) close(st->dsp_fd);
        free(st);
        return 1;
    }
    fips_surface_t surf{fb, static_cast<uint32_t>(kWinW), static_cast<uint32_t>(kWinH), stride};

    if (auto_test) {
        for (int f = 0; f < 24; ++f) {
            gb_set_joypad(&st->gb, (f >= 8 && f < 16) ? GB_JOY_RIGHT : 0U, (f >= 10) ? GB_JOY_A : 0U);
            gb_step_frame(&st->gb);
        }
        render_emu(&surf, *st);
        (void)fips_win_commit(win, 0, 0, kWinW, kWinH);
        printf("[fips_emu.elf] EMU_AUTOTEST_OK (frames=%llu cycles=%llu)\n",
               static_cast<unsigned long long>(st->gb.frame_count),
               static_cast<unsigned long long>(st->gb.total_cycles));
        fflush(stdout);
        fips_sleep_ms(120);
        fips_win_destroy(win);
        free(st->rom_buf);
        if (st->js_fd >= 0) close(st->js_fd);
        if (st->dsp_fd >= 0) close(st->dsp_fd);
        free(st);
        return 0;
    }

    st->last_fps_ms = fips_monotonic_ms();
    bool running = true;
    while (running) {
        const uint64_t frame_start = fips_monotonic_ms();
        FipsEvent ev{};
        while (true) {
            const int rc = fips_win_poll_event(win, &ev);
            if (rc < 0) { running = false; break; }
            if (rc == 0) break;
            if (ev.kind == FIPS_EV_CLOSE_REQ) { running = false; break; }
            if (ev.kind == FIPS_EV_KEY_DOWN) {
                if (ev.code == 0x1BU || ev.code == 'q' || ev.code == 'Q') { running = false; break; }
                apply_key(*st, ev.code, true);
                st->kbd_hold = 6U;
            } else if (ev.kind == FIPS_EV_MOUSE_DOWN && (ev.buttons & 1U) != 0U && ev.y < kBarH) {
                if (ev.x >= 308 && ev.x <= 404) st->gb.palette_id = (st->gb.palette_id + 1U) % 3U;
                else if (ev.x >= 412 && ev.x <= 506) st->audio_on = !st->audio_on;
            }
        }
        if (!running) break;

        uint8_t dp = 0U, bt = 0U;
        poll_gamepad(*st, dp, bt);
        gb_set_joypad(&st->gb, dp, bt);
        gb_step_frame(&st->gb);
        if (st->kbd_hold > 0U && --st->kbd_hold == 0U) {
            st->kbd_dpad = 0U;
            st->kbd_btns = 0U;
        }

        st->audio_remainder += kSamplesNumerator;
        size_t samples = st->audio_remainder / GB_CLOCK_HZ;
        st->audio_remainder %= GB_CLOCK_HZ;
        gb_apu_generate(&st->gb, st->audio_buf, samples);
        if (st->audio_on && st->dsp_fd >= 0 && write(st->dsp_fd, st->audio_buf, samples * 4U) < 0) {
            st->audio_on = false;
        }

        st->fps_frames++;
        uint64_t now = fips_monotonic_ms();
        if (now - st->last_fps_ms >= 500ULL) {
            st->fps_val = static_cast<uint32_t>((st->fps_frames * 1000ULL) / (now - st->last_fps_ms));
            st->fps_frames = 0U;
            st->last_fps_ms = now;
        }
        render_emu(&surf, *st);
        (void)fips_win_commit(win, 0, 0, kWinW, kWinH);
        const uint64_t elapsed = fips_monotonic_ms() - frame_start;
        if (elapsed < 16U) fips_sleep_ms(static_cast<uint32_t>(16U - elapsed));
    }

    fips_win_destroy(win);
    free(st->rom_buf);
    if (st->js_fd >= 0) close(st->js_fd);
    if (st->dsp_fd >= 0) close(st->dsp_fd);
    free(st);
    return 0;
}
