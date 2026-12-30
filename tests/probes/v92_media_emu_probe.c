#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "fips_sys.h"
#include "gb_apu.h"
#include "gb_cpu.h"
#include "gb_mmu.h"
#include "wav_pcm.h"

#define FIPSOS_IOCTL_AUDIO_GET_VOL  0xC0105013UL
#define FIPSOS_IOCTL_AUDIO_SET_VOL  0xC0105014UL
#define FIPSOS_IOCTL_AUDIO_SET_MUTE 0xC0105015UL

#define FIPSOS_IOCTL_JS_GET_CAPS    0xC0105020UL
#define FIPSOS_IOCTL_JS_INJECT_TEST 0xC0105021UL

typedef struct {
    uint16_t buttons_mask;
    uint8_t  dpad;
    uint8_t  connected;
    int16_t  axis_lx;
    int16_t  axis_ly;
    int16_t  axis_rx;
    int16_t  axis_ry;
    uint32_t seq;
} js_state_t;

typedef struct {
    uint32_t version;
    uint16_t num_buttons;
    uint16_t num_axes;
    uint8_t  connected;
    uint8_t  reserved[3];
    uint32_t events;
} js_caps_t;

static int test_audio_mixer_wav(void) {
    int fd = open("/dev/dsp", O_RDWR);
    if (fd < 0) {
        printf("[probe] FAIL open /dev/dsp errno=%d\n", errno);
        return -1;
    }

    uint8_t vbuf[4] = {0};
    if (ioctl(fd, FIPSOS_IOCTL_AUDIO_GET_VOL, vbuf) < 0 || vbuf[0] != 100 || vbuf[1] != 0) {
        printf("[probe] FAIL initial vol=%u mute=%u\n", vbuf[0], vbuf[1]);
        close(fd);
        return -1;
    }
    if (ioctl(fd, FIPSOS_IOCTL_AUDIO_SET_VOL, 60UL) < 0 ||
        ioctl(fd, FIPSOS_IOCTL_AUDIO_SET_MUTE, 1UL) < 0) {
        printf("[probe] FAIL SET_VOL/SET_MUTE\n");
        close(fd);
        return -1;
    }
    if (ioctl(fd, FIPSOS_IOCTL_AUDIO_GET_VOL, vbuf) < 0 || vbuf[0] != 60 || vbuf[1] != 1) {
        printf("[probe] FAIL verify vol=%u mute=%u\n", vbuf[0], vbuf[1]);
        close(fd);
        return -1;
    }
    if (ioctl(fd, FIPSOS_IOCTL_AUDIO_SET_VOL, 101UL) != -1 || errno != EINVAL) {
        printf("[probe] FAIL SET_VOL(101) expected EINVAL\n");
        close(fd);
        return -1;
    }
    (void)ioctl(fd, FIPSOS_IOCTL_AUDIO_SET_VOL, 100UL);
    (void)ioctl(fd, FIPSOS_IOCTL_AUDIO_SET_MUTE, 0UL);

    uint8_t *wav = (uint8_t *)malloc(32768U);
    if (!wav) { close(fd); return -1; }
    size_t wav_len = 0U;
    fips_wav_info_t info;
    if (fips_wav_build_demo(wav, 32768U, &wav_len) != 0 ||
        fips_wav_parse(wav, wav_len, &info) != 0) {
        printf("[probe] FAIL wav build/parse\n");
        free(wav);
        close(fd);
        return -1;
    }

    uint64_t phase = 0;
    int16_t pcm_out[1024 * 2];
    size_t frames = fips_wav_resample_s16_48k_bounded(wav, wav_len, &info, &phase, pcm_out, 1024U);
    free(wav);
    if (frames != 1024U) {
        printf("[probe] FAIL wav resample frames=%zu\n", frames);
        close(fd);
        return -1;
    }
    ssize_t wr = write(fd, pcm_out, frames * 4U);
    close(fd);
    if (wr != (ssize_t)(frames * 4U)) {
        printf("[probe] FAIL write /dev/dsp wr=%zd\n", wr);
        return -1;
    }
    printf("[probe] AUDIO_WAV_OK (rate=%u -> 48000Hz frames=%zu)\n", info.sample_rate, frames);
    return 0;
}

static int test_gamepad_js0(void) {
    int fd = open("/dev/js0", O_RDWR);
    if (fd < 0) {
        printf("[probe] FAIL open /dev/js0 errno=%d\n", errno);
        return -1;
    }
    js_caps_t caps;
    memset(&caps, 0, sizeof(caps));
    if (ioctl(fd, FIPSOS_IOCTL_JS_GET_CAPS, &caps) < 0 || caps.version != 1U || caps.num_buttons < 8U) {
        printf("[probe] FAIL JS_GET_CAPS\n");
        close(fd);
        return -1;
    }
    js_state_t st0, st1;
    memset(&st0, 0, sizeof(st0));
    if (read(fd, &st0, sizeof(st0)) != (ssize_t)sizeof(st0)) {
        printf("[probe] FAIL initial read /dev/js0\n");
        close(fd);
        return -1;
    }
    js_state_t inj;
    memset(&inj, 0, sizeof(inj));
    inj.buttons_mask = 0x0003U;
    inj.dpad = 0x08U;
    inj.connected = 1U;
    inj.axis_lx = 16384;
    inj.axis_ly = -8192;
    long seq = ioctl(fd, FIPSOS_IOCTL_JS_INJECT_TEST, &inj);
    if (seq <= (long)st0.seq) {
        printf("[probe] FAIL JS_INJECT_TEST seq=%ld\n", seq);
        close(fd);
        return -1;
    }
    memset(&st1, 0, sizeof(st1));
    if (read(fd, &st1, sizeof(st1)) != (ssize_t)sizeof(st1) ||
        st1.buttons_mask != 0x0003U || st1.dpad != 0x08U || st1.connected != 1U ||
        st1.axis_lx != 16384 || st1.seq != (uint32_t)seq) {
        printf("[probe] FAIL verify /dev/js0 injected state\n");
        close(fd);
        return -1;
    }
    memset(&inj, 0, sizeof(inj));
    (void)ioctl(fd, FIPSOS_IOCTL_JS_INJECT_TEST, &inj);
    close(fd);
    printf("[probe] GAMEPAD_JS0_OK (seq=%u btns=0x%04x dpad=0x%02x lx=%d)\n",
           st1.seq, st1.buttons_mask, st1.dpad, st1.axis_lx);
    return 0;
}

static int test_gameboy_rom(void) {
    size_t rom_sz = 0U;
    uint8_t *rom = (uint8_t *)malloc(512U * 1024U);
    if (!rom || fips_read_file("/usr/share/roms/fips_pong.gb", rom, 512U * 1024U, &rom_sz) != 0 ||
        gb_verify_rom_header(rom, rom_sz) != 0) {
        printf("[probe] FAIL load/verify /usr/share/roms/fips_pong.gb\n");
        free(rom);
        return -1;
    }

    gb_t *gb_idle = (gb_t *)calloc(1U, sizeof(gb_t));
    gb_t *gb_inp  = (gb_t *)calloc(1U, sizeof(gb_t));
    if (!gb_idle || !gb_inp) {
        free(gb_idle); free(gb_inp); free(rom);
        return -1;
    }
    gb_init(gb_idle, rom, rom_sz);
    gb_init(gb_inp, rom, rom_sz);

    int16_t apu_buf[800 * 2];
    int apu_nonzero = 0;
    for (int f = 0; f < 130; ++f) {
        gb_set_joypad(gb_idle, 0U, 0U);
        gb_step_frame(gb_idle);

        gb_set_joypad(gb_inp, (f >= 10 && f < 60) ? GB_JOY_RIGHT : 0U, (f >= 10) ? GB_JOY_A : 0U);
        gb_step_frame(gb_inp);
        gb_apu_generate(gb_inp, apu_buf, 800U);
        for (size_t i = 0; i < 1600U; ++i) {
            if (apu_buf[i] != 0) apu_nonzero++;
        }
    }

    size_t diff_pixels = 0U;
    for (size_t i = 0; i < GB_SCREEN_W * GB_SCREEN_H; ++i) {
        if (gb_idle->fb[i] != gb_inp->fb[i]) diff_pixels++;
    }

    uint64_t cycles = gb_inp->total_cycles;
    uint64_t frames = gb_inp->frame_count;
    free(gb_idle);
    free(gb_inp);
    free(rom);

    if (frames < 120ULL || cycles < 120ULL * GB_FRAME_CYCLES || diff_pixels == 0U || apu_nonzero == 0) {
        printf("[probe] FAIL GB emu frames=%llu cycles=%llu diff_px=%zu apu_nz=%d\n",
               (unsigned long long)frames, (unsigned long long)cycles, diff_pixels, apu_nonzero);
        return -1;
    }
    printf("[probe] GAMEBOY_DMG_OK (frames=%llu cycles=%llu diff_px=%zu apu_nz=%d)\n",
           (unsigned long long)frames, (unsigned long long)cycles, diff_pixels, apu_nonzero);
    return 0;
}

int main(void) {
    if (test_audio_mixer_wav() != 0) return 1;
    if (test_gamepad_js0() != 0) return 1;
    if (test_gameboy_rom() != 0) return 1;
    printf("[v92_media_emu_probe] ALL_PASS\n");
    return 0;
}
