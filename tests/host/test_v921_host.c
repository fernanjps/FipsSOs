#include "wav_pcm.h"
#include "gb_apu.h"
#include "gb_cpu.h"
#include "gb_mmu.h"
#include "gb_ppu.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_wav(void) {
    const uint8_t stereo[] = {
        'R','I','F','F', 56,0,0,0, 'W','A','V','E',
        'J','U','N','K', 3,0,0,0, 1,2,3,0,
        'f','m','t',' ', 16,0,0,0, 1,0, 2,0, 0,125,0,0, 0,244,1,0, 4,0, 16,0,
        'd','a','t','a', 8,0,0,0, 0,128,255,127, 255,127,0,128,
    };
    fips_wav_info_t info;
    for (size_t n = 0; n < sizeof(stereo); n++) assert(fips_wav_parse(stereo, n, &info) != 0);
    assert(fips_wav_parse(stereo, sizeof(stereo), &info) == 0);
    assert(info.sample_rate == 32000 && info.channels == 2 && info.total_frames == 2);
    uint64_t phase = 0;
    int16_t out[6];
    assert(fips_wav_resample_s16_48k_bounded(stereo, sizeof(stereo), &info, &phase, out, 2) == 2);
    assert(out[0] == -32768 && out[1] == 32767 && out[2] == 10922 && out[3] == -10923);
    assert(fips_wav_resample_s16_48k_bounded(stereo, sizeof(stereo), &info, &phase, out + 4, 1) == 1);
    assert(out[4] == 32767 && out[5] == -32768 && phase == 96000);
    assert(fips_wav_resample_s16_48k_bounded(stereo, sizeof(stereo), &info, &phase, out, 3) == 0);
    phase = 0;
    assert(fips_wav_resample_s16_48k_bounded(stereo, sizeof(stereo) - 1, &info, &phase, out, 3) == 0);
    uint64_t fp16 = 0;
    assert(fips_wav_resample_s16_48k(stereo, &info, &fp16, out, 3) == 3);
    assert(out[0] == -32768 && out[1] == 32767 && out[4] == 32767 && out[5] == -32768);

    uint8_t bad[sizeof(stereo)];
    memcpy(bad, stereo, sizeof(bad));
    bad[44] = 2; /* Incorrect block alignment for stereo S16LE. */
    assert(fips_wav_parse(bad, sizeof(bad), &info) != 0);
    memcpy(bad, stereo, sizeof(bad));
    bad[52] = 7; /* Incomplete final frame. */
    assert(fips_wav_parse(bad, sizeof(bad), &info) != 0);

    uint8_t mono[] = {
        'R','I','F','F', 40,0,0,0, 'W','A','V','E',
        'f','m','t',' ', 16,0,0,0, 1,0, 1,0, 128,187,0,0, 128,187,0,0, 1,0, 8,0,
        'd','a','t','a', 3,0,0,0, 0,128,255,0,
    };
    assert(fips_wav_parse(mono, sizeof(mono), &info) == 0);
    assert(fips_wav_resample_s16_48k_bounded(mono, sizeof(mono), &info, &phase, out, 3) == 3);
    assert(out[0] == -32768 && out[1] == -32768 && out[2] == 0 && out[3] == 0);
    assert(out[4] == 32512 && out[5] == 32512);

    uint8_t demo[24044];
    size_t len;
    assert(fips_wav_build_demo(demo, sizeof(demo) - 1, &len) != 0);
    assert(fips_wav_build_demo(demo, sizeof(demo), &len) == 0);
    assert(fips_wav_parse(demo, len, &info) == 0);
    phase = 0;
    size_t produced = 0;
    int16_t chunk[257 * 2];
    size_t n;
    while ((n = fips_wav_resample_s16_48k_bounded(demo, len, &info, &phase, chunk, 257)) != 0) {
        produced += n;
        assert(produced <= 26123);
    }
    assert(produced == (12000ULL * FIPS_PCM_RATE + 22049U) / 22050U);
    puts("[PASS] WAV RIFF boundaries, PCM extremes, mono/stereo and exact streaming phase");
}

static gb_t gb;
static uint8_t rom[GB_MAX_ROM_SIZE];

static void stamp_rom(size_t len, uint8_t type, uint8_t rom_code, uint8_t ram_code) {
    rom[0x147] = type;
    rom[0x148] = rom_code;
    rom[0x149] = ram_code;
    uint8_t header = 0;
    for (size_t i = 0x134; i < 0x14d; i++) header = (uint8_t)(header - rom[i] - 1);
    rom[0x14d] = header;
    rom[0x14e] = rom[0x14f] = 0;
    uint16_t sum = 0;
    for (size_t i = 0; i < len; i++) sum = (uint16_t)(sum + rom[i]);
    rom[0x14e] = (uint8_t)(sum >> 8);
    rom[0x14f] = (uint8_t)sum;
}

static void test_cpu(void) {
    static const uint8_t code[] = {
        0x3e,0x99, 0xc6,0x01, 0x27, 0x21,0x00,0xc0, 0x36,0x80, 0xcb,0x06,
        0xcb,0x46, 0xfb,0xf3, 0x76,0x3e,0x12,
    };
    memcpy(rom + 0x150, code, sizeof(code));
    stamp_rom(32768, 0, 0, 0);
    assert(gb_init(&gb, rom, 32768) == 0);
    gb.pc = 0x150;
    assert(gb_cpu_step(&gb) == 8 && gb.a == 0x99);
    assert(gb_cpu_step(&gb) == 8 && gb.a == 0x9a);
    assert(gb_cpu_step(&gb) == 4 && gb.a == 0 && gb.f == (GB_FLAG_C | GB_FLAG_Z));
    assert(gb_cpu_step(&gb) == 12 && gb.h == 0xc0 && gb.l == 0);
    assert(gb_cpu_step(&gb) == 12 && gb.wram[0] == 0x80);
    assert(gb_cpu_step(&gb) == 16 && gb.wram[0] == 1 && gb.f == GB_FLAG_C);
    assert(gb_cpu_step(&gb) == 12 && gb.f == (GB_FLAG_H | GB_FLAG_C));
    assert(gb_cpu_step(&gb) == 4 && gb.ime == 0 && gb.ei_delay == 1);
    assert(gb_cpu_step(&gb) == 4 && gb.ime == 0 && gb.ei_delay == 0);
    gb_write8(&gb, 0xffff, GB_IRQ_VBLANK);
    gb_request_irq(&gb, GB_IRQ_VBLANK);
    assert(gb_cpu_step(&gb) == 4 && gb.halt_bug == 1);
    assert(gb_cpu_step(&gb) == 8 && gb.a == 0x3e && gb.pc == 0x162);
    gb.ime = 1;
    assert(gb_cpu_step(&gb) == 20 && gb.pc == 0x40 && gb.sp == 0xfffc);
    assert(gb_read8(&gb, 0xfffc) == 0x62 && gb_read8(&gb, 0xfffd) == 1);
    puts("[PASS] SM83 BCD, CB memory operands, EI/DI, HALT and IRQ stack");
}

static void test_mmu(void) {
    for (size_t i = 0; i < 128; i++) rom[i * 0x4000] = (uint8_t)i;
    stamp_rom(sizeof(rom), 1, 6, 0);
    assert(gb_init(&gb, rom, sizeof(rom)) == 0);
    assert(gb_read8(&gb, 0x4000) == 1);
    gb_write8(&gb, 0x2000, 0);
    gb_write8(&gb, 0x4000, 2);
    assert(gb_read8(&gb, 0) == 0 && gb_read8(&gb, 0x4000) == 65);
    gb_write8(&gb, 0x6000, 1);
    assert(gb_read8(&gb, 0) == 64 && gb_read8(&gb, 0x4000) == 65);
    gb_write8(&gb, 0, 0x0a);
    assert(gb_read8(&gb, 0xa000) == 0xff);
    stamp_rom(sizeof(rom), 3, 6, 3);
    assert(gb_init(&gb, rom, sizeof(rom)) != 0);
    stamp_rom(512 * 1024, 3, 4, 3);
    assert(gb_init(&gb, rom, 512 * 1024) == 0);
    gb_write8(&gb, 0, 0x0a);
    gb_write8(&gb, 0xa000, 0x31);
    gb_write8(&gb, 0x4000, 3);
    assert(gb_read8(&gb, 0xa000) == 0x31);
    gb_write8(&gb, 0x6000, 1);
    gb_write8(&gb, 0xa000, 0x73);
    assert(gb_read8(&gb, 0xa000) == 0x73 && gb_read8(&gb, 0x4000) == 1);
    gb_write8(&gb, 0x4000, 0);
    assert(gb_read8(&gb, 0xa000) == 0x31);
    gb_write8(&gb, 0, 0);
    assert(gb_read8(&gb, 0xa000) == 0xff);
    gb_write8(&gb, 0xddff, 0x91);
    gb_write8(&gb, 0xe09f, 0x52);
    assert(gb_read8(&gb, 0xfdff) == 0x91 && gb_read8(&gb, 0xc09f) == 0x52);
    gb_write8(&gb, 0xff46, 0xc0);
    assert(gb_read8(&gb, 0xfe9f) == 0x52 && gb_read8(&gb, 0xfea0) == 0xff);
    gb_write8(&gb, 0xff0f, 0);
    gb_write8(&gb, 0xff00, 0x30);
    gb_set_joypad(&gb, GB_JOY_RIGHT, GB_JOY_A);
    assert((gb_read8(&gb, 0xff0f) & GB_IRQ_JOYPAD) == 0);
    gb_write8(&gb, 0xff00, 0x10);
    assert((gb_read8(&gb, 0xff00) & 1) == 0 && (gb_read8(&gb, 0xff0f) & GB_IRQ_JOYPAD));
    puts("[PASS] MBC1 ROM/RAM banking, memory mirrors, OAM DMA and joypad selection");
}

static void test_ppu(void) {
    stamp_rom(32768, 0, 0, 0);
    assert(gb_init(&gb, rom, 32768) == 0);
    gb_write8(&gb, 0xff40, 0x93);
    gb_write8(&gb, 0xff47, 0xe4);
    gb_write8(&gb, 0xff48, 0xe4);
    gb_write8(&gb, 0x8010, 0xff); /* Sprite tile 1, color 1. */
    gb_write8(&gb, 0x8021, 0xff); /* Sprite tile 2, color 2. */
    gb_write8(&gb, 0x8030, 0xff);
    gb_write8(&gb, 0x8031, 0xff); /* Sprite tile 3, color 3. */
    const uint8_t oam[] = {16,16,1,0, 16,15,2,0, 16,15,3,0};
    for (size_t i = 0; i < sizeof(oam); i++) gb_write8(&gb, (uint16_t)(0xfe00U + i), oam[i]);
    gb_ppu_tick(&gb, 80);
    assert(gb.ppu_mode == 3);
    gb_write8(&gb, 0xff41, 0x08);
    gb_ppu_tick(&gb, 172);
    assert(gb.ppu_mode == 0 && (gb_read8(&gb, 0xff0f) & GB_IRQ_STAT));
    assert(gb.fb[6] == 0xff9bbc0f && gb.fb[7] == 0xff306230 && gb.fb[8] == 0xff306230);
    assert(gb.fb[15] == 0xff8bac0f);
    gb_ppu_tick(&gb, 456 * 144 - 252);
    assert(gb.ppu_mode == 1 && gb_read8(&gb, 0xff44) == 144 && (gb_read8(&gb, 0xff0f) & GB_IRQ_VBLANK));
    gb_write8(&gb, 0xff44, 5);
    assert(gb_read8(&gb, 0xff44) == 144);
    gb_ppu_tick(&gb, 4560);
    assert(gb.ppu_mode == 2 && gb_read8(&gb, 0xff44) == 0);
    gb_write8(&gb, 0xff40, 0);
    assert(gb.ppu_mode == 0 && gb_read8(&gb, 0xff44) == 0);
    puts("[PASS] DMG scanlines, sprite priority, STAT and VBlank timing");
}

static void test_rom(const char *path) {
    FILE *file = fopen(path, "rb");
    assert(file);
    assert(fread(rom, 1, 32768, file) == 32768 && fgetc(file) == EOF && fclose(file) == 0);
    assert(gb_init(&gb, rom, 32768) == 0);
    assert(gb_init(&gb, rom, 32767) != 0);
    rom[0x150] ^= 1;
    assert(gb_init(&gb, rom, 32768) != 0);
    rom[0x150] ^= 1;
    stamp_rom(32768, 0x19, 0, 0);
    assert(gb_init(&gb, rom, 32768) != 0);
    stamp_rom(32768, 0, 0, 0);
    assert(gb_init(&gb, rom, 32768) == 0);
    for (unsigned i = 0; i < 120; i++) gb_step_frame(&gb);
    assert(gb.frame_count == 120 && gb.total_cycles >= 120ULL * GB_FRAME_CYCLES);
    assert(gb.total_cycles < 120ULL * GB_FRAME_CYCLES + 24);
    puts("[PASS] Generated homebrew ROM, validation and 120 frames without cumulative drift");
}

static void test_apu(void) {
    assert(gb_init(&gb, rom, 32768) == 0);
    gb_write8(&gb, 0xff21, 0xf0);
    gb_write8(&gb, 0xff22, 0xc7);
    gb_write8(&gb, 0xff23, 0x80);
    uint32_t period = 112U << 12;
    assert(gb.ch4.timer == period);
    int16_t out[20] = {0};
    gb_apu_generate(&gb, out, 10);
    assert(gb.ch4.timer == period - (10U * GB_CLOCK_HZ / 48000U));
    assert(out[0] != 0 && out[0] == out[1]);
    puts("[PASS] APU noise timer range and fractional 48 kHz clock");
}

int main(int argc, char **argv) {
    assert(argc == 2);
    test_wav();
    test_cpu();
    test_mmu();
    test_ppu();
    test_rom(argv[1]);
    test_apu();
    return 0;
}
