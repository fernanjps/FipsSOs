#ifndef GB_TYPES_H
#define GB_TYPES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GB_SCREEN_W      160U
#define GB_SCREEN_H      144U
#define GB_FRAME_CYCLES  70224U
#define GB_CLOCK_HZ      4194304U
#define GB_MAX_ROM_SIZE  (2U * 1024U * 1024U)
#define GB_FLAG_Z        0x80U
#define GB_FLAG_N        0x40U
#define GB_FLAG_H        0x20U
#define GB_FLAG_C        0x10U

#define GB_IRQ_VBLANK    0x01U
#define GB_IRQ_STAT      0x02U
#define GB_IRQ_TIMER     0x04U
#define GB_IRQ_SERIAL    0x08U
#define GB_IRQ_JOYPAD    0x10U

#define GB_JOY_RIGHT     0x01U
#define GB_JOY_LEFT      0x02U
#define GB_JOY_UP        0x04U
#define GB_JOY_DOWN      0x08U
#define GB_JOY_A         0x01U
#define GB_JOY_B         0x02U
#define GB_JOY_SELECT    0x04U
#define GB_JOY_START     0x08U

typedef struct {
    uint8_t  enabled;
    uint8_t  dac_enabled;
    uint16_t freq_timer;
    uint8_t  duty_pos;
    uint8_t  duty;
    uint8_t  length_cnt;
    uint8_t  length_en;
    uint8_t  vol;
    uint8_t  env_init;
    uint8_t  env_dir;
    uint8_t  env_period;
    uint8_t  env_timer;
    uint16_t freq;
    uint8_t  sweep_period;
    uint8_t  sweep_shift;
    uint8_t  sweep_neg;
    uint8_t  sweep_timer;
    uint16_t sweep_shadow;
} gb_pulse_ch_t;

typedef struct {
    uint8_t  enabled;
    uint8_t  dac_enabled;
    uint16_t lfsr;
    uint32_t timer;
    uint8_t  length_cnt;
    uint8_t  length_en;
    uint8_t  vol;
    uint8_t  env_init;
    uint8_t  env_dir;
    uint8_t  env_period;
    uint8_t  env_timer;
    uint8_t  width_mode;
    uint8_t  divisor_code;
    uint8_t  shift_amt;
} gb_noise_ch_t;

typedef struct {
    /* CPU Sharp SM83 registers */
    uint8_t  a, f;
    uint8_t  b, c;
    uint8_t  d, e;
    uint8_t  h, l;
    uint16_t sp;
    uint16_t pc;
    uint8_t  ime;
    uint8_t  ei_delay;
    uint8_t  halted;
    uint8_t  halt_bug;

    /* Cartridge image is borrowed for the lifetime of this emulation state. */
    const uint8_t *rom;
    size_t         rom_size;
    uint8_t        mbc_type;
    uint8_t        rom_bank_low;
    uint8_t        bank_high;
    uint8_t        mbc_mode;
    uint8_t        ram_enable;
    size_t         ram_size;
    uint8_t        eram[32768];

    /* DMG internal memory */
    uint8_t  wram[8192];
    uint8_t  vram[8192];
    uint8_t  oam[160];
    uint8_t  hram[127];
    uint8_t  io[128];
    uint8_t  ie;

    /* Timing & PPU */
    uint32_t div_counter;
    uint32_t tima_counter;
    uint32_t ppu_dots;
    uint8_t  ppu_mode;
    uint8_t  stat_irq_line;
    uint8_t  window_line;
    uint8_t  palette_id;
    uint64_t total_cycles;
    uint64_t frame_count;

    /* Joypad (active high in masks: bit=1 pressed) */
    uint8_t  joy_dpad;
    uint8_t  joy_btns;

    /* APU state */
    gb_pulse_ch_t ch1;
    gb_pulse_ch_t ch2;
    gb_noise_ch_t ch4;
    uint32_t apu_frame_acc;
    uint32_t apu_sample_remainder;
    uint8_t  apu_frame_step;

    /* Output 160x144 ARGB32 framebuffer */
    uint32_t fb[GB_SCREEN_W * GB_SCREEN_H];
} gb_t;

#ifdef __cplusplus
}
#endif

#endif /* GB_TYPES_H */
