#include "gb_apu.h"

static const uint8_t kDutyTable[4][8] = {
    {0, 0, 0, 0, 0, 0, 0, 1},
    {1, 0, 0, 0, 0, 0, 0, 1},
    {1, 0, 0, 0, 0, 1, 1, 1},
    {0, 1, 1, 1, 1, 1, 1, 0},
};

static const uint8_t kNoiseDivs[8] = {8, 16, 32, 48, 64, 80, 96, 112};

static void trigger_pulse(gb_pulse_ch_t *ch, int is_ch1) {
    if (ch->length_cnt == 0U) ch->length_cnt = 64U;
    ch->freq_timer = (uint16_t)((2048U - (ch->freq & 0x07FFU)) * 4U);
    if (ch->freq_timer == 0U) ch->freq_timer = 4U;
    ch->env_timer = ch->env_period ? ch->env_period : 8U;
    ch->vol = ch->env_init;
    ch->enabled = ch->dac_enabled ? 1U : 0U;
    if (is_ch1) {
        ch->sweep_shadow = ch->freq;
        ch->sweep_timer = ch->sweep_period ? ch->sweep_period : 8U;
    }
}

void gb_apu_write_reg(gb_t *gb, uint16_t addr, uint8_t val) {
    switch (addr) {
    case 0xFF10:
        gb->ch1.sweep_period = (uint8_t)((val >> 4) & 7U);
        gb->ch1.sweep_neg = (uint8_t)((val >> 3) & 1U);
        gb->ch1.sweep_shift = (uint8_t)(val & 7U);
        break;
    case 0xFF11:
        gb->ch1.duty = (uint8_t)((val >> 6) & 3U);
        gb->ch1.length_cnt = (uint8_t)(64U - (val & 0x3FU));
        break;
    case 0xFF12:
        gb->ch1.env_init = (uint8_t)((val >> 4) & 0x0FU);
        gb->ch1.env_dir = (uint8_t)((val >> 3) & 1U);
        gb->ch1.env_period = (uint8_t)(val & 7U);
        gb->ch1.dac_enabled = ((val & 0xF8U) != 0U) ? 1U : 0U;
        if (!gb->ch1.dac_enabled) gb->ch1.enabled = 0U;
        break;
    case 0xFF13:
        gb->ch1.freq = (uint16_t)((gb->ch1.freq & 0x0700U) | val);
        break;
    case 0xFF14:
        gb->ch1.freq = (uint16_t)((gb->ch1.freq & 0x00FFU) | ((uint16_t)(val & 7U) << 8));
        gb->ch1.length_en = (uint8_t)((val >> 6) & 1U);
        if (val & 0x80U) trigger_pulse(&gb->ch1, 1);
        break;
    case 0xFF16:
        gb->ch2.duty = (uint8_t)((val >> 6) & 3U);
        gb->ch2.length_cnt = (uint8_t)(64U - (val & 0x3FU));
        break;
    case 0xFF17:
        gb->ch2.env_init = (uint8_t)((val >> 4) & 0x0FU);
        gb->ch2.env_dir = (uint8_t)((val >> 3) & 1U);
        gb->ch2.env_period = (uint8_t)(val & 7U);
        gb->ch2.dac_enabled = ((val & 0xF8U) != 0U) ? 1U : 0U;
        if (!gb->ch2.dac_enabled) gb->ch2.enabled = 0U;
        break;
    case 0xFF18:
        gb->ch2.freq = (uint16_t)((gb->ch2.freq & 0x0700U) | val);
        break;
    case 0xFF19:
        gb->ch2.freq = (uint16_t)((gb->ch2.freq & 0x00FFU) | ((uint16_t)(val & 7U) << 8));
        gb->ch2.length_en = (uint8_t)((val >> 6) & 1U);
        if (val & 0x80U) trigger_pulse(&gb->ch2, 0);
        break;
    case 0xFF20:
        gb->ch4.length_cnt = (uint8_t)(64U - (val & 0x3FU));
        break;
    case 0xFF21:
        gb->ch4.env_init = (uint8_t)((val >> 4) & 0x0FU);
        gb->ch4.env_dir = (uint8_t)((val >> 3) & 1U);
        gb->ch4.env_period = (uint8_t)(val & 7U);
        gb->ch4.dac_enabled = ((val & 0xF8U) != 0U) ? 1U : 0U;
        if (!gb->ch4.dac_enabled) gb->ch4.enabled = 0U;
        break;
    case 0xFF22:
        gb->ch4.shift_amt = (uint8_t)((val >> 4) & 0x0FU);
        gb->ch4.width_mode = (uint8_t)((val >> 3) & 1U);
        gb->ch4.divisor_code = (uint8_t)(val & 7U);
        break;
    case 0xFF23:
        gb->ch4.length_en = (uint8_t)((val >> 6) & 1U);
        if (val & 0x80U) {
            if (gb->ch4.length_cnt == 0U) gb->ch4.length_cnt = 64U;
            gb->ch4.lfsr = 0x7FFFU;
            gb->ch4.timer = (uint16_t)(kNoiseDivs[gb->ch4.divisor_code] << gb->ch4.shift_amt);
            if (gb->ch4.timer == 0U) gb->ch4.timer = 8U;
            gb->ch4.env_timer = gb->ch4.env_period ? gb->ch4.env_period : 8U;
            gb->ch4.vol = gb->ch4.env_init;
            gb->ch4.enabled = gb->ch4.dac_enabled ? 1U : 0U;
        }
        break;
    case 0xFF26:
        if ((val & 0x80U) == 0U) {
            gb->ch1.enabled = 0U;
            gb->ch2.enabled = 0U;
            gb->ch4.enabled = 0U;
        }
        break;
    default:
        break;
    }
}

static void step_env_pulse(gb_pulse_ch_t *ch) {
    if (ch->env_period == 0U) return;
    if (ch->env_timer > 0U) ch->env_timer--;
    if (ch->env_timer == 0U) {
        ch->env_timer = ch->env_period;
        if (ch->env_dir && ch->vol < 15U) ch->vol++;
        else if (!ch->env_dir && ch->vol > 0U) ch->vol--;
    }
}

static void step_sweep_ch1(gb_pulse_ch_t *ch) {
    if (ch->sweep_period == 0U || ch->sweep_shift == 0U) return;
    if (ch->sweep_timer > 0U) ch->sweep_timer--;
    if (ch->sweep_timer == 0U) {
        ch->sweep_timer = ch->sweep_period;
        uint16_t delta = (uint16_t)(ch->sweep_shadow >> ch->sweep_shift);
        uint32_t nf = ch->sweep_neg ? (uint32_t)(ch->sweep_shadow - delta) : (uint32_t)(ch->sweep_shadow + delta);
        if (nf > 2047U) ch->enabled = 0U;
        else { ch->sweep_shadow = (uint16_t)nf; ch->freq = (uint16_t)nf; }
    }
}

void gb_apu_tick(gb_t *gb, uint32_t cycles) {
    if ((gb->io[0x26] & 0x80U) == 0U) return;
    gb->apu_frame_acc += cycles;
    while (gb->apu_frame_acc >= 8192U) {
        gb->apu_frame_acc -= 8192U;
        uint8_t step = gb->apu_frame_step & 7U;
        if ((step & 1U) == 0U) {
            if (gb->ch1.length_en && gb->ch1.length_cnt > 0U && --gb->ch1.length_cnt == 0U) gb->ch1.enabled = 0U;
            if (gb->ch2.length_en && gb->ch2.length_cnt > 0U && --gb->ch2.length_cnt == 0U) gb->ch2.enabled = 0U;
            if (gb->ch4.length_en && gb->ch4.length_cnt > 0U && --gb->ch4.length_cnt == 0U) gb->ch4.enabled = 0U;
        }
        if (step == 2U || step == 6U) step_sweep_ch1(&gb->ch1);
        if (step == 7U) {
            step_env_pulse(&gb->ch1);
            step_env_pulse(&gb->ch2);
            if (gb->ch4.env_period > 0U) {
                if (gb->ch4.env_timer > 0U) gb->ch4.env_timer--;
                if (gb->ch4.env_timer == 0U) {
                    gb->ch4.env_timer = gb->ch4.env_period;
                    if (gb->ch4.env_dir && gb->ch4.vol < 15U) gb->ch4.vol++;
                    else if (!gb->ch4.env_dir && gb->ch4.vol > 0U) gb->ch4.vol--;
                }
            }
        }
        gb->apu_frame_step++;
    }
}

static int32_t sample_pulse(gb_pulse_ch_t *ch, uint32_t cyc) {
    if (!ch->enabled || ch->vol == 0U) return 0;
    uint32_t period = (uint32_t)(2048U - (ch->freq & 0x07FFU)) * 4U;
    if (period < 8U) period = 8U;
    if (ch->freq_timer <= cyc) {
        uint32_t adv = 1U + (cyc - ch->freq_timer) / period;
        ch->duty_pos = (uint8_t)((ch->duty_pos + adv) & 7U);
        ch->freq_timer = (uint16_t)(period - ((cyc - ch->freq_timer) % period));
    } else {
        ch->freq_timer = (uint16_t)(ch->freq_timer - cyc);
    }
    return kDutyTable[ch->duty & 3U][ch->duty_pos] ? (int32_t)ch->vol : -(int32_t)ch->vol;
}

static int32_t sample_noise(gb_noise_ch_t *ch, uint32_t cyc) {
    if (!ch->enabled || ch->vol == 0U) return 0;
    uint32_t period = (uint32_t)kNoiseDivs[ch->divisor_code & 7U] << (ch->shift_amt & 15U);
    if (period < 8U) period = 8U;
    if (ch->timer <= cyc) {
        uint16_t xor_bit = (uint16_t)((ch->lfsr & 1U) ^ ((ch->lfsr >> 1) & 1U));
        ch->lfsr = (uint16_t)((ch->lfsr >> 1) | (xor_bit << 14));
        if (ch->width_mode) {
            ch->lfsr = (uint16_t)((ch->lfsr & ~(1U << 6)) | (xor_bit << 6));
        }
        ch->timer = (uint16_t)(period > 65535U ? 65535U : period);
    } else {
        ch->timer = (uint16_t)(ch->timer - cyc);
    }
    return ((ch->lfsr & 1U) == 0U) ? (int32_t)ch->vol : -(int32_t)ch->vol;
}

void gb_apu_generate(gb_t *gb, int16_t *out_stereo, size_t frames) {
    if (!gb || !out_stereo || frames == 0U) return;
    const int master_on = (gb->io[0x26] & 0x80U) != 0U;
    /* ~87.38 CPU T-cycles per 48000 Hz sample (4194304 / 48000) */
    const uint32_t cyc_per_sample = 87U;
    for (size_t i = 0; i < frames; ++i) {
        if (!master_on) {
            out_stereo[i * 2U + 0U] = 0;
            out_stereo[i * 2U + 1U] = 0;
            continue;
        }
        int32_t s1 = sample_pulse(&gb->ch1, cyc_per_sample);
        int32_t s2 = sample_pulse(&gb->ch2, cyc_per_sample);
        int32_t s4 = sample_noise(&gb->ch4, cyc_per_sample);
        int32_t mix = (s1 + s2 + s4) * 240;
        if (mix < -32767) mix = -32767;
        else if (mix > 32767) mix = 32767;
        out_stereo[i * 2U + 0U] = (int16_t)mix;
        out_stereo[i * 2U + 1U] = (int16_t)mix;
    }
}
