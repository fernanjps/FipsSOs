#ifndef GB_APU_H
#define GB_APU_H

#include "gb_types.h"

#ifdef __cplusplus
extern "C" {
#endif

void gb_apu_write_reg(gb_t *gb, uint16_t addr, uint8_t val);
void gb_apu_tick(gb_t *gb, uint32_t cycles);

/* Generates `frames` S16LE stereo samples at 48000 Hz from current APU channel states. */
void gb_apu_generate(gb_t *gb, int16_t *out_stereo, size_t frames);

#ifdef __cplusplus
}
#endif

#endif /* GB_APU_H */
