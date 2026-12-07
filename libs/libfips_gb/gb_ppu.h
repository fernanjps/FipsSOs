#ifndef GB_PPU_H
#define GB_PPU_H

#include "gb_types.h"

#ifdef __cplusplus
extern "C" {
#endif

void gb_ppu_tick(gb_t *gb, uint32_t cycles);

#ifdef __cplusplus
}
#endif

#endif /* GB_PPU_H */
