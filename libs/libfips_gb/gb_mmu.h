#ifndef GB_MMU_H
#define GB_MMU_H

#include "gb_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Verifies DMG ROM size (>= 32 KiB) and header checksum (0x014D) + global checksum (0x014E..0x014F).
 * Returns 0 on valid ROM, -1 otherwise. */
int gb_verify_rom_header(const uint8_t *rom, size_t size);

/* Initializes DMG-01 post-boot state with the given ROM buffer (must stay valid while running).
 * Returns 0 on success, -1 on invalid arguments. */
int gb_init(gb_t *gb, const uint8_t *rom, size_t rom_size);

uint8_t gb_read8(gb_t *gb, uint16_t addr);
void    gb_write8(gb_t *gb, uint16_t addr, uint8_t val);

void    gb_timer_tick(gb_t *gb, uint32_t cycles);
void    gb_set_joypad(gb_t *gb, uint8_t dpad_mask, uint8_t btn_mask);
void    gb_request_irq(gb_t *gb, uint8_t bit);

#ifdef __cplusplus
}
#endif

#endif /* GB_MMU_H */
