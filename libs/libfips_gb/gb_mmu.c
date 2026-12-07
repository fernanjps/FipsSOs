#include "gb_mmu.h"
#include "gb_apu.h"
#include <string.h>

int gb_verify_rom_header(const uint8_t *rom, size_t size) {
    if (!rom || size < 32768U || (size & 0x3FFFU) != 0U) return -1;
    uint8_t hsum = 0U;
    for (uint16_t a = 0x0134U; a <= 0x014CU; ++a) {
        hsum = (uint8_t)(hsum - rom[a] - 1U);
    }
    if (hsum != rom[0x014DU]) return -1;

    uint16_t gsum = 0U;
    for (size_t i = 0; i < size; ++i) {
        if (i == 0x014EU || i == 0x014FU) continue;
        gsum = (uint16_t)(gsum + rom[i]);
    }
    uint16_t expected = ((uint16_t)rom[0x014EU] << 8) | (uint16_t)rom[0x014FU];
    if (gsum != expected) return -1;
    return 0;
}

int gb_init(gb_t *gb, const uint8_t *rom, size_t rom_size) {
    if (!gb || !rom || rom_size < 32768U) return -1;
    memset(gb, 0, sizeof(*gb));

    gb->rom = rom;
    gb->rom_size = rom_size;
    gb->mbc_type = rom[0x0147U];
    gb->rom_bank = 1U;

    /* DMG-01 post-boot register state */
    gb->a = 0x01U; gb->f = 0xB0U;
    gb->b = 0x00U; gb->c = 0x13U;
    gb->d = 0x00U; gb->e = 0xD8U;
    gb->h = 0x01U; gb->l = 0x4DU;
    gb->sp = 0xFFFEU;
    gb->pc = 0x0100U;

    gb->io[0x00] = 0xCFU; /* P1 */
    gb->io[0x05] = 0x00U; /* TIMA */
    gb->io[0x06] = 0x00U; /* TMA */
    gb->io[0x07] = 0xF8U; /* TAC */
    gb->io[0x0F] = 0xE1U; /* IF */
    gb->io[0x40] = 0x91U; /* LCDC */
    gb->io[0x41] = 0x85U; /* STAT */
    gb->io[0x47] = 0xFCU; /* BGP */
    gb->io[0x48] = 0xE4U; /* OBP0 */
    gb->io[0x49] = 0xE4U; /* OBP1 */
    gb->io[0x26] = 0x80U; /* NR52 */
    gb->io[0x24] = 0x77U; /* NR50 */
    gb->io[0x25] = 0xF3U; /* NR51 */

    for (size_t i = 0; i < GB_SCREEN_W * GB_SCREEN_H; ++i) {
        gb->fb[i] = 0xFF9BBC0FU;
    }
    return 0;
}

void gb_request_irq(gb_t *gb, uint8_t bit) {
    gb->io[0x0F] = (uint8_t)(gb->io[0x0F] | bit);
}

void gb_set_joypad(gb_t *gb, uint8_t dpad_mask, uint8_t btn_mask) {
    uint8_t prev = gb->joy_dpad | gb->joy_btns;
    gb->joy_dpad = (uint8_t)(dpad_mask & 0x0FU);
    gb->joy_btns = (uint8_t)(btn_mask & 0x0FU);
    uint8_t now = gb->joy_dpad | gb->joy_btns;
    if ((~prev & now) != 0U) {
        gb_request_irq(gb, GB_IRQ_JOYPAD);
    }
}

static uint8_t read_joypad(const gb_t *gb) {
    uint8_t p1 = gb->io[0x00];
    uint8_t lo = 0x0FU;
    if ((p1 & 0x10U) == 0U) lo = (uint8_t)(lo & ~gb->joy_dpad);
    if ((p1 & 0x20U) == 0U) lo = (uint8_t)(lo & ~gb->joy_btns);
    return (uint8_t)(0xC0U | (p1 & 0x30U) | lo);
}

uint8_t gb_read8(gb_t *gb, uint16_t addr) {
    if (addr < 0x4000U) {
        return gb->rom[addr];
    }
    if (addr < 0x8000U) {
        uint32_t bank = gb->rom_bank ? gb->rom_bank : 1U;
        size_t off = (size_t)bank * 0x4000U + (size_t)(addr - 0x4000U);
        if (off >= gb->rom_size) off %= gb->rom_size;
        return gb->rom[off];
    }
    if (addr < 0xA000U) {
        return gb->vram[addr - 0x8000U];
    }
    if (addr < 0xC000U) {
        return gb->ram_enable ? gb->eram[addr - 0xA000U] : 0xFFU;
    }
    if (addr < 0xE000U) {
        return gb->wram[addr - 0xC000U];
    }
    if (addr < 0xFE00U) {
        return gb->wram[addr - 0xE000U];
    }
    if (addr < 0xFEA0U) {
        return gb->oam[addr - 0xFE00U];
    }
    if (addr < 0xFF00U) {
        return 0xFFU;
    }
    if (addr == 0xFF00U) {
        return read_joypad(gb);
    }
    if (addr < 0xFF80U) {
        return gb->io[addr - 0xFF00U];
    }
    if (addr < 0xFFFFU) {
        return gb->hram[addr - 0xFF80U];
    }
    return gb->ie;
}

static void mbc1_write(gb_t *gb, uint16_t addr, uint8_t val) {
    if (addr < 0x2000U) {
        gb->ram_enable = ((val & 0x0FU) == 0x0AU) ? 1U : 0U;
    } else if (addr < 0x4000U) {
        uint8_t b = (uint8_t)(val & 0x1FU);
        if (b == 0U) b = 1U;
        gb->rom_bank = (uint8_t)((gb->rom_bank & 0x60U) | b);
    } else if (addr < 0x6000U) {
        if (gb->mbc_mode == 0U) {
            gb->rom_bank = (uint8_t)((gb->rom_bank & 0x1FU) | ((val & 0x03U) << 5));
        } else {
            gb->ram_bank = (uint8_t)(val & 0x03U);
        }
    } else {
        gb->mbc_mode = (uint8_t)(val & 0x01U);
    }
}

void gb_write8(gb_t *gb, uint16_t addr, uint8_t val) {
    if (addr < 0x8000U) {
        if (gb->mbc_type >= 1U && gb->mbc_type <= 3U) {
            mbc1_write(gb, addr, val);
        }
        return;
    }
    if (addr < 0xA000U) {
        gb->vram[addr - 0x8000U] = val;
        return;
    }
    if (addr < 0xC000U) {
        if (gb->ram_enable) gb->eram[addr - 0xA000U] = val;
        return;
    }
    if (addr < 0xE000U) {
        gb->wram[addr - 0xC000U] = val;
        return;
    }
    if (addr < 0xFE00U) {
        gb->wram[addr - 0xE000U] = val;
        return;
    }
    if (addr < 0xFEA0U) {
        gb->oam[addr - 0xFE00U] = val;
        return;
    }
    if (addr < 0xFF00U) {
        return;
    }
    if (addr < 0xFF80U) {
        uint8_t reg = (uint8_t)(addr - 0xFF00U);
        if (reg == 0x00U) {
            gb->io[0x00] = (uint8_t)((val & 0x30U) | 0xCFU);
        } else if (reg == 0x04U) {
            gb->div_counter = 0U;
            gb->io[0x04] = 0U;
        } else if (reg == 0x44U) {
            gb->io[0x44] = 0U;
        } else if (reg == 0x46U) {
            uint16_t base = (uint16_t)val << 8;
            for (uint16_t i = 0; i < 160U; ++i) {
                gb->oam[i] = gb_read8(gb, (uint16_t)(base + i));
            }
        } else {
            gb->io[reg] = val;
            if (reg >= 0x10U && reg <= 0x26U) {
                gb_apu_write_reg(gb, addr, val);
            }
        }
        return;
    }
    if (addr < 0xFFFFU) {
        gb->hram[addr - 0xFF80U] = val;
        return;
    }
    gb->ie = val;
}

void gb_timer_tick(gb_t *gb, uint32_t cycles) {
    gb->div_counter += cycles;
    while (gb->div_counter >= 256U) {
        gb->div_counter -= 256U;
        gb->io[0x04]++;
    }
    uint8_t tac = gb->io[0x07];
    if ((tac & 0x04U) == 0U) return;

    static const uint32_t periods[4] = {1024U, 16U, 64U, 256U};
    uint32_t period = periods[tac & 0x03U];
    gb->tima_counter += cycles;
    while (gb->tima_counter >= period) {
        gb->tima_counter -= period;
        if (gb->io[0x05] == 0xFFU) {
            gb->io[0x05] = gb->io[0x06];
            gb_request_irq(gb, GB_IRQ_TIMER);
        } else {
            gb->io[0x05]++;
        }
    }
}
