#include "gb_ppu.h"
#include "gb_mmu.h"

static const uint32_t kPalettes[3][4] = {
    {0xFF9BBC0FU, 0xFF8BAC0FU, 0xFF306230U, 0xFF0F380FU}, /* DMG Classic Green */
    {0xFFF8FAFCU, 0xFF94A3B8U, 0xFF475569U, 0xFF0F172AU}, /* Pocket Gray */
    {0xFFFEF3C7U, 0xFFF59E0BU, 0xFFB45309U, 0xFF451A03U}, /* Amber */
};

static uint32_t shade_argb(const gb_t *gb, uint8_t pal_reg, uint8_t color_id) {
    uint8_t p = gb->palette_id % 3U;
    uint8_t shade = (uint8_t)((pal_reg >> ((color_id & 3U) * 2U)) & 0x03U);
    return kPalettes[p][shade];
}

static void render_scanline(gb_t *gb, uint8_t ly) {
    if (ly >= GB_SCREEN_H) return;
    uint32_t *line = gb->fb + (size_t)ly * GB_SCREEN_W;
    uint8_t lcdc = gb->io[0x40];
    if ((lcdc & 0x80U) == 0U) {
        uint32_t blank = kPalettes[gb->palette_id % 3U][0];
        for (uint32_t x = 0; x < GB_SCREEN_W; ++x) line[x] = blank;
        return;
    }

    uint8_t bg_cids[GB_SCREEN_W];
    uint8_t scy = gb->io[0x42];
    uint8_t scx = gb->io[0x43];
    uint8_t wy = gb->io[0x4A];
    uint8_t wx = gb->io[0x4B];
    uint8_t bgp = gb->io[0x47];
    uint16_t bg_map = (lcdc & 0x08U) ? 0x1C00U : 0x1800U;
    uint16_t win_map = (lcdc & 0x40U) ? 0x1C00U : 0x1800U;
    int unsigned_tiles = (lcdc & 0x10U) != 0U;
    int win_en = ((lcdc & 0x20U) != 0U) && (ly >= wy) && (wx <= 166U);

    for (uint32_t x = 0; x < GB_SCREEN_W; ++x) {
        uint8_t cid = 0U;
        if (lcdc & 0x01U) {
            int use_win = win_en && ((int)x >= (int)wx - 7);
            uint16_t map_base = use_win ? win_map : bg_map;
            uint8_t py = use_win ? (uint8_t)(ly - wy) : (uint8_t)(ly + scy);
            uint8_t px = use_win ? (uint8_t)(x - (wx - 7U)) : (uint8_t)(x + scx);

            uint16_t tile_idx_addr = (uint16_t)(map_base + ((uint16_t)(py >> 3) << 5) + (px >> 3));
            uint8_t tile_num = gb->vram[tile_idx_addr];
            uint16_t tile_addr = unsigned_tiles
                ? (uint16_t)(tile_num * 16U)
                : (uint16_t)(0x1000 + (int16_t)(int8_t)tile_num * 16);
            uint16_t row_addr = (uint16_t)(tile_addr + (py & 7U) * 2U);
            uint8_t b0 = gb->vram[row_addr & 0x1FFFU];
            uint8_t b1 = gb->vram[(row_addr + 1U) & 0x1FFFU];
            uint8_t bit = (uint8_t)(7U - (px & 7U));
            cid = (uint8_t)(((b0 >> bit) & 1U) | (((b1 >> bit) & 1U) << 1));
        }
        bg_cids[x] = cid;
        line[x] = shade_argb(gb, bgp, cid);
    }

    if ((lcdc & 0x02U) == 0U) return;
    uint8_t sprite_h = (lcdc & 0x04U) ? 16U : 8U;
    uint8_t drawn = 0U;
    for (uint8_t i = 0; i < 40U && drawn < 10U; ++i) {
        const uint8_t *o = &gb->oam[i * 4U];
        int sy = (int)o[0] - 16;
        int sx = (int)o[1] - 8;
        if ((int)ly < sy || (int)ly >= sy + (int)sprite_h) continue;
        drawn++;

        uint8_t tile = o[2];
        if (sprite_h == 16U) tile &= 0xFEU;
        uint8_t attr = o[3];
        int row = (int)ly - sy;
        if (attr & 0x40U) row = (int)sprite_h - 1 - row;
        uint16_t row_addr = (uint16_t)(tile * 16U + row * 2U);
        uint8_t b0 = gb->vram[row_addr & 0x1FFFU];
        uint8_t b1 = gb->vram[(row_addr + 1U) & 0x1FFFU];
        uint8_t pal = gb->io[(attr & 0x10U) ? 0x49U : 0x48U];

        for (int col = 0; col < 8; ++col) {
            int px = sx + col;
            if (px < 0 || px >= (int)GB_SCREEN_W) continue;
            uint8_t bit = (attr & 0x20U) ? (uint8_t)col : (uint8_t)(7 - col);
            uint8_t cid = (uint8_t)(((b0 >> bit) & 1U) | (((b1 >> bit) & 1U) << 1));
            if (cid == 0U) continue;
            if ((attr & 0x80U) && bg_cids[px] != 0U) continue;
            line[px] = shade_argb(gb, pal, cid);
        }
    }
}

void gb_ppu_tick(gb_t *gb, uint32_t cycles) {
    uint8_t lcdc = gb->io[0x40];
    if ((lcdc & 0x80U) == 0U) {
        gb->ppu_dots = 0U;
        gb->io[0x44] = 0U;
        gb->ppu_mode = 0U;
        gb->io[0x41] = (uint8_t)(gb->io[0x41] & ~0x03U);
        return;
    }

    gb->ppu_dots += cycles;
    while (gb->ppu_dots >= 456U) {
        gb->ppu_dots -= 456U;
        uint8_t ly = gb->io[0x44];
        if (ly < GB_SCREEN_H) {
            render_scanline(gb, ly);
        }
        ly++;
        if (ly >= 154U) {
            ly = 0U;
        }
        gb->io[0x44] = ly;
        if (ly == 144U) {
            gb_request_irq(gb, GB_IRQ_VBLANK);
            if (gb->io[0x41] & 0x10U) gb_request_irq(gb, GB_IRQ_STAT);
        }
        if (ly == gb->io[0x45]) {
            gb->io[0x41] = (uint8_t)(gb->io[0x41] | 0x04U);
            if (gb->io[0x41] & 0x40U) gb_request_irq(gb, GB_IRQ_STAT);
        } else {
            gb->io[0x41] = (uint8_t)(gb->io[0x41] & ~0x04U);
        }
    }

    uint8_t ly = gb->io[0x44];
    uint8_t new_mode = (ly >= 144U) ? 1U : ((gb->ppu_dots < 80U) ? 2U : ((gb->ppu_dots < 252U) ? 3U : 0U));
    if (new_mode != gb->ppu_mode) {
        gb->ppu_mode = new_mode;
        if ((new_mode == 0U && (gb->io[0x41] & 0x08U)) ||
            (new_mode == 2U && (gb->io[0x41] & 0x20U))) {
            gb_request_irq(gb, GB_IRQ_STAT);
        }
    }
    gb->io[0x41] = (uint8_t)((gb->io[0x41] & ~0x03U) | new_mode);
}
