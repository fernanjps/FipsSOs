#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

void relief_fx_init() noexcept;
void relief_fx_shutdown() noexcept;

int  relief_fx_wid_to_kind(int wid) noexcept;
void relief_fx_draw_icon_by_kind(int kind, int x, int y, int sz) noexcept;

void relief_fx_on_dock_hover(
    int hovered_slot, int mx, int my,
    int ix0, int by_app, int slot_w, int slot_h, int stride, int dock_y
) noexcept;

bool relief_fx_tick() noexcept;

void relief_fx_draw_dock_icon(
    int slot_idx, int wid,
    int bx, int by, int slot_w, int slot_h,
    int base_icon_sz, int dock_y,
    bool is_open, bool focused
) noexcept;

void relief_fx_draw_card_25d(
    int x, int y, int w, int h,
    int icon_kind, int icon_sz,
    bool focused, float hover_t,
    float px_off, float py_off,
    uint32_t accent_rgb
) noexcept;

} // namespace fipsos::ui
