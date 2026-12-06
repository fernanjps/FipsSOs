#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

void quick_carousel_init() noexcept;
void quick_carousel_shutdown() noexcept;
void quick_carousel_toggle() noexcept;
void quick_carousel_close() noexcept;

bool quick_carousel_is_open() noexcept;
bool quick_carousel_is_visible() noexcept;
bool quick_carousel_tick() noexcept;

void draw_quick_carousel() noexcept;
bool quick_carousel_handle_left_click(int mx, int my) noexcept;
bool quick_carousel_handle_key(uint8_t key) noexcept;
bool quick_carousel_handle_arrow(uint8_t csi_key) noexcept;
void quick_carousel_update_hover(int mx, int my, uint8_t btns) noexcept;

} // namespace fipsos::ui
