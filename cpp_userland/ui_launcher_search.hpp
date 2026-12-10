#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

void launcher_reset_on_open() noexcept;
void launcher_rect(int& sx, int& sy, int& sw, int& sh) noexcept;
void launcher_draw() noexcept;
bool launcher_handle_key(uint8_t key) noexcept;
bool launcher_handle_arrow(char dir) noexcept;
bool launcher_handle_left_click(int mx, int my) noexcept;
void launcher_update_hover(int mx, int my) noexcept;

} // namespace fipsos::ui
