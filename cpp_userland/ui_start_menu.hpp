#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

void record_recent_file(const char* path, const char* name) noexcept;
void start_menu_refresh_recents() noexcept;
void start_menu_toggle() noexcept;
void quick_menu_toggle() noexcept;

void draw_start_menu() noexcept;
void draw_quick_menu() noexcept;

bool start_menu_handle_key(uint8_t key) noexcept;
bool start_menu_handle_arrow(char dir) noexcept;
bool start_menu_handle_left_click(int mx, int my) noexcept;
bool quick_menu_handle_left_click(int mx, int my) noexcept;
void start_menu_update_hover(int mx, int my) noexcept;

} // namespace fipsos::ui
