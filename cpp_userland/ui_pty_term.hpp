#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

bool pty_term_is_active() noexcept;
bool pty_term_start(int win_w, int win_h) noexcept;
void pty_term_shutdown() noexcept;
bool pty_term_poll() noexcept;
void pty_term_send_key(uint8_t key) noexcept;
void pty_term_send_arrow(char dir) noexcept;
void pty_term_send_str(const char* s) noexcept;
size_t pty_term_copy_last_line(char* out, size_t cap) noexcept;
void pty_term_update_winsize(int win_w, int win_h) noexcept;
void pty_term_scroll(int delta) noexcept;
void pty_term_clear() noexcept;
void pty_term_draw(const FloatingWindow& w, bool focused) noexcept;

} // namespace fipsos::ui
