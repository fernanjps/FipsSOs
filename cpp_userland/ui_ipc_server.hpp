#pragma once
#include "ui_renderer.hpp"

namespace fipsos::ui {

void ipc_server_init() noexcept;
bool ipc_server_poll() noexcept;
void ipc_server_shutdown() noexcept;

void ipc_server_draw_window(int wid, bool focused) noexcept;
void ipc_server_send_mouse(int wid, uint16_t kind, int screen_mx, int screen_my, uint8_t btns) noexcept;
void ipc_server_send_key(int wid, uint8_t key) noexcept;
void ipc_server_send_focus(int wid, bool focused) noexcept;
bool ipc_server_can_resize(int wid) noexcept;
void ipc_server_send_configure(int wid, uint16_t new_w, uint16_t new_h) noexcept;
void ipc_server_request_close(int wid, bool force_repeat = true) noexcept;
bool ipc_server_is_calc(int wid) noexcept;
bool ipc_server_is_editor(int wid) noexcept;
void ipc_server_kill_top_external() noexcept;
void ipc_server_resize_top_external(int dw, int dh) noexcept;
void ipc_server_spawn_editor(const char* file_path, bool create_new = false) noexcept;

} // namespace fipsos::ui
