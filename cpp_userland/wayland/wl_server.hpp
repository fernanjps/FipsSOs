#pragma once
#include "wl_proto.hpp"
#include "wl_abi.hpp"
#include "../ui_renderer.hpp"

namespace fipsos::wl {

constexpr int      kWlMaxClients           = 4;
constexpr int      kWlMaxClientObjs        = 384;
constexpr int      kWlMaxClientFrames      = 128;
constexpr int      kWlMaxClientPools       = 48;
constexpr int      kWlMaxClientBuffers     = 96;
constexpr int      kWlMaxClientSurfaces    = 24;
constexpr int      kWlMaxClientPositioners = 24;
constexpr uint32_t kWlRxBufCap             = 16384U;
constexpr uint32_t kWlTxBufCap             = 16384U;
constexpr uint32_t kWlMaxRxFds             = 64U;
constexpr uint32_t kWlMaxTxFds             = 16U;

struct WlObject {
    uint32_t  id;
    WlObjKind kind;
    uint8_t   version;
    int16_t   slot;
    uint32_t generation;
};

struct WlShmPool {
    bool     active;
    bool     destroyed;
    int32_t  fd;
    uint8_t* map_addr;
    int32_t  size;
    uint16_t buf_refs;
};

struct WlBuffer {
    bool     active;
    uint32_t obj_id;
    int16_t  pool_idx;
    int32_t  offset;
    int32_t  width;
    int32_t  height;
    int32_t  stride;
    uint32_t format;
};

struct WlSnapshot {
    bool       opaque;
    uint32_t*  pixels;
    size_t     pixel_bytes;
    int        width, height;
};

struct PopupConfig {
    uint32_t serial;
    ui::Rect relative;
};

struct WlPopup {
    int parent, root;  // Surface slots owned by this client, detached before slot reuse.
    WlXdgPosState positioner;
    bool dismissed, grabbed;
    bool reposition_pending;
    uint32_t reposition_token;
    PopupConfig pending[16];
    int count;
    ui::Rect acknowledged, current, bounds;
};

struct WlSurface : WlSnapshot {
    bool       active;
    uint32_t   obj_id;
    uint32_t   xdg_surface_id;
    uint32_t   xdg_toplevel_id;
    uint32_t   xdg_popup_id;
    int16_t    cur_buf_idx;
    int16_t    pending_buf_idx;
    bool       has_pending_buf;
    bool       pending_damage;
    bool       pending_release;
    bool       close_sent;
    uint32_t   sub_id, parent_id;
    int32_t    sub_x, sub_y, next_x, next_y;
    int        layer;
    bool       desync, cached;
    bool       input_empty, next_input_empty, cached_input_empty, input_cached;
    WlSnapshot cache;
    int32_t    geometry_x, geometry_y, geometry_w, geometry_h;
    int32_t    scale;
    int        wid;
    WlXdgState xdg;
    WlPopup    popup;
    ui::Rect   next_geometry;
    char       title[48];
    char       app_id[48];
};

struct WlClient {
    bool      active;
    bool      disconnecting;
    int64_t   fd;
    uint64_t  peer_pid;
    uint32_t  rx_len;
    uint32_t  tx_len;
    uint32_t  rx_fd_cnt;
    uint32_t  tx_fd_cnt;
    uint8_t   rx_buf[kWlRxBufCap];
    uint8_t   tx_buf[kWlTxBufCap];
    int32_t   rx_fds[kWlMaxRxFds];
    int32_t   tx_fds[kWlMaxTxFds];
    uint32_t  tx_fd_pos[kWlMaxTxFds];

    uint32_t  pointer_id;
    uint8_t   pointer_ver;
    uint32_t  keyboard_id;
    uint8_t   keyboard_ver;
    uint32_t  output_id;
    uint32_t next_offer;
    uint32_t  ptr_focus_surf;
    uint32_t  kbd_focus_surf;
    uint32_t  button_serial, key_serial, grab_serial;
    int       action_root;
    int       popup_count, grab_count;
    int       popup_order[kWlMaxClientSurfaces], grab_stack[kWlMaxClientSurfaces];

    struct Frame { uint32_t id; int16_t surface; bool committed; };
    Frame         frames[kWlMaxClientFrames];
    unsigned      frame_count;
    WlObject      objs[kWlMaxClientObjs];
    WlShmPool     pools[kWlMaxClientPools];
    WlBuffer      buffers[kWlMaxClientBuffers];
    WlSurface     surfaces[kWlMaxClientSurfaces];
    WlXdgPosState positioners[kWlMaxClientPositioners];
};

struct WlServerState {
    int64_t  listen_fd;
    uint32_t serial;
    int      ptr_client;
    int      ptr_surf;
    bool     popup_dirty;
    unsigned consumed_buttons;
    WlClient clients[kWlMaxClients];
};

extern WlServerState g_wl;

// Public compositor integration hooks
void wl_server_init() noexcept;
bool wl_server_poll() noexcept;
void wl_server_shutdown() noexcept;
bool wl_server_owns_wid(int wid) noexcept;
void wl_server_draw_window(int wid, bool focused) noexcept;
void wl_server_send_mouse(int wid, uint16_t kind, int mx, int my, uint8_t btns) noexcept;
void wl_server_send_wheel(int wid, int mx, int my, int32_t steps) noexcept;
void wl_server_send_key(int wid, uint8_t key) noexcept;
void wl_server_send_focus(int wid, bool focused) noexcept;
bool wl_server_can_resize(int wid) noexcept;
void wl_server_send_configure(int wid, uint16_t new_w, uint16_t new_h) noexcept;
void wl_server_request_close(int wid) noexcept;
void wl_server_kill_wid(int wid) noexcept;
void wl_server_update_pointer_hover(int mx, int my, bool motion = true) noexcept;

// Internal wire / object / module helpers
bool     wl_client_queue_msg(WlClient& c, const WlMsgBuilder& b, int32_t attach_fd = -1) noexcept;
bool     wl_client_flush(WlClient& c) noexcept;
int      wl_client_recv(WlClient& c) noexcept;
int32_t  wl_client_pop_fd(WlClient& c) noexcept;
uint32_t wl_next_serial() noexcept;
void     wl_log(const char* msg) noexcept;

WlObject* wl_find_obj(WlClient& c, uint32_t id) noexcept;
inline bool wl_is_obj(WlClient& c, uint32_t id, WlObjKind kind) noexcept {
    const auto* obj = wl_find_obj(c, id);
    return obj && obj->kind == kind;
}
bool      wl_add_obj(WlClient& c, uint32_t id, WlObjKind kind, uint8_t ver, int16_t slot) noexcept;
void      wl_remove_obj(WlClient& c, uint32_t id, bool send_delete_id) noexcept;
void      wl_send_error(WlClient& c, uint32_t obj_id, uint32_t code, const char* msg) noexcept;
void      wl_disconnect_client(int cidx, const char* reason) noexcept;

int  wl_alloc_ext_wid() noexcept;
void wl_release_ext_wid(int wid) noexcept;
bool wl_find_wid(int wid, int& out_cidx, int& out_sidx) noexcept;

// wl_subsurface.cpp
void wl_sub_request(WlClient& c, const WlObject& obj, uint16_t op, WlMsgReader& rd, bool& compose) noexcept;
int wl_sub_hit(const WlClient& c, int root, int& x, int& y) noexcept;
void wl_sub_detach(WlClient& c, WlSurface& s) noexcept;
bool wl_sub_synced(WlClient& c, const WlSurface& s) noexcept;
void wl_commit_input(WlClient& c, WlSurface& s, bool synced, bool& compose) noexcept;
void wl_sub_apply_children(WlClient& c, WlSurface& s, bool& compose) noexcept;

// wl_shm.cpp
bool wl_shm_snapshot(WlClient& c, WlSnapshot& s, const WlBuffer& buf) noexcept;
void wl_shm_drop_snapshot(WlSnapshot& s) noexcept;
void wl_shm_release_buffer(WlClient& c, WlSurface& s) noexcept;
void wl_shm_send_formats(WlClient& c, uint32_t shm_id) noexcept;
void wl_shm_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept;
void wl_shm_pool_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept;
void wl_buffer_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept;
void wl_shm_release_all(WlClient& c) noexcept;

// wl_xdg.cpp & wl_xdg_popup.cpp
void wl_compositor_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept;
void wl_surface_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd, bool& need_compose) noexcept;
void wl_xdg_base_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept;
void wl_xdg_surface_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept;
void wl_xdg_toplevel_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd, bool& need_compose) noexcept;
void wl_xdg_positioner_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept;
void wl_xdg_popup_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept;
void wl_popup_create(WlClient& c, WlSurface& s, WlMsgReader& rd) noexcept;
void wl_popup_configure(WlClient& c, WlSurface& s, bool reactive = false) noexcept;
bool wl_popup_ack(WlClient& c, WlSurface& s, uint32_t serial) noexcept;
void wl_popup_commit(WlClient& c, WlSurface& s) noexcept;
void wl_popup_refresh() noexcept;
void wl_popup_dismiss(WlClient& c, WlSurface& s, bool notify = true) noexcept;
int wl_popup_hit(const WlClient& c, int root, int mx, int my, int& x, int& y) noexcept;
void wl_popup_draw(int wid) noexcept;
bool wl_popup_button(uint16_t kind, int mx, int my) noexcept;
bool wl_popup_escape() noexcept;
void wl_input_keyboard_focus(WlClient& c, uint32_t surface) noexcept;
void wl_input_leave_tree(WlClient& c, const WlSurface& s) noexcept;
void wl_xdg_after_flip() noexcept;
void wl_xdg_teardown_client(int cidx) noexcept;
void wl_xdg_send_toplevel_configure(WlClient& c, WlSurface& s, int32_t w, int32_t h,
                                    bool activated, bool maximized = false) noexcept;
void wl_xdg_send_close(WlClient& c, WlSurface& s) noexcept;

void wl_data_request(WlClient&, const WlObject&, uint16_t, WlMsgReader&) noexcept;
void wl_data_focus(WlClient&, uint32_t device = 0) noexcept;
void wl_data_poll() noexcept;
void wl_data_disconnect(WlClient&) noexcept;
void wl_data_reset() noexcept;
void wl_toggle_maximize(int wid) noexcept;

// wl_input.cpp
void wl_seat_send_announce(WlClient& c, uint32_t seat_id, uint8_t ver) noexcept;
void wl_seat_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept;
void wl_pointer_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept;
void wl_keyboard_handle_request(int cidx, const WlObject& obj, uint16_t op, WlMsgReader& rd) noexcept;
void wl_input_on_client_teardown(int cidx) noexcept;

} // namespace fipsos::wl
