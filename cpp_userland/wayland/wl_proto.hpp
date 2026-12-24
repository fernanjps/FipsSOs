#pragma once
#include <stdint.h>
#include <stddef.h>

namespace fipsos::wl {

constexpr uint32_t kWlHeaderSize        = 8U;
constexpr uint32_t kWlMaxMsgSize        = 4096U;
constexpr int32_t  kWlMaxShmPoolBytes   = 128 * 1024 * 1024;
constexpr int32_t  kWlMaxBufferDim      = 4096;
constexpr uint32_t kWlClientMaxObjId    = 0xFEFFFFFFU;

constexpr uint32_t WL_DISPLAY_ID        = 1U;

// wl_display opcodes
constexpr uint16_t WL_DISPLAY_SYNC          = 0U;
constexpr uint16_t WL_DISPLAY_GET_REGISTRY  = 1U;
constexpr uint16_t WL_DISPLAY_EV_ERROR      = 0U;
constexpr uint16_t WL_DISPLAY_EV_DELETE_ID  = 1U;

// wl_display error codes
constexpr uint32_t WL_ERR_INVALID_OBJECT    = 0U;
constexpr uint32_t WL_ERR_INVALID_METHOD    = 1U;
constexpr uint32_t WL_ERR_NO_MEMORY         = 2U;
constexpr uint32_t WL_ERR_IMPLEMENTATION    = 3U;

// wl_registry opcodes
constexpr uint16_t WL_REGISTRY_BIND         = 0U;
constexpr uint16_t WL_REGISTRY_EV_GLOBAL    = 0U;
constexpr uint16_t WL_REGISTRY_EV_REMOVE    = 1U;

// wl_callback events
constexpr uint16_t WL_CALLBACK_EV_DONE      = 0U;

// wl_compositor requests
constexpr uint16_t WL_COMPOSITOR_CREATE_SURFACE = 0U;
constexpr uint16_t WL_COMPOSITOR_CREATE_REGION  = 1U;

// wl_region requests
constexpr uint16_t WL_REGION_DESTROY        = 0U;
constexpr uint16_t WL_REGION_ADD            = 1U;
constexpr uint16_t WL_REGION_SUBTRACT       = 2U;

// wl_shm / wl_shm_pool / wl_buffer
constexpr uint16_t WL_SHM_CREATE_POOL       = 0U;
constexpr uint16_t WL_SHM_EV_FORMAT         = 0U;
constexpr uint32_t WL_SHM_FORMAT_ARGB8888   = 0U;
constexpr uint32_t WL_SHM_FORMAT_XRGB8888   = 1U;
constexpr uint32_t WL_SHM_ERR_INVALID_FMT   = 0U;
constexpr uint32_t WL_SHM_ERR_INVALID_STRIDE = 1U;
constexpr uint32_t WL_SHM_ERR_INVALID_FD    = 2U;

constexpr uint16_t WL_SHM_POOL_CREATE_BUFFER = 0U;
constexpr uint16_t WL_SHM_POOL_DESTROY       = 1U;
constexpr uint16_t WL_SHM_POOL_RESIZE        = 2U;

constexpr uint16_t WL_BUFFER_DESTROY        = 0U;
constexpr uint16_t WL_BUFFER_EV_RELEASE     = 0U;

// wl_surface
constexpr uint16_t WL_SURFACE_DESTROY       = 0U;
constexpr uint16_t WL_SURFACE_ATTACH        = 1U;
constexpr uint16_t WL_SURFACE_DAMAGE        = 2U;
constexpr uint16_t WL_SURFACE_FRAME         = 3U;
constexpr uint16_t WL_SURFACE_SET_OPAQUE    = 4U;
constexpr uint16_t WL_SURFACE_SET_INPUT     = 5U;
constexpr uint16_t WL_SURFACE_COMMIT        = 6U;
constexpr uint16_t WL_SURFACE_SET_TRANSFORM = 7U;
constexpr uint16_t WL_SURFACE_SET_SCALE     = 8U;
constexpr uint16_t WL_SURFACE_DAMAGE_BUFFER = 9U;
constexpr uint16_t WL_SURFACE_EV_ENTER      = 0U;
constexpr uint16_t WL_SURFACE_EV_LEAVE      = 1U;

// xdg_wm_base / xdg_surface / xdg_toplevel
constexpr uint16_t XDG_WM_BASE_DESTROY          = 0U;
constexpr uint16_t XDG_WM_BASE_CREATE_POS       = 1U;
constexpr uint16_t XDG_WM_BASE_GET_XDG_SURFACE  = 2U;
constexpr uint16_t XDG_WM_BASE_PONG             = 3U;
constexpr uint16_t XDG_WM_BASE_EV_PING          = 0U;

constexpr uint16_t XDG_SURFACE_DESTROY          = 0U;
constexpr uint16_t XDG_SURFACE_GET_TOPLEVEL     = 1U;
constexpr uint16_t XDG_SURFACE_GET_POPUP        = 2U;
constexpr uint16_t XDG_SURFACE_SET_GEOMETRY     = 3U;
constexpr uint16_t XDG_SURFACE_ACK_CONFIGURE    = 4U;
constexpr uint16_t XDG_SURFACE_EV_CONFIGURE     = 0U;

constexpr uint16_t XDG_TOPLEVEL_DESTROY         = 0U;
constexpr uint16_t XDG_TOPLEVEL_SET_PARENT      = 1U;
constexpr uint16_t XDG_TOPLEVEL_SET_TITLE       = 2U;
constexpr uint16_t XDG_TOPLEVEL_SET_APP_ID      = 3U;
constexpr uint16_t XDG_TOPLEVEL_SHOW_MENU       = 4U;
constexpr uint16_t XDG_TOPLEVEL_MOVE            = 5U;
constexpr uint16_t XDG_TOPLEVEL_RESIZE          = 6U;
constexpr uint16_t XDG_TOPLEVEL_SET_MAX_SIZE    = 7U;
constexpr uint16_t XDG_TOPLEVEL_SET_MIN_SIZE    = 8U;
constexpr uint16_t XDG_TOPLEVEL_SET_MAXIMIZED   = 9U;
constexpr uint16_t XDG_TOPLEVEL_UNSET_MAXIMIZED = 10U;
constexpr uint16_t XDG_TOPLEVEL_SET_FULLSCREEN  = 11U;
constexpr uint16_t XDG_TOPLEVEL_UNSET_FULLSCREEN = 12U;
constexpr uint16_t XDG_TOPLEVEL_SET_MINIMIZED   = 13U;
constexpr uint16_t XDG_TOPLEVEL_EV_CONFIGURE    = 0U;
constexpr uint16_t XDG_TOPLEVEL_EV_CLOSE        = 1U;
constexpr uint32_t XDG_TOPLEVEL_STATE_MAXIMIZED  = 1U;
constexpr uint32_t XDG_TOPLEVEL_STATE_FULLSCREEN = 2U;
constexpr uint32_t XDG_TOPLEVEL_STATE_RESIZING   = 3U;
constexpr uint32_t XDG_TOPLEVEL_STATE_ACTIVATED  = 4U;

// xdg_positioner / xdg_popup (xdg-shell v1..v3)
constexpr uint16_t XDG_POSITIONER_DESTROY              = 0U;
constexpr uint16_t XDG_POSITIONER_SET_SIZE             = 1U;
constexpr uint16_t XDG_POSITIONER_SET_ANCHOR_RECT      = 2U;
constexpr uint16_t XDG_POSITIONER_SET_ANCHOR           = 3U;
constexpr uint16_t XDG_POSITIONER_SET_GRAVITY          = 4U;
constexpr uint16_t XDG_POSITIONER_SET_CONSTRAINT_ADJ   = 5U;
constexpr uint16_t XDG_POSITIONER_SET_OFFSET           = 6U;
constexpr uint16_t XDG_POSITIONER_SET_REACTIVE         = 7U;
constexpr uint16_t XDG_POSITIONER_SET_PARENT_SIZE      = 8U;
constexpr uint16_t XDG_POSITIONER_SET_PARENT_CONFIGURE = 9U;

constexpr uint16_t XDG_POPUP_DESTROY          = 0U;
constexpr uint16_t XDG_POPUP_GRAB             = 1U;
constexpr uint16_t XDG_POPUP_REPOSITION       = 2U;
constexpr uint16_t XDG_POPUP_EV_CONFIGURE     = 0U;
constexpr uint16_t XDG_POPUP_EV_POPUP_DONE    = 1U;
constexpr uint16_t XDG_POPUP_EV_REPOSITIONED  = 2U;

// wl_seat / wl_pointer / wl_keyboard
constexpr uint16_t WL_SEAT_GET_POINTER      = 0U;
constexpr uint16_t WL_SEAT_GET_KEYBOARD     = 1U;
constexpr uint16_t WL_SEAT_GET_TOUCH        = 2U;
constexpr uint16_t WL_SEAT_RELEASE          = 3U;
constexpr uint16_t WL_SEAT_EV_CAPABILITIES  = 0U;
constexpr uint16_t WL_SEAT_EV_NAME          = 1U;
constexpr uint32_t WL_SEAT_CAP_POINTER      = 1U;
constexpr uint32_t WL_SEAT_CAP_KEYBOARD     = 2U;

constexpr uint16_t WL_POINTER_SET_CURSOR    = 0U;
constexpr uint16_t WL_POINTER_RELEASE       = 1U;
constexpr uint16_t WL_POINTER_EV_ENTER      = 0U;
constexpr uint16_t WL_POINTER_EV_LEAVE      = 1U;
constexpr uint16_t WL_POINTER_EV_MOTION     = 2U;
constexpr uint16_t WL_POINTER_EV_BUTTON     = 3U;
constexpr uint16_t WL_POINTER_EV_AXIS         = 4U;
constexpr uint16_t WL_POINTER_EV_FRAME        = 5U;
constexpr uint16_t WL_POINTER_EV_AXIS_SOURCE  = 6U;
constexpr uint16_t WL_POINTER_EV_AXIS_STOP    = 7U;
constexpr uint16_t WL_POINTER_EV_AXIS_DISCRETE = 8U;
constexpr uint32_t WL_POINTER_AXIS_VERTICAL     = 0U;
constexpr uint32_t WL_POINTER_AXIS_HORIZONTAL   = 1U;
constexpr uint32_t WL_POINTER_AXIS_SOURCE_WHEEL = 0U;
constexpr uint32_t WL_BTN_LEFT              = 0x110U;
constexpr uint32_t WL_BTN_RIGHT             = 0x111U;
constexpr uint32_t WL_BTN_MIDDLE            = 0x112U;

constexpr uint16_t WL_KEYBOARD_RELEASE      = 0U;
constexpr uint16_t WL_KEYBOARD_EV_KEYMAP    = 0U;
constexpr uint16_t WL_KEYBOARD_EV_ENTER     = 1U;
constexpr uint16_t WL_KEYBOARD_EV_LEAVE     = 2U;
constexpr uint16_t WL_KEYBOARD_EV_KEY       = 3U;
constexpr uint16_t WL_KEYBOARD_EV_MODIFIERS = 4U;
constexpr uint16_t WL_KEYBOARD_EV_REPEAT    = 5U;
constexpr uint32_t WL_KEYBOARD_FMT_XKB_V1   = 1U;

// wl_output
constexpr uint16_t WL_OUTPUT_RELEASE        = 0U;
constexpr uint16_t WL_OUTPUT_EV_GEOMETRY    = 0U;
constexpr uint16_t WL_OUTPUT_EV_MODE        = 1U;
constexpr uint16_t WL_OUTPUT_EV_DONE        = 2U;
constexpr uint16_t WL_OUTPUT_EV_SCALE       = 3U;
constexpr uint32_t WL_OUTPUT_MODE_CURR_PREF = 0x3U;

// wl_subcompositor / wl_subsurface / wl_data_device_manager
constexpr uint16_t WL_SUBCOMP_DESTROY       = 0U;
constexpr uint16_t WL_SUBCOMP_GET_SUBSURF   = 1U;
constexpr uint16_t WL_SUBSURF_DESTROY       = 0U;
constexpr uint16_t WL_SUBSURF_POSITION      = 1U;
constexpr uint16_t WL_SUBSURF_ABOVE         = 2U;
constexpr uint16_t WL_SUBSURF_BELOW         = 3U;
constexpr uint16_t WL_SUBSURF_SYNC          = 4U;
constexpr uint16_t WL_SUBSURF_DESYNC        = 5U;

constexpr uint16_t WL_DDM_CREATE_SOURCE     = 0U;
constexpr uint16_t WL_DDM_GET_DEVICE        = 1U;
constexpr uint16_t WL_DSRC_OFFER            = 0U;
constexpr uint16_t WL_DSRC_DESTROY          = 1U;
constexpr uint16_t WL_DSRC_SET_ACTIONS      = 2U;
constexpr uint16_t WL_DDEV_START_DRAG       = 0U;
constexpr uint16_t WL_DDEV_SET_SELECTION    = 1U;
constexpr uint16_t WL_DDEV_RELEASE          = 2U;

// Global registry IDs
constexpr uint32_t kGlobalCompositor        = 1U;
constexpr uint32_t kGlobalShm               = 2U;
constexpr uint32_t kGlobalXdgWmBase         = 3U;
constexpr uint32_t kGlobalSeat              = 4U;
constexpr uint32_t kGlobalOutput            = 5U;
constexpr uint32_t kGlobalSubcompositor     = 6U;
constexpr uint32_t kGlobalDataDevMgr        = 7U;

enum class WlObjKind : uint8_t {
    None = 0,
    Display,
    Callback,
    Registry,
    Compositor,
    Region,
    Shm,
    ShmPool,
    Buffer,
    Surface,
    XdgWmBase,
    XdgSurface,
    XdgToplevel,
    XdgPositioner,
    XdgPopup,
    Seat,
    Pointer,
    Keyboard,
    Touch,
    Output,
    Subcompositor,
    Subsurface,
    DataDeviceManager,
    DataSource,
    DataOffer,
    DataDevice,
};

struct WlMsgHeader {
    uint32_t obj_id;
    uint16_t opcode;
    uint16_t size;
};

struct WlMsgReader {
    const uint8_t* data;
    uint32_t       len;
    uint32_t       pos;

    void init(const uint8_t* buf, uint32_t msg_len) noexcept;
    bool read_u32(uint32_t& out) noexcept;
    bool read_i32(int32_t& out) noexcept;
    bool read_str(const char*& out, uint32_t& out_str_len) noexcept;
    bool read_array(const uint8_t*& out, uint32_t& out_len) noexcept;
    bool at_end() const noexcept { return pos == len; }
};

struct WlMsgBuilder {
    uint8_t  buf[kWlMaxMsgSize];
    uint32_t obj_id;
    uint16_t opcode;
    uint32_t pos;
    bool     overflow;

    void begin(uint32_t id, uint16_t op) noexcept;
    void put_u32(uint32_t v) noexcept;
    void put_i32(int32_t v) noexcept;
    void put_fixed_px(int32_t px) noexcept;
    void put_str(const char* s) noexcept;
    void put_array(const void* data, uint32_t byte_len) noexcept;
    uint32_t finish() noexcept;
};

struct WlXdgPosState {
    bool     active;
    int32_t  width;
    int32_t  height;
    int32_t  anchor_x;
    int32_t  anchor_y;
    int32_t  anchor_w;
    int32_t  anchor_h;
    int32_t  off_x;
    int32_t  off_y;
    uint32_t anchor;
    uint32_t gravity;
    uint32_t constraint_adj;
    bool     reactive;
};

struct WlXdgState {
    bool     has_xdg_surface;
    bool     has_toplevel;
    bool     has_popup;
    bool     maximized;
    bool     configure_sent;
    bool     configure_acked;
    bool     mapped;
    uint32_t last_configure_serial;
    uint32_t acked_serial;
    int32_t  min_w;
    int32_t  min_h;
    int32_t  max_w;
    int32_t  max_h;
    int32_t  saved_w;
    int32_t  saved_h;
    int32_t  last_cfg_w;
    int32_t  last_cfg_h;
};

// Pure wire and protocol validators (shared with host ASan/UBSan test suite)
int  wl_parse_header(const uint8_t* buf, size_t avail, WlMsgHeader& out) noexcept;
bool wl_validate_shm_buffer(int32_t pool_size, int32_t offset, int32_t width,
                            int32_t height, int32_t stride, uint32_t format) noexcept;
bool wl_validate_shm_pool_resize(int32_t cur_size, int32_t new_size, int64_t fd_size) noexcept;
bool wl_xdg_bind_surface(WlXdgState& st) noexcept;
bool wl_xdg_bind_toplevel(WlXdgState& st, uint32_t serial) noexcept;
bool wl_xdg_ack_configure(WlXdgState& st, uint32_t serial) noexcept;
bool wl_xdg_commit_buffer(WlXdgState& st, bool has_buffer) noexcept;
void wl_compute_max_client_dims(int screen_w, int screen_h, int& out_w, int& out_h) noexcept;
void wl_compute_popup_rect(const WlXdgPosState& pos, int32_t& out_x, int32_t& out_y,
                           int32_t& out_w, int32_t& out_h, int parent_x, int parent_y,
                           int screen_w, int work_h) noexcept;

} // namespace fipsos::wl
