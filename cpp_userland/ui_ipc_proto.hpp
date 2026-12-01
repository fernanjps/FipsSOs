#pragma once
#include "ui_renderer.hpp"
#include "fipsos_wm.hpp"

namespace fipsos::ui::ipc_detail {

constexpr uint32_t kMaxClientsPerPoll = 4U;
constexpr uint32_t kMaxMsgsPerClient  = 16U;

struct ExtClientSlot {
    bool      active;
    bool      hello_ok;
    bool      has_window;
    bool      dirty;
    bool      close_pending;
    bool      close_sent;
    uint16_t  proto_ver;
    uint32_t  close_ticks;
    uint32_t  config_seq;
    uint32_t  chan_h;
    uint32_t  vmo_h;
    uint64_t  peer_pid;
    const uint32_t* surface;
    uint64_t  surface_bytes;
    uint16_t  surf_w;
    uint16_t  surf_h;
    uint32_t  accent_rgb;
    char      title[48];
    Rect      dirty_rect;
};

extern uint32_t      g_listener_h;
extern ExtClientSlot g_ext[CompositorState::kMaxExtWins];

void zero_bytes(void* p, size_t n) noexcept;
void copy_bytes(void* dst, const void* src, size_t n) noexcept;
void log_ipc_tag(const char* msg) noexcept;
int  ext_idx_from_wid(int wid) noexcept;

bool send_client_pkt(uint32_t ch, uint16_t ver, uint16_t type, uint32_t win_id,
                     const void* payload, uint32_t psz) noexcept;
void send_error_pkt(uint32_t ch, uint16_t ver, uint32_t wid, int32_t err, uint32_t bad_op) noexcept;
void release_surface(uint32_t vmo, const uint32_t* surface, uint64_t bytes) noexcept;
void teardown_slot(int idx, const char* reason) noexcept;
bool process_slot_messages(int idx, bool& need_full_compose) noexcept;

} // namespace fipsos::ui::ipc_detail
