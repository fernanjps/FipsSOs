#pragma once
#include <stdint.h>
#include <stddef.h>

// FipSOs Native Window Manager IPC Protocol (FIPS_WM_PROTO_V1) & Client Library (`libfipsos`)
// Self-contained: zero internal dependencies on desktop_ui headers.

constexpr uint32_t FIPS_WM_PROTO_MAGIC   = 0x314D5746U; // "FWM1"
constexpr uint16_t FIPS_WM_PROTO_VERSION = 1U;
constexpr const char* FIPS_WM_SERVICE_NAME = "fipsos.wm.v1";

constexpr uint16_t FIPS_WM_MIN_W = 64U;
constexpr uint16_t FIPS_WM_MAX_W = 960U;
constexpr uint16_t FIPS_WM_MIN_H = 48U;
constexpr uint16_t FIPS_WM_MAX_H = 640U;

enum FipsWmOpcode : uint16_t {
    FIPS_WM_OP_HELLO          = 1,
    FIPS_WM_OP_CREATE_WINDOW  = 2,
    FIPS_WM_OP_WINDOW_CREATED = 3,
    FIPS_WM_OP_COMMIT_FRAME   = 4,
    FIPS_WM_OP_EVENT          = 5,
    FIPS_WM_OP_DESTROY_WINDOW = 6,
    FIPS_WM_OP_ERROR          = 7,
};

enum FipsEventKind : uint16_t {
    FIPS_EV_MOUSE_MOVE = 1,
    FIPS_EV_MOUSE_DOWN = 2,
    FIPS_EV_MOUSE_UP   = 3,
    FIPS_EV_KEY_DOWN   = 4,
    FIPS_EV_FOCUS_IN   = 5,
    FIPS_EV_FOCUS_OUT  = 6,
    FIPS_EV_CLOSE_REQ  = 7,
};

namespace fipsos::wm {

constexpr uint64_t SYS_WRITE     = 1ULL;
[[maybe_unused]] constexpr uint64_t SYS_NANOSLEEP = 35ULL;
constexpr uint64_t SYS_CLOCK_GETTIME = 228ULL;
constexpr uint64_t SYS_SCHED_YIELD = 24ULL;
constexpr uint64_t SYS_GETPID    = 39ULL;
[[maybe_unused]] constexpr uint64_t SYS_EXIT = 60ULL;
constexpr uint64_t SYS_FIPS_CAP  = 501ULL;

constexpr uint64_t CAP_DUPLICATE        = 4ULL;
constexpr uint64_t CAP_CLOSE            = 8ULL;
constexpr uint64_t CAP_CREATE_PAGED_VMO = 10ULL;
constexpr uint64_t CAP_MAP_VMO          = 11ULL;
constexpr uint64_t CAP_UNMAP_VMO        = 12ULL;
constexpr uint64_t CAP_CHAN_MSG_SEND    = 13ULL;
constexpr uint64_t CAP_CHAN_MSG_RECV    = 14ULL;
constexpr uint64_t CAP_SVC_REGISTER     = 15ULL;
constexpr uint64_t CAP_SVC_ACCEPT       = 16ULL;
constexpr uint64_t CAP_SVC_CONNECT      = 17ULL;
constexpr uint64_t CAP_VMO_INFO         = 18ULL;

constexpr uint32_t RIGHT_READ      = 1U << 0;
constexpr uint32_t RIGHT_WRITE     = 1U << 1;
constexpr uint32_t RIGHT_MAP       = 1U << 3;
constexpr uint32_t RIGHT_TRANSFER  = 1U << 4;
constexpr uint32_t RIGHT_DUPLICATE = 1U << 5;

constexpr uint64_t PROT_READ  = 0x1ULL;
constexpr uint64_t PROT_WRITE = 0x2ULL;

struct FipsChanMsg {
    uint64_t data_ptr;
    uint32_t data_len;
    uint32_t data_cap;
    uint32_t handles[4];
    uint32_t handle_count;
    uint32_t atten_rights;
    uint64_t reserved;
};
static_assert(sizeof(FipsChanMsg) == 48, "FipsChanMsg ABI mismatch");

struct FipsWmHeader {
    uint32_t magic;
    uint16_t version;
    uint16_t type;
    uint32_t win_id;
    uint32_t payload_sz;
};
static_assert(sizeof(FipsWmHeader) == 16, "FipsWmHeader ABI mismatch");

struct FipsWmHelloPayload {
    uint32_t client_pid;
    uint32_t flags;
};
static_assert(sizeof(FipsWmHelloPayload) == 8, "FipsWmHelloPayload ABI mismatch");

struct FipsWmCreatePayload {
    uint16_t w;
    uint16_t h;
    uint32_t accent_rgb;
    char     title[48];
};
static_assert(sizeof(FipsWmCreatePayload) == 56, "FipsWmCreatePayload ABI mismatch");

struct FipsWmCreatedPayload {
    uint32_t win_id;
    uint16_t w;
    uint16_t h;
    uint32_t stride_bytes;
    int16_t  status;
    uint16_t pad;
};
static_assert(sizeof(FipsWmCreatedPayload) == 16, "FipsWmCreatedPayload ABI mismatch");

struct FipsWmCommitPayload {
    int32_t  dx;
    int32_t  dy;
    int32_t  dw;
    int32_t  dh;
    uint32_t seq;
};
static_assert(sizeof(FipsWmCommitPayload) == 20, "FipsWmCommitPayload ABI mismatch");

struct FipsWmEventPayload {
    uint16_t kind;
    uint16_t code;
    int16_t  x;
    int16_t  y;
    uint8_t  buttons;
    uint8_t  mods;
    uint16_t pad;
    uint32_t data;
};
static_assert(sizeof(FipsWmEventPayload) == 16, "FipsWmEventPayload ABI mismatch");

struct FipsWmErrorPayload {
    int32_t  err_code;
    uint32_t bad_opcode;
};
static_assert(sizeof(FipsWmErrorPayload) == 8, "FipsWmErrorPayload ABI mismatch");

int64_t get_pid() noexcept;
int64_t cap_raw(uint64_t cmd, uint64_t a1 = 0, uint64_t a2 = 0, uint64_t a3 = 0, uint64_t a4 = 0) noexcept;
void    sleep_ms(uint32_t ms) noexcept;
void    yield_cpu() noexcept;
void    log_str(const char* s) noexcept;
void    log_u64(uint64_t v) noexcept;
void    log_i64(int64_t v) noexcept;

} // namespace fipsos::wm

struct FipsEvent {
    uint16_t kind;
    uint16_t code;
    int16_t  x;
    int16_t  y;
    uint8_t  buttons;
    uint8_t  mods;
    uint32_t data;
};

struct FipsWindow {
    bool      in_use;
    uint32_t  win_id;
    uint32_t  chan_handle;
    uint32_t  vmo_handle;
    uint32_t* fb_ptr;
    uint64_t  fb_bytes;
    uint16_t  width;
    uint16_t  height;
    uint32_t  stride_px;
    uint32_t  commit_seq;
};

FipsWindow* fips_win_create(
    uint16_t width,
    uint16_t height,
    const char* title,
    uint32_t accent_rgb = 0xF59E0BU
) noexcept;

uint32_t* fips_win_framebuffer(FipsWindow* win, uint32_t* out_stride_px = nullptr) noexcept;

int fips_win_commit(
    FipsWindow* win,
    int32_t dx = 0,
    int32_t dy = 0,
    int32_t dw = 0,
    int32_t dh = 0
) noexcept;

int fips_win_poll_event(FipsWindow* win, FipsEvent* out_ev) noexcept;

void fips_win_destroy(FipsWindow* win) noexcept;
