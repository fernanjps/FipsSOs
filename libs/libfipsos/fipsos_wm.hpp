#pragma once
#include "fipsos_wm.h"

// C++20 compatibility facade over the pure C `fipsos_wm.h` ABI.
namespace fipsos::wm {

constexpr uint64_t SYS_WRITE         = 1ULL;
[[maybe_unused]] constexpr uint64_t SYS_NANOSLEEP = 35ULL;
constexpr uint64_t SYS_CLOCK_GETTIME = 228ULL;
constexpr uint64_t SYS_SCHED_YIELD   = 24ULL;
constexpr uint64_t SYS_GETPID        = 39ULL;
[[maybe_unused]] constexpr uint64_t SYS_EXIT = 60ULL;
constexpr uint64_t SYS_FIPS_CAP      = FIPS_SYS_FIPS_CAP;

constexpr uint64_t CAP_DUPLICATE        = FIPS_CAP_DUPLICATE;
constexpr uint64_t CAP_CLOSE            = FIPS_CAP_CLOSE;
constexpr uint64_t CAP_CREATE_PAGED_VMO = FIPS_CAP_CREATE_PAGED_VMO;
constexpr uint64_t CAP_MAP_VMO          = FIPS_CAP_MAP_VMO;
constexpr uint64_t CAP_UNMAP_VMO        = FIPS_CAP_UNMAP_VMO;
constexpr uint64_t CAP_CHAN_MSG_SEND    = FIPS_CAP_CHAN_MSG_SEND;
constexpr uint64_t CAP_CHAN_MSG_RECV    = FIPS_CAP_CHAN_MSG_RECV;
constexpr uint64_t CAP_SVC_REGISTER     = FIPS_CAP_SVC_REGISTER;
constexpr uint64_t CAP_SVC_ACCEPT       = FIPS_CAP_SVC_ACCEPT;
constexpr uint64_t CAP_SVC_CONNECT      = FIPS_CAP_SVC_CONNECT;
constexpr uint64_t CAP_VMO_INFO         = FIPS_CAP_VMO_INFO;

constexpr uint32_t RIGHT_READ      = FIPS_RIGHT_READ;
constexpr uint32_t RIGHT_WRITE     = FIPS_RIGHT_WRITE;
constexpr uint32_t RIGHT_MAP       = FIPS_RIGHT_MAP;
constexpr uint32_t RIGHT_TRANSFER  = FIPS_RIGHT_TRANSFER;
constexpr uint32_t RIGHT_DUPLICATE = FIPS_RIGHT_DUPLICATE;

constexpr uint64_t PROT_READ  = FIPS_PROT_READ;
constexpr uint64_t PROT_WRITE = FIPS_PROT_WRITE;

using FipsChanMsg            = ::FipsChanMsg;
using FipsWmHeader           = ::FipsWmHeader;
using FipsWmHelloPayload     = ::FipsWmHelloPayload;
using FipsWmCreatePayload    = ::FipsWmCreatePayload;
using FipsWmCreatedPayload   = ::FipsWmCreatedPayload;
using FipsWmCommitPayload    = ::FipsWmCommitPayload;
using FipsWmEventPayload     = ::FipsWmEventPayload;
using FipsWmErrorPayload     = ::FipsWmErrorPayload;
using FipsWmAttachPayload    = ::FipsWmAttachPayload;
using FipsWmAckResizePayload = ::FipsWmAckResizePayload;
using FipsWmClipHeader       = ::FipsWmClipHeader;

static_assert(sizeof(FipsChanMsg) == 48, "FipsChanMsg ABI mismatch");
static_assert(sizeof(FipsWmHeader) == 16, "FipsWmHeader ABI mismatch");
static_assert(sizeof(FipsWmHelloPayload) == 8, "FipsWmHelloPayload ABI mismatch");
static_assert(sizeof(FipsWmCreatePayload) == 56, "FipsWmCreatePayload ABI mismatch");
static_assert(sizeof(FipsWmCreatedPayload) == 16, "FipsWmCreatedPayload ABI mismatch");
static_assert(sizeof(FipsWmCommitPayload) == 20, "FipsWmCommitPayload ABI mismatch");
static_assert(sizeof(FipsWmEventPayload) == 16, "FipsWmEventPayload ABI mismatch");
static_assert(sizeof(FipsWmErrorPayload) == 8, "FipsWmErrorPayload ABI mismatch");
static_assert(sizeof(FipsWmAttachPayload) == 8, "FipsWmAttachPayload ABI mismatch");
static_assert(sizeof(FipsWmAckResizePayload) == 16, "FipsWmAckResizePayload ABI mismatch");
static_assert(sizeof(FipsWmClipHeader) == 8, "FipsWmClipHeader ABI mismatch");
static_assert(sizeof(FipsWmHeader) + sizeof(FipsWmClipHeader) + FIPS_WM_CLIP_MAX <= FIPS_WM_MSG_MAX);

inline bool valid_clip_text(const char* text, uint32_t len) noexcept {
    if (len > FIPS_WM_CLIP_MAX || (text == nullptr && len > 0U)) return false;
    for (uint32_t i = 0; i < len; ++i) {
        if (text[i] == '\0') return false;
    }
    return true;
}

int64_t get_pid() noexcept;
int64_t cap_raw(uint64_t cmd, uint64_t a1 = 0, uint64_t a2 = 0, uint64_t a3 = 0, uint64_t a4 = 0) noexcept;
void    sleep_ms(uint32_t ms) noexcept;
void    yield_cpu() noexcept;
void    log_str(const char* s) noexcept;
void    log_u64(uint64_t v) noexcept;
void    log_i64(int64_t v) noexcept;

} // namespace fipsos::wm

inline int fips_clipboard_set(const char* text, size_t len) noexcept {
    const uint32_t clamped = (len > FIPS_WM_CLIP_MAX) ? FIPS_WM_CLIP_MAX : static_cast<uint32_t>(len);
    return fips_clipboard_set_default(text, clamped);
}

inline int fips_clipboard_get(char* out, size_t cap) noexcept {
    const uint32_t clamped = (cap > 0xFFFFFFFFU) ? 0xFFFFFFFFU : static_cast<uint32_t>(cap);
    return fips_clipboard_get_default(out, clamped);
}
