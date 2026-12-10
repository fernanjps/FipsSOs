#ifndef FIPSOS_WM_H
#define FIPSOS_WM_H

#include <stdint.h>
#include <stddef.h>

/*
 * FipSOs Native Window Manager IPC Protocol (FIPS_WM_PROTO_V2) & Pure C Client API (`libfipsos`)
 * Self-contained POD/extern "C" header usable from C11 (gcc/tcc), C++20, and Rust FFI.
 */

#define FIPS_WM_PROTO_MAGIC      0x314D5746U /* "FWM1" */
#define FIPS_WM_PROTO_VERSION_V1 1U
#define FIPS_WM_PROTO_VERSION    2U
#define FIPS_WM_SERVICE_NAME     "fipsos.wm.v1"

#define FIPS_WM_MIN_W            64U
#define FIPS_WM_MAX_W            960U
#define FIPS_WM_MIN_H            48U
#define FIPS_WM_MAX_H            640U
#define FIPS_WM_MSG_MAX           16448U
#define FIPS_WM_CLIP_MAX         16384U

#define FIPS_IPC_CLIPBOARD_SET    FIPS_WM_OP_CLIPBOARD_SET
#define FIPS_IPC_CLIPBOARD_GET    FIPS_WM_OP_CLIPBOARD_GET

#define FIPS_WM_EV_RING_CAP      16U

enum FipsWmOpcode {
    FIPS_WM_OP_HELLO          = 1,
    FIPS_WM_OP_CREATE_WINDOW  = 2,
    FIPS_WM_OP_WINDOW_CREATED = 3,
    FIPS_WM_OP_COMMIT_FRAME   = 4,
    FIPS_WM_OP_EVENT          = 5,
    FIPS_WM_OP_DESTROY_WINDOW = 6,
    FIPS_WM_OP_ERROR          = 7,
    FIPS_WM_OP_ATTACH_BUFFER  = 8,
    FIPS_WM_OP_ACK_RESIZE     = 9,
    FIPS_WM_OP_CLIPBOARD_SET  = 10,
    FIPS_WM_OP_CLIPBOARD_GET  = 11,
    FIPS_WM_OP_CLIPBOARD_DATA = 12
};

enum FipsEventKind {
    FIPS_EV_MOUSE_MOVE = 1,
    FIPS_EV_MOUSE_DOWN = 2,
    FIPS_EV_MOUSE_UP   = 3,
    FIPS_EV_KEY_DOWN   = 4,
    FIPS_EV_FOCUS_IN   = 5,
    FIPS_EV_FOCUS_OUT  = 6,
    FIPS_EV_CLOSE_REQ  = 7,
    FIPS_EV_CONFIGURE  = 8
};

/* Kernel capability syscall constants */
#define FIPS_SYS_FIPS_CAP         501ULL
#define FIPS_CAP_DUPLICATE        4ULL
#define FIPS_CAP_CLOSE            8ULL
#define FIPS_CAP_CREATE_PAGED_VMO 10ULL
#define FIPS_CAP_MAP_VMO          11ULL
#define FIPS_CAP_UNMAP_VMO        12ULL
#define FIPS_CAP_CHAN_MSG_SEND    13ULL
#define FIPS_CAP_CHAN_MSG_RECV    14ULL
#define FIPS_CAP_SVC_REGISTER     15ULL
#define FIPS_CAP_SVC_ACCEPT       16ULL
#define FIPS_CAP_SVC_CONNECT      17ULL
#define FIPS_CAP_VMO_INFO         18ULL

#define FIPS_RIGHT_READ           (1U << 0)
#define FIPS_RIGHT_WRITE          (1U << 1)
#define FIPS_RIGHT_MAP            (1U << 3)
#define FIPS_RIGHT_TRANSFER       (1U << 4)
#define FIPS_RIGHT_DUPLICATE      (1U << 5)

#define FIPS_PROT_READ            0x1ULL
#define FIPS_PROT_WRITE           0x2ULL

typedef struct FipsChanMsg {
    uint64_t data_ptr;
    uint32_t data_len;
    uint32_t data_cap;
    uint32_t handles[4];
    uint32_t handle_count;
    uint32_t atten_rights;
    uint64_t reserved;
} FipsChanMsg;

typedef struct FipsWmHeader {
    uint32_t magic;
    uint16_t version;
    uint16_t type;
    uint32_t win_id;
    uint32_t payload_sz;
} FipsWmHeader;

typedef struct FipsWmHelloPayload {
    uint32_t client_pid;
    uint32_t flags;
} FipsWmHelloPayload;

typedef struct FipsWmCreatePayload {
    uint16_t w;
    uint16_t h;
    uint32_t accent_rgb;
    char     title[48];
} FipsWmCreatePayload;

typedef struct FipsWmCreatedPayload {
    uint32_t win_id;
    uint16_t w;
    uint16_t h;
    uint32_t stride_bytes;
    int16_t  status;
    uint16_t pad;
} FipsWmCreatedPayload;

typedef struct FipsWmCommitPayload {
    int32_t  dx;
    int32_t  dy;
    int32_t  dw;
    int32_t  dh;
    uint32_t seq;
} FipsWmCommitPayload;

typedef struct FipsWmEventPayload {
    uint16_t kind;
    uint16_t code;
    int16_t  x;
    int16_t  y;
    uint8_t  buttons;
    uint8_t  mods;
    uint16_t pad;
    uint32_t data;
} FipsWmEventPayload;

typedef struct FipsWmErrorPayload {
    int32_t  err_code;
    uint32_t bad_opcode;
} FipsWmErrorPayload;

typedef struct FipsWmAttachPayload {
    uint16_t w;
    uint16_t h;
    uint32_t seq;
} FipsWmAttachPayload;

typedef struct FipsWmAckResizePayload {
    uint32_t win_id;
    uint16_t w;
    uint16_t h;
    uint32_t stride_bytes;
    int16_t  status;
    uint16_t pad;
} FipsWmAckResizePayload;

typedef struct FipsWmClipHeader {
    uint32_t len;
    uint32_t seq;
} FipsWmClipHeader;

typedef struct FipsEvent {
    uint16_t kind;
    uint16_t code;
    int16_t  x;
    int16_t  y;
    uint8_t  buttons;
    uint8_t  mods;
    uint32_t data;
} FipsEvent;

typedef struct FipsWindow {
    uint8_t   in_use;
    uint8_t   ev_head;
    uint8_t   ev_tail;
    uint8_t   ev_count;
    uint32_t  win_id;
    uint32_t  chan_handle;
    uint32_t  vmo_handle;
    uint32_t* fb_ptr;
    uint64_t  fb_bytes;
    uint16_t  width;
    uint16_t  height;
    uint32_t  stride_px;
    uint32_t  commit_seq;
    uint32_t  resize_seq;
    uint32_t  clip_seq;
    FipsEvent ev_ring[FIPS_WM_EV_RING_CAP];
} FipsWindow;

#ifdef __cplusplus
extern "C" {
#endif

FipsWindow* fips_win_create(
    uint16_t width,
    uint16_t height,
    const char* title,
    uint32_t accent_rgb
);

uint32_t* fips_win_framebuffer(FipsWindow* win, uint32_t* out_stride_px);

int fips_win_commit(
    FipsWindow* win,
    int32_t dx,
    int32_t dy,
    int32_t dw,
    int32_t dh
);

int fips_win_poll_event(FipsWindow* win, FipsEvent* out_ev);

/* A timeout or invalid reply closes the connection. Destroy the window to free its slot. */
int fips_win_resize(FipsWindow* win, uint16_t new_w, uint16_t new_h);

/* Length excludes the terminating NUL. The wire carries only the text bytes. */
int fips_clipboard_set(FipsWindow* win, const char* text, uint32_t len);
int fips_clipboard_set_default(const char* text, uint32_t len);

/* With cap == 0, returns the text length. Otherwise copies at most cap - 1 bytes and adds NUL.
 * A timeout or invalid reply closes the connection. Destroy the window to free its slot. */
int fips_clipboard_get(FipsWindow* win, char* out_buf, uint32_t cap);
int fips_clipboard_get_default(char* out_buf, uint32_t cap);

void fips_win_destroy(FipsWindow* win);

/* Pure C freestanding helpers */
int64_t fips_get_pid(void);
void    fips_sleep_ms(uint32_t ms);
void    fips_yield_cpu(void);
void    fips_log_str(const char* s);
void    fips_log_u64(uint64_t v);
void    fips_log_i64(int64_t v);

#ifdef __cplusplus
}
#endif

#endif /* FIPSOS_WM_H */
