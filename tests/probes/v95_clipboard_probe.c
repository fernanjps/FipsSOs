#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "fipsos_wm.h"

#define FIPS_CAP_CHAN_CREATE 5U

struct clipboard_packet {
    FipsWmHeader header;
    FipsWmClipHeader clipboard;
    char text[FIPS_WM_CLIP_MAX];
};

_Static_assert(sizeof(struct clipboard_packet) <= FIPS_WM_MSG_MAX, "clipboard packet exceeds WM capacity");
_Static_assert(offsetof(struct clipboard_packet, text) == sizeof(FipsWmHeader) + sizeof(FipsWmClipHeader),
               "clipboard text must follow both headers");

static struct clipboard_packet tx;
static struct clipboard_packet rx;

static int exchange_packet(uint32_t sender, uint32_t receiver, uint16_t opcode) {
    tx.header.type = opcode;
    FipsChanMsg send = {
        .data_ptr = (uint64_t)(uintptr_t)&tx,
        .data_len = sizeof(tx),
        .atten_rights = UINT32_MAX,
    };
    if (syscall(FIPS_SYS_FIPS_CAP, FIPS_CAP_CHAN_MSG_SEND, sender, &send) != 0) return -1;

    FipsChanMsg recv = {
        .data_ptr = (uint64_t)(uintptr_t)&rx,
        .data_cap = sizeof(rx),
    };
    if (syscall(FIPS_SYS_FIPS_CAP, FIPS_CAP_CHAN_MSG_RECV, receiver, &recv) != 0) return -1;
    if (recv.data_len != sizeof(tx) || recv.handle_count != 0U || memcmp(&tx, &rx, sizeof(tx)) != 0) {
        errno = EIO;
        return -1;
    }
    return 0;
}

int v95_clipboard_probe(void) {
    uint32_t pair[2] = {0U, 0U};
    if (syscall(FIPS_SYS_FIPS_CAP, FIPS_CAP_CHAN_CREATE, pair) != 0) {
        printf("[v95_probe] FAIL clipboard channel create errno=%d\n", errno);
        return -1;
    }

    tx.header = (FipsWmHeader){
        .magic = FIPS_WM_PROTO_MAGIC,
        .version = FIPS_WM_PROTO_VERSION,
        .win_id = 1U,
        .payload_sz = sizeof(tx.clipboard) + sizeof(tx.text),
    };
    tx.clipboard = (FipsWmClipHeader){.len = sizeof(tx.text), .seq = 1U};
    for (size_t i = 0; i < sizeof(tx.text); ++i) tx.text[i] = (char)('A' + i % 26U);

    int result = exchange_packet(pair[0], pair[1], FIPS_WM_OP_CLIPBOARD_SET);
    if (result == 0) result = exchange_packet(pair[1], pair[0], FIPS_WM_OP_CLIPBOARD_DATA);
    if (result != 0) printf("[v95_probe] FAIL clipboard 16 KiB exchange errno=%d\n", errno);
    const long close_sender = syscall(FIPS_SYS_FIPS_CAP, FIPS_CAP_CLOSE, pair[0]);
    const long close_receiver = syscall(FIPS_SYS_FIPS_CAP, FIPS_CAP_CLOSE, pair[1]);
    if (result != 0) return result;
    if (close_sender != 0 || close_receiver != 0) {
        printf("[v95_probe] FAIL clipboard channel close\n");
        return -1;
    }

    printf("[v95_probe] CLIPBOARD IPC OK len=%u\n", FIPS_WM_CLIP_MAX);
    return 0;
}
