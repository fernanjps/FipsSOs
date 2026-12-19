// Exercise the real Ring 3 syscall path, including partial writes with ancillary data.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(c) do { if (!(c)) { \
    printf("v1023 IPC FAIL line %d errno %d\n", __LINE__, errno); return 1; \
} } while (0)

enum { PACKET = 256 * 1024, FDS = 64 };
static unsigned char tx[PACKET + 37], rx[sizeof(tx)];
union control {
    struct cmsghdr align;
    unsigned char bytes[CMSG_SPACE(FDS * sizeof(int))];
};

static int stream(void) {
    int sv[2], source = open("/dev/null", O_RDONLY);
    CHECK(source >= 0);
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) == 0);
    union control buf = {0};
    struct msghdr msg = {.msg_control = buf.bytes, .msg_controllen = sizeof(buf.bytes)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(FDS * sizeof(int));
    int ids[FDS];
    for (int i = 0; i < FDS; ++i) ids[i] = source;
    memcpy(CMSG_DATA(c), ids, sizeof(ids));

    for (size_t off = 0; off < sizeof(tx); ) {
        size_t left = sizeof(tx) - off, split = left / 7;
        struct iovec iov[] = {{tx + off, split}, {tx + off + split, left - split}};
        msg.msg_iov = iov;
        msg.msg_iovlen = 2;
        ssize_t n = sendmsg(sv[0], &msg, 0);
        CHECK(n > 0 && n <= 128 * 1024 && (size_t)n <= left);
        if (!off) {
            CHECK(sendmsg(sv[0], &msg, 0) == -1 && errno == EAGAIN);
            CHECK(close(source) == 0);
            msg.msg_control = NULL;
            msg.msg_controllen = 0;
        }
        memset(&buf, 0, sizeof(buf));
        struct iovec dst[] = {{rx + off, 1}, {rx + off + 1, left - 1}};
        struct msghdr reply = {.msg_iov = dst, .msg_iovlen = 2,
                                .msg_control = buf.bytes, .msg_controllen = sizeof(buf.bytes)};
        CHECK(recvmsg(sv[1], &reply, MSG_CMSG_CLOEXEC) == n);
        CHECK(!(reply.msg_flags & (MSG_TRUNC | MSG_CTRUNC)));
        c = CMSG_FIRSTHDR(&reply);
        if (!off) {
            CHECK(c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS);
            CHECK(c->cmsg_len == CMSG_LEN(sizeof(ids)));
            memcpy(ids, CMSG_DATA(c), sizeof(ids));
            for (int i = 0; i < FDS; ++i) {
                CHECK(fcntl(ids[i], F_GETFD) == FD_CLOEXEC);
                CHECK(close(ids[i]) == 0);
            }
        } else CHECK(!c);
        off += (size_t)n;
    }
    CHECK(!memcmp(tx, rx, sizeof(tx)));
    CHECK(close(sv[0]) == 0 && close(sv[1]) == 0);
    return 0;
}

static int packets(int kind) {
    int sv[2];
    CHECK(socketpair(AF_UNIX, kind | SOCK_NONBLOCK, 0, sv) == 0);
    struct iovec vec = {tx, PACKET + 1};
    struct msghdr msg = {.msg_iov = &vec, .msg_iovlen = 1};
    CHECK(sendmsg(sv[0], &msg, 0) == -1 && errno == EMSGSIZE);
    CHECK(send(sv[0], tx, PACKET + 1, 0) == -1 && errno == EMSGSIZE);
    CHECK(recv(sv[1], rx, 1, 0) == -1 && errno == EAGAIN);
    memset(rx, 0, PACKET);
    vec.iov_len = PACKET;
    CHECK(sendmsg(sv[0], &msg, 0) == PACKET);
    CHECK(recv(sv[1], rx, PACKET, 0) == PACKET && !memcmp(tx, rx, PACKET));
    memset(rx, 0, PACKET);
    CHECK(send(sv[0], tx, PACKET, 0) == PACKET);
    vec.iov_base = rx;
    CHECK(recvmsg(sv[1], &msg, 0) == PACKET && !memcmp(tx, rx, PACKET));
    CHECK(close(sv[0]) == 0 && close(sv[1]) == 0);
    return 0;
}

int v1023_ipc(void) {
    for (size_t i = 0; i < sizeof(tx); ++i) tx[i] = (i * 29u + (i >> 13)) & 255;
    CHECK(stream() == 0);
    CHECK(packets(SOCK_DGRAM) == 0 && packets(SOCK_SEQPACKET) == 0);
    puts("IPC PASS stream=262181 rights=64 packet=262144");
    return 0;
}
