#pragma once
#include <stdint.h>
#include <stddef.h>

#ifndef FIPSOS_WL_HOST_TEST
#include "../fipsos_abi.hpp"
#endif

namespace fipsos::wl {

constexpr uint64_t WL_SYS_FSTAT        = 5;
constexpr uint64_t WL_SYS_MMAP         = 9;
constexpr uint64_t WL_SYS_MUNMAP       = 11;
constexpr uint64_t WL_SYS_SOCKET       = 41;
constexpr uint64_t WL_SYS_SENDMSG      = 46;
constexpr uint64_t WL_SYS_RECVMSG      = 47;
constexpr uint64_t WL_SYS_BIND         = 49;
constexpr uint64_t WL_SYS_LISTEN       = 50;
constexpr uint64_t WL_SYS_GETSOCKOPT   = 55;
constexpr uint64_t WL_SYS_FCNTL        = 72;
constexpr uint64_t WL_SYS_FTRUNCATE    = 77;
constexpr uint64_t WL_SYS_UNLINK       = 87;
constexpr uint64_t WL_SYS_CHMOD        = 90;
constexpr uint64_t WL_SYS_CLOCK_GETTIME = 228;
constexpr uint64_t WL_SYS_ACCEPT4      = 288;
constexpr uint64_t WL_SYS_MEMFD_CREATE = 319;

constexpr int32_t  WL_AF_UNIX          = 1;
constexpr int32_t  WL_SOCK_STREAM      = 1;
constexpr int32_t  WL_SOCK_NONBLOCK    = 0x800;
constexpr int32_t  WL_SOCK_CLOEXEC     = 0x80000;
constexpr int32_t  WL_SOL_SOCKET       = 1;
constexpr int32_t  WL_SCM_RIGHTS       = 1;
constexpr int32_t  WL_SO_PEERCRED      = 17;

constexpr uint32_t WL_MSG_DONTWAIT     = 0x40U;
constexpr uint32_t WL_MSG_NOSIGNAL     = 0x4000U;
constexpr uint32_t WL_MSG_CMSG_CLOEXEC = 0x40000000U;

constexpr uint32_t WL_MFD_CLOEXEC      = 0x0001U;
constexpr uint32_t WL_MFD_ALLOW_SEALING = 0x0002U;
constexpr uint64_t WL_F_ADD_SEALS      = 1033ULL;
constexpr uint64_t WL_F_SEAL_SEAL      = 0x0001ULL;
constexpr uint64_t WL_F_SEAL_SHRINK    = 0x0002ULL;
constexpr uint64_t WL_F_SEAL_GROW      = 0x0004ULL;
constexpr uint64_t WL_F_SEAL_WRITE     = 0x0008ULL;

constexpr uint64_t WL_PROT_READ        = 0x1ULL;
constexpr uint64_t WL_MAP_SHARED       = 0x1ULL;
constexpr int32_t  WL_CLOCK_MONOTONIC  = 1;

struct SockAddrUn {
    uint16_t sun_family;
    char     sun_path[108];
};
static_assert(sizeof(SockAddrUn) == 110, "SockAddrUn ABI mismatch");

struct IoVec {
    void*  iov_base;
    size_t iov_len;
};
static_assert(sizeof(IoVec) == 16, "IoVec ABI mismatch");

struct MsgHdr {
    void*    msg_name;
    uint32_t msg_namelen;
    uint32_t _pad0;
    IoVec*   msg_iov;
    size_t   msg_iovlen;
    void*    msg_control;
    size_t   msg_controllen;
    int32_t  msg_flags;
    uint32_t _pad1;
};
static_assert(sizeof(MsgHdr) == 56, "MsgHdr ABI mismatch");

struct CMsgHdr {
    size_t  cmsg_len;
    int32_t cmsg_level;
    int32_t cmsg_type;
};
static_assert(sizeof(CMsgHdr) == 16, "CMsgHdr ABI mismatch");

struct UCred {
    int32_t  pid;
    uint32_t uid;
    uint32_t gid;
};
static_assert(sizeof(UCred) == 12, "UCred ABI mismatch");

struct StatBuf {
    uint8_t raw[144];
    int64_t st_size() const noexcept {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) {
            v |= static_cast<uint64_t>(raw[48 + i]) << (i * 8);
        }
        return static_cast<int64_t>(v);
    }
    uint32_t st_mode() const noexcept {
        return static_cast<uint32_t>(raw[24])
             | (static_cast<uint32_t>(raw[25]) << 8)
             | (static_cast<uint32_t>(raw[26]) << 16)
             | (static_cast<uint32_t>(raw[27]) << 24);
    }
};
static_assert(sizeof(StatBuf) == 144, "StatBuf ABI mismatch");

inline constexpr size_t wl_cmsg_align(size_t len) noexcept {
    return (len + 7U) & ~size_t{7U};
}

inline constexpr size_t wl_cmsg_len(size_t data_len) noexcept {
    return sizeof(CMsgHdr) + data_len;
}

inline constexpr size_t wl_cmsg_space(size_t data_len) noexcept {
    return wl_cmsg_align(wl_cmsg_len(data_len));
}

#ifndef FIPSOS_WL_HOST_TEST

inline int64_t wl_sys_socket(int32_t domain, int32_t type, int32_t proto) noexcept {
    return fipsos::syscall3(WL_SYS_SOCKET, static_cast<uint64_t>(domain),
                            static_cast<uint64_t>(type), static_cast<uint64_t>(proto));
}

inline int64_t wl_sys_bind(int64_t fd, const SockAddrUn* addr, uint64_t addrlen) noexcept {
    return fipsos::syscall3(WL_SYS_BIND, static_cast<uint64_t>(fd),
                            reinterpret_cast<uint64_t>(addr), addrlen);
}

inline int64_t wl_sys_listen(int64_t fd, int32_t backlog) noexcept {
    return fipsos::syscall3(WL_SYS_LISTEN, static_cast<uint64_t>(fd),
                            static_cast<uint64_t>(backlog), 0);
}

inline int64_t wl_sys_accept4(int64_t fd, void* addr, uint32_t* addrlen, int32_t flags) noexcept {
    return fipsos::syscall6(WL_SYS_ACCEPT4, static_cast<uint64_t>(fd),
                            reinterpret_cast<uint64_t>(addr),
                            reinterpret_cast<uint64_t>(addrlen),
                            static_cast<uint64_t>(flags), 0, 0);
}

inline int64_t wl_sys_recvmsg(int64_t fd, MsgHdr* msg, uint32_t flags) noexcept {
    return fipsos::syscall3(WL_SYS_RECVMSG, static_cast<uint64_t>(fd),
                            reinterpret_cast<uint64_t>(msg), static_cast<uint64_t>(flags));
}

inline int64_t wl_sys_sendmsg(int64_t fd, const MsgHdr* msg, uint32_t flags) noexcept {
    return fipsos::syscall3(WL_SYS_SENDMSG, static_cast<uint64_t>(fd),
                            reinterpret_cast<uint64_t>(msg), static_cast<uint64_t>(flags));
}

inline int64_t wl_sys_getsockopt(int64_t fd, int32_t level, int32_t opt,
                                 void* val, uint32_t* len) noexcept {
    return fipsos::syscall6(WL_SYS_GETSOCKOPT, static_cast<uint64_t>(fd),
                            static_cast<uint64_t>(level), static_cast<uint64_t>(opt),
                            reinterpret_cast<uint64_t>(val), reinterpret_cast<uint64_t>(len), 0);
}

inline int64_t wl_sys_fstat(int64_t fd, StatBuf* st) noexcept {
    return fipsos::syscall3(WL_SYS_FSTAT, static_cast<uint64_t>(fd),
                            reinterpret_cast<uint64_t>(st), 0);
}

inline int64_t wl_sys_mmap(void* addr, size_t len, uint64_t prot, uint64_t flags,
                           int64_t fd, size_t off) noexcept {
    return fipsos::syscall6(WL_SYS_MMAP, reinterpret_cast<uint64_t>(addr),
                            static_cast<uint64_t>(len), prot, flags,
                            static_cast<uint64_t>(fd), static_cast<uint64_t>(off));
}

inline int64_t wl_sys_munmap(void* addr, size_t len) noexcept {
    return fipsos::syscall3(WL_SYS_MUNMAP, reinterpret_cast<uint64_t>(addr),
                            static_cast<uint64_t>(len), 0);
}

inline int64_t wl_sys_unlink(const char* path) noexcept {
    return fipsos::syscall3(WL_SYS_UNLINK, reinterpret_cast<uint64_t>(path), 0, 0);
}

inline int64_t wl_sys_chmod(const char* path, uint32_t mode) noexcept {
    return fipsos::syscall3(WL_SYS_CHMOD, reinterpret_cast<uint64_t>(path),
                            static_cast<uint64_t>(mode), 0);
}

inline int64_t wl_sys_memfd_create(const char* name, uint32_t flags) noexcept {
    return fipsos::syscall3(WL_SYS_MEMFD_CREATE, reinterpret_cast<uint64_t>(name),
                            static_cast<uint64_t>(flags), 0);
}

inline int64_t wl_sys_ftruncate(int64_t fd, int64_t length) noexcept {
    return fipsos::syscall3(WL_SYS_FTRUNCATE, static_cast<uint64_t>(fd),
                            static_cast<uint64_t>(length), 0);
}

inline int64_t wl_sys_fcntl(int64_t fd, uint64_t cmd, uint64_t arg) noexcept {
    return fipsos::syscall3(WL_SYS_FCNTL, static_cast<uint64_t>(fd), cmd, arg);
}

inline uint32_t wl_now_ms() noexcept {
    fipsos::Timespec ts{};
    if (fipsos::sys_clock_gettime(WL_CLOCK_MONOTONIC, &ts) == 0 && ts.tv_sec >= 0) {
        return static_cast<uint32_t>(
            static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
            static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL
        );
    }
    return 0U;
}

#endif // !FIPSOS_WL_HOST_TEST

} // namespace fipsos::wl
