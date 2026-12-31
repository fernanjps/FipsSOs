#pragma once
#include <stdint.h>
#include <stddef.h>
#include "fipsos_fb_abi.hpp"

namespace fipsos {

constexpr uint64_t SYS_READ        = 0;
constexpr uint64_t SYS_WRITE       = 1;
constexpr uint64_t SYS_OPEN        = 2;
constexpr uint64_t SYS_CLOSE       = 3;
constexpr uint64_t SYS_MMAP        = 9;
constexpr uint64_t SYS_MUNMAP      = 11;
constexpr uint64_t SYS_BRK         = 12;
constexpr uint64_t SYS_IOCTL       = 16;
constexpr uint64_t SYS_SCHED_YIELD = 24;
constexpr uint64_t SYS_GETPID      = 39;
constexpr uint64_t SYS_DUP         = 32;
constexpr uint64_t SYS_DUP2        = 33;
constexpr uint64_t SYS_NANOSLEEP   = 35;
constexpr uint64_t SYS_EXECVE      = 59;
constexpr uint64_t SYS_EXIT        = 60;
constexpr uint64_t SYS_WAIT4       = 61;
constexpr uint64_t SYS_KILL        = 62;
constexpr uint64_t SYS_MKDIR       = 83;
constexpr uint64_t SYS_UNLINK      = 87;
constexpr uint64_t SYS_REBOOT      = 169;
constexpr uint64_t SYS_GETDENTS64  = 217;
constexpr uint64_t SYS_CLOCK_GETTIME = 228;
constexpr uint64_t SYS_OPENAT      = 257;
constexpr uint64_t SYS_NEWFSTATAT  = 262;
constexpr uint64_t SYS_SOCKET       = 41;
constexpr uint64_t SYS_CONNECT      = 42;
constexpr uint64_t SYS_SENDTO       = 44;
constexpr uint64_t SYS_RECVFROM     = 45;
constexpr uint64_t SYS_FIPS_CAP     = 501;
constexpr uint64_t SYS_FIPS_SPAWN   = 502;
constexpr uint64_t SPAWN_AUTO_REAP  = 1;

constexpr int64_t AT_FDCWD          = -100;
constexpr uint8_t DT_CHR            = 2;
constexpr uint8_t DT_DIR            = 4;
constexpr uint8_t DT_REG            = 8;
constexpr uint8_t DT_LNK            = 10;

constexpr int32_t AF_INET           = 2;
constexpr int32_t SOCK_STREAM       = 1;

constexpr int32_t CLOCK_REALTIME  = 0;
constexpr int32_t CLOCK_MONOTONIC = 1;

constexpr uint32_t LINUX_REBOOT_MAGIC1 = 0xFEE1DEAD;
constexpr uint32_t LINUX_REBOOT_MAGIC2 = 672274793;
constexpr uint32_t LINUX_REBOOT_CMD_RESTART = 0x01234567;
constexpr uint32_t LINUX_REBOOT_CMD_POWER_OFF = 0x4321FEDC;

constexpr uint64_t FD_STDIN        = 0;
constexpr uint64_t FD_STDOUT       = 1;
constexpr uint64_t FD_STDERR       = 2;
constexpr uint64_t O_RDONLY        = 0;
constexpr uint64_t O_WRONLY        = 1;
constexpr uint64_t O_RDWR          = 2;
constexpr uint64_t O_CREAT         = 0x40;
constexpr uint64_t O_TRUNC         = 0x200;
constexpr uint64_t O_APPEND        = 0x400;
constexpr uint64_t PROT_READ       = 0x1;
constexpr uint64_t PROT_WRITE      = 0x2;
constexpr uint64_t MAP_SHARED      = 0x1;
constexpr uint64_t MAP_PRIVATE     = 0x2;
constexpr uint64_t MAP_ANONYMOUS   = 0x20;

constexpr uint32_t GUI_EV_SUPER_TAP        = 0x1001U;
constexpr uint32_t GUI_EV_SUPER_COMBO_BASE = 0x1100U;
constexpr uint32_t GUI_EV_CTRL_SHIFT_C     = 0x1203U;
constexpr uint32_t GUI_EV_CTRL_SHIFT_V     = 0x1216U;
constexpr uint32_t GUI_EV_ALT_TAB          = 0x1301U;
constexpr uint32_t GUI_EV_ALT_SHIFT_TAB    = 0x1302U;
constexpr uint32_t GUI_EV_ALT_F4           = 0x1303U;
constexpr uint32_t GUI_EV_CTRL_ALT_BKSP    = 0x1304U;
constexpr uint32_t GUI_EV_VOL_MUTE         = 0x1401U;
constexpr uint32_t GUI_EV_VOL_DOWN         = 0x1402U;
constexpr uint32_t GUI_EV_VOL_UP           = 0x1403U;

constexpr uint64_t ACCEL_IOCTL_RUN_INFERENCE  = 0xC0104102ULL;
constexpr uint64_t MOUSE_IOCTL_DESKTOP        = 0xC0104D04ULL;
constexpr uint64_t MOUSE_IOCTL_POLL_STATE     = 0xC0104D01ULL;
constexpr uint64_t MOUSE_IOCTL_STEP_SYNTHETIC = 0xC0104D02ULL;
constexpr uint64_t MOUSE_IOCTL_POLL_WHEEL     = 0xC0104D03ULL;
constexpr uint64_t NET_IOCTL_PING_GATEWAY     = 0xC0104E01ULL;
constexpr uint64_t NET_IOCTL_HTTP_FETCH       = 0xC0104E02ULL;
constexpr uint64_t NET_IOCTL_BROWSER_FETCH_SAVE = 0xC0104E03ULL;
constexpr uint64_t DISK_IOCTL_SAVE_NOTE       = 0xC0104401ULL;
constexpr uint64_t DISK_IOCTL_DELETE_FILE     = 0xC0104402ULL;
constexpr uint64_t VFS_IOCTL_TASK_CONTROL     = 0xC0105003ULL;
constexpr uint64_t VFS_IOCTL_LIST_FILES       = 0xC0105601ULL;
constexpr uint64_t VFS_IOCTL_LIST_PROCESSES   = 0xC0105001ULL;
constexpr uint64_t VFS_IOCTL_HWMON_REPORT     = 0xC0105002ULL;
constexpr uint64_t FIPSOS_IOCTL_AUDIO_GET_VOL = 0xC0105013ULL;
constexpr uint64_t FIPSOS_IOCTL_AUDIO_SET_VOL = 0xC0105014ULL;
constexpr uint64_t FIPSOS_IOCTL_AUDIO_SET_MUTE = 0xC0105015ULL;
constexpr uint64_t VFS_IOCTL_SYS_TELEMETRY         = 0xC0105301ULL;
constexpr uint64_t VFS_IOCTL_BG_HTTPD_INFO         = 0xC0105303ULL;
constexpr uint64_t FIPSOS_IOCTL_LIVE_KERNEL_TELEMETRY = 0xC0105304ULL;
constexpr uint64_t FIPSOS_IOCTL_RAM_RW_PROBE       = 0xC0105305ULL;
constexpr uint64_t FIPSOS_IOCTL_CONTAINER_CTL      = 0xC0105307ULL;
constexpr uint64_t FIPSOS_IOCTL_PERF_SNAPSHOT      = 0xC0105308ULL;

struct PerfSnapshotPacket {
    uint64_t syscalls;
    uint64_t context_switches;
    uint64_t page_faults;
    uint64_t cow_faults;
    uint64_t tlb_shootdowns;
    uint64_t irq_total;
    uint64_t block_cache_hits;
    uint64_t block_cache_misses;
    uint64_t page_cache_hits;
    uint64_t page_cache_misses;
    uint64_t tsc_cycles;
    uint64_t hpet_ns;
    uint32_t pmu_version;
    uint32_t pmu_fixed_ctrs;
    uint64_t pmu_inst_retired;
    uint64_t pmu_cpu_cycles;
};
static_assert(sizeof(PerfSnapshotPacket) == 120, "PerfSnapshotPacket ABI mismatch");

struct ContainerCtlReq {
    uint32_t op, id, mem_mb;
    int32_t  exit_code;
    uint64_t data_ptr;
    char     name[32], image[32], root_path[64], hostname[32];
};

struct ContainerInfo {
    uint32_t id, status, pid_count;
    int32_t  last_exit_code;
    uint64_t init_pid, mem_limit_pages, used_pages, peak_pages;
    char     name[32], image[32], root_path[64], hostname[32];
};

static_assert(sizeof(ContainerCtlReq) == 184, "ContainerCtlReq ABI mismatch");
static_assert(sizeof(ContainerInfo) == 208, "ContainerInfo ABI mismatch");

struct LiveCoreTelemetry {
    uint64_t active_ticks;
    uint64_t idle_ticks;
    uint64_t irq_count;
    uint32_t apic_id;
    uint32_t online;
};

struct LiveProcTelemetry {
    uint64_t pid;
    uint64_t tid;
    uint64_t cr3_phys;
    uint32_t slot_id;
    uint32_t state; // 0=Free, 1=Ready, 2=Running, 3=Blocked, 4=Zombie, 5=Exited
    uint32_t user_pages;
    uint32_t ticks;
    char     name[16];
};

struct FipsosLiveTelemetry {
    uint64_t total_frames;
    uint64_t used_frames;
    uint64_t free_frames;
    uint64_t heap_used_bytes;
    uint64_t heap_total_bytes;
    uint64_t irq0_ticks;
    uint32_t last_ram_rw_mbps;
    uint32_t last_ram_rw_pages_ok;
    uint32_t online_cores;
    uint32_t active_procs;
    LiveCoreTelemetry cores[8];
    LiveProcTelemetry procs[8];
};

struct RamProbeRequest {
    uint64_t num_pages;
    uint64_t bytes_tested;
    uint64_t tsc_cycles;
    uint32_t mbps;
    uint32_t pages_ok;
};

static_assert(sizeof(LiveCoreTelemetry) == 32, "LiveCoreTelemetry ABI mismatch");
static_assert(sizeof(LiveProcTelemetry) == 56, "LiveProcTelemetry ABI mismatch");
static_assert(sizeof(FipsosLiveTelemetry) == 768, "FipsosLiveTelemetry ABI mismatch");
static_assert(sizeof(RamProbeRequest) == 32, "RamProbeRequest ABI mismatch");

struct BgHttpdInfo {
    uint64_t active;
    uint64_t pid;
    uint64_t port;
};

constexpr uint8_t MOUSE_BTN_LEFT   = 0x01;
constexpr uint8_t MOUSE_BTN_RIGHT  = 0x02;
constexpr uint8_t MOUSE_BTN_MIDDLE = 0x04;

struct Timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};

struct fb_var_screeninfo {
    uint32_t xres;
    uint32_t yres;
    uint32_t xres_virtual;
    uint32_t yres_virtual;
    uint32_t xoffset;
    uint32_t yoffset;
    uint32_t bits_per_pixel;
    uint32_t bytes_per_line;
    uint32_t reserved[8];
};

struct MousePacketState {
    uint16_t x;
    uint16_t y;
    uint8_t  buttons;
    uint32_t event_seq;
};

struct NetPingTelemetry {
    bool     link_up;
    bool     icmp_ok;
    uint16_t rtt_us;
    uint16_t tx_packets;
    uint16_t rx_packets;
};

struct SysTelemetryPacket {
    uint32_t ram_used_kib;
    uint32_t ram_total_kib;
    uint32_t ram_free_frames;
    uint32_t ram_used_frames;
    uint64_t irq0_ticks;
    uint32_t preemptions;
    uint32_t yields;
    uint32_t daemon_switches;
    uint32_t desktop_ticks;
    uint32_t net_tx_packets;
    uint32_t net_rx_packets;
    uint32_t net_rx_bytes;
    uint16_t vfs_node_count;
    uint8_t  net_link_up;
    uint8_t  pkg_downloaded;
    uint8_t  mac[6];
    uint16_t child_switches;
    uint64_t active_cr3;
    uint64_t shell_cr3;
    uint64_t infer_cr3;
    uint64_t cpp_cr3;
    // --- FASE v1.6: Telemetría SATA AHCI ---
    uint64_t disk_sectors_read;
    uint64_t disk_sectors_written;
    uint64_t disk_bytes_transferred;
    uint8_t  disk_present;
    uint8_t  disk_port;
    uint8_t  disk_reserved[6];
    // --- FASE v1.7: CMOS RTC, Sensores HW y Recuperación de Fallos ---
    uint16_t rtc_year;
    uint8_t  rtc_month;
    uint8_t  rtc_day;
    uint8_t  rtc_hour;
    uint8_t  rtc_min;
    uint8_t  rtc_sec;
    uint8_t  rtc_pad;
    uint32_t cpu_mhz;
    uint32_t temp_celsius;
    uint64_t user_faults_recovered;
    uint16_t physical_cores;
    uint16_t logical_threads;
    uint32_t driver_health_mask;
    // --- FASE v2.5: Hardware Real e1000e, SATA AHCI, SMP slots ---
    uint8_t  reserved_pad1[12];
    uint8_t  bg_task_state;     // 0=inactivo, 1=ejecutando, 2=terminado
    uint8_t  disk_files_count;
    uint8_t  smp_core0_slot;
    uint8_t  smp_core1_slot;
    uint16_t smp_slots[2]; // Full slot IDs, legacy low bytes remain at 174 and 175.
    uint8_t  reserved_pad2[12];
};
static_assert(sizeof(SysTelemetryPacket) == 192, "SysTelemetryPacket ABI size mismatch");

inline constexpr uint64_t pack_dirty_rect(uint16_t x, uint16_t y, uint16_t w, uint16_t h) noexcept {
    return static_cast<uint64_t>(x)
         | (static_cast<uint64_t>(y) << 16)
         | (static_cast<uint64_t>(w) << 32)
         | (static_cast<uint64_t>(h) << 48);
}

inline constexpr MousePacketState unpack_mouse_state(uint64_t raw) noexcept {
    return MousePacketState{
        static_cast<uint16_t>(raw & 0xFFFFULL),
        static_cast<uint16_t>((raw >> 16) & 0xFFFFULL),
        static_cast<uint8_t>((raw >> 32) & 0xFFULL),
        static_cast<uint32_t>((raw >> 40) & 0xFFFFFFULL)
    };
}

inline constexpr NetPingTelemetry unpack_net_telemetry(uint64_t raw) noexcept {
    return NetPingTelemetry{
        (raw & 0x1ULL) != 0ULL,
        (raw & 0x4ULL) != 0ULL,
        static_cast<uint16_t>((raw >> 8) & 0xFFFFULL),
        static_cast<uint16_t>((raw >> 24) & 0xFFFFULL),
        static_cast<uint16_t>((raw >> 40) & 0xFFFFULL)
    };
}

inline constexpr uint64_t pack_synthetic_mouse_step(int16_t dx, int16_t dy, uint8_t buttons) noexcept {
    return static_cast<uint64_t>(static_cast<uint16_t>(dx))
         | (static_cast<uint64_t>(static_cast<uint16_t>(dy)) << 16)
         | (static_cast<uint64_t>(buttons) << 32);
}

inline int64_t syscall3(uint64_t num, uint64_t a0, uint64_t a1, uint64_t a2) noexcept {
    int64_t ret;
    asm volatile(
        "syscall"
        : "=a"(ret)
        : "a"(num), "D"(a0), "S"(a1), "d"(a2)
        : "rcx", "r11", "memory"
    );
    return ret;
}

inline int64_t syscall6(
    uint64_t num,
    uint64_t a0,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4,
    uint64_t a5
) noexcept {
    int64_t ret;
    register uint64_t r10 asm("r10") = a3;
    register uint64_t r8  asm("r8")  = a4;
    register uint64_t r9  asm("r9")  = a5;
    asm volatile(
        "syscall"
        : "=a"(ret)
        : "a"(num), "D"(a0), "S"(a1), "d"(a2), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory"
    );
    return ret;
}

inline int64_t sys_write(uint64_t fd, const char* buf, size_t len) noexcept {
    return syscall3(SYS_WRITE, fd, reinterpret_cast<uint64_t>(buf), static_cast<uint64_t>(len));
}

inline int64_t sys_read(uint64_t fd, void* buf, size_t len) noexcept {
    return syscall3(SYS_READ, fd, reinterpret_cast<uint64_t>(buf), static_cast<uint64_t>(len));
}

inline int64_t sys_open(const char* path_cstr, uint64_t flags) noexcept {
    return syscall3(SYS_OPEN, reinterpret_cast<uint64_t>(path_cstr), flags, 0);
}

inline int64_t sys_openat(int64_t dirfd, const char* path_cstr, uint64_t flags, uint64_t mode = 0) noexcept {
    return syscall6(
        SYS_OPENAT,
        static_cast<uint64_t>(dirfd),
        reinterpret_cast<uint64_t>(path_cstr),
        flags,
        mode,
        0,
        0
    );
}

inline int64_t sys_getdents64(uint64_t fd, void* dirp, size_t count) noexcept {
    return syscall3(SYS_GETDENTS64, fd, reinterpret_cast<uint64_t>(dirp), static_cast<uint64_t>(count));
}

inline bool sys_stat_size(const char* path_cstr, uint32_t* out_size) noexcept {
    if (path_cstr == nullptr || out_size == nullptr) return false;
    uint8_t st[144]{};
    if (syscall6(SYS_NEWFSTATAT, static_cast<uint64_t>(AT_FDCWD), reinterpret_cast<uint64_t>(path_cstr),
                 reinterpret_cast<uint64_t>(st), 0, 0, 0) < 0) {
        return false;
    }
    uint64_t sz = 0;
    for (int i = 0; i < 8; ++i) {
        sz |= static_cast<uint64_t>(st[48 + i]) << (i * 8);
    }
    *out_size = (sz > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : static_cast<uint32_t>(sz);
    return true;
}

inline int64_t sys_close(uint64_t fd) noexcept {
    return syscall3(SYS_CLOSE, fd, 0, 0);
}

inline int64_t sys_dup(uint64_t oldfd) noexcept {
    return syscall3(SYS_DUP, oldfd, 0, 0);
}

inline int64_t sys_dup2(uint64_t oldfd, uint64_t newfd) noexcept {
    return syscall3(SYS_DUP2, oldfd, newfd, 0);
}

inline uint64_t sys_brk(uint64_t new_addr) noexcept {
    return static_cast<uint64_t>(syscall3(SYS_BRK, new_addr, 0, 0));
}

inline int64_t sys_ioctl(uint64_t fd, uint64_t request, uint64_t arg) noexcept {
    return syscall3(SYS_IOCTL, fd, request, arg);
}

inline int64_t sys_mmap(
    uint64_t addr,
    size_t len,
    uint64_t prot,
    uint64_t flags,
    uint64_t fd,
    size_t offset
) noexcept {
    return syscall6(
        SYS_MMAP,
        addr,
        static_cast<uint64_t>(len),
        prot,
        flags,
        fd,
        static_cast<uint64_t>(offset)
    );
}

inline int64_t sys_munmap(void* addr, size_t len) noexcept {
    return syscall3(SYS_MUNMAP, reinterpret_cast<uint64_t>(addr), static_cast<uint64_t>(len), 0);
}

inline int64_t sys_mkdir(const char* path_cstr, uint64_t mode = 0755) noexcept {
    return syscall3(SYS_MKDIR, reinterpret_cast<uint64_t>(path_cstr), mode, 0);
}

inline int64_t sys_sched_yield() noexcept {
    return syscall3(SYS_SCHED_YIELD, 0, 0, 0);
}

inline int64_t sys_getpid() noexcept {
    return syscall3(SYS_GETPID, 0, 0, 0);
}

inline int64_t sys_kill(uint64_t pid, uint64_t sig) noexcept {
    return syscall3(SYS_KILL, pid, sig, 0);
}

inline int64_t sys_wait4(
    int64_t pid,
    int32_t* wstatus = nullptr,
    int32_t options = 0,
    void* rusage = nullptr
) noexcept {
    return syscall6(
        SYS_WAIT4,
        static_cast<uint64_t>(pid),
        reinterpret_cast<uint64_t>(wstatus),
        static_cast<uint64_t>(options),
        reinterpret_cast<uint64_t>(rusage),
        0,
        0
    );
}

inline int64_t sys_unlink(const char* path_cstr) noexcept {
    return syscall3(SYS_UNLINK, reinterpret_cast<uint64_t>(path_cstr), 0, 0);
}

inline int64_t sys_execve(const char* path_cstr) noexcept {
    return syscall3(SYS_EXECVE, reinterpret_cast<uint64_t>(path_cstr), 0, 0);
}

inline int64_t sys_execve_args(const char* path_cstr, const char* const* argv) noexcept {
    return syscall3(SYS_EXECVE, reinterpret_cast<uint64_t>(path_cstr), reinterpret_cast<uint64_t>(argv), 0);
}

[[noreturn]] inline void sys_exit(int32_t status) noexcept {
    syscall3(SYS_EXIT, static_cast<uint64_t>(status), 0, 0);
    __builtin_unreachable();
}

inline int64_t sys_reboot(uint32_t magic1, uint32_t magic2, uint32_t cmd, uint64_t arg = 0) noexcept {
    return syscall6(SYS_REBOOT, magic1, magic2, cmd, arg, 0, 0);
}

inline int64_t sys_clock_gettime(int32_t clk_id, Timespec* tp) noexcept {
    return syscall3(SYS_CLOCK_GETTIME, static_cast<uint64_t>(clk_id), reinterpret_cast<uint64_t>(tp), 0);
}

inline int64_t sys_nanosleep(const Timespec* req, Timespec* rem = nullptr) noexcept {
    return syscall3(SYS_NANOSLEEP, reinterpret_cast<uint64_t>(req), reinterpret_cast<uint64_t>(rem), 0);
}

inline void yield_sleep_ms(uint32_t ms) noexcept {
    Timespec ts{ms / 1000U, static_cast<int64_t>(ms % 1000U) * 1000000};
    while (sys_nanosleep(&ts, &ts) == -4) {}
}

struct InAddr {
    uint32_t s_addr;
};

struct SockAddrIn {
    int16_t  sin_family;
    uint16_t sin_port;
    InAddr   sin_addr;
    uint8_t  sin_zero[8];
};

inline int64_t sys_socket(int32_t domain, int32_t type, int32_t protocol) noexcept {
    return syscall3(SYS_SOCKET, static_cast<uint64_t>(domain), static_cast<uint64_t>(type), static_cast<uint64_t>(protocol));
}

inline int64_t sys_connect(int64_t sockfd, const SockAddrIn* addr, uint64_t addrlen) noexcept {
    return syscall3(SYS_CONNECT, static_cast<uint64_t>(sockfd), reinterpret_cast<uint64_t>(addr), addrlen);
}

inline int64_t sys_sendto(int64_t sockfd, const void* buf, size_t len, int32_t flags) noexcept {
    return syscall6(SYS_SENDTO, static_cast<uint64_t>(sockfd), reinterpret_cast<uint64_t>(buf), static_cast<uint64_t>(len), static_cast<uint64_t>(flags), 0, 0);
}

inline int64_t sys_recvfrom(int64_t sockfd, void* buf, size_t len, int32_t flags) noexcept {
    return syscall6(SYS_RECVFROM, static_cast<uint64_t>(sockfd), reinterpret_cast<uint64_t>(buf), static_cast<uint64_t>(len), static_cast<uint64_t>(flags), 0, 0);
}

inline int64_t sys_fips_cap(uint64_t cmd, uint64_t a1 = 0, uint64_t a2 = 0, uint64_t a3 = 0, uint64_t a4 = 0) noexcept {
    return syscall6(SYS_FIPS_CAP, cmd, a1, a2, a3, a4, 0);
}

constexpr uint64_t CAP_FS_RO  = 1ULL << 0;
constexpr uint64_t CAP_FS_RW  = 1ULL << 1;
constexpr uint64_t CAP_NET    = 1ULL << 2;
constexpr uint64_t CAP_SPAWN  = 1ULL << 3;
constexpr uint64_t CAP_RAW_FB = 1ULL << 4;
constexpr uint64_t CAP_GUI    = 1ULL << 5;
constexpr uint64_t CAP_ALL    = CAP_FS_RO | CAP_FS_RW | CAP_NET | CAP_SPAWN | CAP_RAW_FB | CAP_GUI;
constexpr uint64_t SPAWN_CAP_MASK_PRESENT = 1ULL << 1;
constexpr uint32_t SPAWN_CAP_SHIFT        = 8U;

constexpr uint64_t spawn_flags_with_caps(uint64_t cap_mask, bool auto_reap = true) noexcept {
    return (auto_reap ? SPAWN_AUTO_REAP : 0ULL)
         | SPAWN_CAP_MASK_PRESENT
         | ((cap_mask & CAP_ALL) << SPAWN_CAP_SHIFT);
}

inline int64_t sys_fips_spawn(
    const char* path_cstr,
    const char* const* argv = nullptr,
    const char* const* envp = nullptr,
    uint64_t flags = SPAWN_AUTO_REAP
) noexcept {
    return syscall6(
        SYS_FIPS_SPAWN,
        reinterpret_cast<uint64_t>(path_cstr),
        reinterpret_cast<uint64_t>(argv),
        reinterpret_cast<uint64_t>(envp),
        flags,
        0,
        0
    );
}

template <size_t N>
inline void print_literal(const char (&lit)[N]) noexcept {
    sys_write(FD_STDOUT, lit, N - 1);
}

} // namespace fipsos
