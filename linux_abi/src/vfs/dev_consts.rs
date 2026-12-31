#![forbid(unsafe_code)]

//! Canonical VFS device paths, file descriptor constants, mmap flags, and ioctl codes
//! extracted from `devfs_sysfs.rs` (`L12-20`).

pub const FD_STDIN: u64 = 0;
pub const FD_STDOUT: u64 = 1;
pub const FD_STDERR: u64 = 2;
pub const FD_DRM_CARD0: u64 = 3;
pub const FD_ACCEL_NPU0: u64 = 4;
pub const FD_FB0: u64 = 5;
pub const FD_MOUSE0: u64 = 6;
pub const FD_NET0: u64 = 7;
pub const FD_AUDIO: u64 = 8;

/// Canonical virtual device and `Initramfs` file paths exposed by the FipSOs capability VFS.
pub const PATH_DRM_CARD0: &str = "/dev/dri/card0";
pub const PATH_ACCEL_NPU0: &str = "/dev/accel/accel0";
pub const PATH_FB0: &str = "/dev/fb0";
pub const PATH_MOUSE0: &str = "/dev/input/mouse0";
pub const PATH_NET0: &str = "/dev/net/eth0";
pub const PATH_AUDIO: &str = "/dev/audio";
pub const PATH_FIPSOS_CTL: &str = "/dev/fipsos_ctl";
pub const PATH_DEV_NULL: &str = "/dev/null";
pub const PATH_DEV_ZERO: &str = "/dev/zero";
pub const PATH_DEV_URANDOM: &str = "/dev/urandom";
pub const PATH_DEV_RANDOM: &str = "/dev/random";
pub const PATH_DEV_TTY: &str = "/dev/tty";
pub const PATH_DEV_PTMX: &str = "/dev/ptmx";
pub const PATH_DEV_PTS: &str = "/dev/pts";
pub const PATH_DOWNLOAD_PKG: &str = "/downloads/fipsos_pkg.txt";
pub const PATH_INDEX_HTML: &str = "/disk/index.html";
pub const PATH_AI_MODEL_V2: &str = "/disk/ai_model_v2.bin";
pub const PATH_SYS_UPDATE_PKG: &str = "/disk/sys_update.pkg";
pub const PATH_ETC_MOTD: &str = "/etc/motd.txt";
pub const PATH_MODEL_AVATAR: &str = "/models/avatar_v1.bin";
pub const PATH_BIN_NPU_INFER: &str = "/bin/npu_infer.elf";
pub const PATH_BIN_AVATAR_CPP: &str = "/bin/avatar_cpp.elf";
pub const PATH_BIN_DESKTOP_UI: &str = "/bin/desktop_ui.elf";
pub const PATH_BIN_C_STD_APP: &str = "/bin/c_std_app.elf";
pub const PATH_BOOT_LOG: &str = crate::diskfs::PATH_BOOT_LOG;
pub const PATH_PERSISTENT_NOTE: &str = crate::diskfs::PATH_PERSISTENT_NOTE;
pub const PATH_SYS_HWMON: &str = "/sys/fipsos/hwmon";
pub const PATH_SYS_NET: &str = "/sys/fipsos/net";
pub const PATH_SYS_CAPS: &str = "/sys/fipsos/caps";
pub const PATH_BAT0_CAPACITY: &str = "/sys/class/power_supply/BAT0/capacity";
pub const PATH_BAT0_STATUS: &str = "/sys/class/power_supply/BAT0/status";
pub const PATH_BAT0_PROFILE: &str = "/sys/class/power_supply/BAT0/profile";
pub const PATH_BAT0_BOOST: &str = "/sys/class/power_supply/BAT0/boost";
pub const PATH_WLAN0_OPERSTATE: &str = "/sys/class/net/wlan0/operstate";
pub const PATH_PROC_MEMINFO: &str = "/proc/meminfo";
pub const PATH_PROC_CPUINFO: &str = "/proc/cpuinfo";
pub const PATH_PROC_STAT: &str = "/proc/stat";
pub const PATH_PROC_MOUNTS: &str = "/proc/mounts";
pub const PATH_PROC_UPTIME: &str = "/proc/uptime";
pub const PATH_PROC_VERSION: &str = "/proc/version";
pub const PATH_PROC_INTERRUPTS: &str = "/proc/interrupts";
pub const PATH_PROC_PARTITIONS: &str = "/proc/partitions";
pub const PATH_PROC_NET_DEV: &str = "/proc/net/dev";
pub const PATH_PROC_NET_ARP: &str = "/proc/net/arp";
pub const PATH_PROC_DMESG: &str = "/proc/dmesg";
pub const PATH_PROC_SECURITY: &str = "/proc/fipsos/security";
pub const PATH_PROC_CRASHES: &str = "/proc/fipsos/crashes";
pub const PATH_PROC_AUDIO: &str = "/proc/fipsos/audio";
pub const PATH_PROC_PERF: &str = "/proc/perf";
pub const PATH_PROC_SELF_MOUNTS: &str = "/proc/self/mounts";
pub const PATH_DEV_SDA: &str = "/dev/sda";
pub const PATH_DEV_SATA0: &str = "/dev/sata0";
pub const PATH_DEV_NVME0N1: &str = "/dev/nvme0n1";
pub const PATH_DEV_USB0: &str = "/dev/usb0";
pub const PATH_SYS_CPU_ONLINE: &str = "/sys/devices/system/cpu/online";
pub const PATH_SYS_CPU_POSSIBLE: &str = "/sys/devices/system/cpu/possible";
pub const PATH_SYS_CPU_PRESENT: &str = "/sys/devices/system/cpu/present";
pub const PATH_ETC_MTAB: &str = "/etc/mtab";
pub const PATH_FAULT_TEST: &str = "/bin/fault_test.elf";

pub const MAP_SHARED: u64 = 0x01;
pub const MAP_PRIVATE: u64 = 0x02;
pub const MAP_FIXED: u64 = 0x10;
pub const MAP_ANONYMOUS: u64 = 0x20;
pub const MAP_FIXED_NOREPLACE: u64 = 0x0010_0000;

pub const DISK_IOCTL_SAVE_NOTE: u64 = 0xC010_4401;
pub const DISK_IOCTL_DELETE_FILE: u64 = 0xC010_4402;
pub const DRM_IOCTL_PRIME_ZERO_COPY: u64 = 0xC010_6400;
pub const ACCEL_IOCTL_BIND_TENSOR_VMO: u64 = 0xC010_4100;
pub const ACCEL_IOCTL_RUN_INFERENCE: u64 = 0xC010_4102;
pub const FBIOGET_VSCREENINFO: u64 = 0x4600;
pub const FB_IOCTL_GET_VSCREENINFO: u64 = 0xC010_4600;
pub const FB_IOCTL_PRESENT_RECT: u64 = 0xC010_4601;
pub const FB_IOCTL_GET_INFO: u64 = FB_IOCTL_GET_VSCREENINFO;
pub const FB_IOCTL_POLL_KEY: u64 = 0xC010_4602;
pub const FB_IOCTL_SET_DESKTOP_MODE: u64 = 0xC010_4603;
pub const FB_IOCTL_FLIP_BUFFER: u64 = 0xC010_4604;
pub const MOUSE_IOCTL_DESKTOP: u64 = 0xC010_4D04;
pub const MOUSE_IOCTL_POLL_STATE: u64 = 0xC010_4D01;
pub const MOUSE_IOCTL_STEP_SYNTHETIC: u64 = 0xC010_4D02;
pub const MOUSE_IOCTL_POLL_WHEEL: u64 = 0xC010_4D03;
pub const NET_IOCTL_PING_GATEWAY: u64 = 0xC010_4E01;
pub const NET_IOCTL_HTTP_FETCH: u64 = 0xC010_4E02;
pub const NET_IOCTL_BROWSER_FETCH_SAVE: u64 = 0xC010_4E03;
pub const WIFI_IOCTL_LOAD_FW: u64 = 0xC010_5701;
pub const WIFI_IOCTL_WPA2_TEST: u64 = 0xC010_5702;
pub const VFS_IOCTL_TASK_CONTROL: u64 = 0xC010_5003;
pub const VFS_IOCTL_LIST_FILES: u64 = 0xC010_5601;
pub const VFS_IOCTL_LIST_PROCESSES: u64 = 0xC010_5001;
pub const VFS_IOCTL_HWMON_REPORT: u64 = 0xC010_5002;
pub const VFS_IOCTL_SYS_TELEMETRY: u64 = 0xC010_5301;
pub const FIPSOS_IOCTL_LIVE_KERNEL_TELEMETRY: u64 = 0xC010_5304;
pub const FIPSOS_IOCTL_RAM_RW_PROBE: u64 = 0xC010_5305;
pub const FIPSOS_IOCTL_MSR_GP_TEST: u64 = 0xC010_5306;
pub const FIPSOS_IOCTL_CONTAINER_CTL: u64 = 0xC010_5307;
pub const FIPSOS_IOCTL_WEBPANEL_CTL: u64 = 0xC010_5308;
pub const FIPSOS_IOCTL_NETCFG_CTL: u64 = 0xC010_5309;
pub const FIPSOS_IOCTL_BOOTCFG_CTL: u64 = 0xC010_530A;
pub const FIPSOS_IOCTL_NET_PING: u64 = 0xC010_530B;
pub const FIPSOS_IOCTL_FIREWALL_CTL: u64 = 0xC010_530C;

/// Default top-right overlay coordinates and dimensions for `/dev/fb0` Zero-Copy presentation.
pub const FB_WIDGET_DEFAULT_X: usize = 1096;
pub const FB_WIDGET_DEFAULT_Y: usize = 68;
pub const FB_WIDGET_DEFAULT_W: usize = 160;
pub const FB_WIDGET_DEFAULT_H: usize = 80;

/// Linux `mmap` protection bits (`PROT_READ`, `PROT_WRITE`, `PROT_EXEC`).
pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const PROT_EXEC: u64 = 0x4;

/// Only these read-only leaves may resolve outside the guest root.
pub(crate) fn is_cpu_or_memory_info(path: &str) -> bool {
    matches!(path, PATH_SYS_CPU_ONLINE | PATH_SYS_CPU_POSSIBLE | PATH_SYS_CPU_PRESENT
        | PATH_PROC_CPUINFO | PATH_PROC_MEMINFO | PATH_PROC_STAT)
}
