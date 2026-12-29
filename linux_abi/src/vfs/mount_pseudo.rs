#![forbid(unsafe_code)]

//! Montaje de dispositivos hardware (`/dev/*`) y nodos pseudo-FS (`/proc/*`, `/sys/*`, `/etc/*`)
//! con snapshots por descriptor abierto (sin VMO global compartido de 4 KiB).

use alloc::string::String;
use alloc::sync::Arc;
use kernel_objects::{KernelObject, Rights, Vmo, VmoUsage};

use super::devfs_sysfs::*;
use super::fd_table::*;
use super::network_files::network_file_text;
use super::CapabilityVfs;

impl CapabilityVfs {
    pub(super) fn mount_hardware_dev_nodes(&mut self) {
        const DEVICE_VMO_SIZE: usize = 1024 * 1024;

        let drm_vmo = Vmo::new(DEVICE_VMO_SIZE, VmoUsage::ZeroCopyAccel)
            .expect("Fallo al reservar VMO Zero-Copy para /dev/dri/card0");
        drm_vmo
            .write(0, b"FIPSOS_DRM_VULKAN_FRAME_V1")
            .expect("Fallo al inicializar cabecera DRM VMO");
        let drm_handle = self
            .handle_table
            .try_insert(
                Arc::clone(&drm_vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
            )
            .expect("Boot VFS handle table full for /dev/dri/card0");
        self.register_file(String::from(PATH_DRM_CARD0), drm_handle, DEVICE_VMO_SIZE, true);
        self.devices.insert(
            FD_DRM_CARD0,
            VfsDeviceNode::new_vmo(FD_DRM_CARD0, String::from(PATH_DRM_CARD0), drm_handle, DEVICE_VMO_SIZE, true),
        );

        let accel_vmo = Vmo::new(DEVICE_VMO_SIZE, VmoUsage::ZeroCopyAccel)
            .expect("Fallo al reservar VMO Zero-Copy para /dev/accel/accel0");
        accel_vmo
            .write(0, b"FIPSOS_NPU_ACCEL_TENSOR_V1")
            .expect("Fallo al inicializar cabecera Accel VMO");
        let accel_handle = self
            .handle_table
            .try_insert(
                Arc::clone(&accel_vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
            )
            .expect("Boot VFS handle table full for /dev/accel/accel0");
        self.register_file(String::from(PATH_ACCEL_NPU0), accel_handle, DEVICE_VMO_SIZE, true);
        self.devices.insert(
            FD_ACCEL_NPU0,
            VfsDeviceNode::new_vmo(FD_ACCEL_NPU0, String::from(PATH_ACCEL_NPU0), accel_handle, DEVICE_VMO_SIZE, true),
        );

        const FB0_VMO_SIZE: usize = 16 * 1024 * 1024;
        let fb0_vmo = Vmo::new(FB0_VMO_SIZE, VmoUsage::ZeroCopyAccel)
            .expect("Fallo al reservar VMO Zero-Copy de 16 MiB para /dev/fb0");
        fb0_vmo
            .write(0, b"FIPSOS_FB0_CONSOLE_SURFACE")
            .expect("Fallo al inicializar cabecera FB0 VMO");
        let fb0_handle = self
            .handle_table
            .try_insert(
                Arc::clone(&fb0_vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
            )
            .expect("Boot VFS handle table full for /dev/fb0");
        self.register_file(String::from(PATH_FB0), fb0_handle, FB0_VMO_SIZE, true);
        self.devices.insert(
            FD_FB0,
            VfsDeviceNode::new_vmo(FD_FB0, String::from(PATH_FB0), fb0_handle, FB0_VMO_SIZE, true),
        );

        const MOUSE_VMO_SIZE: usize = 4096;
        let mouse_vmo = Vmo::new(MOUSE_VMO_SIZE, VmoUsage::ZeroCopyAccel)
            .expect("Fallo al reservar VMO Zero-Copy para /dev/input/mouse0");
        mouse_vmo
            .write(0, b"FIPSOS_PS2_MOUSE0_INPUT_V1")
            .expect("Fallo al inicializar cabecera Mouse0 VMO");
        let boot_mouse_snap = ostd::arch::mouse::poll_state();
        let _ = sync_mouse_vmo(&mouse_vmo, &boot_mouse_snap);
        let mouse_handle = self
            .handle_table
            .try_insert(
                Arc::clone(&mouse_vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
            )
            .expect("Boot VFS handle table full for /dev/input/mouse0");
        self.register_file(String::from(PATH_MOUSE0), mouse_handle, MOUSE_VMO_SIZE, true);
        self.devices.insert(
            FD_MOUSE0,
            VfsDeviceNode::new_vmo(FD_MOUSE0, String::from(PATH_MOUSE0), mouse_handle, MOUSE_VMO_SIZE, true),
        );

        const NET_VMO_SIZE: usize = 64 * 1024;
        let net_vmo = Vmo::new(NET_VMO_SIZE, VmoUsage::ZeroCopyAccel)
            .expect("Fallo al reservar VMO Zero-Copy de 64 KiB para /dev/net/eth0");
        net_vmo
            .write(0, b"FIPSOS_NET_ETH0_E1000_DMA1")
            .expect("Fallo al inicializar cabecera Net0 VMO");
        let hw_snap = ostd::net::snapshot();
        let _ = net_vmo.write(32, &hw_snap.mac);
        let net_handle = self
            .handle_table
            .try_insert(
                Arc::clone(&net_vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
            )
            .expect("Boot VFS handle table full for /dev/net/eth0");
        self.register_file(String::from(PATH_NET0), net_handle, NET_VMO_SIZE, true);
        self.devices.insert(
            FD_NET0,
            VfsDeviceNode::new_vmo(FD_NET0, String::from(PATH_NET0), net_handle, NET_VMO_SIZE, true),
        );

        let audio_vmo = Vmo::new(4096, VmoUsage::ZeroCopyAccel)
            .expect("Fallo al reservar VMO para /dev/audio");
        let audio_info = ostd::arch::x86_64::audio::status_summary();
        let _ = audio_vmo.write(0, audio_info.as_bytes());
        let audio_handle = self
            .handle_table
            .try_insert(
                Arc::clone(&audio_vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
            )
            .expect("Boot VFS handle table full for /dev/audio");
        self.register_file(String::from(PATH_AUDIO), audio_handle, audio_info.len(), true);
        self.devices.insert(
            FD_AUDIO,
            VfsDeviceNode::new_vmo(FD_AUDIO, String::from(PATH_AUDIO), audio_handle, audio_info.len(), true),
        );

        for dev_path in [
            PATH_DEV_NULL,
            PATH_DEV_ZERO,
            PATH_DEV_URANDOM,
            PATH_DEV_RANDOM,
            PATH_DEV_TTY,
            "/dev/tty0",
            PATH_DEV_PTMX,
            PATH_FIPSOS_CTL,
            super::audio_dev::PATH_DSP,
            super::gamepad_dev::PATH_JS0,
            super::input_dev::PATH_EVENT0,
            super::input_dev::PATH_EVENT1,
            super::input_dev::PATH_MICE,
        ] {
            self.register_file(String::from(dev_path), kernel_objects::HandleId::null(), 0, true);
        }

        const RING_VMO_SIZE: usize = 64 * 1024;
        let ring_vmo = Vmo::new(RING_VMO_SIZE, VmoUsage::SharedRing)
            .expect("Fallo al reservar VMO Zero-Syscall para /dev/shm/io_ring");
        let initial_header = kernel_objects::VmoRingHeader::new();
        let _ = ring_vmo.write(0, &initial_header.to_bytes());
        ostd::ipc::register_shared_ring(
            ring_vmo
                .try_dma_buffer_arc()
                .expect("Ring VMO debe estar respaldado por DmaBuffer contiguo"),
        );
        let ring_handle = self
            .handle_table
            .try_insert(
                Arc::clone(&ring_vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
            )
            .expect("Boot VFS handle table full for /dev/shm/io_ring");
        let fd_ring = self.next_fd;
        self.next_fd += 1;
        self.register_file(String::from("/dev/shm/io_ring"), ring_handle, RING_VMO_SIZE, true);
        self.devices.insert(
            fd_ring,
            VfsDeviceNode::new_vmo(fd_ring, String::from("/dev/shm/io_ring"), ring_handle, RING_VMO_SIZE, true),
        );
        let fd_ipc = self.next_fd;
        self.next_fd += 1;
        self.register_file(String::from("/dev/ipc/ring0"), ring_handle, RING_VMO_SIZE, true);
        self.devices.insert(
            fd_ipc,
            VfsDeviceNode::new_vmo(fd_ipc, String::from("/dev/ipc/ring0"), ring_handle, RING_VMO_SIZE, true),
        );
    }

    pub(super) fn mount_pseudo_and_sys_nodes(&mut self) {
        ostd::early_println!("[VFS] Montando /proc y /sys...");
        ostd::fb_println!("[VFS] Montando /proc y /sys...");
        ostd::fb_console::flush_console();

        // Register dynamic /proc and /sys nodes with HandleId::null(): each open() creates an
        // isolated per-FD snapshot sized to the exact payload (eliminating the shared 4 KiB VMO).
        let lazy_nodes: &[&str] = &[
            PATH_PROC_DMESG,
            PATH_SYS_NET,
            PATH_SYS_HWMON,
            PATH_SYS_CAPS,
            PATH_BAT0_CAPACITY,
            PATH_BAT0_STATUS,
            PATH_BAT0_PROFILE,
            PATH_BAT0_BOOST,
            PATH_WLAN0_OPERSTATE,
            PATH_PROC_MEMINFO,
            PATH_PROC_MOUNTS,
            PATH_PROC_SELF_MOUNTS,
            PATH_ETC_MTAB,
            PATH_PROC_UPTIME,
            PATH_PROC_VERSION,
            PATH_PROC_INTERRUPTS,
            PATH_PROC_CPUINFO,
            PATH_PROC_STAT,
            PATH_SYS_CPU_ONLINE,
            PATH_SYS_CPU_POSSIBLE,
            PATH_SYS_CPU_PRESENT,
            PATH_PROC_PARTITIONS,
            PATH_PROC_NET_DEV,
            PATH_PROC_NET_ARP,
            PATH_PROC_PERF,
            PATH_PROC_SECURITY,
            PATH_PROC_CRASHES,
        ];
        for &path in lazy_nodes {
            self.register_file(String::from(path), kernel_objects::HandleId::null(), 0, false);
        }
        super::boot_media::mount_boot_media_nodes(self);

        let (resolv_text, hosts_text) = network_file_text(ostd::net::current_config());
        let resolv_vmo = Vmo::new(4096, VmoUsage::InitramfsFile).expect("VMO /etc/resolv.conf fail");
        let _ = resolv_vmo.write(0, &resolv_text.bytes);
        let resolv_handle = self
            .handle_table
            .try_insert(
                Arc::clone(&resolv_vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
            )
            .expect("Boot VFS handle table full for /etc/resolv.conf");
        self.register_file(String::from("/etc/resolv.conf"), resolv_handle, resolv_text.len, false);

        let hosts_vmo = Vmo::new(4096, VmoUsage::InitramfsFile).expect("VMO /etc/hosts fail");
        let _ = hosts_vmo.write(0, &hosts_text.bytes);
        let hosts_handle = self
            .handle_table
            .try_insert(
                Arc::clone(&hosts_vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::WRITE | Rights::MAP | Rights::TRANSFER,
            )
            .expect("Boot VFS handle table full for /etc/hosts");
        self.register_file(String::from("/etc/hosts"), hosts_handle, hosts_text.len, false);

        let fault_elf = build_fault_test_elf();
        let fault_vmo = Vmo::new(fault_elf.len().div_ceil(4096) * 4096, VmoUsage::InitramfsFile)
            .expect("Fallo al reservar VMO para /bin/fault_test.elf");
        let _ = fault_vmo.write(0, &fault_elf);
        let fault_handle = self
            .handle_table
            .try_insert(
                Arc::clone(&fault_vmo) as Arc<dyn KernelObject>,
                Rights::READ | Rights::MAP | Rights::TRANSFER,
            )
            .expect("Boot VFS handle table full for /bin/fault_test.elf");
        let fd_fault = self.next_fd;
        self.next_fd += 1;
        reserve_unified_fd(self.next_fd);
        self.register_file(String::from(PATH_FAULT_TEST), fault_handle, fault_elf.len(), false);
        self.devices.insert(
            fd_fault,
            VfsDeviceNode::new_vmo(fd_fault, String::from(PATH_FAULT_TEST), fault_handle, fault_elf.len(), false),
        );
    }
}
