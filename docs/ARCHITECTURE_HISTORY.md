# FipSOs Architecture & Phase History (v0.1 – v7.2)

## 1. Framekernel Architecture (Layers 0 – 3)

FipSOs is a multi-architecture **Framekernel** operating system (`x86_64` primary, `aarch64` base) booted via the **Limine** protocol (`0xFFFFFFFF80000000` higher-half) with a capability-based kernel object model and a POSIX / Linux ABI personality layer.

| Layer | Crate / Directory | Privilege & Safety | Responsibility |
| :--- | :--- | :--- | :--- |
| **Layer 0 (HAL)** | `ostd/` | Ring 0 (`unsafe`, ASM, FFI isolated) | Boot, GDT/IDT/SMP, MM (Frame/Heap/VM/DMA), PCIe, ACPI MADT/FADT/EC, Storage (AHCI/NVMe), Net (e1000e/TCP/UDP/DHCP/802.11), USB xHCI, Intel HDA, Framebuffer (`fb_console`) |
| **Layer 1 (Objects)** | `kernel_objects/` | Ring 0 (`#![forbid(unsafe_code)]`) | Capability handles, `Process`, `Thread`, `Vmo`, `Channel`, `Executor` |
| **Layer 2 (ABI/VFS)** | `linux_abi/` | Ring 0 (`#![forbid(unsafe_code)]`) | Linux x86_64 syscall dispatcher, Capability VFS, TarFS, FAT32, DiskFS, `ext2` R/W, Page Cache (`MAP_SHARED`/`msync`), VFS links, `perf`, ELF64 W^X/`PT_INTERP`, containers |
| **Layer 3 (Entry)** | `kernel_main/` | Ring 0 (`#![forbid(unsafe_code)]`) | Kernel entry point (`fipsos_main`), boot diagnostics, initial Ring 3 launch |
| **Layer 4 (Userland)** | `userland/`, `c_std_userland/`, `cpp_userland/`, `goose_userland/` | Ring 3 (`#![forbid(unsafe_code)]` in Rust) | `fipsos_sh`, `kilo`, `pkg`, `httpd`, `perf`, `docker`, `ld-fipsos.so`, `lua`, `tcc`, `busybox`, `fips_ai` (AVX2/SSE2), `desktop_ui.elf` (C++20 compositor), `avatar_cpp.elf` |

### Non-Negotiable Invariants
- Strict `#![no_std]` across all kernel crates (`core` and `alloc` only).
- `#![forbid(unsafe_code)]` enforced on `kernel_objects`, `linux_abi`, `kernel_main`, and `userland`.
- All `unsafe`, inline assembly, `.s` stubs, and C FFI drivers (`ffi_jail`) confined exclusively to `ostd`.
- Modular files strictly `< 600` lines; zero simulated hardware fallbacks in Ring 0.

---

## 2. Module Map

- **`ostd/src/arch/x86_64/`**: `mod.rs`, `gdt.rs`, `idt.rs`, `irq.rs`, `ioapic.rs`, `smp.rs`, `acpi_tables.rs`, `power_battery.rs`, `keyboard.rs`, `mouse.rs`, `sensors.rs`, `rtc_power.rs`, `syscall.rs`, `exec_stack.rs`, `msr.rs`, `perf.rs`, `sigframe.rs`, `topology.rs`, `audio.rs`, `fpu.rs`, `entropy.rs`, `serial.rs`, `trap.s`, `switch.s`.
- **`ostd/src/mm/`**: `mod.rs`, `frame.rs`, `heap.rs`, `dma.rs`, `vm_space/` (`mod.rs`, `cloning.rs`, `cow_fault.rs`, `mapping.rs`, `mmio.rs`, `shared_map.rs`, `tlb.rs`).
- **`ostd/src/scheduler/`**: `mod.rs`, `slots.rs`, `preempt.rs`, `daemon.rs`, `futex.rs`, `smp_idle.rs`, `telemetry.rs`.
- **`ostd/src/bus/`**: `pcie.rs`, `ecam.rs`, `msi.rs`, `intel_hda.rs`, `firmware_loader.rs`, `usb/xhci.rs`, `usb/xhci_hid.rs`.
- **`ostd/src/storage/`**: `mod.rs`, `ahci.rs`, `block.rs`, `cache.rs`, `gpt.rs`, `nvme.rs`, `nvme_queue.rs`.
- **`ostd/src/net/`**: `mod.rs`, `e1000.rs`, `arp_ipv4.rs`, `dhcp.rs`, `tcp_client.rs`, `tcp_server.rs`, `rx_dispatch.rs`, `loopback.rs`, `udp.rs`, `dns.rs`, `remote_shell.rs`.
- **`ostd/src/fb_console/`**: `mod.rs`, `ansi.rs`, `render.rs`, `dma.rs`, `scrollback.rs`.
- **`linux_abi/src/`**: `lib.rs`, `elf.rs`, `tarfs.rs`, `net_80211.rs`, `container.rs`, `container_ctl.rs`, `container_img.rs`, `diskfs/` (`mod.rs`, `ops.rs`, `inode.rs`), `fat32/` (`mod.rs`, `format.rs`, `partition.rs`), `ext2/` (`mod.rs`, `superblock.rs`, `alloc.rs`, `inode.rs`, `dir.rs`, `ops_dir.rs`), `vfs/` (`mod.rs`, `mount.rs`, `ops.rs`, `file_nodes.rs`, `links.rs`, `page_cache.rs`, `block_dev.rs`, `procfs_extra.rs`, `telemetry.rs`, `ioctl.rs`, `fd_table.rs`, `devfs_sysfs.rs`, `dir.rs`, `pipe.rs`, `unix_sock.rs`).
- **`linux_abi/src/syscall/`**: `mod.rs`, `cap_sys.rs`, `sock_ipc.rs`, `fs.rs`, `fs_dir.rs`, `fd_ops.rs`, `link_sys.rs`, `perf_sys.rs`, `epoll.rs`, `futex_sig.rs`, `process.rs`, `mem.rs`, `compat.rs`, `dispatch_ext.rs`, `httpd_bg.rs`, `net_sys.rs`, `sandbox.rs`, `sysinfo.rs`.
- **`userland/`, `c_std_userland/`, `cpp_userland/`**: Rust `#![no_std]` NPU crate + C11 POSIX binaries (`fipsos_sh`, `perf_cli.c`, `docker_fips.c`, `dyn/*`, `ext2_pc_perf_probe.c`, `avx_smp_probe.c`, `v71_soundness_probe.c`, `lua/`, `tcc`) + C++20 compositor (`desktop_ui.cpp`, `ui_renderer.cpp`, `ui_wallpaper.cpp`, `ui_fps_logo.hpp`, `ui_split_dock.cpp`, `ui_start_menu.cpp`, `ui_*.cpp`, `avatar_cpp.cpp`).

---

## 3. Phase History Summary (up to v7.2)

- **v1.x – v3.x (Foundation & POSIX):** Limine higher-half boot, Framekernel split, VMO/Channel capabilities, ELF64 W^X loader, TarFS/FAT32/DiskFS, SMP, e1000e + DHCP + TCP/HTTP, PS/2 mouse/keyboard, C11 shell & editor (`fipsos_sh`, `kilo`).
- **v4.x (Userland Ecosystem & 3D Desktop):** `busybox`, `tcc` + C sysroot, `lua`, `goose_userland` (`goose_mon`, `goose_audit`, `fips_ai`), C++20 `desktop_ui.elf` compositor with Phong 3D Z-buffer, multi-window WM, clipboard, and AI Security Center.
- **v5.0 – v5.2 (Zero-Copy Hardware & Power):** Unified `ProcessFdTable`, BMP viewer, ACPI/EC battery (`BAT0`) and power governor (`performance`, `balanced`, `powersave`).
- **v5.3 – v5.5 (Real Hardware, Zero Simulation):** Real ACPI `MADT`/`FADT` parser, AMD CPB / Intel Turbo MSR control, Intel HDA CORB/RIRB DMA (`/dev/audio`), MADT-driven SMP `INIT-SIPI-SIPI`, `AVX2` `fips_ai --stream-audit`, PCIe Wi-Fi + DMA firmware loader + IEEE 802.11 / WPA2-PSK AES-CCMP.
- **v5.6 – v5.7 (VirtualBox Hardening & Real Drivers Completion):** Panic/IRQ lock hardening (`SpinLockIrqSave`), TSC-calibrated timeouts in `time.rs`/`ahci.rs`/`xhci.rs`, NVMe `ADMIN_OPC_IDENTIFY` + I/O queues, full e1000e DHCP/ARP/ICMP/TCP, dynamic `/sys/devices/system/cpu/*` topology.
- **v5.8 (VirtualBox `/proc`+`/sys` Unblock & Process Isolation):** 100% lazy `/proc` and `/sys` mounting, hypervisor `CPUID.1:ECX[31]` MSR guard & EC `0x00`/`0xFF` fast-reject, cached PCIe bus `0..=3` scan, `flush_console()` on Ring 0 panic, per-slot `cwd`/`program_name`/`FdTable` isolation, and cooperative `wait_for_input_event()`.
- **v5.8.1 (Framebuffer Immediate Present, Quiet Console, Repo Hygiene):** Immediate first-frame `FB_IOCTL_FLIP_BUFFER` presentation in `desktop_ui.cpp` before network/NPU probes, Lua REPL `exit`/`quit` support, Ring 3 syscall trace silencing on framebuffer after boot, `build/` cleanup + `fipsos-baremetal-usb.img` refresh, and `docs/ARCHITECTURE_HISTORY.md`.
- **v5.9 (Clean Desktop, Non-Blocking Mouse, Real UEFI/E820 Scalable Memory):**
  - Clean desktop launch in `desktop_ui.cpp` (all windows `open = false` by default), immediate pre-frame `refresh_kernel_telemetry()` + mouse sync so frame 1 displays live RTC clock and real RAM, removal of blocking startup network/NPU/VFS probes, lazy per-window loading inside `focus_window()`, and clean return to desktop on closing the last window.
  - Real UEFI/E820 physical memory map parsing and logging (`ostd/src/mm/frame.rs`, 32 GiB bitmap support, `< 1 MiB` trampoline/BIOS protection, IRQ-safe `with_allocator`), dynamically scaled initial Kernel Heap + OOM `add_region()` expansion (`ostd/src/mm/heap.rs`, `ostd/src/mm/mod.rs`), raised `USER_HEAP_MAX_VADDR` (`0x4000_0000`, ~992 MiB dynamic `brk`) and `USER_MMAP_BASE_VADDR` (`0x4000_0000`), and full `sys_sysinfo` physical/heap reporting.
  - Hardened non-blocking PS/2 (`IRQ12`/`0x64`+`0x60` under `without_interrupts`, TSC-bounded 10 ms waits, 24-byte burst drain) and USB xHCI HID mouse polling.
- **v6.0 (VirtualBox Instant Window Opening, RAM VFS/Driver Caches, Non-Blocking Child Exec):**
  - Instant `< 0.1 ms` window opening via pure in-memory `focus_window()` + `open_window_instant()` (compositor repaints immediately before deferred data loading for `hwmon`, FAT32 directory listing, and Security Center).
  - Eliminated blocking VFS/FAT32/sysfs syscalls from pure render loops (`draw_taskbar`, `draw_win_monitor`, `draw_win_security`) using RAM-cached fields in `CompositorState`.
  - Tri-state ACPI EC probing (`EC_PRESENT: AtomicI8` in `ostd/src/arch/x86_64/power_battery.rs`, zero port `0x62`/`0x66` access when absent + 200-tick refresh throttle), 50-tick cached CMOS RTC (`rtc_power.rs`), 25-tick cached `/sys/fipsos/hwmon` (`devfs_sysfs.rs`), and 512-slot heap write-through RAM sector cache (`linux_abi/src/fat32/partition.rs`).
  - Added `/tmp` RAM directory and `/dev/null` VFS device node (across `sys_read`/`sys_write`/`sys_ioctl` even via `dup2`); unified Layer 3 child execution via `exec_child_capturing()` (`cpp_userland`) detaching `FD_STDIN` -> `/dev/null`, capturing logs sequentially in `/tmp/*` instead of SATA DiskFS, restoring `FB_IOCTL_SET_DESKTOP_MODE`, and keeping `avatar_cpp.elf` responsive/non-hanging.
- **v6.1 (Live Binary Telemetry, Frame Reclamation & Scheduler/RAM GUI):**
  - Zero-cache binary `FIPSOS_IOCTL_LIVE_KERNEL_TELEMETRY` (`0xC0105304`) and physical R/W probe `FIPSOS_IOCTL_RAM_RW_PROBE` (`0xC0105305`) in `ui_live_monitor.cpp`, strict physical frame (`deallocate_frame`) and slot reclamation in `sys_exit`/`wait4`.
- **v6.2 (Hardware MSR `#GP` Trap Recovery & CLI/GUI Audit):**
  - `rdmsr_safe` / `wrmsr_safe` (`ostd/src/arch/x86_64/msr.rs` + `idt.rs` vector 13 `#GP` instruction skip + zeroing), unblocking `sensors` and `/sys/fipsos/hwmon` on VirtualBox AMD-V / hypervisors.
- **v6.3 (Container Primitives, Memory Cgroups, `/bin/docker` & FAT32 Auto-Init at LBA 2048):**
  - Safe FAT32 auto-initialization at `LBA 2048` (`linux_abi/src/fat32/format.rs`) with hard `DISKFS_ALLOC_LIMIT_LBA = 2048` preserving `DiskFS v2` in `LBA 0..2047`.
  - Ring 0 Mount (`sys_chroot = 161`), UTS (`sys_sethostname = 170`), PID, and page-table Memory Cgroups (`linux_abi/src/container.rs`, `container_ctl.rs`), Zero-Copy VMO rootfs images, and `/bin/docker` (`images`, `run`, `ps`, `inspect`, `rm`).
- **v6.4 (Dynamic ELF64 `PT_INTERP` + `ET_DYN` + `auxv` + `TLS`, `docker import`/`build` & GUI Container Control):**
  - Extracted `ostd/src/arch/x86_64/exec_stack.rs` with full SysV ABI stack (`argc`, `argv`, `envp`, `auxv` incl. `AT_PHDR`, `AT_BASE`, `AT_ENTRY`, `AT_RANDOM` via TSC) and checked per-slot TLS `IA32_FS_BASE` (`ARCH_SET_FS`/`ARCH_GET_FS`).
  - `PT_INTERP` (`p_type == 3`) and `ET_DYN` PIE relocation support in `linux_abi/src/elf.rs` + `process.rs`, backed by native dynamic linker `/lib/ld-fipsos.so`, shared library `/lib/libfips_dyn.so`, and test ELF `/bin/dyn_hello.elf`.
  - Kernel image registry (`linux_abi/src/container_img.rs`) with Zero-Copy VFS cloning, `docker import <tar>` & `docker build -t <tag> <Dockerfile>` (`FROM`, `COPY`, `ENV`, `HOSTNAME`, `MEMLIMIT`, `CMD`), and live container counter + `Lanzar Contenedor` button in `ui_live_monitor.cpp` / `ui_apps.cpp`.
- **v6.5 (Modern Interrupts & PCIe Bus: `I/O APIC` + `MADT ISO` + `8259 PIC Mask` + `HPET` + `MCFG ECAM` + `MSI/MSI-X`):**
  - Extended `ostd/src/arch/x86_64/acpi_tables.rs` to store MADT Interrupt Source Overrides (`IsoEntry`) and parse ACPI `MCFG` (PCIe ECAM base/bus span) and `HPET` MMIO address.
  - Split `idt.rs` (< 400 lines) extracting `irq.rs` (`IRQ_STUB` macro, per-vector counters, `0x20`/`0x21`/`0x2C`, `0x41..=0x44`, EOI-free spurious vector `0xFF`) and added `ioapic.rs` (8259 PIC total `0xFF` masking, BSP LAPIC early enable, MADT ISO polarity/trigger routing, and HPET 64-bit counter with `LEG_RT_CNF=0`).
  - Added `ostd/src/bus/ecam.rs` (4096-byte MMIO config space + extended cap scanner + legacy fallback) and `ostd/src/bus/msi.rs` (`0x05` MSI & `0x11` MSI-X engine with `INTX_DISABLE`), wired lock-free into `e1000e` (`0x41`), `AHCI` (`0x42`), and `NVMe` (`0x43`, `IEN=1`, boot verification read), plus live `/proc/interrupts` and `/sys/fipsos/hwmon` telemetry.
- **v6.6 (Advanced Virtual Memory: Hardware `CoW` `#PF` + Atomic Frame Refcounts + Demand Stack + `MAP_FIXED` / `MAP_PRIVATE` File `mmap` + SMP TLB Shootdowns):**
  - Added per-frame `AtomicU16` reference counting alongside the physical bitmap in `ostd/src/mm/frame.rs`, deferring physical frame release in `deallocate_contiguous` until refcount reaches 0.
  - Added SMP LAPIC Fixed IPI broadcast (`vector 0x45` via `send_ipi_all_excluding_self`) and `ostd/src/mm/vm_space/tlb.rs` (`shootdown_tlb`, lock-free `on_tlb_shootdown_ipi`) wired into `cloning.rs`, `cow_fault.rs`, and `mapping.rs`.
  - Converted `clone_user_vm_space` to Zero-Copy CoW (`PTE_COW` bit 9, read-only parent/child leaves + TLB shootdown), implemented `ostd/src/mm/vm_space/cow_fault.rs` (`#PF` CoW copy/in-place promotion, Ring 0 `ensure_writable_user_range`, and demand user stack growth up to 2 MiB), added `MAP_FIXED` + file-backed `MAP_PRIVATE` `mmap` in `mapping.rs` & `linux_abi/src/vfs/mod.rs`, exposed `/proc/meminfo` & `/proc/interrupts` metrics, and added `/bin/vm_cow_probe`.
- **v6.7 (Real SMP Preemptive Ring 3 Scheduler BSP+AP, `CLONE_THREAD` + `SYS_FUTEX` & Ring 3 `rt_sigreturn`):**
  - Isolated per-CPU Ring 0 syscall/AP IRQ/Double-Fault stacks (`AP_IRQ_STACKS`, `AP_DF_STACKS`, `SYSCALL_STACKS[16]`), `current_cpu_index()` (`gs:[0x20]`), `RESCHED_IPI_VECTOR` (`0x46`), and 20-qword `IrqTrapFrame` + 512B FXSAVE64 timer/AP stubs.
  - Added lock-free IRQ-safe SMP Ring 3 preemptive runqueue (`ostd/src/scheduler/preempt.rs`) dispatching `CLONE_VM | CLONE_THREAD` threads and `CLONE_DETACHED` background processes across BSP + AP cores, plus kernel futex wait/wake/requeue/timeout queues (`ostd/src/scheduler/futex.rs`) and per-thread `CLONE_FILES` + `CLONE_CHILD_CLEARTID`.
  - Implemented real Ring 3 `FipsosRtSigFrame` signal delivery (`SA_SIGINFO` / `SA_RESTORER` + W^X `USER_SIGTRAMP_VADDR`) and `SYS_RT_SIGRETURN (15)`, wired `gettid`/`tkill`/`tgkill`/`getcpu`/`futex` into `linux_abi`, and verified end-to-end via `/bin/smp_thread_probe`.
- **v6.8 (Multi-Disk IRQ/MSI Block Layer `AHCI` + `NVMe` & `UDP`/`DNS`/`Loopback` + `e1000e` IRQs):**
  - Added unified multi-disk block registry (`ostd/src/storage/block.rs`) exposing simultaneous SATA `/dev/sda` + PCIe `/dev/nvme0n1` (`linux_abi/src/vfs/block_dev.rs`), `/proc/partitions`, `BLKGETSIZE64`/`BLKSSZGET` ioctls, and interrupt-enabling `BlockIoGuard` + `wait_irq_epoch` atomic `sti; hlt` MSI wait on `0x42`/`0x43`.
  - Split `SpinLock` wait loops in `ostd/src/net/` adding `rx_dispatch.rs` (`e1000e` MSI `0x41` wakeups), in-kernel `loopback.rs` (`127.0.0.1` TCP/UDP streams), `udp.rs` (`SOCK_DGRAM` sockets), RFC 1035 `dns.rs` (`A` resolver wired into DHCP Option 6 and `http_fetch_url`), `/proc/net/dev`, and `/bin/io_net_probe`.
- **v6.9 (LRU/Writeback Block Cache, UEFI GPT Multi-Volume FAT32 `/mnt/nvme0` & `epoll`/`poll`/`select` Multiplexing):**
  - Implemented lock-safe 1024-slot 512B LRU + Writeback sector cache (`ostd/src/storage/cache.rs`), UEFI GPT parser with IEEE CRC32 + blank-disk shield (`ostd/src/storage/gpt.rs`), `sys_fsync` / `SYS_SYNC (162)` / `BLKFLSBUF` writeback durability, and `/proc/meminfo` cache metrics (`linux_abi/src/vfs/procfs_extra.rs`).
  - Generalized `linux_abi::fat32` to multi-volume operation mounting both `/mnt/fat0` (SATA LBA 2048) and `/mnt/nvme0` (NVMe GPT Partition 1 `/dev/nvme0n1p1`), plus real event-driven `epoll_create`/`epoll_create1`/`epoll_ctl`/`epoll_wait`/`epoll_pwait` (`EPOLLET` + `EPOLLONESHOT`), `poll`/`ppoll`, and `select`/`pselect6` (`linux_abi/src/syscall/epoll.rs`) verified by `/bin/cache_gpt_epoll_probe`.
- **v7.0 (Series v7 Opening — Read/Write `ext2` on GPT `/mnt/ext2`, VFS Hard & Symbolic Links, 4 KiB Page Cache w/ `MAP_SHARED`/`msync` & `perf` Profiler):**
  - Extended `ostd/src/storage/gpt.rs` to multi-partition UEFI GPT (`p1` FAT32 `/mnt/nvme0` + `p2` Linux Filesystem `0FC63DAF-8483-4772-8E79-3D69D8477DE4` `/dev/nvme0n1p2`), backed by the modular `#![forbid(unsafe_code)]` read/write `ext2` driver (`linux_abi/src/ext2/{mod,superblock,alloc,inode,dir}.rs`) with `mkfs_ext2`, direct (`0..11`) + single-indirect (`12`) blocks, hard links, and fast/slow symlinks auto-mounted at `/mnt/ext2`.
  - Implemented `linux_abi/src/vfs/links.rs` and `linux_abi/src/syscall/link_sys.rs` (`SYS_LINK`/`LINKAT`, `SYS_SYMLINK`/`SYMLINKAT`, `SYS_READLINK`/`READLINKAT`, distinct `SYS_LSTAT`, `SYS_RENAME`/`RENAMEAT`) with recursive resolution (`MAX_SYMLINK_DEPTH = 8`, `-ELOOP`), shared RAM `Vmo` hardlinks, and strict `chroot` confinement.
  - Added unified 4 KiB physical frame Page Cache (`linux_abi/src/vfs/page_cache.rs`) wired to `PTE_SHARED` (`1 << 10`) in `ostd/src/mm/vm_space/shared_map.rs` & `cloning.rs`, `mmap(MAP_SHARED)` + `fork()` live shared RAM coherence + `SYS_MSYNC (26)` hardware `PTE_DIRTY` writeback + zero-leak reclamation (`delta=0 frames`).
  - Added lock-free per-CPU event profiler & safe `CPUID.0Ah`/`rdmsr_safe` PMU support (`ostd/src/arch/x86_64/perf.rs`, `linux_abi/src/syscall/perf_sys.rs`, `SYS_PERF_EVENT_OPEN = 298`, `/proc/perf`, `/bin/perf`), GUI `/mnt/ext2` tab & Live Monitor `Perf:` telemetry, and E2E + cold-reboot probe `/bin/ext2_pc_perf_probe`.
- **v7.1 (Soundness Hardening, Full XSAVE64 AVX2, `VmSpaceToken`, Capability Authority, DiskFS Anti-Wipe, Real `AF_UNIX` & Hardware ChaCha20 RNG):**
  - Enforced strict 3-phase `munmap` / page replacement (PTE unmap -> local TLB + remote SMP IPI `0x45` shootdown ACK wait -> conditional `deallocate_frame` OR quarantine on timeout in `ostd/src/mm/vm_space/{mapping.rs,tlb.rs}`, `shared_map.rs`, `page_cache.rs`), exposing `TlbTimeouts` and `QuarantinedFr` in `/proc/meminfo`.
  - Upgraded Ring 3 FPU/SIMD context switching across interrupts (`irq.rs`, `smp.rs`), syscalls/switches (`trap.s`, `syscall.rs`, `preempt.rs`), signals (`sigframe.rs`), and `FfiJail` from 512B `FXSAVE64` to 64-byte-aligned 832B `XSAVE64`/`XRSTOR64` (`CPUID.0Dh`/`XCR0`) preserving `YMM0..YMM15` upper lanes across preemption and `rt_sigreturn`, verified by `/bin/avx_smp_probe`.
  - Closed Layer 0 soundness boundary: restricted `switch_cr3`/`create_process_pml4` to `pub(crate)` inside `ostd` while exposing opaque verified `VmSpaceToken` across Layers 1–3, and replaced lifetime-erased `FfiJail` raw addresses with borrow-scoped `ScopedFfiGrant<'a>` (`execute_scoped`) enforcing lifetime bounds, alignment, range checks, and non-overlap.
  - Wired `kernel_objects::Executor` into `kernel_main::boot_checks` running real cooperative `Channel::read_msg_async().await` + `yield_now().await` tasks, added `Rights::DUPLICATE`, `TransferredHandle`, `Channel::send_transferred`/`recv_transferred`, and `HandleTable` inheritance policies (`clone_for_fork`, `retain_for_exec`, `close_all`), exposed via `SYS_FIPS_CAP = 501` (`cap_sys.rs`).
  - Eliminated DiskFS superblock read-error auto-formatting (`diskfs/{ops.rs,mod.rs}`) replacing silent format fallbacks with `-EIO` and protected mode unless LBA 0 + LBA 1 are verified all-zero; added real `AF_UNIX` stream/datagram `socketpair`/`shutdown`/`recvmsg`/`sendmsg` (`vfs/unix_sock.rs`, `syscall/sock_ipc.rs`) and CPUID `RDSEED`/`RDRAND` + RFC 8439 ChaCha20 `sys_getrandom` (`ostd/src/arch/x86_64/entropy.rs`), verified by `/bin/v71_soundness_probe`.
- **v7.2 (C++20 Split Dock Desktop Redesign, Vector `FPS` Sigil, Start Menu w/ Search & Real Recents, Physical `Super` Key):**
  - Added extended PS/2 (`0xE0 0x5B`/`0x5C` & break `0xDB`/`0xDC`) and USB xHCI HID (`0xE3`/`0xE7` + GUI modifier mask `0x88`) `Super`/`Meta` tap + `Super + Key` combo decoding (`GUI_EV_SUPER_TAP = 0x1001`, `GUI_EV_SUPER_COMBO_BASE = 0x1100`) in `ostd/src/arch/x86_64/keyboard.rs`, `ostd/src/bus/usb/xhci_hid.rs`, `xhci.rs`, and `FB_IOCTL_POLL_KEY` without polluting TTY input.
  - Replaced gradient wallpaper with a 22-triangle barycentric polygonal background mesh (deep plum/violet + burnt amber/orange) precomputed into an `mmap`'d offscreen RAM buffer (`ui_wallpaper.cpp`, unmapped on exit for 0 leaked frames).
  - Created pure-vector geometric `FPS` monogram renderer (`ui_fps_logo.hpp`, straight serifless stem + angular `P`/`O` + connected chamfered `S` with amber-to-orange gradient & warm radial halo) centered between two floating translucent Split Dock capsules (`ui_split_dock.cpp`: left live CMOS date/time + `BAT0` + `ETH0` + `ES` + RAM/containers + workspaces `1..4`; right 7 native FipSOs icons).
  - Added floating Start Menu (`ui_start_menu.cpp`) centered directly above the `FPS` sigil with live keyboard filtering, 8 native apps, real `Recientes` populated from `/mnt/ext2`, `/mnt/fat0`, and `/disk` (+ Explorer/Editor history), session buttons (`Volver TTY`, `Reiniciar`, `Apagar`), right-click `Win+X` technical menu, and global `Super`/`Super+E`/`Super+T`/`Super+M`/`Super+D` shortcuts.

---

## 4. Documented Hardware & ABI Limitations (Layers 0–3)

1. **No IOMMU / VT-d DMA Isolation:** `ScopedFfiGrant<'a>` (`ostd/src/ffi_jail.rs`) validates Rust slice borrows, alignment, bounds, overlap, and XSAVE64 state before invoking C FFI drivers, but invoked C code and PCIe bus-mastering DMA devices remain inside the Layer 0 Trusted Computing Base (TCB).
2. **Non-Preemptible SpinLocks in Ring 0:** Kernel subsystems synchronize with IRQ-safe spinlocks (`SpinLockIrqSave`) rather than adaptive sleep mutexes or epoch RCU; lock acquisition never crosses blocking I/O or scheduler yield boundaries.
3. **No Disk Swap or OOM Eviction Beyond Quarantine Telemetry:** Pages whose SMP TLB shootdown ACK times out are permanently quarantined (`QuarantinedFr` in `/proc/meminfo`) to prevent Use-After-Free at the cost of unreclaimed frames; disk swap-out is not implemented.
4. **`SCM_RIGHTS` Over POSIX `sendmsg`:** `sys_sendmsg` validates `msghdr`/`iovec` scatter-gather buffers honestly and returns `-EOPNOTSUPP` (`-95`) when non-zero ancillary `msg_controllen` is passed; capability object transfer across tasks uses `SYS_FIPS_CAP = 501` (`Channel::send_transferred`/`recv_transferred`).
5. **`aarch64` Multi-Arch Parity:** `ostd/src/arch/aarch64` provides structural compilation parity stubs (`trap`, `perf`, `entropy`, `topology`), while active hardware execution (`MM`, `SMP`, `XSAVE64`, `PCIe/MSI`) targets `x86_64`.
