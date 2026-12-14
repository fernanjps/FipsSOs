# FipSOs Architecture & Phase History (v0.1 – v9.8.1)

## 1. Framekernel Architecture (Layers 0 – 4)

FipSOs is a multi-architecture **Framekernel** operating system (`x86_64` primary, `aarch64` base) booted via the **Limine** protocol (`0xFFFFFFFF80000000` higher-half) with a capability-based kernel object model and a POSIX / Linux ABI personality layer.

| Layer | Crate / Directory | Privilege & Safety | Responsibility |
| :--- | :--- | :--- | :--- |
| **Layer 0 (HAL)** | `ostd/` | Ring 0 (`unsafe`, ASM, FFI isolated) | Boot, GDT/IDT/SMP, MM (Frame/Heap/VM/DMA), PCIe, ACPI MADT/FADT/EC, Storage (AHCI/NVMe), Net (e1000e/TCP/UDP/DHCP/802.11), USB xHCI, Intel HDA, Framebuffer (`fb_console`) |
| **Layer 1 (Objects)** | `kernel_objects/` | Ring 0 (`#![forbid(unsafe_code)]`) | Capability handles, `Process`, `Thread`, `Vmo` (`PagedFrames`), `Channel`, `ServiceListener`, `Executor` |
| **Layer 2 (ABI/VFS)** | `linux_abi/` | Ring 0 (`#![forbid(unsafe_code)]`) | Linux x86_64 syscall dispatcher, `SYS_FIPS_CAP` (501), `SYS_FIPS_SPAWN` (502), Capability VFS, TarFS, FAT32, DiskFS, `ext2` R/W, Page Cache (`MAP_SHARED`/`msync`), VFS links, `perf`, ELF64 W^X/`PT_INTERP`, containers |
| **Layer 3 (Entry)** | `kernel_main/` | Ring 0 (`#![forbid(unsafe_code)]`) | Kernel entry point (`fipsos_main`), boot diagnostics, initial Ring 3 launch |
| **Layer 4 (Userland)** | `userland/`, `c_std_userland/`, `cpp_userland/`, `libs/libfipsos/` | Ring 3 (`#![forbid(unsafe_code)]` in Rust) | `fipsos_sh`, `kilo`, `pkg`, `httpd`, `perf`, `docker`, `ld-fipsos.so`, `lua`, `tcc`, `busybox`, `libfipsos`, `desktop_ui.elf` (IPC compositor), `fips_calc.elf`, `fips_hello_win.elf`, `avatar_cpp.elf` |

### Non-Negotiable Invariants
- Strict `#![no_std]` across all kernel crates (`core` and `alloc` only).
- `#![forbid(unsafe_code)]` enforced on `kernel_objects`, `linux_abi`, `kernel_main`, and `userland`.
- All `unsafe`, inline assembly, `.s` stubs, and C FFI drivers (`ffi_jail`) confined exclusively to `ostd`.
- Modular files strictly `< 600` lines; zero simulated hardware fallbacks in Ring 0.

---

## 2. Module Map (Key Subsystems)

- **`ostd/src/arch/x86_64/`**: `mod.rs`, `gdt.rs`, `idt.rs`, `irq.rs`, `ioapic.rs`, `smp.rs`, `acpi_tables.rs`, `keyboard.rs`, `mouse.rs`, `syscall.rs`, `exec_stack.rs`, `msr.rs`, `perf.rs`, `sigframe.rs`, `fpu.rs`, `entropy.rs`, `trap.s`, `switch.s`.
- **`ostd/src/mm/`**: `mod.rs`, `frame.rs`, `heap.rs`, `dma.rs`, `vm_space/` (`mod.rs`, `brk.rs`, `uaccess.rs`, `cloning.rs`, `cow_fault.rs`, `mapping.rs`, `mmio.rs`, `page_table.rs`, `shared_map.rs`, `tlb.rs`).
- **`ostd/src/scheduler/`**: `mod.rs`, `slots.rs`, `preempt.rs` (`spawn_smp_exec_task`), `daemon.rs`, `futex.rs`, `signals.rs` (50 ms `RESCHED_IPI` exit barrier), `smp_idle.rs`, `telemetry.rs`.
- **`ostd/src/bus/` & `storage/` & `net/`**: `ecam.rs`, `msi.rs`, `usb/xhci*.rs`, `ahci.rs`, `nvme.rs`, `cache.rs`, `gpt.rs`, `e1000.rs`, `rx_dispatch.rs`, `loopback.rs`, `udp.rs`, `dns.rs`, `remote_shell.rs`.
- **`kernel_objects/src/`**: `lib.rs`, `object.rs`, `handle.rs`, `vmo.rs` (`VmoBacking::PagedFrames`, up to 8 MiB), `channel.rs`, `service.rs` (`ServiceListener` named registry), `executor.rs`, `process.rs`, `thread.rs`.
- **`linux_abi/src/syscall/`**: `mod.rs`, `cap_sys.rs`, `cap_ipc.rs` (`SYS_FIPS_CAP` cmds 10..18 + `VMO_MAPPINGS` tracking), `spawn_sys.rs` (`SYS_FIPS_SPAWN` 502), `sock_ipc.rs`, `fs.rs`, `fs_open.rs`, `fs_lifecycle.rs`, `epoll.rs`, `epoll/readiness.rs`, `epoll/select.rs`, `futex_sig.rs`, `process.rs`, `exec_sys.rs`, `mem.rs`, `musl_compat.rs`, `dispatch_ext.rs`, `sysinfo.rs`.
- **`libs/libfipsos/` & `cpp_userland/`**: `fipsos_wm.h` (Pure C11 POD/`extern "C"` API), `fipsos_wm.hpp`, `fipsos_wm.cpp` (`FIPS_WM_PROTO_V2` dynamic VMO resize & multi-process IPC clipboard), `desktop_ui.cpp`, `ui_ipc_server.cpp/.hpp`, `ui_ipc_proto.cpp/.hpp`, `ui_app_manifest.cpp/.hpp` (`/etc/fipsos/apps.conf`), `ui_wm.cpp`, `ui_split_dock.cpp`, `ui_start_menu.cpp`, `fips_calc.cpp`, `fips_hello_win.cpp`, `fips_editor.cpp/.hpp`, `c_std_userland/fips_c_demo.c`, `avatar_cpp.cpp`.

---

## 3. Phase History (v6.0 – v9.8.1)

Historical phases `v1.0 – v5.9` are archived in [ARCHITECTURE_ARCHIVE_V1_V5.md](file:///c:/FipsSOs/docs/ARCHITECTURE_ARCHIVE_V1_V5.md).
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
  - Closed Layer 0 soundness boundary: restricted `switch_cr3`/`create_process_pml4` to `pub(crate)` inside `ostd` while exposing opaque verified `VmSpaceToken` across Layers 1–3, and confined C FFI tensor execution via `TensorMacBuffer` / `FfiJail::run_tensor_mac` (`ostd/src/ffi_jail.rs`) saving/restoring full XSAVE64 FPU/SIMD state.
  - Wired `kernel_objects::Executor` into `kernel_main::boot_checks` running real cooperative `Channel::read_msg_async().await` + `yield_now().await` tasks, added `Rights::DUPLICATE`, `TransferredHandle`, `Channel::send_transferred`/`recv_transferred`, and `HandleTable` inheritance policies (`clone_for_fork`, `retain_for_exec`, `close_all`), exposed via `SYS_FIPS_CAP = 501` (`cap_sys.rs`).
  - Eliminated DiskFS superblock read-error auto-formatting (`diskfs/{ops.rs,mod.rs}`) replacing silent format fallbacks with `-EIO` and protected mode unless LBA 0 + LBA 1 are verified all-zero; added real `AF_UNIX` stream/datagram `socketpair`/`shutdown`/`recvmsg`/`sendmsg` (`vfs/unix_sock.rs`, `syscall/sock_ipc.rs`) and CPUID `RDSEED`/`RDRAND` + RFC 8439 ChaCha20 `sys_getrandom` (`ostd/src/arch/x86_64/entropy.rs`), verified by `/bin/v71_soundness_probe`.
- **v7.2 (C++20 Split Dock Desktop Redesign, Vector `FPS` Sigil, Start Menu w/ Search & Real Recents, Physical `Super` Key):**
  - Added extended PS/2 (`0xE0 0x5B`/`0x5C` & break `0xDB`/`0xDC`) and USB xHCI HID (`0xE3`/`0xE7` + GUI modifier mask `0x88`) `Super`/`Meta` tap + `Super + Key` combo decoding (`GUI_EV_SUPER_TAP = 0x1001`, `GUI_EV_SUPER_COMBO_BASE = 0x1100`) in `ostd/src/arch/x86_64/keyboard.rs`, `ostd/src/bus/usb/xhci_hid.rs`, `xhci.rs`, and `FB_IOCTL_POLL_KEY` without polluting TTY input.
  - Replaced gradient wallpaper with a 22-triangle barycentric polygonal background mesh (deep plum/violet + burnt amber/orange) precomputed into an `mmap`'d offscreen RAM buffer (`ui_wallpaper.cpp`, unmapped on exit for 0 leaked frames).
  - Created pure-vector geometric `FPS` monogram renderer (`ui_fps_logo.hpp`, straight serifless stem + angular `P`/`O` + connected chamfered `S` with amber-to-orange gradient & warm radial halo) centered between two floating translucent Split Dock capsules (`ui_split_dock.cpp`: left live CMOS date/time + `BAT0` + `ETH0` + `ES` + RAM/containers + workspaces `1..4`; right 7 native FipSOs icons).
  - Added floating Start Menu (`ui_start_menu.cpp`) centered directly above the `FPS` sigil with live keyboard filtering, 8 native apps, real `Recientes` populated from `/mnt/ext2`, `/mnt/fat0`, and `/disk` (+ Explorer/Editor history), session buttons (`Volver TTY`, `Reiniciar`, `Apagar`), right-click `Win+X` technical menu, and global `Super`/`Super+E`/`Super+T`/`Super+M`/`Super+D` shortcuts.
- **v7.3 (Real Unmodified Linux `x86_64` ABI & Alpine Linux `musl` Container Execution on `/mnt/ext2`):**
  - Hardened Layer 0 SysV ABI stack construction (`ostd/src/arch/x86_64/exec_stack.rs` w/ `AT_CLKTCK`, `AT_EXECFN`, `AT_RANDOM` via entropy module) and added jitter/HPET/RTC-whitened ChaCha20 fallback seeding (`ostd/src/arch/x86_64/entropy.rs`) when CPU `RDSEED`/`RDRAND` is absent.
  - Added direct streaming `ext2` file/dev I/O (`linux_abi/src/vfs/ext2_io.rs`) bypassing RAM VMO limits, extended `ext2` to double-indirect blocks (`i_block[13]`) + `ext2::chmod` + 4096 inodes/group, added `/dev/{zero,urandom,random,tty}` (host & confined), and expanded `KernelPipe` to 16 KiB.
  - Enhanced dynamic ELF64 loading (`linux_abi/src/elf.rs`, `syscall/exec_sys.rs`) with `PT_GNU_RELRO` tracking, strict `(p_vaddr & 0xFFF) == (p_offset & 0xFFF)` validation, PIE/`PT_INTERP` collision avoidance, original `argv[0]` / `AT_EXECFN` preservation for multi-call BusyBox, POSIX in-place `execve` replacing child process slot cleanly, `FD_CLOEXEC` handling (`pipe2`, `dup3`, `fcntl`), and extended `musl` syscall coverage (`statx`, `fchdir`, `umask`, `setpgid`/`getpgid`/`setsid`, `faccessat`/`faccessat2`, `mkdirat`, `madvise`, `prctl`, `utimensat`, `chmod`/`fchmodat`, `TIOCGPGRP`/`TIOCSPGRP`, rate-limited `-ENOSYS` tracer).
  - Upgraded `/bin/docker` (`docker_build.c`, `docker_fips.c`, `container_img.rs`) to extract PAX/GNU tarballs with symlinks, hardlinks, and modes onto `/mnt/ext2/containers/`, setting full POSIX `PATH`/`HOME`/`TERM` and `chdir("/")`, verified by importing and executing unmodified Alpine Linux 3.24.4 `minirootfs` (`/lib/ld-musl-x86_64.so.1` + `/bin/busybox`).
- **v7.4 (IPC Window Server Compositor, Shared Paged `Vmo` Surfaces, `libfipsos` & External GUI Clients):**
  - **Ring 0 Paged Shared VMO & Named IPC (`kernel_objects` + `linux_abi` + `ostd`):** Added non-contiguous `VmoBacking::PagedFrames` (up to 8 MiB per surface) with atomic physical frame refcounting, named `ServiceListener` registry (`"fipsos.wm.v1"`), bounded non-blocking `Channel` queues (`MAX_CHANNEL_QUEUE_DEPTH = 64`), and `SYS_FIPS_CAP = 501` commands `10..=18` (`CREATE_PAGED_VMO`, `MAP_VMO`, `UNMAP_VMO`, `CHAN_MSG_SEND`, `CHAN_MSG_RECV`, `SVC_REGISTER`, `SVC_ACCEPT`, `SVC_CONNECT`, `VMO_INFO`) tracking per-slot mappings (`VMO_MAPPINGS`) with automatic dead-client purge in `cap_sys::on_exit_slot`.
  - **Scheduler & Spawn Hardening:** Added `SYS_FIPS_SPAWN = 502` (`spawn_sys.rs` + `spawn_smp_exec_task`) for non-blocking ELF64 external GUI launch from `desktop_ui.elf`, cleared `vmo_cache`/`regions` in `destroy_registered_space`, and added a 50 ms `RESCHED_IPI_VECTOR` remote-core exit barrier in `ostd/src/scheduler/signals.rs` before address-space teardown.
  - **Compositor Window Server (`cpp_userland/ui_ipc_server.*`, `desktop_ui.cpp`, `ui_wm.cpp`, `ui_split_dock.cpp`, `ui_start_menu.cpp`):** Turned `desktop_ui.elf` into a 16-slot (`0..7` native, `8..15` external) non-blocking compositor speaking binary protocol `FIPS_WM_PROTO_V1` (`HELLO/CREATE_WINDOW`, `COMMIT_FRAME` with damage rects, `EVENT` mouse/key/focus/close, `DESTROY_WINDOW`), integrating external windows into the active Split Dock theme (`Atardecer` / `Grafito` / `Claro`), `Super+K` kill, EOF/EPIPE cleanup, and deterministic `ipc_server_shutdown()`.
  - **Native SDK & External Apps (`libs/libfipsos/`, `cpp_userland/`):** Built self-contained freestanding C++20 client SDK `fipsos_wm.{hpp,cpp}` (`fips_win_create`, `fips_win_framebuffer`, `fips_win_commit`, `fips_win_poll_event`, `fips_win_destroy`) and packaged independent external Ring 3 ELF clients `/bin/fips_calc.elf` and `/bin/fips_hello_win.elf` (including `--bad-proto` bounds/safety test).
- **v7.5 (Async SMP `fork()`/`wait4()`, Outbound TCP/DNS & Alpine `apk`, SATA AHCI `ext2` & UI/Calc Hardening):**
  - **Asynchronous SMP `fork()`/`vfork()`, Cooperative `wait4()` & `#!` Shebang `execve` (`ostd/src/scheduler/{sleep,slots,preempt}.rs`, `ostd/src/mm/vm_space/{mod,tlb,cloning}.rs`, `ostd/src/arch/x86_64/syscall*.rs`, `linux_abi/src/syscall/{process,fs,exec_sys,mod}.rs`):** Replaced synchronous `ForkChild` blocking with `spawn_smp_clone_task` CoW `Ready` scheduling returning `child_pid` immediately for concurrent `pipe`+`fork` pipelines, Alpine subshells, and `apk` triggers; added restartable cooperative `SleepKind::WaitChild` / `SleepKind::RetryIo` parking (with immediate child-exit and pipe I/O wakeups), `WNOHANG`, `-EINTR`, POSIX `WIFEXITED`/`WIFSIGNALED` status encoding, signal delivery on `YieldOrBlock`/`Exit`, `reset_sigactions_for_exec`, POSIX `#!` shebang script resolution in `sys_execve`, per-`ProcessVmSpace` `touched_cpus` (`mm_cpumask`) TLB shootdown filtering (avoiding unnecessary IPIs on unpublished `execve` PML4s), and deterministic CoW frame reclamation (`UsedFr delta = +0`).
  - **Hardened Outbound TCP/UDP/DNS & Alpine `apk` ABI (`ostd/src/net/{tcp_client,tcp_rx,udp,mod}.rs`, `linux_abi/src/syscall/{net_sys,sock_ipc,fs_dir,compat,musl_compat,dispatch_ext}.rs`, `docker_fips.c`):** Added `tcp_rx.rs` with handshake completion (`SynSent`), `RST` handling, wrapped sequence overlap & out-of-order dup-ACKs, dynamic receive-window flow control (`65535`), 15 s `SO_RCVTIMEO` (eliminating 300 ms fake-EOF truncation), `SOCK_CLOEXEC`/`SOCK_NONBLOCK` propagation, real `SO_ERROR`/`SO_TYPE`/`SO_RCVTIMEO` options, `POLLHUP`/`POLLERR` readiness, real `dirfd` resolution in `sys_unlinkat` + unified `O_NOFOLLOW` `sys_openat`, `SYS_FLOCK`/`SYS_GETTIMEOFDAY`/`SYS_RENAMEAT2`/xattr `-EOPNOTSUPP`, `chown`/`fchown`/`utimensat`, and automatic `/etc/resolv.conf` container sync verified with Alpine 3.24.4 `nslookup`, `wget`, and `/sbin/apk` (`--version`, `update`, `add fipsdemo` with `busybox` trigger execution, and running `/usr/bin/fipsdemo` on `/mnt/ext2`).
  - **SATA AHCI `ext2` (GPT/MBR), Multi-Sector Block Cache & `1024x768` UI / Calculator Fixes (`ostd/src/storage/{gpt,block,cache}.rs`, `linux_abi/src/ext2/mod.rs`, `cpp_userland/{fips_calc,ui_explorer,ui_apps}.cpp`):** Added legacy MBR partition scanning alongside UEFI GPT and multi-controller NVMe + SATA AHCI mounting of `/mnt/ext2` (with dynamic `mounted_block_device()` in `sys_fsync`, enabling Alpine & `fipsos_ui.conf` in VirtualBox without NVMe); fixed AP `wait_irq_epoch` MSI polling and added 8-sector batch cache refill (`read_cached_sectors_batch`); upgraded `fips_calc.cpp` with `.` decimal button and SSE2 `double` arithmetic (`85 / 7 = 12.142857`, `1.5 + 2.25 = 3.75`, clean integer `7 * 6 = 42`); fixed right-edge button overflow in `Explorador VFS` (`Nuevo [N]`) and `Centro de Aplicaciones` (`Guardar Dsk`) across `1024x768` and `1280x800`.

### v7.5.1 Ring 0 audit

FipSOs runs its Daily Desktop and hardened Node / Intermediary modes on the same x86_64 SMP Framekernel. The Split Dock and `libfipsos` support native and Alpine software. The hardened mode uses a lightweight sandbox of approximately 59 MB for local AVX2 inference and isolated network and security labs with local or browser-based administration. The shared kernel enforces W^X and capability-based access through `HandleTable`, `Channel` and `Vmo`.

The audit fixed syscall resume on caught signals, ordered CoW teardown before `wait4`, synchronized TLB shootdown with CR3 migration, and bounded disk DMA batches, network receive queues and shebang processing. Each `v7.x` implementation phase now closes with a `v7.x.1` Ring 0 audit that prioritizes compatibility through standard interfaces. The two QEMU regressions enforce `UsedFr delta = +0 frames` across fork/pipe teardown and the IPC desktop session.

- **v7.6 (`libfipsos` v2 Dynamic VMO Resize & Multi-Process IPC Clipboard, Pure C11 API, Manifest Start Menu, & Decoupled `/bin/fips_editor.elf`):**
  - **`FIPS_WM_PROTO_V2` (`cpp_userland/ui_ipc_proto.{hpp,cpp}`, `ui_ipc_server.{hpp,cpp}`, `ui_wm.cpp`, `ui_clipboard.hpp`):** Extended the `fipsos.wm.v1` compositor protocol (backwards-compatible with v1 clients) with dynamic window resize (`FIPS_EV_CONFIGURE` via bottom-right grip/border drag or `Super+G`/`Super+H`, client `FIPS_WM_OP_ATTACH_BUFFER` with new RO+MAP VMO verified via `CAP_VMO_INFO`, RO+NX remapping, deterministic unmap/close of the previous VMO, and `FIPS_WM_OP_ACK_RESIZE`) and bounded multi-process UTF-8 IPC clipboard (`FIPS_WM_OP_CLIPBOARD_SET`, `FIPS_WM_OP_CLIPBOARD_GET`, `FIPS_WM_OP_CLIPBOARD_DATA`, up to 4064 bytes shared between compositor and external processes).
  - **Pure C11 API (`libs/libfipsos/fipsos_wm.h`, `fipsos_wm.hpp`, `fipsos_wm.cpp`):** Exposed a clean POD `extern "C"` header (`fipsos_wm.h`) with `fips_win_resize()`, `fips_clipboard_set()`, `fips_clipboard_get()`, `FIPS_EV_CONFIGURE`, and an internal event ring buffer for input received during synchronous resize and clipboard RPCs; verified with pure C11 client `/bin/fips_c_demo.elf` (`gcc -std=c11 -Werror`).
  - **Monolith Decoupling & Dynamic Manifest (`cpp_userland/fips_editor.{cpp,ui.hpp}`, `ui_app_manifest.{hpp,cpp}`, `etc/fipsos/apps.conf`):** Extracted the graphical editor out of `desktop_ui.elf` into independent Ring 3 process `/bin/fips_editor.elf` (with real `/mnt/fat0` & `/disk` file editing, dynamic resize, and `Ctrl+C`/`Ctrl+V` IPC clipboard); removed `ui_editor.cpp` from `desktop_ui.elf` and replaced hardcoded Start Menu external app entries with dynamic discovery from `/etc/fipsos/apps.conf` (extensible via `/mnt/ext2/etc/fipsos/apps.conf` and `/disk/apps.conf`). Verified end-to-end in `test_v76_libfipsos_v2_decouple.py` with `UsedFr delta = +0 frames` across multi-resize, `SIGKILL`-during-resize, and multi-process clipboard tests.

### v7.6.1 Ring 0 audit

The compositor maps replacement surfaces RO+NX, validates their page-rounded size against the VMO, and releases staged mappings and handles when the resize cannot be acknowledged. The C11 client bounds resize and clipboard RPCs to 3 s and 2 s, respectively. The event queue reserves space for close requests. Clipboard packets carry up to 4064 bytes, with a terminating NUL added locally.

The editor rejects paths and documents that exceed its buffers and checks that writes complete. The Start Menu manifest reader discards malformed and oversized records, accepts a final line without a newline, and deduplicates by executable path within the 15-app limit. Later valid entries update an existing path.

The warning-denied Rust check, strict C11 header check, and USB image build passed. `test_v76_libfipsos_v2_decouple.py` measured `UsedFr delta = +0 frames` (13,396 before and after the desktop session), including an abrupt client exit during resize.

- **v7.7 (Modern `ext2` 256-Byte Inodes, Persistent Metadata & Integrity + Per-App Capability Profiles):**
  - **Modern `ext2` (`linux_abi/src/ext2/`, `linux_abi/src/syscall/musl_compat.rs`, `compat.rs`):** Dynamically reads, validates, and respects `s_inode_size` (power-of-two `128..=block_size`, full native support for modern **256-byte inodes** from `mke2fs -I 256` as well as classic 128-byte inodes; `mkfs_ext2` now defaults to 256-byte inodes with `i_extra_isize`). Persists 32-bit `uid`/`gid` (`i_uid`/`i_uid_high`, `i_gid`/`i_gid_high`) and `atime`/`mtime`/`ctime` across `chown`/`fchown`/`utimensat`, file creation, and writes, reflecting them accurately in `stat`/`fstat`/`newfstatat`/`statx`. Validates superblock and group descriptor geometry on mount (`s_magic`, `s_inode_size`, `s_blocks_per_group`, `s_inodes_per_group`, `s_state`), logging dirty-mount warnings safely without corruption or panic and restoring `s_state = EXT2_VALID_FS` (clean) on `sync`.
  - **Per-App Capability Profiles (`kernel_objects/src/capability.rs`, `ostd/src/scheduler/slots.rs`, `linux_abi/src/syscall/{sandbox,spawn_sys,cap_ipc}.rs`, `etc/fipsos/apps.conf`, `cpp_userland/ui_{app_manifest,start_menu,ipc_server,security}.cpp`):** Extended `/etc/fipsos/apps.conf` retrocompatibly with an optional 5th `caps` column (`gui`, `fs_ro`, `fs_rw`, `net`, `spawn`, `fb`, `all`) and added `CAP_GUI` (`1 << 5`) to the 6-bit Ring 0 capability mask (`CAP_ALL = 0x3F`). Propagated capability profiles through `SYS_FIPS_SPAWN` (`SPAWN_CAP_MASK_PRESENT` + `(cap_mask << 8)`) with non-escalating intersection against the parent slot before scheduling, enforcing `-EACCES` (`-13`) on unauthorized write `open`/`openat`, `unlink`, `mkdir`, `rename`, `socket`, and `fipsos.wm.v1` IPC connections. Exposed live per-process profiles via `/sys/fipsos/caps` (`PID | NAME | CAPS`) and rendered them inside the `desktop_ui.elf` Security window. Verified end-to-end in `test_v77_ext2_256_app_caps.py` with `UsedFr delta = +0 frames`.

### v7.7.1 — ext2 and Ring 0 capability audit

The ext2 driver validates complete inode table extents, uses the legacy directory format on revision 0 and preserves unused inode bytes. `sync` persists ownership and timestamps, reports I/O failures and preserves the original superblock state, including any recorded filesystem error.

Process creation intersects the requested profile with the parent mask before the child runs. Sandbox reductions apply to every thread in the process. Filesystem operations recheck capabilities on existing descriptors, and the compositor IPC checks `CAP_GUI` before reserving resources or using GUI endpoints. The desktop blocks malformed manifest profiles and reads a bounded capability report generated outside the VFS lock.

The warning-denied Rust check and USB build passed. `test_v77_ext2_256_app_caps.py` verified persistence directly on both disk images and measured `UsedFr delta = +0 frames` in both desktop sessions (13,396 frames before and after).

- **v7.8 (Hybrid Node Mode — Hardened Multi-Connection Inbound TCP Server & OPNsense-Style Offline Web Admin Panel):**
  - **Hardened Inbound TCP Stack (`ostd/src/net/{tcp_server,tcp_tx,tcp_rx,tcp_client,rx_dispatch,remote_shell,mod}.rs`):** Centralized NIC TCP frame dispatch in `rx_dispatch` / `tcp_server::feed_listener_frame` with parallel `PENDING_SYNS` (32 slots, SYN retransmit deduplication, RST cleanup, piggybacked-ACK payload ACKs) and per-port `ACCEPTED_QUEUE` (32 slots), plus `snd_una` / `peer_wnd` tracking in `tcp_rx.rs` and non-blocking windowed multi-segment transmission + 250 ms retransmission in `tcp_tx.rs`.
  - **Non-Blocking Multi-Connection HTTP/1.1 Server & Authenticated REST API (`linux_abi/src/syscall/{httpd_bg,web_panel_api,web_panel_ui}.rs`):** Upgraded `httpd_bg.rs` to a 16-slot concurrent HTTP/1.1 state machine (4 KiB headers, exact `Content-Length`, `Connection: close`, clean `FIN`/`ACK` teardown and zero-leak stop). Enforced constant-time Bearer / `X-FipSOs-Token` authentication (`401 Unauthorized` without valid token from `/etc/fipsos/web_token`, `/disk/web_token`, or runtime rotation) across `GET /api/status`, `GET /api/caps`, `GET /api/apps`, and `POST /api/exec` (bounded safe diagnostic command execution), plus `GET /favicon.ico`.
  - **100% Offline OPNsense-Style UI & `webpanel` CLI (`web_panel_ui.rs`, `c_std_userland/sh/sh_webpanel.c`, `FIPSOS_IOCTL_WEBPANEL_CTL = 0xC010_5308`):** Served a self-contained dark responsive admin panel in `GET /` (zero external CDNs, login modal using `sessionStorage`, 3 s live telemetry refresh, Security & Capabilities tables, and Remote Diagnostic Console) controllable via `webpanel start|stop|status|token` in `fipsos_sh`. Verified end-to-end from host over QEMU `hostfwd` in `test_v78_hybrid_web_panel.py` including 4-thread parallel bursts and `UsedFr delta = +0 frames`.

### v7.8.1 — Ring 0 audit of the hybrid web panel

The shared receive dispatcher preserves TCP endpoint tuples across the HTTP listener, outbound clients, and remote shell. TCP honors the peer window across sequence wraparound. Expired handshakes, idle sockets, resets, and panel shutdown release their slots. HTTP validates request framing before dispatch, waits for the declared body, and runs diagnostics outside the server lock.

API aliases require the same credentials as canonical routes. Fresh guests generate a token when no token file is configured. The CLI validates rotation, and the browser renders API values as text and reopens login on HTTP 401.

The warning-denied Rust check, USB build with strict C/C++ warnings, and QEMU panel suite passed. The suite covered split POST, lowercase headers, JSON control characters, concurrent clients, token rotation, and shutdown with UsedFr delta = +0 frames.

### v7.8.2 — SMP pipe EOF and USB controller reporting

The BusyBox trigger and its helper exited through the SMP path. After detaching their address spaces, the scheduler queued FD cleanup for a later syscall. An apk parent already inside the Ring 0 poll loop could keep seeing a live writer count after both exits. Its syscall never returned to the dispatcher that drained the cleanup queue, and the wait loop could also keep a runnable child from using the same CPU.

Process exit now removes the last owner's pipe endpoints under the FD-table and pipe locks before publishing the wait status. Shared FD tables stay open while another thread still uses them. Explicit close, descriptor replacement, and close-on-exec publish readiness changes too. Poll and ppoll park cooperatively, retain the original absolute timeout, and use an I/O epoch to detect closes between the readiness scan and parking. Buffered data remains readable alongside POLLHUP, followed by EOF when the buffer drains.

The framebuffer, console, desktop, and HTTP banners report v7.8.2. The status API reports xHCI, OHCI, and EHCI from the enumerated PCI controller types. The browser displays xHCI OFF on legacy-only systems and identifies the legacy USB controllers.

The warning-denied Rust check and USB build passed. Two consecutive v7.5 QEMU runs completed the BusyBox trigger and executed the installed Alpine test package. The inherited-pipe probe observed POLLHUP before waitpid and measured UsedFr at 13,397 before and after in both runs. The v7.8 panel suite checked OHCI/EHCI-only and xHCI QEMU configurations against hwmon and measured UsedFr delta = +0 frames after shutdown in both.

### v7.9 — Real xHCI USB 3.0 HID (Keyboard + Mouse) & Multi-NIC HAL with Realtek `rtl8139`

- **Operational xHCI 3.0 Host Controller & Modular USB Stack (`ostd/src/bus/usb/{xhci_regs,xhci_enum,hid,xhci,mod}.rs`, re-exported via `ostd::usb`):**
  - Split xHCI into focused submodules (< 400 lines each) with BIOS handoff (`xECP`), `USBCMD.HCRST`, DCBAA, Scratchpad Buffer Array allocation when `HCSPARAMS2` reports `Max Scratchpad Bufs > 0`, Command/Event Rings + ERST, MSI vector `0x44` (`on_msi_irq` lock-free wakeup flag), and clean `Disable Slot` teardown on non-HID or failed ports.
  - Full root port enumeration (`PORTSC.PR`, `Enable Slot`, `Address Device`, `GET_DESCRIPTOR` Device 18B + Configuration full `wTotalLength`, `SET_CONFIGURATION`, `SET_PROTOCOL(0)` Boot Protocol, `SET_IDLE(0)`, `Configure Endpoint` Interrupt IN) with strict `bInterfaceClass = 0x03`, `bInterfaceSubClass = 0x01` validation for USB Keyboard (`0x01`) and USB Mouse (`0x02`).
  - Non-blocking Event Ring drainer (`poll_xhci_events`) shared across CLI keyboard polling, `/dev/mouse0`, `desktop_ui.elf`, and the AP background worker loop, injecting decoded HID Boot Keyboard reports (ASCII, ANSI arrows, Shift/Ctrl/Super combos) and 3-4 byte HID Boot Mouse reports (`buttons`, signed `dx`/`dy`, `wheel`) transparently alongside PS/2 with live atomic `hid_kbd_events` / `hid_mouse_events` counters.
- **Multi-NIC HAL & Realtek `rtl8139` PCI Driver (`ostd/src/net/{hal,rtl8139}.rs`, `ostd/src/bus/pcie.rs`):**
  - Decoupled ARP/IPv4/UDP/TCP/WebPanel from `e1000e` behind `ActiveNic` (`hal.rs`), preserving `e1000e` as boot priority when present and falling back cleanly to Realtek `rtl8139` (`0x10EC:0x8139`) with BAR0 I/O, MAC read from `IDR0..IDR5`, 4 rotating 2 KiB TX descriptors, and a contiguous 12 KiB `DmaBuffer` RX ring (8 KiB + `WRAP` overflow).
  - Added PCIe detection and telemetry labeling (`r8169-pending`) for bare-metal Realtek Gigabit/2.5GbE controllers (`0x10EC:0x8168`, `0x8111`, `0x8136`, `0x8125`).
- **Unified Telemetry & `v7.9` Sync (`devfs_sysfs.rs`, `web_panel_api.rs`, `web_panel_ui.rs`, `test_v79_xhci_hid_multi_nic.py`):**
  - Updated `/sys/fipsos/hwmon`, `/api/status`, and the OPNsense-style Web Panel to dynamically report the active NIC driver (`e1000e` or `rtl8139`), link state, pending Realtek GbE detection, and xHCI USB HID device/event counts (`xhci_hid`), synchronized all banners and `uname` to `7.9.0-FipSOs`.

### v7.9.1 — DMA, USB HID and pipe timeout audit

xHCI validates BIOS ownership, halt, reset and page support before enabling rings. Command and transfer rings publish Link TRBs with the outgoing cycle, and the Event Ring toggles its consumer cycle at the ERST wrap. Slots use separate aligned input and output context pages. Disable Slot must complete before those pages and their transfer buffers are freed. A controller that cannot confirm halt has bus mastering disabled and its DMA pages quarantined. The MSI handler only updates an atomic counter, and the event poller publishes input after releasing the controller lock.

RTL8139 allocates the entire RX and TX DMA regions below 4 GiB. RX checks record length and buffer bounds before copying and advances the aligned CAPR after the copy. A ring or FIFO overflow triggers bounded recovery, and TX leaves a slot alone until the NIC relinquishes ownership. Intel networking retains priority and Realtek Gigabit detection is read-only.

Probe exit 68 compared a TSC-driven poll timeout with elapsed CLOCK_MONOTONIC time measured in PIT ticks. With missed or coalesced ticks under virtualization, the two clocks could disagree. Poll and ppoll now use the same monotonic ticks as the probe and round the deadline outward. The probe repeats timed waits before checking POLLHUP and EOF for inherited writers. The suite watchdog bounds hangs without imposing a one-second limit on guest scheduling latency.

The warning-denied Rust check and the USB image build with strict C/C++ warnings passed. The v7.9 QEMU suite exercised HID ring wraps, recovered three device DMA frames after Disable Slot, verified Intel priority with both NICs installed, and ran RTL8139 with 4.5 GiB of guest RAM. It measured UsedFr delta = +0 frames across GUI and panel lifecycles. The v7.5 suite passed the timed pipe probe and the real Alpine package installation, with 13,397 frames both before and after the fork and pipe probe.

### v8.0 — USB Mass Storage BOT/SCSI (`/mnt/usb0`), Realtek Gigabit `r8169` & Atomic SMP Serial

- **USB Mass Storage over xHCI 3.0 (`ostd/src/bus/usb/msc.rs`, `xhci_enum.rs`, `xhci.rs`, `ostd/src/storage/{block,cache,gpt}.rs`, `linux_abi/src/fat32/mod.rs`):**
  - Extended xHCI root port enumeration to coexist across USB HID Keyboard, USB HID Mouse, and USB Mass Storage BOT (`bInterfaceClass = 0x08`, `bInterfaceSubClass = 0x06`, `bInterfaceProtocol = 0x50`) on the same bus and Event Ring without dropping HID reports during Bulk I/O.
  - Configured independent Bulk IN / Bulk OUT Transfer Rings and implemented Bulk-Only Transport (31-byte CBW -> DMA data phase -> 13-byte CSW with `USBS`/tag validation and `Reset Endpoint` / `CLEAR_FEATURE` / `Set TR Dequeue` STALL recovery) plus SCSI `INQUIRY`, `TEST UNIT READY`, `REQUEST SENSE`, `READ CAPACITY (10)`, `READ (10)` and `WRITE (10)`.
  - Added `BlockDeviceId::Usb0` (`/dev/usb0`) to the block cache, partition scanner, and multi-volume FAT32 VFS mount table, auto-mounting MBR/GPT/raw USB volumes at `/mnt/usb0` with full read/write/`sync` persistence.
- **Realtek Gigabit / 2.5GbE `r8169` Bare-Metal Driver (`ostd/src/net/r8169.rs`, `hal.rs`, `pcie.rs`):**
  - Replaced `r8169-pending` with a full PCIe MMIO (BAR2/BAR0) + 64-bit DMA ring (`TNPDS` / `RDSAR`, `OWN`/`EOR`/`FS`/`LS`, `PHYSTATUS`) driver for Realtek `0x10EC:{0x8168, 0x8111, 0x8136, 0x8125, 0x8169}`, integrated into `ActiveNic` with priority `e1000e` -> `r8169` -> `rtl8139`.
  - Added deterministic hardware-free `r8169_self_test` verifying PCI ID matching, >4 GiB 64-bit descriptor packing, flag bits, and ring wraparound, reported live in `/sys/fipsos/hwmon` and `/api/status`.
- **Atomic SMP Serial & Unified `v8.0` Telemetry (`ostd/src/arch/x86_64/serial.rs`, `devfs_sysfs.rs`, `web_panel_api.rs`, `web_panel_ui.rs`, `test_v80_usb_storage_r8169.py`):**
  - Serialized complete COM1 buffers/lines atomically via `write_bytes_atomic` under an IRQ-safe spinlock (`without_interrupts` + `SERIAL_LOCK`), eliminating SMP byte interleaving between concurrent Ring 3 processes.
  - Exposed live `usb_msc` telemetry and `r8169_self_test` across `/sys/fipsos/hwmon`, `/api/status`, and the Web Panel, and synchronized all banners and `uname` to `8.0.0-FipSOs`.

### v8.0.1 — USB BOT recovery, Realtek initialization and SMP serial

USB MSC uses a 16 KiB-aligned DMA bounce buffer and checks each Bulk TRB against the physical 64 KiB boundary. BOT validates the transferred CSW length, signature, tag and residue. A failed SCSI command requests sense data. A phase error or invalid CSW triggers the class reset and clears both Bulk endpoint halts. Enumeration failure and unplug retain the DMA buffers until xHCI confirms Disable Slot or a controller halt. Unplug invalidates only the USB block cache and removes the FAT32 volume from lookup. Sync drains USB writeback and issues SCSI SYNCHRONIZE CACHE after writes.

The legacy Realtek driver decodes full PCI BARs, checks 256-byte DMA ring alignment, programs protected registers between Cfg9346 unlock and lock, and publishes descriptor ownership after the descriptor contents and payload. RTL8125 remains identified as pending because its TxPoll and interrupt registers differ. The Intel NIC retains priority.

COM1 serializes lines of up to 256 bytes and divides longer output into bounded records. The syscall write path services maskable IRQs while waiting for COM1. Fatal Ring 0 diagnostics use a bounded emergency path independent of the normal writer token. The boot banner, framebuffer and userspace report FipSOs v8.0.1 and uname reports 8.0.1-FipSOs.

The warning-denied workspace check and hybrid USB build passed. QEMU verified a persistent 8 KiB copy after shutdown, rejected a device with 4096-byte logical sectors without interrupting HID, and recovered eight DMA frames on USB detach. The web panel lifecycle and the detach accounting each measured UsedFr delta = +0 frames. The Realtek self-test passed all six hardware-free checks.

### v8.1 — `PROFILE=release`, Real ACPI Power (`poweroff`/`reboot`), RTL8125 2.5GbE & BOT Phase Error Self-Test

- **Verified `PROFILE=release` Build (`Makefile`, `Cargo.toml`, MMIO/SMP barrier audit):**
  - Verified `make -j4 PROFILE=release usb` compiling the Rust Framekernel with `--release` (`opt-level = 2`, LTO, `codegen-units = 1`) and C11/C++20 userland with `-O2 -Werror -fno-pie`, preserving default `debug` builds and auditing hardware polling loops (`read_volatile`/`write_volatile`, `core::hint::spin_loop()`, atomic fences).
- **Real ACPI Power Control & Bare-Metal Thermal Telemetry (`ostd/src/arch/x86_64/{acpi_tables,rtc_power,sensors}.rs`, `linux_abi/src/syscall/{process,web_panel_api,httpd_bg}.rs`, `sh_builtins.c`):**
  - Parsed FADT `PM1a_CNT`/`PM1b_CNT`/`DSDT`/`X_DSDT` and decoded AML `_S5` sleep types (`SLP_TYPa`/`SLP_TYPb`) for clean ACPI S5 poweroff (`(slp_typa << 10) | (1 << 13)` with QEMU/VirtualBox/Bochs port fallbacks) and FADT `RESET_REG` (I/O & MMIO) + 8042 + PCI `0xCF9` reboot.
  - Updated `sys_reboot` (169) and shell `poweroff`/`reboot` builtins to execute full `sync_all_filesystems()` (Page Cache + Block Cache + USB SCSI `SYNCHRONIZE CACHE`) before power transition, and added authenticated `POST /api/power` (`{"action":"reboot"|"poweroff"}`) flushing the HTTP `200 OK` response before transitioning.
  - Expanded `#GP Trap Recovery` thermal telemetry (`cpu_thermal_status`) reading Intel `MSR_TEMPERATURE_TARGET` (`0x1A2`) + `IA32_THERM_STATUS` (`0x19C`) on silicon, safe AMD fallback, and `N/A (VM Hypervisor)` in VMs across `/sys/fipsos/hwmon` and `/api/status`.
- **Realtek 2.5GbE (`RTL8125`) & USB BOT Phase Error Recovery (`ostd/src/net/{r8169_regs,r8169}.rs`, `ostd/src/bus/usb/msc/bot.rs`):**
  - Separated `R8169Variant::Rtl8125` (`0x10EC:0x8125`, `TxPoll` at `0x90` bit `0x01`, 32-bit `IMR`/`ISR` at `0x38`/`0x3C`, 2500 Mbps `PHYSTATUS`) from `Legacy8168`, expanding `r8169_self_test` to 7 checks covering both families.
  - Added deterministic `bot_self_test` (5 checks) validating CSW status `0`/`1`/`2` (BOT Phase Error), signature/tag/residue corruption, and `0xFF21` Bulk-Only Mass Storage Reset + `CLEAR_FEATURE` encoding, reported live in `/sys/fipsos/hwmon` and `/api/status`.
- **Synchronization to `FipSOs v8.1` (`8.1.0-FipSOs`) & Release E2E Suite (`test_v81_release_acpi_baremetal.py`):**
  - Verified on the `PROFILE=release` image in QEMU: `8.1.0-FipSOs`, `r8169_self_test` (7/7), `bot_self_test` (5/5), thermal telemetry, `webpanel` with `UsedFr delta = +0 frames`, and clean ACPI `poweroff` (QEMU exit code `0`) with host-verified persistence of `/mnt/usb0/acpi_sync_check.txt`.

### v8.1.1 — Ring 0 hardening

FipSOs reports `8.1.1-FipSOs` in `uname` and `FipSOs v8.1.1` in the boot, framebuffer, desktop and Web Panel banners. ACPI validates the firmware memory ranges and table checksums before decoding the static AML `_S5_` package, and preserves the PM1 control bits when requesting S5. `sys_reboot` validates the Linux magic values and requires the host power capability. The Web Panel authenticates before interpreting the power action and waits for TCP acknowledgement of the full response before syncing storage.

COM1 serializes records with an IRQ-safe lock and waits for the UART before writing each byte. The calculator submits its entire startup record in one write. RTL8125 uses its own MMIO widths for TxPoll and interrupt registers. Intel DTS reads use `#GP` recovery, and supported AMD Zen host bridges expose Tctl via SMN. USB BOT recovery quiesces the bulk endpoints before resetting the device and restores both ring dequeue pointers before another command.

Release QEMU checks covered CoW fork, SMP context switching, denied power syscalls, the complete HTTP poweroff response and USB persistence after S5. The Web Panel and both ext2 GUI scenarios each measured `UsedFr delta = +0 frames`. COM1 delivered the complete calculator startup record.

### v8.2 — Real Physical Networking: RFC 2131 DHCPv4 Client, Dynamic/Static `NetConfig`, Subnet Routing, `netcfg` CLI & Web Panel Control

- **Central SMP-Safe `NetConfig` & Real Subnet-Mask Next-Hop Routing (`ostd/src/net/{config,arp_ipv4,rx_dispatch,udp,tcp_client,tcp_server,remote_shell,mod}.rs`):**
  - Replaced hardcoded `10.0.2.15`/`10.0.2.2`/`10.0.2.3` addresses with a central `SpinLock<NetConfig>` (`ip`, `netmask`, `gateway`, `dns`, `dhcp_server`, `lease_secs`, `mode: NetMode::{Dhcp, Static, Fallback}`) and a fixed-size, zero-heap 16-entry ARP cache invalidated atomically on every reconfiguration alongside the DNS cache.
  - Implemented real subnet routing (`next_hop_ipv4`): same-subnet peers `(dst_ip & netmask) == (local_ip & netmask)` resolve ARP directly to `dst_ip`, while external destinations route via ARP to `gateway`; enabled UDP broadcast (`0.0.0.0:68 -> 255.255.255.255:67`, MAC `FF:FF:FF:FF:FF:FF`) and port `68` RX staging even before IP assignment.
- **Full RFC 2131 DHCPv4 DORA Client (`ostd/src/net/dhcp.rs`):**
  - Implemented complete `DISCOVER -> OFFER -> REQUEST -> ACK` with unique `xid`, real NIC MAC in `chaddr`, magic cookie `0x63825363`, broadcast flag, Option `53`/`55` (`[1, 3, 6, 51]`)/`50`/`54`/`255`, bounds-checked TLV parsing, `DHCPNAK` recovery, and bounded retries using a static zero-heap RX ring shared with `rx_dispatch` under SMP.
  - Runs automatically on boot when `link_up()` is true, falling back cleanly to `10.0.2.15/24`, `gw=10.0.2.2`, `dns=10.0.2.3` (`mode = Fallback`) if no DHCP server responds.
- **CLI `netcfg`, Live Resolver Sync & Web Panel Network Management (`linux_abi/src/syscall/{netcfg_ctl,fs,web_panel_api,web_panel_api/netcfg,httpd_bg,web_panel_ui}.rs`, `linux_abi/src/vfs/{devfs_sysfs,mount}.rs`, `c_std_userland/sh/sh_netcfg.c`):**
  - Added `CAP_NET`-gated `FIPSOS_IOCTL_NETCFG_CTL` and the `netcfg status | dhcp | static <ip> <mask> <gw> [dns]` shell builtin with strict IPv4/netmask validation and in-place zero-allocation updates to `/etc/resolv.conf`, `/etc/hosts`, and `/sys/fipsos/hwmon`.
  - Exposed live `ip`, `netmask`, `gateway`, `dns`, `net_mode`, and `lease_secs` across `/sys/fipsos/hwmon`, `GET /api/status`, and the Web Panel Network card, plus authenticated `POST /api/netcfg` applying DHCP renewal or static IPv4 after TCP acknowledgment of the HTTP `200 OK` response.
- **Synchronization to `FipSOs v8.2` (`8.2.0-FipSOs`) & E2E Suite (`test_v82_dhcp_dynamic_net.py`):**
  - Synchronized boot, framebuffer, shell, remote console, `uname`, and Web Panel banners to `FipSOs v8.2` (`8.2.0-FipSOs`), validated on custom LAN subnet `192.168.76.0/24` (`dhcpstart=192.168.76.50`), hot static switching (`192.168.76.77`), invalid-arg rejection, hot DHCP renewal, and `UsedFr delta = +0 frames`.

### v8.2.1 — Endurecimiento de red IPv4

El cliente DHCP valida los puertos UDP, la cabecera BOOTP, el identificador de transacción y la MAC del NIC. Descarta opciones truncadas y exige el servidor y la dirección seleccionados en DORA. Los reintentos usan almacenamiento fijo. El arranque sin servidor aplica `10.0.2.15/24`, mientras que una renovación fallida conserva la configuración activa.

`NetConfig` y la tabla ARP de 16 entradas se actualizan bajo el mismo lock. El cambio de dirección o ruta reinicia las conexiones TCP anteriores y conserva los listeners. El ioctl de configuración exige `CAP_NET`. El panel valida el token y el JSON antes de responder y aplica el cambio una vez confirmado por TCP el cuerpo completo del `200 OK`. DHCP avanza por pasos fuera del lock HTTP. Los VMOs de `/etc/resolv.conf` y `/etc/hosts` se actualizan en su lugar y la caché de `hwmon` sigue la época de la configuración.

La versión de despliegue es `8.2.1-FipSOs`. La suite `test_v82_dhcp_dynamic_net.py` verifica la LAN `192.168.76.0/24`, los cambios CLI y Web, el rechazo de configuraciónes inválidas y de ioctl sin `CAP_NET`, el arranque sin DHCP y `UsedFr delta = +0 frames`.

### v8.3 — Bare-Metal OS Experience: Real COM1 UART Detection, Quiet Black Boot Splash, `dmesg`, Persistent `fipsos.cfg` & Native ICMP `ping` / `arp`

- **Hardware COM1 UART Detection & Zero-Heap 16 KiB `dmesg` Ring (`ostd/src/arch/x86_64/serial.rs`, `ostd/src/dmesg.rs`):**
  - Added real 16550 UART presence probing during `serial::init()` via Scratch Register (`0x3F8 + 7`: `0x5A`/`0xA5` readback) and `LSR != 0xFF`. When COM1 is physically absent (modern bare-metal laptops or VMs without serial), `COM1_PRESENT = false` bypasses serial I/O timeouts immediately while preserving the 16 KiB circular `dmesg` ring (`/proc/dmesg`) and framebuffer output.
  - Preserved the v8.1.1 SMP IRQ-safe atomic serial writer intact when COM1 is present.
- **Limine Command Line (`quiet`/`verbose`/`target=shell|desktop|appliance`), Black Boot Splash & Auto-Boot (`ostd/src/boot.rs`, `ostd/src/fb_console/splash.rs`, `limine.conf`):**
  - Added Limine cmdline parsing and clean `limine.conf` entries (preserving default QA-compatible verbose boot alongside `Splash / Quiet`, `Desktop Auto-Boot`, and `Appliance Auto-Boot`).
  - In `quiet` mode, renders a clean black boot splash with centered FipSOs emblem and stage-animated progress bar while keeping full logs in COM1 (when present) and `/proc/dmesg`.
- **Automatic Disk Configuration Persistence (`linux_abi/src/syscall/bootcfg_ctl.rs`, `c_std_userland/sh/{sh_bootcfg,sh_netcfg,sh_webpanel}.c`, `fipsos_sh.c`):**
  - Implemented unified `fipsos.cfg` (`<= 2 KiB`) auto-selecting the first writable persistent volume (`/mnt/ext2`, `/mnt/fat0`, or `/mnt/usb0`) with real disk `sync_all_filesystems()`.
  - Added `bootcfg status | target <shell|desktop|appliance> | splash <on|off> | save`, `netcfg save`, `webpanel autostart <on|off>`, `webpanel save`, and `dmesg`, plus automatic startup restoration in `fipsos_sh` (applying static network, saved Web Panel token/autostart, and boot target).
- **Native ICMP `ping`, `arp` Table & `FipSOs v8.3` Sync (`ostd/src/net/icmp.rs`, `linux_abi/src/vfs/procfs_extra.rs`, `web_panel_api/exec.rs`, `web_panel_ui.rs`, `test_v83_splash_persist_icmp.py`):**
  - Implemented real ICMP Echo Request/Reply (RFC 1071 checksum, RTT measurement, incoming ping responder) routed via `NetConfig::resolve_route`, exposed via `CAP_NET`-gated `FIPSOS_IOCTL_NET_PING`, `/proc/net/arp`, shell `ping`/`arp`, and Web Panel remote console quick buttons.
  - Synchronized banners and `uname` to `8.3.0-FipSOs` (`FipSOs v8.3`), verified via `test_v83_splash_persist_icmp.py` across ICMP `ping`, `arp`, `dmesg`, cross-reboot `fipsos.cfg` persistence (auto-started Web Panel with saved token), COM1-absent boot, and `UsedFr delta = +0 frames`.

### v8.3.1 — Endurecimiento del arranque y los diagnósticos

COM1 conserva el registro scratch durante el sondeo y acota la espera de transmisión. El registro circular de 16 KiB mantiene caracteres UTF-8 completos y descarta registros en caso de contención para que un trap o panic pueda continuar. El registro funciona con COM1 ausente.

La configuración persistente se lee con un límite de 2 KiB. Las líneas corruptas o incompletas se ignoran, las opciones explícitas de Limine tienen precedencia y los ioctl de mutación comprueban las capacidades de escritura o red correspondientes. El servidor de archivos del Panel Web reserva `fipsos.cfg` y su alias FAT para proteger la configuración y el token persistente. El splash limpia la superficie antes de entregar el framebuffer. El escritorio usa el ciclo normal de proceso hijo para volver a la misma TTY al salir.

Las respuestas ICMP se comprueban contra una solicitud activa por dirección, identificador, secuencia y datos. El respondedor limita el tamaño a la MTU y conserva la carga útil de solicitudes válidas dirigidas a la interfaz. La suite `test_v83_splash_persist_icmp.py` comprueba persistencia, arranque quiet, ausencia de COM1, permisos, timeouts de ping y `UsedFr delta = +0 frames` en QEMU SMP.

### v8.4 — Subsistema PTY (`/dev/ptmx` + `/dev/pts/N`), Disciplina de Línea `termios`, Sesiones/Grupos de Procesos (`SIGWINCH` / `Ctrl+C`) y Alpine Interactivo Real

- **Subsistema PTY Acotado y Disciplina de Línea Zero-Heap (`linux_abi/src/vfs/{pty,pty_ldisc,node,fd_table,dir,mount,file_nodes}.rs`, `linux_abi/src/syscall/fd_ops.rs`):**
  - Implementó tabla estática SMP-safe de 16 PTYs (`0..15`) con colas circulares fijas (sin asignaciones de heap en `open`/`close`, garantizando `UsedFr delta = +0 frames`).
  - Expuso `/dev/ptmx` y `/dev/pts/<N>` (tanto en el host como dentro de `chroot` de contenedores Alpine), con bloqueo inicial hasta `TIOCSPTLCK(0)`, conteo estricto de referencias master/slave en `dup`/`dup2`/`dup3`/`fcntl`/`fork`/`close`/salida SMP y liberación inmediata de `POLLHUP` en `poll`/`ppoll`/`epoll`.
  - Implementó disciplina de línea completa (`pty_ldisc.rs`): modo canónico (`ICANON`, `ECHO`, `ECHOE` con `VERASE` `0x7F`/`0x08`, `ICRNL`, `ONLCR`, entrega por `\n` y `VEOF` `Ctrl+D` `0x04`) y modo *raw* (`!ICANON`, `VMIN`/`VTIME`), además de soporte de `/dev/tty` enlazado a la terminal controladora (`ctty`).
- **`termios`, Geometría `winsize`, Sesiones POSIX y Señales de Control (`linux_abi/src/syscall/{tty_sys,process,fs,epoll,dispatch_ext,compat}.rs`, `ostd/src/scheduler/{slots,preempt,signals}.rs`):**
  - Añadió `pgid`, `sid` y `ctty` en `ProcessSlotDescriptor` con herencia en `fork()`/`clone()`/`exec`, señalización a grupo `send_signal_pgrp` (`kill(-pgid, sig)` y `kill(0, sig)`), y syscalls `setsid` (112), `setpgid` (109), `getpgid` (121), `getpgrp` (111) y `getsid` (124).
  - Implementó `TCGETS`/`TCSETS`/`TCSETSW`/`TCSETSF`, `TIOCGWINSZ`/`TIOCSWINSZ` (con entrega real de `SIGWINCH` 28 al grupo en primer plano al cambiar tamaño), `TIOCGPTN`, `TIOCSPTLCK`, `TIOCGPGRP`, `TIOCSPGRP`, `TIOCSCTTY` y `FIONREAD`.
  - Generación de señales desde la disciplina de línea (`ISIG`): `0x03` (`Ctrl+C`/`VINTR`) y `0x1C` (`Ctrl+\`/`VQUIT`) envían `SIGINT`/`SIGQUIT` al *foreground process group* despertando tareas dormidas en `nanosleep`/`read`/`poll`/`wait4`.
- **Alpine Interactivo sobre PTY, Sonda `v84_pty_probe` y Sincronización `FipSOs v8.4` (`c_std_userland/{docker_fips,v84_pty_probe}.c`, `test_v84_pty_termios_interactive.py`):**
  - Añadió `docker run -t`/`-it` con control de grupo en primer plano y aislamiento de `SIGINT` en el padre `docker`, verificado en QEMU con `/bin/v84_pty_probe.elf` y sesión real de Alpine BusyBox (`stty size` == `40 120`, `stty -a`, interrupción en vivo de `sleep 30` con `Ctrl+C` y `UsedFr delta = +0 frames`).

### v8.4.1 — Cierre de PTY bajo SMP

Cada descriptor conserva la generación del slot al duplicarse o heredarse. El cierre del último
master captura la sesión y el grupo en primer plano para entregar SIGHUP después de liberar
los locks. El slot vuelve a estar disponible cuando ambos contadores llegan a cero. La salida
del líder de sesión también libera el terminal controlador.

En modo raw, el planificador conserva el inicio monotónico de cada lectura entre reintentos.
VMIN con VTIME usa el último byte recibido para el plazo entre bytes. Poll, ppoll y epoll
ceden la CPU mientras esperan. La sonda nativa llena los 16 slots, termina a su propietario
con SIGKILL y vuelve a abrir los 16 pares. La suite mide los frames físicos antes y después
de esa sonda y de una sesión interactiva de Alpine.

### v8.5 — Experiencia de Escritorio de Uso Real: Dirty Rects, Terminal Gráfica sobre PTY Real, Audio PCM Intel HDA (`/dev/dsp`), Login Gráfico y Explorador Multi-Volumen

- **Compositor con Regiones Sucias (`DirtyRectList`) y Telemetría (`cpp_userland/ui_dirty.hpp`, `ui_renderer.{hpp,cpp}`, `ui_wm.cpp`, `desktop_ui.cpp`):**
  - Introdujo el acumulador acotado `DirtyRectList` (hasta 16 rectángulos con fusión de regiones solapadas/adyacentes y colapso automático a `full_redraw` si supera 75% de pantalla o 16 regiones) para limitar `FB_IOCTL_FLIP_BUFFER` a las áreas modificadas (arrastre de ventanas, teclas/salida de terminal, actualizaciones de dock y monitor).
  - Expuso telemetría de render al cierre (`[desktop_ui::dirty] dirty_blits=... full_blits=... saved_bytes=... copied_bytes=...`) manteniendo `full_redraw` en cambios de wallpaper/tema y apertura/cierre de ventanas.
- **Terminal Gráfica sobre PTY Real (`cpp_userland/ui_pty_term.{hpp,cpp}`, `ui_terminal.cpp`, `desktop_ui.cpp`, `c_std_userland/{fipsos_sh,sh/sh_readline}.c`):**
  - Conectó la terminal del escritorio a un par PTY real (`/dev/ptmx` -> `TIOCGPTN` -> `TIOCSPTLCK(0)` -> `/dev/pts/N`) lanzando `/bin/fipsos_sh.elf --pty` en un hijo con `setsid()` + `TIOCSCTTY` + `stdin/stdout/stderr` enlazados al slave, drenado de forma no bloqueante vía `poll(POLLIN, 0)` + `O_NONBLOCK`.
  - Propagó pulsaciones (incluyendo `Ctrl+C` -> `0x03`, `Ctrl+D` -> `0x04`, Backspace, flechas ANSI) y geometría `TIOCSWINSZ` (`SIGWINCH`), con emulador ANSI básico (colores SGR, limpieza, cursor y scroll) y recolección determinista (`close(master_fd)` + `waitpid`) con `UsedFr delta = +0 frames`, conservando compatibilidad con `[ui_terminal::exec]`.
- **Audio PCM Real sobre Intel HDA (`/dev/dsp`) (`ostd/src/bus/{intel_hda,intel_hda_pcm}.rs`, `linux_abi/src/vfs/{audio_dev,devfs_sysfs,mount,ops}.rs`, `linux_abi/src/syscall/{fs,web_panel_api}.rs`, `c_std_userland/beep.c`):**
  - Modularizó el motor PCM DMA en `intel_hda_pcm.rs` con BDL alineado a 128 bytes, streaming 48 kHz 16-bit estéreo por trozos acotados, verificación real de avance de `LPIB`, detención limpia (`RUN=0`) y generador sinusoidal zero-heap (~200 ms).
  - Expuso `/dev/dsp` (`write()` PCM S16LE + `DSP_IOCTL_GET_STATUS` / `DSP_IOCTL_PLAY_TONE` / `DSP_IOCTL_SET_RATE`), comando `audio test` / `beep --hda`, y estado en vivo `Intel HDA PCM: READY/PLAYED/OFF` en `/sys/fipsos/hwmon` y `GET /api/status`.
- **Login Gráfico Opcional, Explorador Multi-Volumen y Sincronización `FipSOs v8.5` (`cpp_userland/ui_login.{hpp,cpp}`, `ui_explorer.cpp`, `test_v85_desktop_pty_hda.py`):**
  - Añadió pantalla de login gráfica oscura activable vía `--login` o `fipsos.cfg` (`login=on`) con verificación en tiempo constante contra `/etc/fipsos/users.conf` (o credencial por defecto `fipsos`), manteniendo `gui` directo al escritorio para retrocompatibilidad.
  - Amplió el Explorador VFS con pestañas dinámicas multi-volumen (`/mnt/ext2`, `/mnt/fat0`, `/mnt/usb0`, `/etc/fipsos`, `/disk`, `/bin`) y atajo `Super+U` para `/mnt/usb0`, sincronizando banners, `uname` (`8.5.0-FipSOs`) y Panel Web a `FipSOs v8.5`.

### FipSOs v8.5.1

- El login registra el servicio IPC después de autenticar. Requiere un archivo completo de hasta 1023 bytes en `/etc/fipsos/users.conf`, con entradas `usuario:clave` de 1 a 31 caracteres por campo. Los errores de lectura y formato mantienen el bloqueo. La pantalla borra la clave después de cada intento.
- El compositor recorta las coordenadas antes de empaquetar cada región. El explorador descarta nombres y rutas que exceden sus buffers.
- La terminal cierra el master, solicita la terminación del hijo y lo recoge con `wait4`. El analizador CSI limita los parámetros y el kernel valida las dimensiones del PTY.
- El controlador HDA comprueba la confirmación de reset, la finalización DMA y la parada del stream antes de contabilizar la transferencia. El dispositivo acepta PCM estéreo S16LE a 48 kHz en escrituras de hasta 64 KiB.
- En QEMU las suites v8.5 y v7.4 registraron `UsedFr delta = +0 frames` tras el ciclo de audio y Panel Web, las sesiones PTY y el cierre del servidor IPC. El arranque sin Intel HDA devolvió `-ENODEV`.

### v8.6 — Cierre del Volumen 8: Hilos POSIX SMP (`CLONE_THREAD` + `futex` + `FS_BASE`), Sockets TCP No Bloqueantes (`O_NONBLOCK` / `EINPROGRESS` / `SO_ERROR`) y Cliente TLS 1.3 / HTTPS Real

- **Hilos POSIX SMP Endurecidos (`ostd/src/scheduler/{slots,preempt}.rs`, `ostd/src/arch/x86_64/syscall.rs`, `linux_abi/src/syscall/{mod,process,fs,futex_sig}.rs`):**
  - Endureció `sys_clone` con `CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID` garantizando sincronización segura de `CR3` y tabla de descriptores compartida (`has_live_fd_owner_peers` / `has_live_thread_group_peers`) sin liberar `CR3` ni cerrar FDs mientras quede un hilo vivo del grupo.
  - Separó estrictamente `sys_exit` (60, termina solo el hilo actual escribiendo `0` en `clear_child_tid` + `FUTEX_WAKE`) frente a `sys_exit_group` (231, termina todo el grupo de hilos despertando sleepers y liberando `CR3` con `UsedFr delta = +0`), manteniendo `MSR_IA32_FS_BASE` restaurado en cada cambio de contexto BSP/AP y timeouts monotónicos precisos en `FUTEX_WAIT`/`FUTEX_WAIT_PRIVATE`/`FUTEX_WAIT_BITSET` junto a `sys_getrandom` (318) sobre `ostd::arch::x86_64::entropy`.
- **Sockets TCP No Bloqueantes y Multiplexación `poll`/`epoll` (`ostd/src/net/{tcp_connect,tcp_client,tcp_tx,mod}.rs`, `linux_abi/src/syscall/{net_sys,sock_ipc}.rs`, `linux_abi/src/vfs/block_dev.rs`):**
  - Extrajo `tcp_connect.rs` soportando `SOCK_NONBLOCK` y `fcntl(F_SETFL, O_NONBLOCK)` en `connect()` con inicio inmediato de SYN y retorno `-EINPROGRESS` (`-115`), retransmisión y timeout conducidos por `poll`/`ppoll`/`epoll` (`POLLOUT` al completar, `POLLERR|POLLHUP` al fallar) y reporte exacto en `getsockopt(SOL_SOCKET, SO_ERROR)` (`0`, `ECONNREFUSED`, `ETIMEDOUT`).
  - Unificó `O_NONBLOCK` en `read`/`recv`, `write`/`send`/`sendmsg` (`-EAGAIN` sin datos/ventana) y `shutdown(SHUT_WR)` limpio con soporte para múltiples conexiones TCP salientes concurrentes sin fugas de memoria física.
- **Librería Cliente TLS 1.3 (RFC 8446) en Userland y `/bin/fips_fetch.elf` (`libs/libfips_tls/{sha256_hkdf,chacha20_poly1305,x25519,rsa_verify,x509_verify,tls13_record,tls13_client}.{h,c}`, `c_std_userland/fips_fetch.c`):**
  - Implementó una pila TLS 1.3 modular en C11 (`-Werror`, cero dependencias externas, cada módulo `< 450` líneas) usando `getrandom()` para entropía: SHA-256/HMAC/HKDF-Expand-Label, AEAD `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`) con comparación de tag en tiempo constante, X25519 en tiempo constante, verificación RSA-PSS-SHA256 / PKCS#1 v1.5 y parser DER/PEM X.509 con validación de cadena CA, fechas y SAN DNS/IPv4.
  - Creó `/bin/fips_fetch.elf` (`http://` y `https://`, `--ca <archivo>`, `--insecure` solo explícito, `Content-Length` y `Transfer-Encoding: chunked`), la sonda `/bin/v86_thread_net_probe.elf`, la corrección de versión numérica en `test_v84_pty_termios_interactive.py` y la suite E2E `test_v86_pthreads_nonblock_tls13.py` contra OpenSSL TLS 1.3 real en QEMU SMP con `UsedFr delta = +0 frames`.

### v8.6.1 — Auditoría de cierre del Volumen 8

- El cliente TLS 1.3 comprueba el secreto X25519, los límites de registro, la secuencia del nonce y los autenticadores en tiempo constante. Borra las claves y los secretos temporales tras el cierre o un error. La validación X.509 exige SAN DNS o IPv4, vigencia según el RTC y una cadena RSA autorizada por la CA. `fips_fetch` rechaza longitudes HTTP ambiguas, desbordadas o truncadas.
- Cada CPU abandona el CR3 antes de soltar su referencia. El último hilo libera la memoria compartida, la reclamación de descriptores espera al último usuario de la tabla y `exit_group` conserva el estado de salida del grupo. El futex valida y retiene su página, serializa la comparación con el despertar y evita que otro núcleo reanude un hilo antes de que la CPU saliente lo haya apartado del planificador.
- TCP distingue `EALREADY` en `SynSent` y `EISCONN` en una conexión establecida, consume el error pendiente al leer `SO_ERROR` y descarta los reintentos y registros de `epoll` al cerrar el último descriptor del socket. La suite v8.6 comprueba estos casos en QEMU de dos CPU junto con la salida simultánea, el rechazo de SAN y el balance de frames. Las pruebas de host con UBSan cubren además SAN DNS, entradas DER truncadas y el encuadre de HTTP.
- `uname -r`, el arranque, la franja del framebuffer, el escritorio y el Panel Web muestran v8.6.1.

### v8.7 — Motor de Contenedores Docker Completo, Firewall Ring 0 y Gestión Integrada en el Panel Web

- **Motor de Contenedores Docker Completo (`linux_abi/src/{container,container_ctl,container_runtime}.rs`, `linux_abi/src/vfs/links.rs`, `c_std_userland/{docker_build.h,docker_fips.c,docker_ops.c}`):**
  - Amplió el registro de contenedores del kernel a 16 slots SMP-safe con ID corto único, estado (`CREATED`/`RUNNING`/`EXITED`/`STOPPED`), grupo de procesos (`pgid`), timestamps, variables de entorno y log persistente acotado (`/mnt/ext2/containers/<short_id>/stdout.log`).
  - Añadió volúmenes bind (`-v <host_path>:<container_path>`) integrados directamente en `resolve_path_follow` y `virtual_cwd` con validación estricta anti path-traversal (`..`) y lectura/escritura real persistente sobre `/mnt/usb0`, `/mnt/fat0` o `/mnt/ext2`.
  - Implementó el ciclo de vida completo en `/bin/docker`: `run -d` (captura de `stdout`/`stderr` y `auto_reap` limpio), `-v`, `-e KEY=VAL`, `ps [-a]`, `logs`, `exec` (heredando `chroot`, volúmenes y entorno), `stop` (`SIGTERM` -> espera acotada -> `SIGKILL` + recolección sin zombis) y `rm [-f]` con limpieza de logs y `UsedFr delta = +0 frames`.
- **Firewall de Paquetes en Ring 0 (`ostd/src/net/{firewall,rx_dispatch}.rs`, `linux_abi/src/syscall/firewall_ctl.rs`, `c_std_userland/sh/sh_fw.c`):**
  - Implementó una tabla fija zero-heap SMP-safe de hasta 32 reglas ordenadas por prioridad con política por defecto `ALLOW`, evaluación IPv4 previa a TCP/UDP/ICMP en `rx_dispatch.rs`, contadores atómicos `rx_allowed`/`rx_dropped`/`hits`, protección DHCPv4 local y control `FIPSOS_IOCTL_FIREWALL_CTL` protegido por `CAP_NET` (`-EACCES` sin permiso).
  - Añadió el comando de shell `fw` (`status`, `add`, `del`, `reset`).
- **Panel Web OPNsense Integrado y Verificación E2E (`linux_abi/src/syscall/web_panel_api/{containers,firewall}.rs`, `web_panel_api.rs`, `web_panel_ui.rs`, `devfs_sysfs.rs`, `test_v87_docker_firewall_panel.py`):**
  - Expuso los endpoints autenticados `GET /api/containers`, `POST /api/containers/action` (con ejecución asíncrona no bloqueante para `run` mediante `spawn_kernel_elf`), `GET/POST /api/firewall`, resúmenes en `/api/status` y `/sys/fipsos/hwmon`, y pestañas offline de Contenedores y Firewall en el Panel Web.
  - Sincronizó `uname -r` (`8.7.0-FipSOs`), banners, escritorio y Panel Web a `FipSOs v8.7` y añadió la suite E2E `test_v87_docker_firewall_panel.py`.

### v8.7.1 — Auditoría de Ring 0

- El VFS comprueba los binds por componente y rechaza enlaces simbólicos en el trayecto físico de un bind. Los enlaces del rootfs se resuelven dentro del chroot. El registro SMP bloquea nuevas sesiones de exec cuando empieza la detención y conserva el slot hasta la recolección de los procesos. Los logs gestionados tienen un tope de 64 KiB por archivo.
- El firewall valida la cabecera IPv4 y la longitud de transporte antes de aplicar reglas por puerto. Descarta fragmentos porque el stack carece de reensamblado. La excepción DHCPv4 solo se aplica a respuestas aceptadas por el cliente durante un intercambio activo. La tabla de 32 entradas conserva el orden y los identificadores de las reglas que sobreviven a una eliminación. El ioctl exige CAP_NET.
- El Panel autentica antes de analizar el JSON. Para lanzamientos web acepta imágenes registradas y volúmenes bajo `/mnt/usb0` o `/mnt/ext2/volumes`. El campo de logs queda limitado a 4096 bytes de JSON escapado. El lanzador de ELF restaura el espacio de direcciones activo y libera las páginas de la imagen si falla la carga o la publicación del proceso.
- Versión sincronizada en uname -r, banners, framebuffer y Panel Web. La suite v8.7.1 cubre sendfile con dup2 y offsets explícitos, el ciclo de vida de contenedores en SMP, la capacidad CAP_NET y el límite y orden de las reglas. Las suites de escritorio y POSIX conservan pisos numéricos de versión. En QEMU con dos CPU, el ciclo Docker y las operaciones del Panel midieron 9107 frames antes y después en ambos casos (delta +0).

### v8.8 — Compatibilidad Real con Git (`pread64`/`pwrite64`, `mmap` de Archivo, `flock`, Semántica `ext2` Completa y `git` Oficial de Alpine)

- **E/S Posicional y `mmap` Respaldado por Archivo (`linux_abi/src/syscall/{file_pos_io,file_mmap,mem}.rs`, `linux_abi/src/vfs/page_cache.rs`):**
  - Extrajo `sys_pread64` (17) y `sys_pwrite64` (18) a `file_pos_io.rs` con validación estricta de `offset < 0` (`-EINVAL`), rechazo `-ESPIPE` en pipes/sockets/PTYs/dispositivos y preservación del cursor `pos` del descriptor.
  - Extrajo `file_mmap.rs` para soportar `mmap` respaldado por archivo regular (`MAP_PRIVATE` y `MAP_SHARED`) sobre `ext2`, `FAT32`, `TarFS`, `DiskFS` y RAM VFS con alineación de página, relleno de ceros tras EOF, aplicación estricta de `W^X`, sincronización de páginas sucias en `msync`/`munmap`/`exit_group` y liberación exacta de frames (`UsedFr delta = +0`).
- **Bloqueos Consultivos `flock` y Semántica POSIX para Lockfiles de Git (`linux_abi/src/vfs/{flock,fd_table}.rs`, `linux_abi/src/syscall/musl_compat.rs`):**
  - Implementó tabla acotada SMP-safe de 64 bloqueos `flock` (`LOCK_SH`/`LOCK_EX`/`LOCK_UN`/`LOCK_NB`) con contención real entre descriptores/procesos, espera no ocupada (`Sleep::retry_io`) y liberación automática al cerrar FD, `execve(O_CLOEXEC)` y salida de proceso.
  - Verificó la semántica completa en `ext2` (`rename` atómico sobrescribiendo destino, `link`/`unlink` con `i_links_count`, `ftruncate` encoger/extender con ceros, `pipe2(O_CLOEXEC|O_NONBLOCK)`, `utimensat`, `statx`).
- **Sonda POSIX, `git` Real de Alpine y Suite E2E (`c_std_userland/v88_git_posix_probe.c`, `test_v88_git_posix_compat.py`):**
  - Creó `/bin/v88_git_posix_probe.elf` y la suite `test_v88_git_posix_compat.py` en QEMU SMP (`PROFILE=release`) validando tanto la sonda como el binario oficial **`git` (Alpine x86_64 musl)**: `git init`, `add`, `commit`, `diff`, `branch`/`checkout`, `log`, `clone` local y `clone` real por red HTTP desde el host (`10.0.2.2`), confirmando `UsedFr delta = +0 frames`.
  - Sincronizó `uname -r` (`8.8.0-FipSOs`), banners, escritorio y Panel Web a `FipSOs v8.8`.

### v8.8.1 — Auditoría de Ring 0 y compatibilidad POSIX

- `mmap` y `mprotect` comprueban alineación, rangos y `W^X`. Los mapeos compartidos de un descriptor abierto solo para lectura conservan esa restricción al cambiar de protección. El writeback de ext2 y FAT32 respeta el EOF vigente y recoge páginas sucias al desmapear parcialmente o al destruir el espacio de direcciones tras `exit_group` o `SIGKILL`. `pread64` y `pwrite64` validan el rango de offsets y preservan el cursor compartido del descriptor.
- `flock` sigue la descripción de archivo a través de `dup` y `fork`. Libera la modalidad anterior al convertir un bloqueo y despierta a los competidores tras soltar los locks. `eventfd2` usa un contador de 64 bits con límite `UINT64_MAX - 1`, soporte de `EFD_SEMAPHORE` y transiciones de disponibilidad observables mediante `poll` y `epoll`.
- Ext2 comprueba el inodo de origen antes de resolver un `rename` como operación sin cambios. Valida los tipos y el contenido del directorio destino bajo el lock del sistema de archivos. Conserva el inodo de un archivo sin enlaces hasta que se cierran sus descriptores y mapeos.
- `uname -r` devuelve `8.8.1-FipSOs`. Los banners, el framebuffer, el escritorio y el Panel Web muestran `v8.8.1`. La prueba de terminal PTY espacia las pulsaciones QMP para que TCG pueda registrar cada carácter tras `Ctrl+C`.
- En QEMU SMP de dos CPU, `test_v88_git_posix_compat.py` verificó los casos límite y los clones local y HTTP con Git de Alpine. La sonda POSIX y las operaciones de Git midieron 9095 frames antes y después de cada tramo (`UsedFr delta = +0 frames`).
- `test_v85_desktop_pty_hda.py` verificó la respuesta de la PTY después de `Ctrl+C`, su cierre y el retorno al TTY. HDA y Panel Web, así como escritorio, PTY y login, midieron 9120 frames antes y después de cada tramo.

### v8.9 — FipSOs SDK: Librerías Nativas Propias (`libfips_c`, `libfips_net`, `libfips_gfx`), Sonda SDK y Demo Nativa

- **`libs/libfips_c/` (`build/libfips_c.a`):**
  - Consolidó la capa base C11/POSIX nativa sin duplicar *boilerplate*: `fips_sys.h/.c` (reloj monotónico, `getrandom`, E/S de archivos, `poll`, `fips_tcp_connect_ipv4` no bloqueante con timeout, `mmap`/`munmap`), `fips_str.h/.c` (`fips_strlcpy`/`cat`, `fips_buf_t` acotado, parseo entero/hex sin UB) y `fips_thread.h/.c` (`fips_thread_spawn`/`join` sobre `CLONE_THREAD` + `clear_child_tid` + `futex`, y `fips_mutex_lock`/`unlock`).
- **`libs/libfips_net/` (`build/libfips_net.a`) y Refactor de `fips_fetch.c`:**
  - Implementó `fips_http.h/.c` (cliente HTTP/1.1 + HTTPS sobre `libs/libfips_tls/`, `GET`/`POST`, headers, `Content-Length`, `Transfer-Encoding: chunked`, validación estricta CA/SAN por defecto) y `fips_json.h/.c` (parser de tokens sin heap acotado a profundidad 16 + escritor JSON seguro `fips_json_w_*`).
  - Refactorizó `c_std_userland/fips_fetch.c` sobre `fips_http_stream()` preservando 100% compatibilidad CLI y de códigos de salida con `test_v86_pthreads_nonblock_tls13.py`.
- **`libs/libfips_gfx/` (`build/libfips_gfx.a`, C11 *freestanding*) y `docs/SDK_GUIDE.md`:**
  - Implementó `fips_inflate.h/.c` (zlib/DEFLATE RFC 1950/1951 con bloques almacenados, Huffman fijo y dinámico, y verificación Adler-32), `fips_png.h/.c` (PNG RGB/RGBA 8 bpc con CRC32 por chunk y 5 filtros + BMP 24/32-bit) y `fips_surface.h/.c` (composición alpha, rectángulo redondeado suavizado, sombra difusa, bisel 2.5D y escalado bilineal con *clamping* de bordes).
- **Sonda SDK, Demo Gráfica y Suite E2E (`c_std_userland/v89_sdk_probe.c`, `cpp_userland/fips_sdk_demo.cpp`, `test_v89_native_sdk.py`):**
  - Creó `/bin/v89_sdk_probe.elf` y `/bin/fips_sdk_demo.elf` (ventana VMO con icono PNG decodificado + sombra + bisel + escalado bilineal), sincronizó `uname -r` (`8.9.0-FipSOs`) y banners a `FipSOs v8.9`, y verificó `test_v89_native_sdk.py` + `test_v86_pthreads_nonblock_tls13.py` en QEMU SMP con `UsedFr delta = +0 frames`.

### v8.9.1 — Auditoría del SDK nativo

- DEFLATE valida las tablas Huffman y los límites de entrada y salida. PNG comprueba los límites de chunks y confina la descompresión al tamaño de imagen esperado. BMP admite altura negativa para imágenes almacenadas de arriba abajo y rechaza offsets, cabeceras y dimensiones fuera de rango. Las superficies recortan antes de recorrer los píxeles y calculan coordenadas, áreas y pasos de interpolación en tipos de ancho suficiente.
- HTTP valida los campos de la solicitud antes de conectar, comprueba el límite de la respuesta y libera el socket y el estado de la conexión por cada salida. HTTPS conserva la verificación de CA y SAN por defecto. El analizador JSON rechaza entradas cuyo tamaño no cabe en los offsets de sus tokens.
- El mutex vuelve a comprobar su estado tras cada retorno de futex. La espera del hilo usa el despertar de `clear_child_tid` y `join` libera la pila. El arnés host fuerza un error de `clone` y comprueba que el mapeo se libera. La demo vuelve a incluir un PNG válido y destruye la ventana si falla la superficie o el envío IPC.
- `uname -r` devuelve `8.9.1-FipSOs`. Los banners, la franja del framebuffer, el escritorio y el Panel Web muestran `v8.9.1`. La suite DHCP compara numéricamente el banner HTML y la versión de la API. La suite de Git acepta versiones a partir de `8.8.1`.
- El arnés host pasó con ASan, LeakSanitizer y UBSan. En QEMU release con dos CPU, la sonda SDK, la demo con y sin servidor de ventanas, la suite de hilos y TLS, y las rutas DHCP LAN y fallback conservaron 9090 frames en cada tramo (`UsedFr delta = +0 frames`).

### v8.9.5 — Cierre Estético del Volumen 8: Split Dock 2.5D, Flecha Simétrica (`^`) y Carrusel Rápido Tipo TV/Consola

- **Motor de Relieve 2.5D (`cpp_userland/ui_relief_fx.{hpp,cpp}`, `build/libfips_gfx.a`):**
  - Integró las primitivas auditadas de `libfips_gfx` (`fips_surface_drop_shadow`, `fips_surface_rounded_rect`, `fips_surface_scale_bilinear`, `fips_surface_bevel_rim`) sobre un búfer estático en `.bss` (cero asignaciones dinámicas y cero fugas de frames).
  - Añadió animación hover *ease-out* de 7 pasos (+20% escala, elevación de 6 px, sombra proyectada atenuada, bisel superior iluminado y micro-paralaje especular 1–3 px según posición del cursor) invalidando únicamente rectángulos locales expandidos (`~88x88 px`) en `DirtyRectList`.
- **Flecha Simétrica Derecha (`^`) y Carrusel Horizontal Tipo TV/Consola (`cpp_userland/ui_quick_carousel.{hpp,cpp}`, `ui_split_dock.cpp`, `desktop_ui.cpp`, `ui_wm.cpp`):**
  - Añadió el botón `^` simétrico al extremo derecho del Split Dock y la franja horizontal translúcida de acceso rápido con tarjetas en relieve 2.5D, tarjeta central ampliada, navegación `<`/`>`, flechas, rueda/arrastre, `+ Fijar`/`× Quitar` y persistencia en `/mnt/fat0/quick_carousel.cfg` (con fallback `/mnt/usb0/quick_carousel.cfg` y lista por defecto en memoria).
- **Sincronización y Verificación (`test_v895_dock_carousel_relief.py`):**
  - Sincronizó `uname -r` (`8.9.5-FipSOs`), banners, framebuffer, escritorio y Panel Web a `FipSOs v8.9.5`, verificando en QEMU SMP (`PROFILE=release`) `test_v895_dock_carousel_relief.py` y `test_v85_desktop_pty_hda.py` con `UsedFr delta = +0 frames`.

---

## Volumen 9 — Uso Diario: Navegador Web Nativo `FipSBrowser` (`FipSOs v9.0`)

### v9.0 — Motor Compacto `libfips_web`, DNS UDP + HTTP 3xx y Navegador Gráfico Multipestaña `/bin/fips_browser.elf`

- **Resolución DNS y Redirecciones HTTP 3xx (`libs/libfips_net/fips_dns.{h,c}`, `fips_http.{h,c}`):**
  - Añadió `fips_dns_resolve` en C11 puro: resolución directa para literales IPv4 y `localhost` -> `127.0.0.1` sin tráfico innecesario, y consultas DNS UDP/53 (registro A) leyendo `/etc/resolv.conf` o `/sys/fipsos/net` (fallback `10.0.2.3`) con validación estricta de cabecera/ID y límite de saltos de compresión.
  - Extendió `fips_http_stream`/`fips_http_request` con seguimiento automático de redirecciones HTTP (`301`/`302`/`303`/`307`/`308`, máximo 5 saltos, resolución relativa/absoluta de `Location`, preservando validación TLS CA/SAN).
- **Motor HTML/CSS/Layout `libfips_web` (`libs/libfips_web/web_{url,html,css,layout}.{h,c}` -> `build/libfips_web.a`):**
  - `web_url`: parser y resolvedor de URLs (`http://`, `https://`, `file://`, `about:`) y codificación `web_url_encode`.
  - `web_html`: árbol DOM acotado (`WEB_MAX_NODES = 1024`), decodificación de entidades HTML y filtrado de `<script>` y comentarios.
  - `web_css`: parser de hojas `<style>` y atributos `style="..."` (etiquetas, `.clase`, `#id`).
  - `web_layout`: *display list* plano (`WEB_MAX_BOXES = 1024`) de flujo vertical/en línea con enlaces clicables, imágenes, `<input>` y `<button>`.
- **Navegador Gráfico `/bin/fips_browser.elf` e Integración Desktop (`cpp_userland/fips_browser*.{cpp,hpp}`):**
  - Interfaz sobre `libfipsos` con hasta 4 pestañas, barra de navegación (`Atrás`, `Adelante`, `Recargar`, `Inicio`, `Marcador ★`, barra de direcciones editable), página inicial `about:home`, marcadores en `/mnt/fat0/bookmarks.cfg`, carga HTTP/HTTPS TLS 1.3, imágenes PNG/BMP con `libfips_gfx`, formularios `GET` y descargas binarias.
  - Integrado en el Menú Inicio, Split Dock (`Navegador`) y Carrusel Horizontal 2.5D.
- **Sonda, Sincronización y Suite E2E (`c_std_userland/v90_web_probe.c`, `test_v90_native_browser.py`):**
  - Sincronizó `uname -r` (`9.0.0-FipSOs`), banners, framebuffer, escritorio y Panel Web a `FipSOs v9.0`.
  - Validado en QEMU SMP (`PROFILE=release`) con `/bin/v90_web_probe.elf`, `/bin/fips_browser.elf --auto-test` y `UsedFr delta = +0 frames`.

### v9.0.1 — Cierre de FipSBrowser y del SDK Web

- DNS coteja la pregunta y el origen de la respuesta UDP. HTTP valida el encuadre y los límites del cuerpo, conserva el estado de cabeceras válidas si falla la lectura y limita la espera de recepción. Las redirecciones entre orígenes omiten las cabeceras adicionales del solicitante y conservan la validación TLS de CA y SAN.
- `libfips_web` normaliza rutas relativas y acota el procesamiento de HTML, CSS y layout. FipSBrowser mantiene el historial y el estado por pestaña y libera las imágenes al navegar, cerrar una pestaña o salir. El cliente de ventanas conserva un símbolo débil `fips_sleep_ms` para los clientes freestanding y permite enlazar la definición de `libfips_c`.
- Sin disco montado, los marcadores duran lo que dure la sesión y las descargas usan `/tmp`. El carrusel conserva su catálogo en un encabezado auxiliar.
- `uname -r` anuncia `9.0.1-FipSOs`. Los banners, el framebuffer, el escritorio y el Panel Web muestran `FipSOs v9.0.1`.
- Verificado con `cargo check` en debug y release con `-D warnings`, compilación C11/C++20 con `-Werror`, e instrumentación ASan/UBSan en el host. Las suites v9.0, v8.9, v8.9.5 y v8.6 pasaron en QEMU SMP con la imagen release y `UsedFr delta = +0 frames`.

### v9.1 — Internet Real Completo + Gestor de Paquetes HTTPS Verificado (`FipSOs v9.1`)

- **TLS 1.3 Completo (`libs/libfips_tls/{aes_gcm,ecdsa_p256}.{h,c}`, `tls13_record.c`, `tls13_client.c`, `x509_verify.{h,c}`, `assets/certs/ca-bundle.pem`):**
  - Implementó **AES-128-GCM** (RFC 5116) y **ECDSA P-256** (`secp256r1` + SHA-256) en C11 puro sin heap, negociando `TLS_AES_128_GCM_SHA256` (`0x1301`) y `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`), `CertificateVerify` `ecdsa_secp256r1_sha256` (`0x0403`), cadenas X.509 intermedias (`leaf -> intermediate -> root`, hasta 4 certificados) y almacén raíz real `/etc/ssl/certs/ca-bundle.pem` en initramfs (con `/mnt/fat0/ca.pem` adicional).
- **`Content-Encoding: gzip` y Autocompletado en `FipSBrowser` (`libs/libfips_gfx/fips_inflate.{h,c}`, `libs/libfips_net/fips_http_gzip.{h,c}`, `fips_http.c`, `cpp_userland/fips_browser_net.cpp`):**
  - Expuso `fips_deflate_inflate` y añadió descompresión `gzip` RFC 1952 con verificación CRC32/ISIZE transparente en `fips_http.c`, autocompletado `https://` en la barra de direcciones, mensajes detallados de error DNS/TCP/TLS y tarjeta de conectividad en `about:home`.
- **Gestor de Paquetes HTTPS + SHA-256 (`/bin/pkg.elf` + Centro de Aplicaciones `cpp_userland/ui_apps.cpp`, `ui_appcenter_pkg.hpp`):**
  - Evolucionó `pkg` (`c_std_userland/pkg_https.{h,c}`, `pkg.c`) con `update`, `list`, `install`, `verify` y `remove` sobre HTTPS TLS 1.3, validando `index.json` y rechazando/eliminando binarios con SHA-256 inválido antes de instalar en `/mnt/fat0/apps/` (con fallback `/mnt/ext2/apps/` y `/tmp/apps/`), integrado en el Centro de Aplicaciones.
- **Sonda, Sincronización y Suite E2E (`c_std_userland/v91_inet_pkg_probe.c`, `test_v91_internet_https_pkg.py`):**
  - Sincronizó `uname -r` (`9.1.0-FipSOs`), banners, framebuffer, escritorio y Panel Web a `FipSOs v9.1`, validando cadena ECDSA P-256 + AES-128-GCM + gzip, navegador y gestor de paquetes HTTPS/SHA-256 en QEMU SMP (`PROFILE=release`) con `UsedFr delta = +0 frames`.

### v9.1.1 — Cierre de TLS 1.3, FipSBrowser y Centro de Aplicaciones

- AES-128-GCM calcula la sustitución AES sin índices dependientes de la clave y aplica límites de longitud y de registros por clave. ECDSA P-256 valida las coordenadas y las longitudes DER antes de operar. La verificación X.509 acota las cadenas a cuatro certificados y cuenta las CA no autoemitidas al aplicar `pathLenConstraint`.
- HTTP valida CRC32 e ISIZE por miembro gzip y aplica el límite a la salida acumulada. FipSBrowser libera las imágenes al cambiar de página, incluso si la nueva URL es inválida, y mantiene el almacenamiento de sesión al arrancar sin disco.
- `pkg` exige HTTPS en cada redirección, resuelve las rutas relativas contra la URL final del índice y comprueba SHA-256 antes de publicar. Cierra y elimina el temporal de `/tmp` si falla la descarga o la verificación. RAM y ext2 publican el binario mediante `rename`. FAT32 usa una copia posterior a la verificación.
- `uname -r` devuelve `9.1.1-FipSOs`. El arranque, el framebuffer, el escritorio y el Panel Web muestran `FipSOs v9.1.1`. QA incluye `v911_host_san` con vectores de AES-GCM y ECDSA P-256, validación de cadena X.509, gzip y el ciclo HTTPS de `pkg` con ASan/UBSan.
- Verificado con `cargo check` en debug y release con `-D warnings`, compilación C11/C++20 con `-Werror` y las suites v9.1, v9.0 y v8.6 en QEMU SMP con la imagen release. El navegador y `pkg` también pasaron sin disco. Todas las mediciones registraron `UsedFr delta = +0 frames`.

### v9.2 — Multimedia Nativa, Mezclador Intel HDA, Gamepad USB HID `/dev/js0` y Emulador Game Boy DMG-01 (`FipSOs v9.2`)

- **Mezclador de Audio Intel HDA en `/dev/dsp` (`ostd/src/bus/intel_hda_pcm.rs`, `linux_abi/src/vfs/audio_dev.rs`, `devfs_sysfs.rs`):**
  - Añadió control de volumen (`0..=100`, defecto `100`) y silencio (*mute*, defecto `false`) vía `FIPSOS_IOCTL_AUDIO_GET_VOL`, `FIPSOS_IOCTL_AUDIO_SET_VOL` y `FIPSOS_IOCTL_AUDIO_SET_MUTE` con escalado entero sin desbordamiento sobre muestras PCM S16LE antes de DMA, manteniendo 100% compatibilidad con `/bin/beep` y `test_v85_desktop_pty_hda.py` y exponiendo `vol=..., mute=...` en `/sys/fipsos/hwmon`.
- **Gamepad USB HID en `xHCI` + `/dev/js0` (`ostd/src/bus/usb/hid_gamepad.rs`, `xhci_enum.rs`, `xhci.rs`, `linux_abi/src/vfs/gamepad_dev.rs`):**
  - Extendió la enumeración y despacho `xHCI` HID para reconocer interfaces de mando/joystick no-boot manteniendo intacto el teclado/ratón USB de `test_v79`, exponiendo `/dev/js0` (lectura no bloqueante de 16 bytes + `FIPSOS_IOCTL_JS_GET_CAPS` y `FIPSOS_IOCTL_JS_INJECT_TEST` con validación estricta).
- **SDK Multimedia + Apps Nativas (`libs/libfips_media/`, `cpp_userland/fips_player.cpp`, `cpp_userland/fips_imgview.cpp`):**
  - Implementó decodificador WAV RIFF/PCM (8/16-bit, mono/estéreo, remuestreo lineal a 48 kHz estéreo) y pista demo sintetizada en `libfips_media.a`, el reproductor gráfico `/bin/fips_player.elf` y el visor PNG/BMP con zoom y desplazamiento `/bin/fips_imgview.elf`.
- **Emulador Game Boy DMG-01 + ROM Homebrew (`libs/libfips_gb/`, `tools/build_homebrew_gb.py`, `cpp_userland/fips_emu.cpp`):**
  - Implementó núcleo DMG-01 completo en C11 puro (CPU Sharp SM83 + prefijo `0xCB`, MMU + MBC1 + Timer + Joypad + DMA OAM, PPU scanline 160×144, APU CH1/CH2/CH4 48 kHz) en `libfips_gb.a`, ROM homebrew jugable `/usr/share/roms/fips_pong.gb` y frontend gráfico `/bin/fips_emu.elf` con soporte `/dev/js0` + teclado, integrados en Split Dock, Carrusel 2.5D y Menú Inicio.
- **Sonda, Sincronización y Suite E2E (`c_std_userland/v92_media_emu_probe.c`, `test_v92_media_gamepad_emu.py`):**
  - Sincronizó `uname -r` (`9.2.0-FipSOs`), banners, framebuffer, escritorio y Panel Web a `FipSOs v9.2`, verificando en QEMU SMP (`PROFILE=release`) `/bin/v92_media_emu_probe.elf`, `--auto-test` de las 3 apps multimedia/emulador, `test_v85` y `test_v79` con `UsedFr delta = +0 frames`.

### v9.2.1 — Cierre de multimedia, gamepad USB y Game Boy

- El mezclador Intel HDA toma una lectura coherente de volumen y silencio por bloque DMA. `/dev/dsp` valida tramas estéreo S16LE completas y los `ioctl` de audio y gamepad comprueban el modo de acceso del descriptor. La inyección de prueba en `/dev/js0` exige la capacidad `sys_boot`.
- xHCI comprueba la colección de aplicación Joystick o Gamepad en el descriptor HID. El decodificador admite los formatos fijos de dos o cuatro ejes sin identificador de informe. La suite de QEMU comprueba el ABI de `/dev/js0` mediante inyección y la enumeración USB mediante teclado y ratón.
- `libfips_media` valida los tamaños RIFF, el relleno y la alineación de tramas PCM. La ruta acotada del reproductor conserva la fase exacta al remuestrear a 48 kHz. El reproductor, el visor y el emulador rechazan archivos explícitos inválidos y conservan sus demos integradas cuando se abren sin argumentos.
- `libfips_gb` valida geometría y sumas de comprobación al cargar ROM, aplica los bancos MBC1 y corrige el orden de sprites, la señal STAT y las transiciones de interrupción del SM83. El audio conserva la fracción de reloj al generar muestras a 48 kHz. La PPU sigue operando por líneas y la RAM de cartucho se conserva durante la sesión.
- `uname -r` devuelve `9.2.1-FipSOs`. El arranque, el framebuffer, el escritorio y el Panel Web muestran `FipSOs v9.2.1`. `v921_host_san` integra en QA pruebas WAV, SM83, MMU, PPU, APU y carga de ROM bajo ASan/UBSan.
- Verificado con `cargo check` en debug y release con `-D warnings`, compilación C11/C++20 con `-Werror` y las suites v9.2, v8.5 y v7.9 en QEMU SMP con la imagen release. Todas las mediciones dieron `UsedFr delta = +0 frames`, incluido el rechazo de archivos inválidos y el cierre de las tres aplicaciones gráficas sin disco.

### v9.3 — Conectividad Real VirtualBox/Bare-Metal, Ruteo IPv4 Externo y Entorno Nativo `fips-cc` (`FipSOs v9.3`)

- **Driver `e1000`/`e1000e` Endurecido y Modular (`ostd/src/net/e1000.rs`, `e1000/init.rs`, `e1000/tx_rx.rs`):**
  - Modularizó la inicialización PCI/DMA y el anillo TX/RX (`64` RX / `32` TX), añadiendo reset limpio (`CTRL.RST`), verificación `PCI BusMaster + MemorySpace`, lectura de MAC en `RAL0/RAH0`/EEPROM, `RCTL` sin modo promiscuo (`EN | BAM | SECRC`), `TXDCTL` writeback inmediato en `e1000e`, recuperación de descriptores `DD` atascados y drenaje RX resistente a ráfagas de 500+ tramas con contadores `tx_drops`/`rx_drops`.
- **Ruteo IPv4 Unificado por Gateway, DHCPv4 RFC 2131 y DNS `CNAME -> A` (`ostd/src/net/route.rs`, `dhcp/`, `dns.rs`, `libs/libfips_net/`):**
  - Extrajo `resolve_next_hop` y `resolve_route` con 3 reintentos ARP y drenaje activo de 64 tramas; añadió soporte multi-DNS (`dns2`) en `NetConfig`, `/etc/resolv.conf` y `/sys/fipsos/net`; implementó seguimiento `CNAME -> A` en kernel y `libfips_net` (`fips_dns_resolve_ex`), fallback a `1.1.1.1`/`8.8.8.8` cuando hay gateway operativo, y códigos diferenciados `FIPS_HTTP_ERR_NET_ROUTE`, `FIPS_HTTP_ERR_DNS_TIMEOUT` y `FIPS_HTTP_ERR_DNS_NXDOMAIN` en `FipSBrowser`.
- **Diagnóstico `netcfg diag` y Entorno Nativo `fips-cc` (`c_std_userland/sh/sh_netdiag.c`, `fips_cc.c`, `tcc_sysroot/`, `cpp_userland/fips_editor_run.hpp`):**
  - Añadió `netcfg diag [dominio] [puerto]` (interfaz, IP/GW/DNS, ARP+ICMP al gateway, DNS `CNAME -> A`, TCP/TLS) y tarjeta detallada en `about:home`.
  - Instaló headers `/usr/include/fipsos/*.h`, `libfips_sdk.a`, `/usr/share/examples/hello_sdk.c`, `/bin/fips-cc` y atajo/botón `Run F5` en `fips_editor.elf`.
- **Sincronización y Suite E2E (`test_v93_real_net_dev_env.py`):**
  - Sincronizó `uname -r` (`9.3.0-FipSOs`) y todas las vistas a `FipSOs v9.3`, validando `e1000` con router L2 virtual (`CNAME -> A` hacia IP externa + ráfaga 60+ tramas), `e1000e` con HTTPS externo y compilación nativa `fips-cc` con `UsedFr delta = +0 frames`.

### v9.3.1 — Cierre de red y entorno nativo

- El HAL distingue `e1000` de `e1000e` por ID PCI. Tras `CTRL.RST`, el driver activa `CTRL.SLU` y consulta `STATUS.LU` en vivo. DHCPv4 espera hasta tres segundos por el enlace y dispone después de su propio plazo de reintentos DORA antes de aplicar el fallback.
- `/sys/fipsos/net` captura los contadores DMA al abrirse. `netcfg diag` muestra esa instantánea y distingue contadores ausentes de valores cero. El enrutador valida los destinos directos, el broadcast y el gateway. Los resolutores DNS siguen la cadena de propietarios `CNAME → A` y descartan registros ajenos al nombre consultado.
- `fips-cc` transfiere el proceso a TCC conservando su código de salida. F5 compila el documento del editor, captura la salida y limpia los archivos temporales de la ejecución. En VirtualBox NAT con el 82540EM (`8086:100e`) se verificaron enlace UP, concesión DHCP, incremento de TX/RX, DNS, TCP y la ejecución de `hello_sdk.c` por CLI y F5 sin disco.
- `uname -r` devuelve `9.3.1-FipSOs`. El arranque, el framebuffer, el escritorio y el Panel Web muestran `FipSOs v9.3.1`. QA incorpora `v931_host_san` para ruteo, DNS y URL. Las suites v9.3, v9.1 y v8.2 pasaron en QEMU SMP con la imagen release y `UsedFr delta = +0 frames`.

### v9.4 — Instalador Real en Disco (GPT + FAT32 ESP + ext2 + Limine Híbrido UEFI/BIOS) y Arranque Propio sin ISO

- **Exportación Read-Only Zero-Copy de Artefactos de Arranque (`ostd/src/boot.rs`, `linux_abi/src/vfs/boot_media.rs`):**
  - Expuso directamente desde la memoria HHDM de Limine (`ExecutableFileRequest` y `ModuleRequest`) los nodos solo lectura `/sys/fipsos/boot/kernel.elf` y `/sys/fipsos/boot/initramfs.tar` (`Vmo::from_static_slice`, cero duplicación en `initramfs.tar` y cero copias en heap) junto con `/sys/fipsos/disks` e `ioctl(BLKRRPART)` para reescanear particiones GPT tras formateo.
  - Empaquetó en `/usr/share/boot/` únicamente los binarios compactos de Limine (`BOOTX64.EFI`, `limine-bios.sys`, `limine-bios-hdd.bin` y plantilla `limine.conf`), manteniendo la ISO compacta.
- **Instalador Real en Disco CLI (`/bin/fips_install.elf`: `c_std_userland/installer/`):**
  - Implementó detección e inspección (`--list`), simulación segura (`--dry-run`), confirmación obligatoria salvo `--yes`, particionado GPT + Protective MBR con CRC32 exacto (ESP FAT32 de 48 MiB con GUID EFI `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` + partición `ext2` persistente `0FC63DAF-8483-4772-8E79-3D69D8477DE4`), formateo FAT32 ESP LFN/SFN con copia por bloques y verificación CRC32, instalación BIOS híbrida de Limine sobre MBR/GPT (`limine-bios-hdd.bin`) y formateo `ext2` con `/home/user/hello_sdk.c` y `/etc/fipsos-release`.
- **Modo Disco Instalado Persistente y Asistente Gráfico (`/bin/fips_installer_ui.elf`):**
  - Detecta `fipsos.root=installed` o marcadores en disco para registrar `BOOT_MODE=INSTALLED` en `/sys/fipsos/hwmon` y el banner de arranque, enlazar `/home` -> `/mnt/ext2/home` y priorizar `/mnt/ext2` para `fipsos.cfg`, marcadores de `FipSBrowser` y carrusel.
  - Añadió la app gráfica `/bin/fips_installer_ui.elf` (`cpp_userland/fips_installer_ui.cpp`) integrada en `/etc/fipsos/apps.conf` y Carrusel 2.5D con barra de progreso en 5 etapas y `--auto-test`.
- **Sincronización `9.4.0-FipSOs` y Suite E2E sin ISO (`test_v94_disk_installer.py`):**
  - Sincronizó `uname -r` (`9.4.0-FipSOs`), banners, framebuffer, escritorio y Panel Web a `FipSOs v9.4`, verificando instalación completa en disco vacío de 128 MiB, arranque en frío **sin ISO** en BIOS y UEFI OVMF, compilación y persistencia con `fips-cc` tras reinicio y `UsedFr delta = +0 frames`.


### v9.4.1 — Auditoría del instalador y del arranque desde disco

- El instalador comprueba los artefactos antes de escribir. Calcula el tamaño de la ESP con el redondeo por clúster, las dos tablas FAT32, los directorios y 2 MiB de espacio libre. La ESP parte de 64 MiB para discos de 128 MiB o más y crece según los artefactos disponibles. Los discos menores conservan el mínimo de 48 MiB para la ESP cuando el plan completo cabe.
- GPT conserva las 128 entradas en ambas copias con CRC32 y usa identificadores únicos por instalación. Limine escribe la segunda etapa BIOS en el espacio reservado entre la tabla GPT primaria y la ESP. El ext2 persistente empieza alineado a 1 MiB y contiene copias dispersas del superbloque. Por el límite actual del controlador ext2, los discos con más de 16 GiB disponibles para datos dejan el excedente sin particionar.
- La ISO conserva el modo LIVE aunque haya un disco instalado conectado. El menú instalado declara el modo INSTALLED y, cuando Limine aporta el UUID GPT, se montan la ESP y el ext2 de ese disco. BLKRRPART comprueba el descriptor del disco completo y actualiza su registro de particiones tras sincronizar e invalidar la caché. AHCI verifica la cantidad transferida y conserva el búfer DMA mientras un comando tardío siga activo.
- El asistente valida la selección, borra la confirmación al cambiar de disco y muestra las cinco etapas leyendo el progreso sin bloquear. El cierre cancela la simulación y espera el resultado si ya hay una escritura en curso.
- Los banners, el framebuffer, el escritorio, el Panel Web, Limine y uname se sincronizaron a FipSOs v9.4.1. La suite de host v941_host_san pasó ASan, UBSan y e2fsck. En QEMU SMP, la imagen release instaló en discos de 128 MiB y 3 GiB y arrancó ambos sin ISO por BIOS y UEFI OVMF. El instalador y la regresión de splash, persistencia e ICMP registraron UsedFr delta = +0 frames en todas sus mediciones.

### v9.5 — Identidad visual unificada, portapapeles IPC de 16 KiB y puente Linux `/dev/fb0` y `/dev/input/event0..1`

- **Identidad Visual Unificada, Lanzador con Búsqueda en Vivo y Explorador de Escritorio (`cpp_userland/ui_theme.hpp`, `ui_launcher_search.{hpp,cpp}`, `ui_explorer_sidebar.{hpp,cpp}`):**
  - Introdujo la guía de diseño compartida `ui_theme.hpp` (jerarquía oscura coherente, radios uniformes, estados *hover*/activo y tipografía uniforme) aplicada de forma consistente en ventanas (`ui_wm.cpp`), lanzador y explorador.
  - Sustituyó la vista mezclada anterior por un lanzador unificado centrado con barra de búsqueda enfocada automáticamente al pulsar el logo o `Super`, filtrado instantáneo por nombre/categoría (`Todos`, `Sistema`, `Dev`, `Red`, `Media`), navegación completa por teclado (`Flechas`, `Enter`, `Backspace`, `Esc`) y ratón, y trazas diagnósticas `[ui_launcher] filter=...`.
  - Rediseñó el explorador (`ui_explorer.cpp` + `ui_explorer_sidebar.cpp`) como gestor de archivos de escritorio real con barra lateral de ubicaciones (`Inicio /home/user`, `Disco /mnt/ext2`, `ESP /mnt/fat0`, `USB /mnt/usb0`, `Temp /tmp`, `Ejemplos /usr/share/examples`), *breadcrumbs* interactivos, botón `Subir`, tabla de archivos con tamaño real y asociación por extensión hacia `fips_editor` (`.c`/`.h`/`.txt`/`.cfg`), `fips_imgview` (`.png`/`.bmp`), `fips_player` (`.wav`) y `fips_emu` (`.gb`).
- **Portapapeles IPC Global Real de 16 KiB (`libs/libfipsos`, `ui_clipboard.hpp`, `ui_ipc_proto.cpp`):**
  - Amplió el búfer estático IPC a `16 KiB` (`FIPS_WM_CLIP_MAX = 16384U`, `FIPS_WM_MSG_MAX = 16448U`, `MAX_IPC_MSG_DATA = 20480`) bajo `FIPS_IPC_CLIPBOARD_SET` / `FIPS_IPC_CLIPBOARD_GET`, exponiendo `fips_clipboard_set(text, len)` / `fips_clipboard_get(out, cap)` sin romper la API C de 3 argumentos.
  - Integró copia y pegado real entre aplicaciones: `fips_editor.cpp` (`Ctrl+C`/`Ctrl+V`), `ui_pty_term.cpp` / `ui_terminal.cpp` (`Ctrl+Shift+C`/`Ctrl+Shift+V` preservando `Ctrl+C` como `SIGINT`) y `fips_browser.cpp` (`Ctrl+C`/`Ctrl+V`), con trazas `[ui_clipboard] set len=...` y `[ui_clipboard] get len=...`.
- **Puente Estándar Linux `/dev/fb0` y `/dev/input/event0..1` para el Volumen 10 (`ostd`, `linux_abi/src/vfs/{fb_dev,input_dev}.rs`):**
  - Expuso `/dev/fb0` con `FBIOGET_VSCREENINFO` (`160 B`), `FBIOGET_FSCREENINFO` (`80 B`, `id="FipSOs-FB"`), `read`/`write`/`lseek` acotados y `mmap(MAP_SHARED)` directo sobre la VRAM física etiquetado con `PTE_MMIO` (`1 << 53`) en `ostd/src/mm/vm_space/`, garantizando `UsedFr delta = +0 frames` al hacer `munmap` o cerrar procesos, mientras el compositor usa `FB_IOCTL_MAP_BACKBUF`.
  - Implementó `ostd/src/arch/x86_64/input_events.rs` y `/dev/input/event0` (teclado) + `/dev/input/event1` (ratón) con anillos estáticos de 256 eventos `struct input_event` (`24 B`) sin heap, traducción completa de PS/2 Set 1 y USB HID a códigos Linux `KEY_*` con pulsación (`1`), repetición (`2`) y liberación real (`0`), `EV_SYN/SYN_REPORT`, `O_NONBLOCK` (`-EAGAIN`), `poll`/`epoll` (`POLLIN`) e ioctls `EVIOCGVERSION`, `EVIOCGID`, `EVIOCGNAME` y `EVIOCGBIT`.
- La sonda `/bin/v95_linux_bridge_probe.elf` amplió la cobertura de QEMU SMP a los nuevos nodos de dispositivo. La versión de implementación `9.5.0-FipSOs` pasó la prueba del puente Linux y del escritorio, junto con las regresiones de PTY, HDA y Split Dock, con `UsedFr delta = +0 frames`.

### v9.5.1 — Cierre oficial del Volumen 9

- El puente de framebuffer conserva la propiedad de las páginas de VRAM durante `fork`, `mprotect`, `munmap` y la salida del proceso. Evdev incorpora seguimiento por apertura, señalización de pérdida de eventos y comprobaciones de ABI y disponibilidad para `poll` y `epoll`.
- El mapeo de VRAM admite `MAP_SHARED` sin dirección fija. Con `PROT_NONE`, el gestor de memoria virtual actual deja la página legible.
- El portapapeles conserva su capacidad de 16 KiB. El lanzador permite recorrer todos los resultados con teclado y abrir archivos recientes mediante las asociaciones del explorador. Las ubicaciones del initramfs siguen disponibles sin disco.
- `uname -r` devuelve `9.5.1-FipSOs`. Los banners, el framebuffer, el escritorio, el Panel Web, el instalador y ambos menús de Limine muestran la versión de cierre.
- `v951_host_san` se integra en `tools/run_qa.sh` y cubre los tamaños y offsets de ABI, el filtrado y la navegación del lanzador, las utilidades de tema y formato y los límites del portapapeles.
- Pasaron `cargo check` en debug y release con `-D warnings`, la imagen release con C11/C++20 bajo `-Werror` y las siete suites de host con ASan/UBSan, incluida la verificación de ext2 con `e2fsck`.
- En QEMU SMP, el puente Linux y el escritorio sin disco, la regresión de PTY/HDA y las dos fases de Split Dock registraron `UsedFr delta = +0 frames`. La sonda del puente intercambió los 16 KiB completos por un canal IPC.

### v9.6 — Navegador Gráfico Real de Alpine (`netsurf-framebuffer`) sobre `/dev/fb0`, `/dev/input` y OpenSSL 3

- **Endurecimiento del ABI gráfico, VT, entrada y red Linux (`ostd/`, `linux_abi/`):**
  - Extendió `/dev/fb0` con `FBIOPUT_VSCREENINFO` (`0x4601`, validando resolución/bpp compatibles y ajustando sin romper VRAM) y `FBIOPAN_DISPLAY` (`0x4606`), más `FIONBIO` (`0x5421`) sobre descriptores abiertos en `fs_ioctl.rs`.
  - Añadió gestión de modo gráfico VT en consola (`VT_GRAPHICS_MODE`/`VT_GRAPHICS_OWNER` en `ostd/src/fb_console/dma.rs`, inhibición del cursor/pulso de texto en modo gráfico y liberación automática en `reclaim_dead_process_fds`) junto a `KDSETMODE` (`0x4B3A`, validado con `CAP_RAW_FB`), `KDGETMODE` (`0x4B3B`), `KDGKBMODE` (`0x4B44`), `KDSKBMODE` (`0x4B45`) y `VT_GETSTATE` (`0x5603`) en `tty_sys.rs` sobre `/dev/tty`, `/dev/tty0` y `/dev/tty1`.
  - Expuso `/dev/input/mice` (`MiceRing` PS/2 de 3 bytes con signo Y invertido en `ostd/src/arch/x86_64/input_events.rs` + `InputFile` en `linux_abi/src/vfs/input_dev.rs`), con soporte completo para `O_NONBLOCK` (`-EAGAIN`), sondas de escritura PS/2 y readiness `poll`/`epoll` (`POLLIN`).
  - Añadió acceso controlado `--fb` (`allow_fb_devices` en `container.rs` / `container_runtime.rs`, remapeo en `links.rs`) para exponer `/dev/fb0` y `/dev/input/*` dentro de contenedores autorizados con `CAP_RAW_FB`, manteniendo intacto el aislamiento por defecto; actualizó `sync_container_resolv_conf` para reflejar el DNS activo del host.
  - Endureció red y compatibilidad `musl`/`libcurl`/OpenSSL 3 con `MSG_PEEK` (`0x02`) en TCP Wire y loopback, `TCP_NODELAY`/`SO_KEEPALIVE`/`SO_REUSEADDR`/`SO_ERROR` sin ruido en serial, `-ENOTCONN`/`-ENOTSOCK` en `getpeername`, `select` normalizado con `-EINTR` y sondeo hardware, y relojes POSIX `0..=7` en `clock_gettime`.
- **Empaquetado reproducible fuera de Git y puente SDL 1.2 (`tools/stage_alpine_netsurf.py`, `c_std_userland/sdl12_fbdev.c`):**
  - `tools/stage_alpine_netsurf.py` descarga y cachea en `build/cache/alpine_netsurf/` (fuera de Git) Alpine `3.24.4` minirootfs y el cierre oficial de 23 paquetes de `netsurf-framebuffer` + `ca-certificates-bundle`, generando la imagen GPT + ext2 `build/v96_netsurf_disk.img` (verificada con `e2fsck -fn`) vía `make netsurf_disk`.
  - Como el paquete upstream de Alpine compila `libnsfb` con `ram`, `sdl` y `wld` (y `sdl2` de Alpine no incluye soporte `/dev/fb0`), `c_std_userland/sdl12_fbdev.c` provee una librería compartida `libSDL-1.2.so.0` sin dependencias (`-nostdlib -Werror`, instalada únicamente dentro del rootfs en `/opt/fipsos/lib/`) implementando las 14 primitivas SDL 1.2 importadas por `/usr/bin/netsurf-fb` directamente sobre `/dev/fb0`, `/dev/tty0`, `/dev/input/event0` y `/dev/input/mice`.
- **Traspaso limpio Escritorio <-> `/dev/fb0` y Lanzador `/bin/fips_netsurf.elf`:**
  - `cpp_userland/ui_fb_handover.hpp` suspende el compositor durante la ejecución de clientes fullscreen con `CAP_RAW_FB`, espera su terminación por `sys_wait4`, drena teclas residuales, resincroniza el puntero y fuerza un `compose_all_to_backbuf()` + `flip_full()`.
  - `c_std_userland/netsurf_launcher.c` (`/bin/fips_netsurf.elf`) localiza `/mnt/ext2/containers/alpine_netsurf-rootfs` (o `/mnt/usb0/...`), sincroniza DNS, CA y geometría de `/dev/fb0`, registra **NetSurf (Linux)** en `etc/fipsos/apps.conf` (categoría `Red`) y muestra guía limpia si falta el disco.
- **Sincronización `9.6.0-FipSOs` y suite E2E `test_v96_alpine_netsurf.py`:**
  - Actualizada toda la identidad activa a `9.6.0-FipSOs` / `FipSOs v9.6.0`. En QEMU SMP (`PROFILE=release`) contra servidor HTTPS ECDSA P-384 con HTML5/CSS y PNG reales, NetSurf sin modificar (`Mozilla/5.0 (FipSOs) NetSurf/3.11`) renderizó contenido completo sobre `/dev/fb0` tanto desde TTY como mediante traspaso desde Split Dock, restaurando el escritorio intacto y validando salida sin disco con `UsedFr delta = +0 frames`.

### v9.6.1 — Auditoría del puente gráfico y de red para Alpine NetSurf

- La consola serializa el cambio a modo gráfico y la restauración del texto y del cursor al terminar el propietario del VT o sustituir su ejecutable. El traspaso del escritorio actualiza el estado de la entrada y recompone el framebuffer al recuperar el control. Los ioctls de cambio de modo y de ventana de framebuffer exigen `CAP_RAW_FB`.
- `/dev/input/mice` admite lecturas parciales sin perder la alineación de paquetes, mantiene la disponibilidad hasta agotar los bytes pendientes y satura los desplazamientos con signo. La ABI de red conserva los datos al usar `MSG_PEEK`, valida los tamaños de las opciones y direcciones de socket y devuelve `EINTR` al interrumpir `select`.
- Los contenedores exponen el framebuffer y los dispositivos de entrada al solicitar `--fb` con `CAP_RAW_FB`. El proceso debe liberar los mapeos activos de VRAM y tener un espacio de direcciones exclusivo antes de retirar la capacidad dentro de un contenedor. El puente SDL 1.2 comparte con `v961_host_san` las rutinas de conversión, recorte y entrada. La suite también prueba el analizador de opciones del lanzador NetSurf y se ejecuta desde `tools/run_qa.sh`.
- La preparación del rootfs confina la extracción de los archivos Alpine al árbol de trabajo y escribe las copias primaria y de respaldo de GPT. La imagen, la caché y los paquetes descargados permanecen bajo `build/`.
- `uname -r` devuelve `9.6.1-FipSOs`. Los banners de arranque, la franja del framebuffer, el escritorio, el Panel Web, el instalador y ambos menús de Limine muestran la versión de cierre.
- Pasaron `cargo check` en debug y release con `-D warnings`, la compilación del USB release con C11/C++20 bajo `-Werror` y las ocho suites host con ASan/UBSan. `e2fsck -fn` verificó el ext2 del disco NetSurf. Las regresiones v96, v95 y v88 registraron `UsedFr delta = +0 frames` en QEMU SMP.

### v9.7 — Saneamiento de Cimientos Bloque 1: Frontera Ring 0/3, ISRs No Bloqueantes y Seguridad de Capas 1–2

- **Frontera Ring 3 <-> Ring 0, Alineación AP y Soundness `ostd` (`L0-11`, `L0-12`, `L0-14`, `L0-29`, `L0-30`, `L0-31`):**
  - Añadidos `DF` (`0x0400`) y `NT` (`0x4000`) a `SYSCALL_RFLAGS_MASK` (`0x0004_4700`) e insertado `cld` en `__fipsos_syscall_entry`, `__isr_common_exception` y todos los stubs IRQ/IPI (`trap.s`, `idt.rs`, `irq.rs`). `trap.s` valida `(user_rip >> 47) == 0` antes de `sysretq` (desviando targets no canónicos a `__ostd_invalid_sysret`), sanea `user_rflags` y habilita `sti`/`cli` alrededor de `__ostd_syscall_dispatch`.
  - Corregido `ap_entry` en `smp.rs` eliminando el `push 0` desalineador (`RSP % 16 == 8`), y corregido el vector 13 (`#GP`) en `ostd/c_src/panic_decoder.c` de `-13` (`SIGPIPE`) a `-11` (`SIGSEGV`).
  - Endurecido `ostd::ipc` con `Arc<DmaBuffer>` propietario, acotamiento de drenaje a `VMO_RING_QUEUE_DEPTH` (32), comprobación `checked_add(2048 + off + len <= ring_len)`, accesos volátiles/atómicos sin referencias `&T`/`&[u8]` ni aritmética x87/SSE sobre anillos compartidos y liberación de `REGISTERED_RINGS` antes de `net::snapshot()`. Restringidos `wrmsr_safe`, `register_user_region`, `set_user_fs_base` a `pub(crate)` y compuerta `userland` + validación CPL/NUL en `ostd::user`.
- **ISRs No Bloqueantes, `SpinLock` por CPU y `OpenInode::drop` Seguro (`L0-13`, `L0-15`, `L12-12`):**
  - `SpinLock` (`ostd/src/sync.rs` + `CpuLocal` en `user_ctx.rs`) guarda y restaura `IF` únicamente en transiciones por CPU `0 -> 1` y `1 -> 0`; `force_unlock_in_panic` se limita a ruta terminal de pánico y `IoMutex` valida contexto fuera de IRQ.
  - Dividido `scheduler/preempt.rs` en `preempt.rs` + `reap.rs` (y `syscall.rs` en `syscall.rs` + `user_ctx.rs`): `on_timer_preempt_ring3`, `wake_expired_waiters` y `__rust_resched_ipi_handler` operan libres de locks bloqueantes y `tlb::shootdown_tlb`, conmutando `CR3` con `switch_cr3_irq_safe` y difiriendo señales, `sleep::finish`, liberación de frames `FutexWord` y teardown fatal a `__rust_finish_return_to_user` (`IF=1`) / `drain_deferred_work`.
  - En `linux_abi/src/vfs/fd_table.rs` y `ext2/open_inode.rs`, los `VfsDeviceNode` se destruyen fuera de `PROCESS_FD_MAP.lock()` y `OpenInode::drop` difiere el unlink cuando la profundidad `SpinLock`/IRQ es distinta de cero, drenado por hook en `drain_deferred_work`.
- **Blindaje de Capas 1–2 (`L12-23`, `L12-02`, `L12-25`, `L12-15`, `L12-31` parcial):**
  - `httpd_bg/request.rs` y `web_panel_api/auth.rs` exigen `is_authorized(headers)` (`401 Unauthorized`) para `POST /upload` y `GET /<archivo>` (solo `/`, `/index.html` y `/favicon.ico` públicos), decodifican percent-encoding antes de validar `".."` / traversal y reportan la política viva `fw.default_allow`.
  - Dividido `vfs/ioctl.rs` en `ioctl.rs` + `ioctl_host.rs` + `ioctl_media.rs` y `vfs/ops.rs` en `ops_open.rs` + `ops_io.rs`; eliminados los fallbacks a `GLOBAL_VFS.devices` en `vfs/ioctl.rs`, `fs_ioctl.rs` y `epoll.rs`; retorno `-ENOTTY (-25)` por defecto ante ioctls desconocidos; restringidos ioctls administrativos a `/dev/fipsos_ctl` con `check_host_admin(...)` (actualizando utilidades host C/C++ y `bootcfg_ctl`, `netcfg_ctl`, `firewall_ctl`, `setsockopt(0x4648)`, `container_ctl`, `container_img`).
  - Rechazado `O_TRUNC` sin modo escritura ni `Rights::WRITE`, usando handles duplicados solo-lectura en `seed_container_images` y `clone_vfs_rootfs_zerocopy`.
- **Verificación y Sonda `/bin/v97_hardening_probe.elf`:**
  - Actualizada toda la identidad activa a `9.7.0-FipSOs` (`uname -r`, Limine, Panel Web, escritorio) y añadida la suite QEMU SMP `test_v97_security_ring0_hardening.py` validando `DF=1`, `#GP -> SIGSEGV (11)`, `-ENOTTY`, `ext2` unlink-while-open, auth de `httpd_bg` y aislamiento de contenedores Alpine/base con `UsedFr delta = +0 frames`.

### v9.7.1 — Cierre del saneamiento de cimientos, bloque 1

- **Retorno a Ring 3.** El despachador valida RIP y RSP antes de guardar un contexto para fork o espera. Los retornos desde señales y cambios de tarea usan la misma máscara de RFLAGS que SYSRET. La recuperación de un fallo libera el contexto del padre antes del salto sin retorno. Al volver al llamador del kernel se restaura su IF. El diagnóstico de arranque comprueba la liberación de dos bloqueos fuera de orden en el BSP y en los AP.
- **Interrupciones y memoria.** IRQ1 e IRQ12 avisan al consumidor PS/2 mediante una marca atómica. Si se llena la cola de futex, el hilo conserva la referencia al marco hasta que se pueda procesar. El último cierre de un inodo ext2 marca su contador a cero y el drenaje diferido completa el unlink bajo el bloqueo del sistema de archivos.
- **IPC y aplicaciones.** El procesamiento de vértices rechaza longitudes incompletas o excesivas y redondea los subnormales una sola vez. El cliente Rust escribe los píxeles compartidos sin construir una referencia exclusiva al framebuffer.
- **Aislamiento.** El Panel Web rechaza codificación inválida, controles y rutas con doble codificación. El contador de fallos se reinicia al vencer el bloqueo. La clonación de archivos protegidos exige una copia de solo lectura del handle. Epoll comprueba la tabla local incluso para descriptores estándar y rechaza alias de la propia instancia.
- **Verificación.** `v971_host_san` comprueba los 32 vectores de excepción, incluido `#GP → -11`, los límites del diagnóstico, la copia de la sonda y el cliente de control de `perf`. La sonda SMP cubre el último byte del anillo y compara el cálculo entero con resultados binarios de precisión simple.
- **Resultados del cierre.** Pasaron los dos perfiles de `cargo check` con `-D warnings`, la compilación USB release y las nueve suites host con ASan/UBSan. En QEMU SMP, v9.7, v9.6, v8.7, v8.5, v8.3 y v7.7 registraron `UsedFr delta = +0 frames`. En el arranque sin COM1 se mide una vez registrada la shell. La prueba del escritorio lee el número de aplicaciones del manifiesto y comprueba el rechazo de perfiles inválidos por serie.

### FipSOs v9.8 — Saneamiento de Cimientos Bloque 2: Coherencia de Memoria Física/Virtual sin Fugas, `PROT_NONE`, CoW SMP, Cuarentena Drenable, `page_cache` y FDs POSIX por Proceso

- **Memoria física, Heap del kernel y Cuarentena TLB drenable (`L0-04`, `L0-06`, `L0-08` en `ostd/src/mm/`):**
  - `FrameAllocator` (`frame.rs`) rechaza defensivamente cualquier intento de liberar marcos reservados/kernel (`refcount == 0`) o ya libres sin corromper el bitmap ni `free_frames`, migra refcounts de `AtomicU16` a `AtomicU32` con bucle CAS sin desbordamiento silencioso en `inc_ref`, alinea `entry.base` hacia arriba a `PAGE_SIZE`, confina metadatos estrictamente a `>= 1 MiB` y elimina el truncado rígido de 32 GiB dimensionando dinámicamente el mapa físico Limine.
  - `FreeListHeap` / `LockedHeap` (`heap.rs`) guarda un encabezado `AllocHeader` con inicio y tamaño real del chunk para recuperar íntegras las colas `< MIN_BLOCK_SIZE` (0 fugas de 8 bytes y coalescencia completa), incorpora crecimiento adaptable descendente (`2 MiB -> 256 KiB -> 64 KiB -> max(4 KiB, needed)`) y encapsula el bloqueo en un guard RAII con `Drop`.
  - `ostd::mm::vm_space::tlb` sustituye el abandono permanente en `quarantine_frame` por una cola acotada drenable de 256 entradas con generaciones monótonas de 64 bits por CPU (`ack_gen[cpu] >= req_gen`), actualizando los shootdowns pendientes a invalidación global en todas las CPUs y drenando los marcos tanto en el siguiente shootdown exitoso como desde `reap::drain_deferred_work`.
- **CoW SMP, `PROT_NONE`, `MAP_FIXED`, MMIO Higher-Half y Teardown Diferido (`L0-01`, `L0-02`, `L0-03`, `L0-05`, `L0-07`, `L0-09` en `ostd/src/mm/vm_space/`):**
  - Modularizado `vm_space/mod.rs` extrayendo `brk.rs` y `uaccess.rs`. En `cow_fault.rs`, `resolve_cow_page_locked` devuelve `CowChange::AlreadyWritable` con `flush_local_page` cuando otro hilo ya promovió la página (eliminando `SIGSEGV` espurios en SMP) y preserva `PTE_NX_BIT`, `PTE_CAP_NX` y bits de caché (`PWT`/`PCD`/`PAT`). `cloning.rs` actualiza las PTEs del padre por CAS atómico preservando bits A/D y completa `tlb::shootdown_tlb` del padre antes de registrar el `ProcessVmSpace` hijo.
  - `UserVmRegion` y `protect_user_segment` incorporan `readable: bool` y soporte real de `PROT_NONE` (`PTE_PRESENT = 0` + bit software `PTE_PROT_NONE`, bit 54 para no colisionar con `PTE_SHARED` en bit 10), resolviendo CoW y aplicando permisos dentro de una única sección crítica `COW_PAGE_LOCK` y liberando limpiamente páginas `PROT_NONE` en `munmap`/exit (`UsedFr delta = +0`).
  - `map_user_pages_with_preserve` ejecuta rollback completo (`0..k`) ante OOM; `ProcessVmSpace::find_free_mmap_gap` reutiliza huecos liberados por `munmap` evitando colisiones con `MAP_FIXED`; e `install_shared_pages` / `MAP_FIXED` desmapean y retiran marcos previos con shootdown.
  - `mmio::map_kernel_range` opera sobre `MASTER_KERNEL_PML4`, propaga entradas Higher-Half (`256..512`) a todos los `ProcessVmSpace`, traduce el bit `PAT` (`bit 12 -> bit 7`) al dividir páginas de 2 MiB, hace rollback en OOM y emite shootdown SMP global. `resolve_user_phys_addr`, `expand_user_brk` (con desmapeo al encoger), `try_grow_user_stack` y `ensure_user_exec_trampoline` (poblado en HHDM y mapeado directamente `R+X`) quedan serializados; `destroy_registered_space` encola cualquier `PML4` aún activo en otra CPU en `DEFERRED_VM_DESTROY` drenado al cambiar de `CR3` y en el reaper.
- **Tabla de FDs POSIX por Proceso con Reciclaje y Coherencia `page_cache` (`L12-01`, `L12-17`):**
  - Divididos `syscall/fs.rs` (`fs.rs` + `fs_open.rs` + `fs_lifecycle.rs`) y `syscall/epoll.rs` (`epoll.rs` + `epoll/readiness.rs`). `ProcessFdTable` pasa a tabla densa indexada `0..4096` con reciclaje del índice libre más bajo e ID monótono de descripción abierta (`open_desc_id`) independiente del FD virtual: `close(1); dup(fd) == 1`, `dup2(0, 1024)` en un proceso no afecta a otros ni rompe `select()`, y `epoll` limpia/verifica watches por `(fd, desc_id)` al cerrarse descriptores.
  - `page_cache::overlay_read`/`overlay_write` resuelven rutas `ext2` por `(DEV_EXT2, ino)` para que `read()`, `execve` y `MAP_PRIVATE` vean escrituras `MAP_SHARED` en vivo; `IO_COHERENCE_LOCKS` serializa `writeback::flush_keys` frente a `write_ext2_node`/`read_ext2_node`; `reclaim_unreferenced_clean_locked` purga entradas `quarantined` al caer su último mapeo; `cleanup_process_mappings` difiere el writeback fuera de contexto ISR; y FAT32 versiona/invalida generaciones de caché en `unlink`/`rename`/`truncate`.
- **Sonda `/bin/v98_mm_fd_probe.elf`, Identidad `9.8.0-FipSOs` y Verificación E2E:**
  - Actualizada la identidad activa a `9.8.0-FipSOs` (`uname -r`, banners, franja del framebuffer, escritorio, Panel Web, `limine.conf`, `limine_installed.conf`, `test_v941_host.c`) y añadida la suite QEMU SMP `test_v98_mm_fd_hardening.py` validando `PROT_NONE`, estrés CoW SMP multihilo, reciclaje POSIX de FDs (`close(1); dup`, 2 000 ciclos, `select()`, `epoll`, aislamiento `dup2(0, 1024)`), coherencia `page_cache` en `ext2` y reutilización de huecos `mmap`/`MAP_FIXED` con `UsedFr delta = +0 frames`.

### v9.8.1 — Cierre del saneamiento de cimientos, bloque 2

- **Memoria física y heap.** Se rechazan rangos de liberación desalineados o fuera del mapa antes de tocar el bitmap. Se conserva el rechazo de referencias nulas y saturadas. Al liberar, el heap comprueba los límites de `AllocHeader`, los fragmentos absorbidos y la ausencia de solapamiento antes de fusionar ambos vecinos.
- **TLB y VM.** La cuarentena conserva las primeras 256 referencias en almacenamiento fijo y admite excedentes en el heap. El drenaje exige un ACK global posterior a la inserción. El cambio de CR3 mantiene protegida la raíz saliente hasta completar la carga. La copia del Higher-Half se coordina con el mapeo MMIO y las tablas retiradas al revertir un error esperan la invalidación SMP.
- **CoW y permisos.** Si falta memoria, el kernel restaura las hojas y desconecta las tablas intermedias nuevas en orden inverso, bajo el mismo bloqueo que los fallos CoW. La liberación espera el ACK del TLB. Un `mprotect` explícito retira la autorización implícita de escritura CoW, incluso al pasar a `PROT_NONE` (bit 54). La sonda verifica `EFAULT` en lectura y escritura de búferes protegidos y `SIGSEGV` al escribir en una página de solo lectura tras `fork`.
- **FD y epoll.** `O_CLOEXEC` pertenece al descriptor. El cursor y `open_desc_id` se comparten entre duplicados y tras `fork`. Una suscripción sobrevive mientras siga abierta la descripción original y no se redirige a otro archivo al reciclar el número de FD.
- **Caché.** Los fallos de caché ext2 y el truncado al abrir usan el mismo bloqueo por inodo que la E/S y la escritura diferida. FAT32 serializa los cambios de ruta con la escritura diferida y vuelve a comprobar la generación antes de escribir. Se conserva el prefijo modificado por `MAP_SHARED` al truncar.
- **Verificación.** `v981_host_san` combina modelos aritméticos de alineación y generaciones con la prueba de duplicación y epoll que también ejecuta el invitado. `tools/run_qa.sh` incorpora esta suite y la sonda SMP de v9.8. La identidad publicada es `9.8.1-FipSOs`.

En las rutas auditadas, `VM_OPERATIONS` precede a `GLOBAL_VFS` cuando hacen falta ambos. La E/S directa y la escritura diferida adquieren el bloqueo de coherencia antes de acceder a la caché o al sistema de archivos. El writeback copia la página y conserva su referencia antes de soltar `PAGE_CACHE` para escribir en disco. La tabla de FD se libera antes de finalizar los cierres en VFS. La validación de `epoll_ctl` adquiere `PROCESS_FD_MAP` antes de la tabla de instancias. El sondeo suelta la tabla de instancias antes de buscar descriptores.

El cierre pasó ambos perfiles de `cargo check` con `-D warnings`, la imagen USB release con `-Werror` y las diez suites host ASan/UBSan. En QEMU SMP de dos CPU, las seis suites terminaron con `UsedFr delta = +0 frames` y `QuarantinedFr = 0`.

| Suite | Medición de marcos usados en la imagen release |
| --- | --- |
| v9.8, memoria y FD | Dos ejecuciones independientes con delta +0 |
| v9.7, Ring 0 | 9 221 → 9 221 |
| v9.6, NetSurf | 9 214 → 9 214 en TTY y escritorio, 9 209 → 9 209 sin disco |
| v8.8, Git POSIX | 9 209 → 9 209 |
| v8.5, escritorio y HDA | 9 234 → 9 234 |
| v8.4, PTY interactiva | 13 705 → 13 705 |

La inyección de OOM y el drenaje de 513 referencias se comprobaron por separado en host con tablas y confirmaciones simuladas. Las pruebas SMP no fuerzan la pérdida física de una IPI. FAT32 identifica las generaciones por ruta y no conserva una identidad de inodo a través de un cambio de nombre.

---

## 4. Documented Hardware & ABI Limitations (Layers 0–4)

1. **No IOMMU / VT-d DMA Isolation:** `TensorMacBuffer` + `FfiJail::run_tensor_mac` (`ostd/src/ffi_jail.rs`) provides exclusive Rust-borrowed staging buffers and XSAVE64 state save/restore for C FFI calls, but invoked C code and PCIe bus-mastering DMA devices remain inside the Layer 0 Trusted Computing Base (TCB).
2. **Non-Preemptible SpinLocks in Ring 0:** Kernel subsystems synchronize with IRQ-safe spinlocks (`SpinLockIrqSave`) rather than adaptive sleep mutexes or epoch RCU; lock acquisition never crosses blocking I/O or scheduler yield boundaries.
3. **No Disk Swap or OOM Eviction.** Pages awaiting a global TLB acknowledgement appear as `QuarantinedFr` in `/proc/meminfo`. The first 256 slots are preallocated. Larger bursts require kernel heap space. Disk swap-out is unavailable.
4. **`SCM_RIGHTS` Over POSIX `sendmsg`:** `sys_sendmsg` validates `msghdr`/`iovec` scatter-gather buffers honestly and returns `-EOPNOTSUPP` (`-95`) when non-zero ancillary `msg_controllen` is passed; capability object transfer across tasks uses `SYS_FIPS_CAP = 501` (`Channel::send_transferred`/`recv_transferred`).
5. **`aarch64` Multi-Arch Parity:** `ostd/src/arch/aarch64` provides structural compilation parity stubs (`serial`, `syscall`, `topology`, `perf`, `entropy`), while active hardware execution (`MM`, `SMP`, `XSAVE64`, `PCIe/MSI`) targets `x86_64`.
