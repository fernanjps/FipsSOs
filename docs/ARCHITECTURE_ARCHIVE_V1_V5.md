# FipSOs Architecture Archive (Phases v1.0 – v5.9)

Historical milestone summary for early FipSOs phases archived from [ARCHITECTURE_HISTORY.md](file:///c:/FipsSOs/docs/ARCHITECTURE_HISTORY.md).

## v1.x – v3.x (Foundation & POSIX)
- Limine higher-half boot (`0xFFFFFFFF80000000`), Framekernel split (`ostd` vs `#![forbid(unsafe_code)]` crates), `Vmo`/`Channel` capabilities, ELF64 `W^X` loader, TarFS/FAT32/DiskFS, SMP boot, Intel `e1000e` + DHCP + TCP/HTTP, PS/2 mouse/keyboard, and C11 shell/editor (`fipsos_sh`, `kilo`, `pkg`, `httpd`).

## v4.x (Userland Ecosystem & 3D Desktop)
- Ported/integrated `busybox`, `tcc` + C sysroot, `lua`, `goose_userland` (`goose_mon`, `goose_audit`, `fips_ai`), and the C++20 `desktop_ui.elf` compositor with Phong 3D Z-buffer, multi-window WM, clipboard, and AI Security Center.

## v5.0 – v5.2 (Zero-Copy Hardware & Power)
- Unified `ProcessFdTable`, 24-bit BMP viewer, dynamic FNN2 model loading in `fips_ai`, and ACPI/EC battery (`BAT0`) + power governor (`performance`, `balanced`, `powersave`).

## v5.3 – v5.5 (Real Hardware, Zero Simulation)
- Real ACPI `MADT`/`FADT` parser, AMD CPB / Intel Turbo MSR control, Intel HDA CORB/RIRB DMA (`/dev/audio`), MADT-driven SMP `INIT-SIPI-SIPI`, `AVX2` `fips_ai --stream-audit`, and PCIe Wi-Fi + DMA firmware loader + IEEE 802.11 / WPA2-PSK AES-CCMP.

## v5.6 – v5.7 (VirtualBox Hardening & Real Drivers Completion)
- Panic/IRQ lock hardening (`SpinLockIrqSave`), TSC-calibrated timeouts in `time.rs`/`ahci.rs`/`xhci.rs`, NVMe `ADMIN_OPC_IDENTIFY` + I/O queues, full `e1000e` DHCP/ARP/ICMP/TCP, and dynamic `/sys/devices/system/cpu/*` topology.

## v5.8 – v5.9 (VirtualBox Unblock, Clean Desktop & Scalable E820 Memory)
- Lazy `/proc` & `/sys` mounting, hypervisor `CPUID.1:ECX[31]` MSR guard, `EC 0x00/0xFF` fast-reject, cached PCIe bus `0..=3` scan, `flush_console()` on Ring 0 panic, per-slot `cwd`/`program_name`/`FdTable` isolation, cooperative `wait_for_input_event()`, and immediate frame-1 framebuffer presentation.
- Real UEFI/E820 physical memory map parsing (32 GiB bitmap support, `< 1 MiB` trampoline protection), dynamic kernel heap OOM expansion (`add_region()`), raised `USER_HEAP_MAX_VADDR`, hardened PS/2 & xHCI mouse polling, and clean empty-by-default desktop launch.
