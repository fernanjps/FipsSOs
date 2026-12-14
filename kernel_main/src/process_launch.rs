#![forbid(unsafe_code)]

//! FipSOs Process Launch & Userland Orchestrator (`kernel_main::process_launch`).
//!
//! Responsible for loading and spawning initial Ring 3 processes:
//! POSIX Shell (`/bin/fipsos_sh.elf`), Graphical Desktop (`/bin/desktop_ui.elf`),
//! SIMD Background Worker, NPU Inference (`/bin/npu_infer.elf`), and C++20 Runtime.

use alloc::sync::Arc;
use alloc::vec::Vec;
use kernel_objects::{
    KernelObject, Process, ProcessState, SchedulerRegistry, Thread,
};
use linux_abi::{Elf64Loader, FD_FB0};

/// Safe machine code builder for generating the contingency fallback ELF64 binary.
struct Ring3CodeBuilder {
    bytes: Vec<u8>,
}

impl Ring3CodeBuilder {
    fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(256),
        }
    }

    fn emit(&mut self, slice: &[u8]) {
        self.bytes.extend_from_slice(slice);
    }

    fn emit_sys_write(&mut self, buf_vaddr: u32, len: u32) {
        self.emit(&[0xB8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1 (SYS_WRITE)
        self.emit(&[0xBF, 0x01, 0x00, 0x00, 0x00]); // mov edi, 1 (FD_STDOUT)
        self.emit(&[0xBE]);
        self.emit(&buf_vaddr.to_le_bytes()); // mov esi, buf_vaddr
        self.emit(&[0xBA]);
        self.emit(&len.to_le_bytes()); // mov edx, len
        self.emit(&[0x0F, 0x05]); // syscall
    }

    fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

/// Builds an emergency fallback ELF64 executable if `/bin/fipsos_sh.elf` is not found on disk.
pub fn build_compact_fallback_shell_elf64() -> Vec<u8> {
    const CODE_BASE: u32 = ostd::arch::syscall::USER_CODE_BASE_VADDR as u32;
    const RODATA_OFFSET: usize = 0x1000;
    const RODATA_BASE: u32 = CODE_BASE + (RODATA_OFFSET as u32);

    let banner = b"[FipSOs::fallback_shell] Modo emergencia: binario principal no disponible. Saliendo...\n";
    let mut rodata = [0u8; 256];
    rodata[..banner.len()].copy_from_slice(banner);

    let mut asm = Ring3CodeBuilder::new();
    asm.emit_sys_write(RODATA_BASE, banner.len() as u32);
    asm.emit(&[0xB8, 0x3C, 0x00, 0x00, 0x00]); // mov eax, 60 (SYS_EXIT)
    asm.emit(&[0x31, 0xFF]); // xor edi, edi (status = 0)
    asm.emit(&[0x0F, 0x05]); // syscall

    let machine_code = asm.finish();
    Elf64Loader::build_single_segment_elf64(
        ostd::arch::syscall::USER_CODE_BASE_VADDR,
        &machine_code,
        RODATA_OFFSET,
        &rodata[..banner.len()],
    )
}

/// Spawns the initial userland environment and executes the Ring 3 transition.
pub fn launch_system_processes() {
    use ostd::boot::{boot_target, BootTarget};

    let boot_gui = match boot_target() {
        BootTarget::Desktop => true,
        BootTarget::Appliance => false,
        BootTarget::Shell => ostd::arch::keyboard::try_pop_key_nonblocking()
            .is_some_and(|key| matches!(key, b'g' | b'G')),
    };

    // Keep the shell as the primary process. Its regular foreground child path
    // reclaims the desktop's resources before returning to the same TTY.
    let target_bin = "/bin/fipsos_sh.elf";
    let args = if boot_gui { &[target_bin, "--boot-desktop"][..] } else { &[target_bin][..] };

    let (elf_image, is_compiled_elf) = match linux_abi::read_all_by_path(target_bin) {
        Ok(bytes) => {
            dual_println!("[FipSOs::boot] Cargando binario inicial \"{}\" ({} bytes)...", target_bin, bytes.len());
            (bytes, true)
        }
        Err(_) => {
            dual_println!("[FipSOs::boot] Binario \"{}\" no disponible, usando fallback en codigo maquina.", target_bin);
            (build_compact_fallback_shell_elf64(), false)
        }
    };

    let shell_process = Process::new(
        if is_compiled_elf { target_bin } else { "fipsos-shell.elf" },
        ostd::arch::syscall::USER_CODE_BASE_VADDR,
    ).expect("Fallo al crear directorio raiz PML4 aislado para shell_process");
    ostd::mm::switch_to_vm_space(&shell_process.vm_token());
    let loaded_elf = Elf64Loader::load_with_base(&elf_image, None)
        .expect("Fallo al cargar el binario ELF64 inicial en el CR3 aislado");
    ostd::mm::set_user_brk_base(loaded_elf.max_vaddr);

    let default_envs = [
        "PATH=/bin:/usr/bin:/sbin:/usr/sbin",
        "HOME=/root",
        "TERM=xterm-256color",
    ];
    let initial_rsp = if is_compiled_elf {
        ostd::arch::syscall::setup_sysv_abi_user_stack_full(
            args,
            &default_envs,
            ostd::arch::syscall::ExecStackParams {
                main_entry_rip: loaded_elf.entry_point,
                phdr_vaddr: loaded_elf.phdr_vaddr,
                phent: loaded_elf.phentsize,
                phnum: loaded_elf.phnum,
                interp_base: 0,
            },
        ).expect("Fallo al configurar stack System V ABI para proceso inicial")
    } else {
        0x0080_3FF0
    };

    let shell_thread = Thread::new(
        "shell-main",
        shell_process.koid(),
        loaded_elf.entry_point,
        initial_rsp,
    );

    SchedulerRegistry::register_primary_process(
        Arc::clone(&shell_process),
        Arc::clone(&shell_thread),
    );

    dual_println!(
        "[FipSOs::process] Proceso \"{}\" ({}) Thread \"{}\" ({}) CR3={:#x} Estado={} | Entry={:#x}",
        shell_process.name(),
        shell_process.koid(),
        shell_thread.name(),
        shell_thread.koid(),
        shell_process.cr3_phys(),
        shell_process.state(),
        shell_process.entry_point()
    );

    let exit_code = if is_compiled_elf {
        ostd::arch::syscall::enter_ring3_sysv(loaded_elf.entry_point, initial_rsp)
            .expect("Fallo en la transicion a Anillo 3 con System V ABI")
    } else {
        ostd::arch::syscall::enter_ring3_at(shell_process.entry_point())
            .expect("Fallo en la transicion a Anillo 3")
    };
    shell_process.set_state(ProcessState::Exited(exit_code));

    // Verificar desde el Kernel los pixeles Zero-Copy dibujados por Anillo 3 en el VMO de /dev/fb0
    let mut fb_sample = [0u8; 4];
    linux_abi::read_device_vmo(FD_FB0, 0, &mut fb_sample)
        .expect("Fallo al leer VMO de /dev/fb0 desde el kernel");
    let first_pixel = u32::from_le_bytes(fb_sample);

    dual_println!(
        "[FipSOs::zerocopy] Verificacion Kernel en VMO /dev/fb0: Pixel[0]={:#010x} | Proceso {} Estado={}.",
        first_pixel,
        shell_process.koid(),
        shell_process.state()
    );
}
