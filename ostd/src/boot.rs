use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use limine::request::{
    ExecutableFileRequest, FramebufferRequest, HhdmRequest, MemoryMapRequest, ModuleRequest,
    MpRequest, RequestsEndMarker, RequestsStartMarker, RsdpRequest,
};
use limine::BaseRevision;

/// Boot auto-launch target selectable via Limine `target=shell|desktop|appliance` or `fipsos.cfg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootTarget {
    Shell = 0,
    Desktop = 1,
    Appliance = 2,
}

impl BootTarget {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shell => "shell",
            Self::Desktop => "desktop",
            Self::Appliance => "appliance",
        }
    }

    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Desktop,
            2 => Self::Appliance,
            _ => Self::Shell,
        }
    }
}

static QUIET_BOOT: AtomicBool = AtomicBool::new(false);
static BOOT_TARGET: AtomicU8 = AtomicU8::new(BootTarget::Shell as u8);
static CMDLINE_OVERRIDES: AtomicU8 = AtomicU8::new(0);
static INSTALLED_MODE: AtomicBool = AtomicBool::new(false);
static RW_INTERNAL: AtomicBool = AtomicBool::new(false);

pub fn internal_rw() -> bool {
    is_installed_mode() || RW_INTERNAL.load(Ordering::Acquire)
}

const TARGET_OVERRIDE: u8 = 1;
const SPLASH_OVERRIDE: u8 = 2;

#[inline]
pub fn is_installed_mode() -> bool {
    INSTALLED_MODE.load(Ordering::Acquire)
}

#[inline]
pub fn boot_mode_str() -> &'static str {
    if is_installed_mode() {
        "INSTALLED"
    } else {
        "LIVE"
    }
}

#[inline]
pub fn is_quiet_boot() -> bool {
    QUIET_BOOT.load(Ordering::Acquire)
}

#[inline]
pub fn set_quiet_boot(quiet: bool) {
    QUIET_BOOT.store(quiet, Ordering::Release);
}

#[inline]
pub fn boot_target() -> BootTarget {
    BootTarget::from_u8(BOOT_TARGET.load(Ordering::Acquire))
}

#[inline]
pub fn set_boot_target(target: BootTarget) {
    BOOT_TARGET.store(target as u8, Ordering::Release);
}

/// Applies persistent defaults to the fields Limine did not specify explicitly.
pub fn apply_persisted_boot(target: Option<BootTarget>, splash: Option<bool>) {
    let overrides = CMDLINE_OVERRIDES.load(Ordering::Acquire);
    if let Some(target) = target.filter(|_| overrides & TARGET_OVERRIDE == 0) {
        set_boot_target(target);
    }
    if let Some(splash) = splash.filter(|_| overrides & SPLASH_OVERRIDE == 0) {
        set_quiet_boot(splash);
    }
}

fn parse_boot_cmdline() {
    let Some(cmdline) = kernel_cmdline() else {
        return;
    };
    RW_INTERNAL.store(crate::storage::policy::allow_internal(cmdline), Ordering::Release);
    for token in cmdline.split_ascii_whitespace() {
        let target = match token {
            "quiet" | "verbose" => {
                set_quiet_boot(token == "quiet");
                CMDLINE_OVERRIDES.fetch_or(SPLASH_OVERRIDE, Ordering::Release);
                continue;
            }
            "fipsos.root=installed" => {
                INSTALLED_MODE.store(true, Ordering::Release);
                continue;
            }
            "target=shell" => BootTarget::Shell,
            "gui" | "target=desktop" => BootTarget::Desktop,
            "target=appliance" => BootTarget::Appliance,
            _ => continue,
        };
        set_boot_target(target);
        CMDLINE_OVERRIDES.fetch_or(TARGET_OVERRIDE, Ordering::Release);
    }
}

/// Marks the start of the Limine boot request section.
#[used]
#[link_section = ".limine_requests_start"]
static REQUESTS_START_MARKER: RequestsStartMarker = RequestsStartMarker::new();

/// Requests Limine protocol base revision 3 (latest supported by `limine` 0.5).
#[used]
#[link_section = ".limine_requests"]
static BASE_REVISION: BaseRevision = BaseRevision::new();

/// Requests a linear framebuffer from the Limine bootloader.
#[used]
#[link_section = ".limine_requests"]
static FRAMEBUFFER_REQUEST: FramebufferRequest = FramebufferRequest::new();

/// Requests the Higher-Half Direct Map (HHDM) virtual offset from Limine.
#[used]
#[link_section = ".limine_requests"]
static HHDM_REQUEST: HhdmRequest = HhdmRequest::new();

/// Requests the physical memory map from the Limine bootloader.
#[used]
#[link_section = ".limine_requests"]
static MEMORY_MAP_REQUEST: MemoryMapRequest = MemoryMapRequest::new();

/// Requests boot modules (such as `initramfs.tar`) from the Limine bootloader.
#[used]
#[link_section = ".limine_requests"]
static MODULE_REQUEST: ModuleRequest = ModuleRequest::new();

/// Requests Symmetric Multi-Processing (SMP / MP) topology and AP startup from Limine.
#[used]
#[link_section = ".limine_requests"]
static MP_REQUEST: MpRequest = {
    #[cfg(target_arch = "x86_64")]
    { MpRequest::new().with_flags(limine::mp::RequestFlags::X2APIC) }
    #[cfg(not(target_arch = "x86_64"))]
    { MpRequest::new() }
};

/// Requests the kernel executable file and cmdline from the Limine bootloader.
#[used]
#[link_section = ".limine_requests"]
static EXECUTABLE_FILE_REQUEST: ExecutableFileRequest = ExecutableFileRequest::new();

/// Requests the ACPI RSDP pointer from the Limine bootloader.
#[used]
#[link_section = ".limine_requests"]
static RSDP_REQUEST: RsdpRequest = RsdpRequest::new();

/// Marks the end of the Limine boot request section.
#[used]
#[link_section = ".limine_requests_end"]
static REQUESTS_END_MARKER: RequestsEndMarker = RequestsEndMarker::new();

/// Base background color painted on boot (FipSOs Deep Cyber Blue: `#1B2A4A`).
pub const BOOT_FB_COLOR_RGB: u32 = 0x001B_2A4A;

extern "Rust" {
    static __fipsos_kernel_main_entry: fn();
}

/// Low-level ELF entry point invoked directly by the Limine bootloader.
///
/// This symbol resides in `ostd` so that `kernel_main` can remain 100% safe
/// under `#![forbid(unsafe_code)]`.
#[no_mangle]
pub extern "C" fn _start() -> ! {
    crate::arch::serial::init();

    // SAFETY: `__fipsos_kernel_main_entry` is populated at link time by
    // `ostd::kernel_main!` and verified to be exactly 8 bytes by `linker_x86_64.ld`.
    let main_fn: fn() = unsafe { core::ptr::read_volatile(&raw const __fipsos_kernel_main_entry) };
    main_fn();

    crate::halt_loop()
}

/// Verifies the Limine bootloader handoff, paints a base color across the
/// hardware linear framebuffer, and initializes `ostd::mm` (HHDM, FrameAllocator, and Heap).
pub fn init() {
    crate::arch::serial::init();
    parse_boot_cmdline();

    assert!(
        BASE_REVISION.is_supported(),
        "Limine Base Revision no soportada por el bootloader."
    );

    let fb_response = FRAMEBUFFER_REQUEST
        .get_response()
        .expect("Limine no devolvio respuesta para FramebufferRequest.");

    let framebuffer = fb_response
        .framebuffers()
        .next()
        .expect("Limine no proporciono ningun Framebuffer activo.");

    let width = framebuffer.width() as usize;
    let height = framebuffer.height() as usize;
    let pitch = framebuffer.pitch() as usize;
    let bpp = framebuffer.bpp() as usize;
    let fb_ptr = framebuffer.addr();
    let quiet = is_quiet_boot();
    let clear_rgb = if quiet { 0x0000_0000 } else { BOOT_FB_COLOR_RGB };

    if bpp == 32 {
        let pixels_per_row = pitch / 4;
        for y in 0..height {
            let row_offset = y * pixels_per_row;
            for x in 0..width {
                // SAFETY: `fb_ptr` points to the Limine-mapped linear framebuffer in
                // Higher-Half HHDM memory, and `(y * pitch) + (x * 4)` is within bounds
                // of `height * pitch`.
                unsafe {
                    let pixel_ptr = fb_ptr.cast::<u32>().add(row_offset + x);
                    core::ptr::write_volatile(pixel_ptr, clear_rgb);
                }
            }
        }
    }

    if quiet {
        crate::fb_console::splash::SPLASH_ACTIVE.store(true, Ordering::Release);
    }
    crate::fb_console::init_color_masks(
        framebuffer.red_mask_shift(),
        framebuffer.red_mask_size(),
        framebuffer.green_mask_shift(),
        framebuffer.green_mask_size(),
        framebuffer.blue_mask_shift(),
        framebuffer.blue_mask_size(),
    );
    crate::fb_console::init(fb_ptr, width, height, pitch, bpp);
    if quiet {
        crate::fb_console::begin_boot_splash(12, "Inicializando memoria y MMU...");
    }

    crate::early_println!(
        "[ostd::boot] Limine Higher-Half OK | FB {}x{} ({} bpp) | COM1={} | quiet={} | target={}",
        width,
        height,
        bpp,
        if crate::dmesg::com1_present() { "ON" } else { "OFF" },
        quiet,
        boot_target().as_str()
    );
    crate::fb_println!(
        "[ostd::boot] Limine Higher-Half OK | Framebuffer {}x{} ({} bpp, pitch={}) Consola 8x8 activa",
        width,
        height,
        bpp,
        pitch
    );

    let hhdm_response = HHDM_REQUEST
        .get_response()
        .expect("Limine no devolvio respuesta para HhdmRequest.");

    let memmap_response = MEMORY_MAP_REQUEST
        .get_response()
        .expect("Limine no devolvio respuesta para MemoryMapRequest.");

    crate::mm::init(hhdm_response.offset(), memmap_response.entries());
    crate::fb_console::init_physical_range(memmap_response.entries());
    crate::fb_console::init_ram_backbuffer();
    crate::fb_console::update_boot_splash(35, "Activando SMP y arquitectura x86_64...");
    #[cfg(target_arch = "x86_64")]
    crate::arch::fpu::init();
    crate::arch::init();
    crate::fb_console::update_boot_splash(55, "Configurando red DHCPv4...");
    crate::net::init();
    crate::fb_console::update_boot_splash(72, "Inicializando almacenamiento y USB xHCI...");
    crate::storage::init();
    crate::bus::xhci::init();
    if crate::bus::usb::msc::is_msc_ready() {
        let _ = crate::storage::gpt::scan_all_partitions();
    }
    crate::fb_console::update_boot_splash(88, "Montando VFS y subsistema POSIX...");

    if let Some(initramfs) = initramfs_slice() {
        crate::early_println!(
            "[ostd::boot] Modulo Limine Initramfs detectado ({} bytes)",
            initramfs.len()
        );
        crate::fb_println!(
            "[ostd::boot] Modulo Limine Initramfs detectado ({} bytes)",
            initramfs.len()
        );
    }
}

/// Returns a safe byte slice of the first boot module (`initramfs.tar`) loaded by Limine,
/// or `None` if no module was provided by the bootloader.
pub fn initramfs_slice() -> Option<&'static [u8]> {
    let response = MODULE_REQUEST.get_response()?;
    let module = response.modules().first()?;
    let ptr = module.addr();
    let len = usize::try_from(module.size()).ok()?;
    if ptr.is_null() || len == 0 || len > isize::MAX as usize {
        return None;
    }
    // SAFETY: Limine maps module memory into Higher-Half HHDM for the lifetime of the kernel.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// Returns a safe byte slice of the running kernel ELF executable loaded by Limine,
/// or `None` if unavailable.
pub fn kernel_elf_slice() -> Option<&'static [u8]> {
    let response = EXECUTABLE_FILE_REQUEST.get_response()?;
    let file = response.file();
    let ptr = file.addr();
    let len = usize::try_from(file.size()).ok()?;
    if ptr.is_null() || len == 0 || len > isize::MAX as usize {
        return None;
    }
    // SAFETY: Limine keeps ExecutableFile memory mapped in Higher-Half HHDM for the kernel lifetime.
    Some(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// Finds the installed boot disk by matching Limine's GPT disk identifier.
pub fn installed_disk() -> Option<crate::storage::BlockDeviceId> {
    if !is_installed_mode() {
        return None;
    }
    let uuid = EXECUTABLE_FILE_REQUEST.get_response()?.file().gpt_disk_id()?;
    let mut guid = [0u8; 16];
    guid[..4].copy_from_slice(&uuid.a.to_le_bytes());
    guid[4..6].copy_from_slice(&uuid.b.to_le_bytes());
    guid[6..8].copy_from_slice(&uuid.c.to_le_bytes());
    guid[8..].copy_from_slice(&uuid.d);
    crate::storage::gpt::find_disk_by_guid(&guid)
}

/// Returns the Limine MP / SMP response if present.
pub fn smp_response() -> Option<&'static limine::response::MpResponse> {
    MP_REQUEST.get_response()
}

/// Returns the Limine executable file response, if available.
pub fn executable_file_response() -> Option<&'static limine::response::ExecutableFileResponse> {
    EXECUTABLE_FILE_REQUEST.get_response()
}

/// Returns the kernel boot command line string if passed by the bootloader.
pub fn kernel_cmdline() -> Option<&'static str> {
    let resp = executable_file_response()?;
    resp.file().string().to_str().ok()
}

/// Returns the ACPI RSDP address provided by Limine, if available.
pub fn rsdp_addr() -> Option<u64> {
    RSDP_REQUEST.get_response().map(|r| r.address() as u64)
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn memory_map() -> Option<&'static [&'static limine::memory_map::Entry]> {
    MEMORY_MAP_REQUEST.get_response().map(|response| response.entries())
}
