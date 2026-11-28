//! Hardware x87 FPU, SIMD SSE/SSE2, and AVX/AVX2 `XSAVE64`/`XRSTOR64` context preservation
//! Requires architectural XSAVE support on every online CPU.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// CR0 bit flags for x87 FPU / SSE hardware enablement.
const CR0_MP: u64 = 1 << 1; // Monitor Coprocessor (1)
const CR0_EM: u64 = 1 << 2; // Emulation (must be 0 for hardware FPU/SSE)
const CR0_TS: u64 = 1 << 3; // Task Switched (clear to 0)
const CR0_NE: u64 = 1 << 5; // Numeric Error native mode (1)

/// CR4 bit flags for SSE/SSE2 XMM registers, and XSAVE/AVX.
const CR4_OSFXSR: u64 = 1 << 9; // OS support for FXSAVE/FXRSTOR and SSE XMM registers
const CR4_OSXMMEXCPT: u64 = 1 << 10; // OS support for unmasked SIMD floating-point exceptions
const CR4_OSXSAVE: u64 = 1 << 18; // OS support for XSAVE and Extended Control Register (XCR0)

/// Default architectural `MXCSR` control/status value (`0x1F80`):
/// All 6 SIMD floating-point exceptions masked (IM, DM, ZM, OM, UM, PM = bits 7..12),
/// round-to-nearest-even, flush-to-zero disabled.
pub const DEFAULT_MXCSR: u32 = 0x1F80;

/// Default x87 FPU Control Word (`0x037F`): double-extended precision, all exceptions masked.
pub const DEFAULT_FCW: u16 = 0x037F;

/// Standard 832-byte `XSAVE64` container size covering legacy x87/SSE (512 B) + header (64 B) + `YMM0_H..YMM15_H` (256 B).
pub const XSAVE_AREA_SIZE: usize = 832;

static FPU_INITIALIZED: AtomicBool = AtomicBool::new(false);
static MXCSR_MASK: AtomicU32 = AtomicU32::new(0x0000_ffbf);

#[no_mangle]
pub static __FIPSOS_XCR0_LO: AtomicU32 = AtomicU32::new(0);

#[inline]
pub fn xsave_active() -> bool {
    FPU_INITIALIZED.load(Ordering::Acquire)
}

/// Architectural 832-byte 64-byte-aligned FPU/SSE/AVX state container (`XSAVE64`/`XRSTOR64`).
#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct FpuState([u8; XSAVE_AREA_SIZE]);

impl FpuState {
    /// Creates a valid zeroed 832-byte `XSAVE64` image pre-populated with
    /// `FCW = 0x037F` and `MXCSR = 0x1F80`.
    pub const fn new() -> Self {
        let mut buf = [0u8; XSAVE_AREA_SIZE];
        buf[0] = (DEFAULT_FCW & 0xFF) as u8;
        buf[1] = (DEFAULT_FCW >> 8) as u8;
        buf[24] = (DEFAULT_MXCSR & 0xFF) as u8;
        buf[25] = ((DEFAULT_MXCSR >> 8) & 0xFF) as u8;
        buf[26] = ((DEFAULT_MXCSR >> 16) & 0xFF) as u8;
        buf[27] = ((DEFAULT_MXCSR >> 24) & 0xFF) as u8;
        Self(buf)
    }

    /// Saves the active CPU's x87 FPU, `XMM0..XMM15`, and `YMM0_H..YMM15_H` (if `XSAVE64` active).
    #[inline]
    pub fn save(&mut self) {
        if !FPU_INITIALIZED.load(Ordering::Acquire) {
            return;
        }
        self.0[512..576].fill(0);
        let mask = __FIPSOS_XCR0_LO.load(Ordering::Relaxed);
        // SAFETY: the area is 64-byte aligned and sized for the configured XCR0.
        unsafe {
            core::arch::asm!(
                "xsave64 [{}]", in(reg) self.0.as_mut_ptr(),
                in("eax") mask, in("edx") 0u32, options(nostack, preserves_flags)
            );
        }
    }

    #[inline]
    pub fn restore(&self) {
        if !FPU_INITIALIZED.load(Ordering::Acquire) {
            return;
        }
        let mask = __FIPSOS_XCR0_LO.load(Ordering::Relaxed);
        // SAFETY: kernel-saved areas are trusted; the sigreturn path validates user images.
        unsafe {
            core::arch::asm!(
                "xrstor64 [{}]", in(reg) self.0.as_ptr(),
                in("eax") mask, in("edx") 0u32, options(nostack, preserves_flags)
            );
        }
    }

    pub(crate) fn valid_user_image(&self) -> bool {
        let states = u64::from_le_bytes(self.0[512..520].try_into().unwrap());
        let mask = u64::from(__FIPSOS_XCR0_LO.load(Ordering::Acquire));
        states & !mask == 0
            && self.0[520..576].iter().all(|&byte| byte == 0)
            && self.mxcsr() & !MXCSR_MASK.load(Ordering::Acquire) == 0
    }

    /// Reads the saved 32-bit `MXCSR` field from bytes `24..28` of the FPU save area.
    #[inline]
    pub fn mxcsr(&self) -> u32 {
        u32::from_le_bytes([self.0[24], self.0[25], self.0[26], self.0[27]])
    }
}

impl Default for FpuState {
    fn default() -> Self {
        Self::new()
    }
}

/// Establish the same standard-format XCR0 on the BSP and on all online APs.
pub(super) fn init_core(bsp: bool) -> bool {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    let leaf1 = core::arch::x86_64::__cpuid(1);
    if leaf0.eax < 0x0d || leaf1.ecx & (1 << 26) == 0 {
        return false;
    }
    let supported = core::arch::x86_64::__cpuid_count(0x0d, 0).eax;
    let avx = core::arch::x86_64::__cpuid_count(0x0d, 2);
    let available = 0x3 | if leaf1.ecx & (1 << 28) != 0 && supported & 4 != 0
        && avx.eax == 256 && avx.ebx == 576 { 4 } else { 0 };
    let mask = if bsp { available } else { __FIPSOS_XCR0_LO.load(Ordering::Acquire) };
    if mask & available != mask || mask & supported != mask || mask & 3 != 3 {
        return false;
    }

    let mut cr0: u64;
    let mut cr4: u64;
    // SAFETY: The CPU supports XSAVE and every requested, size-checked XCR0 component.
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 = (cr0 & !(CR0_EM | CR0_TS)) | CR0_MP | CR0_NE;
        core::arch::asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4 |= CR4_OSFXSR | CR4_OSXMMEXCPT | CR4_OSXSAVE;
        core::arch::asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));
        core::arch::asm!(
            "xsetbv", in("ecx") 0u32, in("eax") mask, in("edx") 0u32,
            options(nomem, nostack, preserves_flags)
        );
        let mxcsr = DEFAULT_MXCSR;
        core::arch::asm!("fninit", "ldmxcsr [{}]", in(reg) &mxcsr, options(nostack, preserves_flags));
    }
    let size = core::arch::x86_64::__cpuid_count(0x0d, 0).ebx as usize;
    if !(576..=XSAVE_AREA_SIZE).contains(&size) {
        return false;
    }
    if bsp {
        __FIPSOS_XCR0_LO.store(mask, Ordering::Release);
    }
    true
}

pub fn init() {
    if xsave_active() {
        return;
    }
    assert!(init_core(true), "FipSOs requiere soporte XSAVE con estado x87/SSE");
    FPU_INITIALIZED.store(true, Ordering::Release);
    let mut state = FpuState::new();
    state.save();
    let mxcsr_mask = u32::from_le_bytes(state.0[28..32].try_into().unwrap());
    if mxcsr_mask != 0 {
        MXCSR_MASK.store(mxcsr_mask, Ordering::Release);
    }
    let mask = __FIPSOS_XCR0_LO.load(Ordering::Acquire);
    crate::early_println!("[ostd::arch::fpu] XSAVE64_MODE=true XCR0={:#x} Area={}B", mask, XSAVE_AREA_SIZE);
    crate::fb_println!("[ostd::arch::fpu] FPU active (XSAVE64=true, XCR0={:#x}, {}B)", mask, XSAVE_AREA_SIZE);
}
