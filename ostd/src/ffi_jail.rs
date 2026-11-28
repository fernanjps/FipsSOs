//! Borrow-scoped bridge to the trusted Ring 0 C tensor routine.

use crate::arch::fpu::FpuState;

/// Private staging memory for the CPU tensor routine. A VMO can also be
/// mapped in Ring 3, so it cannot supply an exclusive C borrow.
#[repr(align(16))]
pub struct TensorMacBuffer(pub [u8; 256]);

pub struct FfiJail;

impl FfiJail {
    pub fn run_tensor_mac(buffer: &mut TensorMacBuffer, seed: u64) -> Result<u32, i32> {
        let mut caller_fpu = FpuState::new();
        caller_fpu.save();
        // SAFETY: The C routine is part of the TCB and accesses only the
        // aligned, exclusive 256-byte borrow for the duration of this call.
        let status = unsafe { c_npu_tensor_mac_kernel(buffer.0.as_mut_ptr(), buffer.0.len(), seed) };
        caller_fpu.restore();
        u32::try_from(status).map_err(|_| status)
    }
}

extern "C" {
    fn c_npu_tensor_mac_kernel(dma_buf: *mut u8, len: usize, seed: u64) -> i32;
}
