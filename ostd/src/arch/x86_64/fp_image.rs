//! Validate the standard (non-compacted) XSAVE image before Ring 0 restore.
pub fn valid_user_image(image: &[u8; 832], xcr0: u32, mxcsr_mask: u32) -> bool {
    let states = u64::from_le_bytes(image[512..520].try_into().unwrap());
    let mxcsr = u32::from_le_bytes(image[24..28].try_into().unwrap());
    states & !u64::from(xcr0 & 7) == 0
        && image[520..576].iter().all(|&byte| byte == 0)
        && mxcsr & !(mxcsr_mask & 0xffff) == 0
}
