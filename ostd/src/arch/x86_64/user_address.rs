#[inline]
pub fn is_canonical_user_addr(addr: u64) -> bool {
    addr < 0x0000_8000_0000_0000
}
