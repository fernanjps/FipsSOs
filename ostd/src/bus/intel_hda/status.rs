//! W1C registers: only acknowledge observed events owned by this handler.
pub(crate) const fn codec_ack(observed: u16, address: u8) -> u16 {
    if address < 15 { observed & (1 << address) } else { 0 }
}

pub(crate) const fn stream_ack(observed: u8, handled: u8) -> u8 {
    observed & handled & 0x1c
}

pub(crate) const fn stream_interrupts(iss: u8, play: bool, capture: bool) -> u32 {
    let output = if play && iss < 30 { 1 << iss } else { 0 };
    output | (capture && iss != 0) as u32
}
