pub fn valid_vendor(id: u16) -> bool {
    id != 0 && id != u16::MAX
}

pub fn needs_legacy(segments: usize, devices: usize) -> bool {
    segments == 0 || devices == 0
}
