/// Identifies bare-metal Realtek Gigabit/2.5/5GbE PCIe NICs (`0x10EC:0x8168/0x8111/0x8136/0x8125/0x8161/0x8126/0x8169`).
pub const fn realtek_gbe_pending_label(vendor_id: u16, device_id: u16) -> Option<&'static str> {
    if vendor_id != 0x10EC {
        return None;
    }
    match device_id {
        0x8161 => Some("Realtek RTL8161 GbE (r8169)"),
        0x8126 => Some("Realtek RTL8126 5GbE (r8169)"),
        0x8168 => Some("Realtek RTL8168/8111 GbE (r8169)"),
        0x8111 => Some("Realtek RTL8111 GbE (r8169)"),
        0x8136 => Some("Realtek RTL810xE FE (r8169)"),
        0x8125 => Some("Realtek RTL8125 2.5GbE (r8169)"),
        0x8169 => Some("Realtek RTL8169 GbE (r8169)"),
        _ => None,
    }
}

pub(crate) const fn r8169_legacy_device(device: u16) -> bool {
    matches!(device, 0x8161 | 0x8168 | 0x8111 | 0x8136 | 0x8169)
}
