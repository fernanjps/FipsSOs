//! Pure PCIe Device ID tables and BAR decoding helpers (`L0-23`).

/// Explicit table of Intel `e1000` / `e1000e` PCI Device IDs (`L0-23`).
/// Excludes incompatible Intel families (`igb`, `igc`, `ixgbe`, `i40e`).
pub const fn is_supported_e1000_device(vendor_id: u16, device_id: u16) -> bool {
    if vendor_id != 0x8086 {
        return false;
    }
    matches!(
        device_id,
        0x1000 | 0x1001 | 0x1004 | 0x1008 | 0x1009 | 0x100C | 0x100D | 0x100E | 0x100F
        | 0x1010 | 0x1011 | 0x1012 | 0x1013 | 0x1015 | 0x1016 | 0x1017 | 0x1019 | 0x101A
        | 0x101D | 0x101E | 0x1026 | 0x1027 | 0x1028 | 0x1049 | 0x104A | 0x104B | 0x104C
        | 0x104D | 0x105E | 0x105F | 0x1060 | 0x1075 | 0x1076 | 0x1077 | 0x1078 | 0x1079
        | 0x107A | 0x107B | 0x107C | 0x107D | 0x107E | 0x107F | 0x108B | 0x108C | 0x1096
        | 0x109A | 0x10B9 | 0x10BC | 0x10BD | 0x10BF | 0x10C0 | 0x10C2 | 0x10C3 | 0x10CC
        | 0x10CD | 0x10CE | 0x10D3 | 0x10DE | 0x10DF | 0x10E5 | 0x10EA | 0x10EB | 0x10EF
        | 0x10F0 | 0x10F5 | 0x1502 | 0x1503 | 0x153A | 0x153B | 0x155A | 0x156F | 0x1570
        | 0x15A0 | 0x15A1 | 0x15A2 | 0x15A3 | 0x15B7 | 0x15B8 | 0x15B9 | 0x15BB | 0x15BC
        | 0x15BD | 0x15BE | 0x15D7 | 0x15D8 | 0x15E3
    )
}

/// Decodes a 32-bit or 64-bit MMIO BAR (`bar_idx` in `0..=5`).
/// Never treats offset `0x28` (CardBus CIS Pointer) as the upper 32 bits of `BAR5`.
pub const fn decode_bar(bar_idx: u8, low: u32, high: Option<u32>) -> Option<u64> {
    if bar_idx > 5 || low == u32::MAX || (low & 0x1) != 0 {
        return None;
    }
    let low_addr = (low & 0xFFFF_FFF0) as u64;
    let phys = match (low >> 1) & 0x3 {
        0 => low_addr,
        2 => {
            if bar_idx >= 5 {
                return None;
            }
            match high {
                Some(hi) if hi != u32::MAX => ((hi as u64) << 32) | low_addr,
                _ => return None,
            }
        }
        _ => return None,
    };
    if phys == 0 { None } else { Some(phys) }
}

/// Per-segment DFS. Mark on insertion so even overlapping bridge ranges
/// cannot overflow the worklist or consume the kernel stack recursively.
pub(crate) struct BusWalk {
    seen: [bool; 256],
    stack: [u8; 256],
    len: usize,
}

impl BusWalk {
    pub fn new() -> Self {
        Self { seen: [false; 256], stack: [0; 256], len: 0 }
    }

    pub fn push(&mut self, first: u8, last: u8) {
        for bus in (first..=last).rev() {
            if !core::mem::replace(&mut self.seen[bus as usize], true) {
                self.stack[self.len] = bus;
                self.len += 1;
            }
        }
    }

    pub fn pop(&mut self) -> Option<u8> {
        self.len = self.len.checked_sub(1)?;
        Some(self.stack[self.len])
    }
}
