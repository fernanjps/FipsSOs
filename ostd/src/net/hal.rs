//! Multi-NIC Hardware Abstraction Layer (`ostd::net::hal`).
//!
//! Decouples ARP/IPv4/UDP/TCP/WebPanel from any single NIC driver.
//! Priority order on boot:
//!   1. Intel `e1000` / `e1000e` (`0x8086`) — MSI `0x41` + DMA rings
//!   2. Realtek Gigabit `r8169` (`0x10EC:0x8168/8111/8136/8169`) — MMIO + 64-bit DMA
//!   3. Realtek `rtl8139` (`0x10EC:0x8139`) — I/O + 4-slot TX + 8 KiB WRAP RX DMA

use core::sync::atomic::{AtomicU16, AtomicU64, AtomicU8, Ordering};
use super::e1000::{self, E1000Controller, NicHardwareSnapshot};
use super::r8169::{self, R8169Controller};
use super::rtl8139::{self, Rtl8139Controller};

const ACTIVE_NONE: u8 = 0;
const ACTIVE_E1000: u8 = 1;
const ACTIVE_R8169: u8 = 2;
const ACTIVE_RTL8139: u8 = 3;
const ACTIVE_E1000E: u8 = 4;

static ACTIVE_KIND: AtomicU8 = AtomicU8::new(ACTIVE_NONE);

static PENDING_GBE: AtomicU16 = AtomicU16::new(0);

/// Active network controller selected by the Multi-NIC HAL.
pub enum ActiveNic {
    None,
    E1000(E1000Controller),
    R8169(R8169Controller),
    Rtl8139(Rtl8139Controller),
}

impl ActiveNic {
    pub const fn uninitialized() -> Self {
        Self::None
    }

    /// Probes supported NICs in priority order (`e1000e` -> `r8169` -> `rtl8139`).
    pub(super) fn init_hardware(&mut self) -> bool {
        if self.is_present() {
            return true;
        }
        let pending = crate::bus::pcie::probe_realtek_gbe_pending().map_or(0, |(dev, _)| dev.device_id);
        PENDING_GBE.store(pending, Ordering::Release);
        let mut intel = E1000Controller::uninitialized();
        intel.init_hardware();
        if intel.is_present() {
            let kind = if intel.driver_name() == "e1000e" { ACTIVE_E1000E } else { ACTIVE_E1000 };
            *self = Self::E1000(intel);
            ACTIVE_KIND.store(kind, Ordering::Release);
            return true;
        }

        let mut gbe = R8169Controller::uninitialized();
        if gbe.init_hardware() {
            PENDING_GBE.store(0, Ordering::Release);
            *self = Self::R8169(gbe);
            ACTIVE_KIND.store(ACTIVE_R8169, Ordering::Release);
            return true;
        }

        let mut realtek = Rtl8139Controller::uninitialized();
        if realtek.init_hardware() {
            *self = Self::Rtl8139(realtek);
            ACTIVE_KIND.store(ACTIVE_RTL8139, Ordering::Release);
            return true;
        }

        *self = Self::None;
        ACTIVE_KIND.store(ACTIVE_NONE, Ordering::Release);
        crate::early_println!("[ostd::net::hal] Ninguna NIC compatible (e1000e/r8169/rtl8139) activa.");
        false
    }

    #[inline]
    pub fn is_present(&self) -> bool {
        match self {
            Self::None => false,
            Self::E1000(c) => c.is_present(),
            Self::R8169(c) => c.is_present(),
            Self::Rtl8139(c) => c.is_present(),
        }
    }

    #[inline]
    pub fn driver_name(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::E1000(c) => c.driver_name(),
            Self::R8169(_) => "r8169",
            Self::Rtl8139(_) => "rtl8139",
        }
    }

    #[inline]
    pub fn pci_loc(&self) -> (u8, u8, u8) {
        match self {
            Self::None => (0, 0, 0),
            Self::E1000(c) => {
                let s = c.snapshot();
                (s.pci_bus, s.pci_dev, s.pci_fn)
            }
            Self::R8169(c) => c.pci_loc(),
            Self::Rtl8139(c) => c.pci_loc(),
        }
    }

    #[inline]
    pub fn mac_address(&self) -> [u8; 6] {
        match self {
            Self::None => [0; 6],
            Self::E1000(c) => c.mac_address(),
            Self::R8169(c) => c.mac_address(),
            Self::Rtl8139(c) => c.mac_address(),
        }
    }

    #[inline]
    pub fn link_up(&self) -> bool {
        match self {
            Self::None => false,
            Self::E1000(c) => c.link_up(),
            Self::R8169(c) => c.link_up(),
            Self::Rtl8139(c) => c.link_up(),
        }
    }

    #[inline]
    pub fn send_frame(&mut self, frame: &[u8]) -> bool {
        // Publish state only for accepted TX, before releasing the NIC lock.
        let sent = match self {
            Self::None => false,
            Self::E1000(c) => c.transmit_frame(frame),
            Self::R8169(c) => c.transmit_frame(frame),
            Self::Rtl8139(c) => c.transmit_frame(frame),
        };
        sent && super::firewall::inspect_eth_tx_frame(frame)
    }

    #[inline]
    pub fn transmit_frame(&mut self, frame: &[u8]) -> bool {
        self.send_frame(frame)
    }

    #[inline]
    pub fn poll_rx(&mut self, out_buf: &mut [u8]) -> Option<usize> {
        match self {
            Self::None => None,
            Self::E1000(c) => c.receive_frame(out_buf),
            Self::R8169(c) => c.receive_frame(out_buf),
            Self::Rtl8139(c) => c.receive_frame(out_buf),
        }
    }

    #[inline]
    pub fn receive_frame(&mut self, out_buf: &mut [u8]) -> Option<usize> {
        self.poll_rx(out_buf)
    }

    pub fn snapshot(&self) -> NicHardwareSnapshot {
        match self {
            Self::None => NicHardwareSnapshot {
                present: false, pci_bus: 0, pci_dev: 0, pci_fn: 0, vendor_id: 0, device_id: 0,
                pci_cmd: 0, mmio_phys: 0, rx_ring_phys: 0, tx_ring_phys: 0, mac: [0; 6],
                link_up: false, tx_packets: 0, rx_packets: 0, tx_bytes: 0, rx_bytes: 0,
                tx_drops: 0, rx_drops: 0,
            },
            Self::E1000(c) => c.snapshot(),
            Self::R8169(c) => c.snapshot(),
            Self::Rtl8139(c) => c.snapshot(),
        }
    }
}

/// Lock-free active NIC driver name.
pub fn active_driver_name() -> &'static str {
    match ACTIVE_KIND.load(Ordering::Acquire) {
        ACTIVE_E1000 => "e1000",
        ACTIVE_E1000E => "e1000e",
        ACTIVE_R8169 => "r8169",
        ACTIVE_RTL8139 => "rtl8139",
        _ => "none",
    }
}

/// Returns a detected Realtek NIC that was not selected or failed to initialize.
pub fn pending_realtek_gbe() -> Option<(u16, &'static str)> {
    let device = PENDING_GBE.load(Ordering::Acquire);
    crate::bus::pcie::realtek_gbe_pending_label(0x10ec, device).map(|label| (device, label))
}

#[inline]
pub fn irq_epoch() -> u64 {
    match ACTIVE_KIND.load(Ordering::Acquire) {
        ACTIVE_R8169 => {
            let _ = r8169::has_rx_pending();
            r8169::poll_epoch()
        }
        ACTIVE_RTL8139 => {
            let _ = rtl8139::has_rx_pending();
            rtl8139::poll_epoch()
        }
        _ => e1000::irq_epoch(),
    }
}

#[inline]
pub fn irq_epoch_ref() -> &'static AtomicU64 {
    match ACTIVE_KIND.load(Ordering::Acquire) {
        ACTIVE_R8169 => r8169::poll_epoch_ref(),
        ACTIVE_RTL8139 => rtl8139::poll_epoch_ref(),
        _ => e1000::irq_epoch_ref(),
    }
}

#[inline]
pub fn take_rx_pending() -> bool {
    match ACTIVE_KIND.load(Ordering::Acquire) {
        ACTIVE_E1000 | ACTIVE_E1000E => e1000::take_rx_pending(),
        ACTIVE_R8169 => r8169::has_rx_pending(),
        ACTIVE_RTL8139 => rtl8139::has_rx_pending(),
        _ => false,
    }
}

#[inline]
pub fn msi_irq_count() -> u64 {
    match ACTIVE_KIND.load(Ordering::Acquire) {
        ACTIVE_E1000 | ACTIVE_E1000E => e1000::msi_irq_count(),
        _ => 0,
    }
}
