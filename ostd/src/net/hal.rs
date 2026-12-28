//! Multi-NIC Hardware Abstraction Layer (`ostd::net::hal`).
//!
//! Decouples ARP/IPv4/UDP/TCP/WebPanel from any single NIC driver.
//! Prefer linked PCIe devices. USB CDC-ECM/RNDIS takes over when the link is down.
//!   1. Intel `e1000` / `e1000e` (`0x8086`) — MSI `0x41` + DMA rings
//!   2. Realtek Gigabit `r8169` (`0x10EC:0x8168/8111/8136/8169`) — MMIO + 64-bit DMA
//!   3. Realtek `rtl8139` (`0x10EC:0x8139`) — I/O + 4-slot TX + 8 KiB WRAP RX DMA

use core::sync::atomic::{AtomicU16, AtomicU64, AtomicU8, Ordering};
use crate::bus::usb::net as usb;
use super::e1000::{self, E1000Controller, NicHardwareSnapshot};
use super::r8169::{self, R8169Controller};
use super::rtl8139::{self, Rtl8139Controller};

const ACTIVE_USB: u8 = 5;
const ACTIVE_NONE: u8 = 0;
const ACTIVE_E1000: u8 = 1;
const ACTIVE_R8169: u8 = 2;
const ACTIVE_RTL8139: u8 = 3;
const ACTIVE_E1000E: u8 = 4;

static ACTIVE_KIND: AtomicU8 = AtomicU8::new(ACTIVE_NONE);

static PENDING_GBE: AtomicU16 = AtomicU16::new(0);

/// Active network controller selected by the Multi-NIC HAL.
pub struct ActiveNic {
    // Never drop a live PCI DMA ring when USB takes over.
    pci: PciNic,
    usb: bool,
    usb_generation: u64,
}

enum PciNic {
    None,
    E1000(E1000Controller),
    R8169(R8169Controller),
    Rtl8139(Rtl8139Controller),
}

impl ActiveNic {
    pub const fn uninitialized() -> Self {
        Self { pci: PciNic::None, usb: false, usb_generation: 0 }
    }

    pub(super) fn init_hardware(&mut self) -> bool {
        self.probe_pci();
        self.refresh();
        if self.usb { crate::early_println!("[ostd::net::hal] USB Ethernet activo: {}", usb::name()); }
        self.is_present()
    }

    /// Called at boot and by the network worker, never by the MSI handler.
    fn refresh(&mut self) -> bool {
        let pci = match &self.pci {
            PciNic::E1000(c) if c.driver_name() == "e1000e" => ACTIVE_E1000E,
            PciNic::E1000(_) => ACTIVE_E1000,
            PciNic::R8169(_) => ACTIVE_R8169,
            PciNic::Rtl8139(_) => ACTIVE_RTL8139,
            PciNic::None => ACTIVE_NONE,
        };
        let (selected, generation) = usb::select(self.pci_link(), self.usb);
        let changed = selected != self.usb || (selected && generation != self.usb_generation);
        self.usb = selected;
        self.usb_generation = generation;
        ACTIVE_KIND.store(if selected { ACTIVE_USB } else { pci }, Ordering::Release);
        changed
    }

    fn probe_pci(&mut self) {
        let pending = crate::bus::pcie::probe_realtek_gbe_pending().map_or(0, |(dev, _)| dev.device_id);
        PENDING_GBE.store(pending, Ordering::Release);
        let mut intel = E1000Controller::uninitialized();
        intel.init_hardware();
        if intel.is_present() {
            self.pci = PciNic::E1000(intel);
            return;
        }

        let mut gbe = R8169Controller::uninitialized();
        if gbe.init_hardware() {
            PENDING_GBE.store(0, Ordering::Release);
            self.pci = PciNic::R8169(gbe);
            return;
        }

        let mut realtek = Rtl8139Controller::uninitialized();
        if realtek.init_hardware() {
            self.pci = PciNic::Rtl8139(realtek);
            return;
        }

        self.pci = PciNic::None;
        crate::early_println!("[ostd::net::hal] Sin NIC PCIe compatible.");
    }

    #[inline]
    pub fn is_present(&self) -> bool {
        if self.usb { return usb::snapshot().present; }
        match &self.pci {
            PciNic::None => false,
            PciNic::E1000(c) => c.is_present(),
            PciNic::R8169(c) => c.is_present(),
            PciNic::Rtl8139(c) => c.is_present(),
        }
    }

    #[inline]
    pub fn driver_name(&self) -> &'static str {
        if self.usb { return usb::name(); }
        match &self.pci {
            PciNic::None => "none",
            PciNic::E1000(c) => c.driver_name(),
            PciNic::R8169(_) => "r8169",
            PciNic::Rtl8139(_) => "rtl8139",
        }
    }

    #[inline]
    pub fn pci_loc(&self) -> (u8, u8, u8) {
        if self.usb { return (0, 0, 0); }
        match &self.pci {
            PciNic::None => (0, 0, 0),
            PciNic::E1000(c) => {
                let s = c.snapshot();
                (s.pci_bus, s.pci_dev, s.pci_fn)
            }
            PciNic::R8169(c) => c.pci_loc(),
            PciNic::Rtl8139(c) => c.pci_loc(),
        }
    }

    #[inline]
    pub fn mac_address(&self) -> [u8; 6] {
        if self.usb { return usb::snapshot().mac; }
        match &self.pci {
            PciNic::None => [0; 6],
            PciNic::E1000(c) => c.mac_address(),
            PciNic::R8169(c) => c.mac_address(),
            PciNic::Rtl8139(c) => c.mac_address(),
        }
    }

    #[inline]
    pub fn link_up(&self) -> bool {
        if self.usb { return usb::snapshot().link_up; }
        self.pci_link()
    }

    fn pci_link(&self) -> bool {
        match &self.pci {
            PciNic::None => false,
            PciNic::E1000(c) => c.link_up(),
            PciNic::R8169(c) => c.link_up(),
            PciNic::Rtl8139(c) => c.link_up(),
        }
    }

    #[inline]
    pub fn send_frame(&mut self, frame: &[u8]) -> bool {
        // Publish state only for accepted TX, before releasing the NIC lock.
        let sent = if self.usb {
            usb::send(self.usb_generation, frame)
        } else {
            match &mut self.pci {
                PciNic::None => false,
                PciNic::E1000(c) => c.transmit_frame(frame),
                PciNic::R8169(c) => c.transmit_frame(frame),
                PciNic::Rtl8139(c) => c.transmit_frame(frame),
            }
        };
        sent && super::firewall::inspect_eth_tx_frame(frame)
    }

    #[inline]
    pub fn transmit_frame(&mut self, frame: &[u8]) -> bool {
        self.send_frame(frame)
    }

    #[inline]
    pub fn poll_rx(&mut self, out_buf: &mut [u8]) -> Option<usize> {
        if self.usb { return usb::receive(self.usb_generation, out_buf); }
        match &mut self.pci {
            PciNic::None => None,
            PciNic::E1000(c) => c.receive_frame(out_buf),
            PciNic::R8169(c) => c.receive_frame(out_buf),
            PciNic::Rtl8139(c) => c.receive_frame(out_buf),
        }
    }

    #[inline]
    pub fn receive_frame(&mut self, out_buf: &mut [u8]) -> Option<usize> {
        self.poll_rx(out_buf)
    }

    pub fn snapshot(&self) -> NicHardwareSnapshot {
        if self.usb { return usb::snapshot(); }
        match &self.pci {
            PciNic::None => NicHardwareSnapshot {
                present: false, pci_bus: 0, pci_dev: 0, pci_fn: 0, vendor_id: 0, device_id: 0,
                pci_cmd: 0, mmio_phys: 0, rx_ring_phys: 0, tx_ring_phys: 0, mac: [0; 6],
                link_up: false, tx_packets: 0, rx_packets: 0, tx_bytes: 0, rx_bytes: 0,
                tx_drops: 0, rx_drops: 0,
            },
            PciNic::E1000(c) => c.snapshot(),
            PciNic::R8169(c) => c.snapshot(),
            PciNic::Rtl8139(c) => c.snapshot(),
        }
    }
}

/// Re-evaluate carrier and tethering changes without waiting under the NIC lock.
/// DHCP advances one step at a time on the normal AP worker.
pub(super) fn poll_link() {
    struct Worker {
        deadline: u64,
        exchange: Option<super::dhcp::Exchange>,
    }
    static WORKER: crate::sync::IoMutex<Worker> =
        crate::sync::IoMutex::new(Worker { deadline: 0, exchange: None });
    if usb::generation() == 0 { return; }
    let Some(mut w) = WORKER.try_lock() else { return; };
    if w.deadline == 0 || crate::time::tsc_expired(w.deadline) {
        let Some(mut stack) = super::NET_STACK.try_lock() else { return; };
        let changed = stack.nic.refresh();
        let up = stack.nic.link_up();
        drop(stack);
        w.deadline = crate::time::tsc_deadline_ms(250);
        if changed {
            w.exchange = None;
            crate::early_println!("[ostd::net::hal] cambio de enlace: {}", active_driver_name());
            let cfg = super::current_config();
            if cfg.mode == super::NetMode::Static {
                super::apply_config(cfg);
            } else {
                super::apply_config(super::NetConfig::fallback());
                if up { w.exchange = super::dhcp::Exchange::start().ok(); }
            }
        }
    }
    if let Some(ex) = &mut w.exchange {
        if ex.poll().is_ready() { w.exchange = None; }
    }
}

/// Active NIC driver name.
pub fn active_driver_name() -> &'static str {
    match ACTIVE_KIND.load(Ordering::Acquire) {
        ACTIVE_USB => usb::name(),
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
pub(super) fn usb_active() -> bool {
    ACTIVE_KIND.load(Ordering::Acquire) == ACTIVE_USB
}

#[inline]
pub fn irq_epoch() -> u64 {
    match ACTIVE_KIND.load(Ordering::Acquire) {
        ACTIVE_USB => usb::EPOCH.load(Ordering::Acquire),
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
        ACTIVE_USB => &usb::EPOCH,
        ACTIVE_R8169 => r8169::poll_epoch_ref(),
        ACTIVE_RTL8139 => rtl8139::poll_epoch_ref(),
        _ => e1000::irq_epoch_ref(),
    }
}

#[inline]
pub(crate) fn has_rx_pending() -> bool {
    match ACTIVE_KIND.load(Ordering::Acquire) {
        ACTIVE_E1000 | ACTIVE_E1000E => e1000::has_rx_pending(),
        _ => false,
    }
}

#[inline]
pub fn take_rx_pending() -> bool {
    match ACTIVE_KIND.load(Ordering::Acquire) {
        ACTIVE_USB => usb::pending(),
        ACTIVE_E1000 | ACTIVE_E1000E => e1000::take_rx_pending(),
        ACTIVE_R8169 => r8169::has_rx_pending(),
        ACTIVE_RTL8139 => rtl8139::has_rx_pending(),
        _ => false,
    }
}

#[inline]
pub fn msi_irq_count() -> u64 {
    match ACTIVE_KIND.load(Ordering::Acquire) {
        ACTIVE_USB => 0,
        ACTIVE_E1000 | ACTIVE_E1000E => e1000::msi_irq_count(),
        _ => 0,
    }
}
