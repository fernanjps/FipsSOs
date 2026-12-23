//! xHCI Ethernet. One active USB function, with bounded queues shared by the
//! controller poller and the NIC HAL. Neither side calls the other under a lock.
use core::sync::atomic::{AtomicU64, Ordering};
use crate::mm::{dma::VmFrame, VirtAddr};
use crate::net::e1000::NicHardwareSnapshot;
use crate::sync::SpinLock;
use super::msc::BulkEndpoints;
use super::net_wire::{self as wire, Function, Protocol};
use super::xhci_enum::{configure_bulk_endpoints, control, XhciHidSlot, XhciRingCtx};
use super::xhci_regs::*;

pub(crate) static EPOCH: AtomicU64 = AtomicU64::new(0);
static GENERATION: AtomicU64 = AtomicU64::new(0);
pub(crate) fn generation() -> u64 { GENERATION.load(Ordering::Acquire) }

const DEPTH: usize = 16;

struct Queue {
    buffers: [[u8; 1514]; DEPTH],
    lengths: [usize; DEPTH],
    head: usize,
    count: usize,
}

impl Queue {
    const fn new() -> Self {
        Self { buffers: [[0; 1514]; DEPTH], lengths: [0; DEPTH], head: 0, count: 0 }
    }

    fn push(&mut self, frame: &[u8]) -> bool {
        if self.count == DEPTH || !(14..=1514).contains(&frame.len()) { return false; }
        let i = (self.head + self.count) % DEPTH;
        self.buffers[i][..frame.len()].copy_from_slice(frame);
        self.lengths[i] = frame.len();
        self.count += 1;
        true
    }

    fn pop(&mut self) -> Option<&[u8]> {
        if self.count == 0 { return None; }
        let i = self.head;
        self.head = (i + 1) % DEPTH;
        self.count -= 1;
        Some(&self.buffers[i][..self.lengths[i]])
    }
}

struct Link {
    protocol: Option<Protocol>,
    rx: Queue,
    tx: Queue,
    info: NicHardwareSnapshot,
}

static LINK: SpinLock<Link> = SpinLock::new(Link {
    protocol: None, rx: Queue::new(), tx: Queue::new(), info: crate::net::NetPingResult::empty().hw,
});

pub(crate) fn snapshot() -> NicHardwareSnapshot { LINK.lock().info }
/// NET_STACK -> LINK. Never call back into the stack/firewall while holding LINK.
/// A carrier change invalidates queued traffic, even if the USB device stayed plugged in.
pub(crate) fn select(pci_up: bool, was_usb: bool) -> (bool, u64) {
    let mut link = LINK.lock();
    let selected = link.info.link_up && !pci_up;
    if selected != was_usb {
        link.rx.count = 0;
        link.tx.count = 0;
    }
    (selected, generation())
}

pub(crate) fn name() -> &'static str {
    match LINK.lock().protocol {
        Some(Protocol::Ecm(_)) => "cdc-ecm",
        Some(Protocol::Rndis) => "rndis",
        None => "none",
    }
}
pub(crate) fn pending() -> bool { LINK.lock().rx.count != 0 }
pub(crate) fn send(expected: u64, frame: &[u8]) -> bool {
    let mut link = LINK.lock();
    if generation() != expected || !link.info.link_up || !link.tx.push(frame) {
        link.info.tx_drops += 1;
        return false;
    }
    true
}
pub(crate) fn receive(expected: u64, buf: &mut [u8]) -> Option<usize> {
    let mut link = LINK.lock();
    if generation() != expected { return None; }
    let frame = link.rx.pop()?;
    let len = frame.len();
    if len > buf.len() { link.info.rx_drops += 1; return None; }
    buf[..len].copy_from_slice(frame);
    link.info.rx_packets += 1;
    link.info.rx_bytes += len as u64;
    Some(len)
}

unsafe fn get(ctx: &mut XhciRingCtx, slot: &mut XhciHidSlot, setup: u64, buf: &mut [u8])
    -> Result<usize, &'static str>
{
    let size = u16::try_from(buf.len()).map_err(|_| "control USB demasiado grande")?;
    let len = control(ctx, slot, setup | (u64::from(size) << 48), size)?;
    if len > buf.len() { return Err("respuesta USB demasiado grande"); }
    // Status completed, EP0 owns no data until the next control request.
    core::ptr::copy_nonoverlapping(slot.data_virt() as *const u8, buf.as_mut_ptr(), len);
    Ok(len)
}

unsafe fn initialize(ctx: &mut XhciRingCtx, slot: &mut XhciHidSlot, f: Function)
    -> Result<[u8; 6], &'static str>
{
    let iface = u64::from(f.control) << 32;
    if f.alt != 0 {
        control(ctx, slot, (u64::from(f.data) << 32) | (u64::from(f.alt) << 16) | 0x0b01, 0)?;
    }
    if let Protocol::Ecm(index) = f.protocol {
        let mut string = [0; 255];
        let size = get(ctx, slot, 0x03000680, &mut string)?;
        let lang = wire::language(&string[..size]).ok_or("LANGID invalido")?;
        let setup = (u64::from(lang) << 32) | (u64::from(index) << 16) | 0x03000680;
        let size = get(ctx, slot, setup, &mut string)?;
        let mac = wire::mac_string(&string[..size]).ok_or("MAC CDC-ECM invalida")?;
        control(ctx, slot, iface | 0x000e4321, 0)?;
        return Ok(mac);
    }
    let mut mac = None;
    for (id, op) in [(1, wire::INIT), (2, wire::QUERY), (3, wire::SET)] {
        let mut out = [0; 32];
        let cmd = wire::request(op, id, &mut out).ok_or("comando RNDIS invalido")?;
        core::ptr::copy_nonoverlapping(cmd.as_ptr(), slot.data_virt() as *mut u8, cmd.len());
        control(ctx, slot, iface | 0x21 | ((cmd.len() as u64) << 48), cmd.len() as u16)?;
        let mut data = [0; wire::CONTROL_BYTES];
        let deadline = crate::time::tsc_deadline_ms(500);
        loop {
            if crate::time::tsc_expired(deadline) { return Err("timeout respuesta RNDIS"); }
            let n = get(ctx, slot, iface | 0x01a1, &mut data)?;
            if n == 0 || (n == 1 && data[0] == 0) || (n >= 20 && data[..4] == 7u32.to_le_bytes()) {
                crate::time::tsc_delay_us(1000);
                continue;
            }
            let addr = wire::completion(op, id, &data[..n]).ok_or("respuesta RNDIS invalida")?;
            if addr.is_some() { mac = addr; }
            break;
        }
    }
    mac.ok_or("sin direccion RNDIS")
}

pub(super) struct Device {
    _rings: VmFrame,
    rx: VmFrame,
    tx: VmFrame,
    input: ProducerRing,
    output: ProducerRing,
    ep: BulkEndpoints,
    rndis: bool,
    rx_trb: Option<u64>,
    tx_trb: Option<u64>,
    tx_size: usize,
    progress: super::xhci_transfer::BulkProgress,
    zlp: bool,
    pub stalled: u32,
    active: bool,
}

pub(super) unsafe fn configure(ctx: &mut XhciRingCtx, slot: &mut XhciHidSlot, f: Function)
    -> Result<(), &'static str>
{
    if snapshot().present { return Err("Ethernet USB secundario"); }
    let alloc = || VmFrame::allocate_below(ctx.dma_limit).map_err(|_| "sin DMA para Ethernet USB");
    let rings = alloc()?;
    let phys = rings.paddr();
    let ep = BulkEndpoints {
        configuration: f.config, interface: f.data,
        bulk_in_dci: (f.rx.0 & 15) * 2 + 1, bulk_in_addr: f.rx.0, bulk_in_mps: f.rx.1,
        bulk_out_dci: f.tx.0 * 2, bulk_out_addr: f.tx.0, bulk_out_mps: f.tx.1,
    };
    // The slot retains ownership through Disable Slot even on partial configuration.
    slot.net = Some(Device {
        input: ProducerRing::new(rings.vaddr() + 0x400, phys + 0x400, EP_RING_USABLE),
        output: ProducerRing::new(rings.vaddr(), phys, EP_RING_USABLE),
        _rings: rings, rx: alloc()?, tx: alloc()?, ep, rndis: f.protocol == Protocol::Rndis,
        rx_trb: None, tx_trb: None, tx_size: 0, progress: Default::default(), zlp: false, stalled: 0, active: false,
    });
    configure_bulk_endpoints(ctx, slot, ep, phys)?;
    let mac = initialize(ctx, slot, f)?;
    let net = slot.net.as_mut().ok_or("sin Ethernet USB")?;
    {
        let mut link = LINK.lock();
        link.info = NicHardwareSnapshot { present: true, link_up: true, mac,
            rx_ring_phys: phys + 0x400, tx_ring_phys: phys, ..crate::net::NetPingResult::empty().hw };
        link.protocol = Some(f.protocol);
        net.active = true;
        GENERATION.fetch_add(1, Ordering::Release);
    }
    crate::early_println!("[usb-net] {} MAC={:02x?} slot={} alt={}", name(), mac, slot.slot_id, f.alt);
    Ok(())
}

impl Device {
    pub fn offline(&mut self) {
        if self.active {
            self.active = false;
            let mut link = LINK.lock();
            link.info.present = false;
            link.info.link_up = false;
            link.protocol = None;
            link.tx.count = 0;
            link.rx.count = 0;
        }
    }

    // Bulk IN may NAK indefinitely on an idle network. Only time out OUT.
    pub fn tx_expired(&self) -> bool {
        self.tx_trb.is_some() && self.progress.expired(crate::time::read_tsc())
    }

    pub unsafe fn pump(&mut self, db: VirtAddr, id: u8) {
        if !self.active || self.stalled != 0 { return; }
        if self.rx_trb.is_none() {
            self.rx_trb = Some(self.input.push(self.rx.paddr(), wire::RX_BYTES as u32,
                (TRB_TYPE_NORMAL << 10) | (1 << 5) | (1 << 2)));
            ring_doorbell(db, id, self.ep.bulk_in_dci.into());
        }
        if self.tx_trb.is_some() { return; }
        let mut link = LINK.lock();
        let Some(frame) = link.tx.pop() else { return; };
        let mut off = 0;
        if self.rndis {
            let Some(h) = wire::packet_header(frame.len()) else { return; };
            if self.tx.write_bytes(0, &h).is_err() { link.info.tx_drops += 1; return; }
            off = h.len();
        }
        if self.tx.write_bytes(off, frame).is_err() { link.info.tx_drops += 1; return; }
        self.tx_size = frame.len();
        drop(link);
        let len = off + self.tx_size;
        self.zlp = !self.rndis && len % usize::from(self.ep.bulk_out_mps) == 0;
        self.progress.arm_tx(crate::time::tsc_deadline_ms(2000));
        self.tx_trb = Some(self.output.push(self.tx.paddr(), len as u32, (TRB_TYPE_NORMAL << 10) | (1 << 5)));
        ring_doorbell(db, id, self.ep.bulk_out_dci.into());
    }

    pub unsafe fn finish(&mut self, ev: &Event, db: VirtAddr, id: u8) -> bool {
        let dci = ev.endpoint();
        let rx = dci == self.ep.bulk_in_dci;
        let trb = if rx { &mut self.rx_trb } else if dci == self.ep.bulk_out_dci {
            &mut self.tx_trb
        } else { return true; };
        if *trb != Some(ev.parameter) { return true; }
        *trb = None;
        let residual = (ev.status & 0xffffff) as usize;
        if ev.code() != COMP_SUCCESS && !(rx && ev.code() == COMP_SHORT_PACKET) {
            let mut link = LINK.lock();
            if rx { link.info.rx_drops += 1; } else { link.info.tx_drops += 1; }
            if ev.code() != COMP_STALL || !self.progress.complete(rx, true) { return false; }
            self.stalled |= 1 << dci;
            return true;
        }
        self.progress.complete(rx, false);
        if rx {
            let Some(len) = wire::RX_BYTES.checked_sub(residual) else { return false; };
            // Ownership returned by the matching event. No DMA writes until rearm.
            let mut bytes = core::slice::from_raw_parts(self.rx.vaddr() as *const u8, len);
            if self.rndis && !bytes.is_empty() && !wire::valid_batch(bytes) {
                LINK.lock().info.rx_drops += 1;
                bytes = &[];
            }
            let mut link = LINK.lock();
            while !bytes.is_empty() {
                let (frame, rest) = if self.rndis {
                    let Some(parts) = wire::packet(bytes) else { break; };
                    parts
                } else { (bytes, &[][..]) };
                if !link.rx.push(frame) { link.info.rx_drops += 1; }
                else { EPOCH.fetch_add(1, Ordering::Release); }
                bytes = rest;
            }
        } else if residual != 0 {
            return false;
        } else if self.zlp {
            self.zlp = false;
            self.progress.arm_tx(crate::time::tsc_deadline_ms(2000));
            self.tx_trb = Some(self.output.push(self.tx.paddr(), 0, (TRB_TYPE_NORMAL << 10) | (1 << 5)));
            ring_doorbell(db, id, dci.into());
        } else {
            let mut link = LINK.lock();
            link.info.tx_packets += 1;
            link.info.tx_bytes += self.tx_size as u64;
        }
        self.pump(db, id);
        true
    }
}

impl Drop for Device {
    fn drop(&mut self) { self.offline(); }
}

/// Called by the sleepable hotplug worker with exclusive controller ownership.
pub(super) unsafe fn recover(ctx: &mut XhciRingCtx, slot: &mut XhciHidSlot) -> Result<(), &'static str> {
    let id = slot.slot_id;
    for rx in [true, false] {
        let Some(net) = &slot.net else { break; };
        let (dci, addr, ptr) = if rx {
            (net.ep.bulk_in_dci, net.ep.bulk_in_addr, net.input.dequeue_ptr())
        } else {
            (net.ep.bulk_out_dci, net.ep.bulk_out_addr, net.output.dequeue_ptr())
        };
        if net.stalled & (1 << dci) == 0 { continue; }
        ctx.command_with(0, TRB_TYPE_RESET_ENDPOINT, id, dci, &mut |_| {})?;
        control(ctx, slot, (u64::from(addr) << 32) | 0x0102, 0)?;
        ctx.command_with(ptr, TRB_TYPE_SET_TR_DEQUEUE, id, dci, &mut |_| {})?;
        if let Some(net) = &mut slot.net { net.stalled &= !(1 << dci); }
    }
    Ok(())
}
