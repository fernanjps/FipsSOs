#![forbid(unsafe_code)]

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use ostd::sync::SpinLock;

use crate::handle::{
    HandleError, HandleId, HandleTable, Rights, TransferredHandle, MAX_HANDLES_PER_PROCESS,
};
use crate::object::{KernelObject, Koid, ObjectType};

/// Maximum number of byte payload allowed in a single Zircon-style `MessagePacket` (64 KiB).
pub const MAX_CHANNEL_MSG_BYTES: usize = 64 * 1024;

/// Maximum number of capability handles transferable in a single `MessagePacket` (64 handles).
pub const MAX_CHANNEL_MSG_HANDLES: usize = 64;

/// Maximum number of queued unread packets per direction on a `Channel`.
pub const MAX_CHANNEL_QUEUE_DEPTH: usize = 64;

/// Global cap on total in-flight payload bytes queued across all `Channel`s in Ring 0 (`L0-33`).
pub const MAX_GLOBAL_CHANNEL_BYTES: usize = 8 * 1024 * 1024;

// Serialize reachability checks with publication. Reads and closes only
// remove edges. New listener connections always start with empty queues.
static TRANSFER_GRAPH: SpinLock<()> = SpinLock::new(());
static GLOBAL_CHANNEL_BYTES: AtomicUsize = AtomicUsize::new(0);

fn try_reserve_global_bytes(len: usize) -> bool {
    if len == 0 {
        return true;
    }
    loop {
        let cur = GLOBAL_CHANNEL_BYTES.load(Ordering::Acquire);
        let Some(next) = cur.checked_add(len) else {
            return false;
        };
        if next > MAX_GLOBAL_CHANNEL_BYTES {
            return false;
        }
        if GLOBAL_CHANNEL_BYTES
            .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return true;
        }
    }
}

fn release_global_bytes(len: usize) {
    if len != 0 {
        let _ = GLOBAL_CHANNEL_BYTES.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            Some(cur.saturating_sub(len))
        });
    }
}

/// Returns total queued channel payload bytes currently in flight across the kernel.
#[inline]
pub fn global_channel_bytes_in_flight() -> usize {
    GLOBAL_CHANNEL_BYTES.load(Ordering::Acquire)
}

/// Errors returned by Zircon-style `Channel` IPC operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelError {
    /// The remote peer endpoint of the channel has been dropped/closed.
    PeerClosed,
    /// The message data payload exceeds `MAX_CHANNEL_MSG_BYTES`.
    PayloadTooLarge(usize),
    /// The number of attached capability handles exceeds `MAX_CHANNEL_MSG_HANDLES`.
    TooManyHandles(usize),
    /// The destination direction queue reached `MAX_CHANNEL_QUEUE_DEPTH`.
    QueueFull,
    /// Global in-flight channel memory quota (`MAX_GLOBAL_CHANNEL_BYTES`) was exceeded.
    QuotaExceeded,
    /// Kernel heap allocation for queuing failed cleanly without panicking.
    OutOfMemory,
    /// Attempted to send a channel endpoint through itself or its peer, which would form an `Arc` cycle.
    SelfTransferCycle,
}

/// Errors returned when transferring capability handles across endpoints and `HandleTable`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelTransferError {
    Channel(ChannelError),
    Handle(HandleError),
}

/// Zircon-style IPC message packet carrying raw byte payload, descriptor IDs, and transferred capabilities.
pub struct MessagePacket {
    pub data: Vec<u8>,
    pub handles: Vec<HandleId>,
    pub transferred: Vec<TransferredHandle>,
}

impl Clone for MessagePacket {
    fn clone(&self) -> Self {
        Self {
            data: self.data.clone(),
            handles: self.handles.clone(),
            transferred: self.transferred.clone(),
        }
    }
}

impl fmt::Debug for MessagePacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessagePacket")
            .field("data_len", &self.data.len())
            .field("handles", &self.handles)
            .field("transferred_len", &self.transferred.len())
            .finish()
    }
}

impl PartialEq for MessagePacket {
    fn eq(&self, other: &Self) -> bool {
        self.data == other.data
            && self.handles == other.handles
            && self.transferred.len() == other.transferred.len()
    }
}

impl Eq for MessagePacket {}

impl MessagePacket {
    /// Creates a new `MessagePacket` containing `data` and transferred `handles`.
    pub fn new(data: Vec<u8>, handles: Vec<HandleId>) -> Self {
        Self {
            data,
            handles,
            transferred: Vec::new(),
        }
    }

    /// Creates a `MessagePacket` carrying byte data and ownership-transferred capability objects.
    pub fn with_transferred(data: Vec<u8>, transferred: Vec<TransferredHandle>) -> Self {
        Self {
            data,
            handles: Vec::new(),
            transferred,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndpointSide {
    SideA,
    SideB,
}

struct DirectionQueue {
    messages: VecDeque<Arc<MessagePacket>>,
    receiving: bool,
    reader_waker: Option<Waker>,
    peer_closed: bool,
}

impl DirectionQueue {
    const fn new() -> Self {
        Self {
            messages: VecDeque::new(),
            receiving: false,
            reader_waker: None,
            peer_closed: false,
        }
    }
}

struct ChannelShared {
    requires_gui: bool,
    a_to_b: SpinLock<DirectionQueue>,
    b_to_a: SpinLock<DirectionQueue>,
}

/// Bidirectional capability-transferring IPC endpoint (inspired by Zircon `zx::channel`).
pub struct Channel {
    koid: Koid,
    peer_koid: Koid,
    side: EndpointSide,
    shared: Arc<ChannelShared>,
}

impl Channel {
    /// Creates an entangled pair of bidirectional IPC `Channel` endpoints `(endpoint_a, endpoint_b)`.
    pub fn create_pair() -> (Arc<Self>, Arc<Self>) {
        Self::create_service_pair(false)
    }

    pub(crate) fn create_service_pair(requires_gui: bool) -> (Arc<Self>, Arc<Self>) {
        let koid_a = Koid::allocate();
        let koid_b = Koid::allocate();

        let shared = Arc::new(ChannelShared {
            requires_gui,
            a_to_b: SpinLock::new(DirectionQueue::new()),
            b_to_a: SpinLock::new(DirectionQueue::new()),
        });

        let endpoint_a = Arc::new(Self {
            koid: koid_a,
            peer_koid: koid_b,
            side: EndpointSide::SideA,
            shared: Arc::clone(&shared),
        });

        let endpoint_b = Arc::new(Self {
            koid: koid_b,
            peer_koid: koid_a,
            side: EndpointSide::SideB,
            shared,
        });

        (endpoint_a, endpoint_b)
    }

    pub fn requires_gui(&self) -> bool {
        self.shared.requires_gui
    }

    /// Returns the `Koid` of the entangled peer endpoint.
    #[inline]
    pub fn peer_koid(&self) -> Koid {
        self.peer_koid
    }

    #[inline]
    fn outbound_queue(&self) -> &SpinLock<DirectionQueue> {
        match self.side {
            EndpointSide::SideA => &self.shared.a_to_b,
            EndpointSide::SideB => &self.shared.b_to_a,
        }
    }

    #[inline]
    fn inbound_queue(&self) -> &SpinLock<DirectionQueue> {
        match self.side {
            EndpointSide::SideA => &self.shared.b_to_a,
            EndpointSide::SideB => &self.shared.a_to_b,
        }
    }

    /// Enqueues a `MessagePacket` (bytes + transferred capabilities) to the peer endpoint
    /// while enforcing global byte quota, `try_reserve`, and self-transfer `Arc` cycle prevention (`L0-33`).
    fn check_cycles(&self, packet: &MessagePacket) -> Result<(), ChannelError> {
        // Iterative walk with one queue locked at a time. Either endpoint
        // retains both queues, including channels awaiting service accept.
        let mut seen: Vec<Arc<dyn KernelObject>> = Vec::new();
        let visit = |seen: &mut Vec<Arc<dyn KernelObject>>, obj: Arc<dyn KernelObject>| {
            let id = obj.koid();
            if id == self.koid || id == self.peer_koid {
                return Err(ChannelError::SelfTransferCycle);
            }
            if (obj.as_channel().is_some() || obj.as_service_listener().is_some())
                && !seen.iter().any(|o| o.koid() == id)
            {
                seen.try_reserve(1).map_err(|_| ChannelError::OutOfMemory)?;
                seen.push(obj);
            }
            Ok(())
        };
        for th in &packet.transferred {
            visit(&mut seen, th.object.clone())?;
        }
        let mut index = 0;
        while let Some(obj) = seen.get(index).cloned() {
            index += 1;
            if let Some(ch) = obj.as_channel() {
                for queue in [ch.inbound_queue(), ch.outbound_queue()] {
                    for msg in &queue.lock().messages {
                        for th in &msg.transferred {
                            visit(&mut seen, th.object.clone())?;
                        }
                    }
                }
            } else if let Some(listener) = obj.as_service_listener() {
                listener.visit_pending(|o| visit(&mut seen, o))?;
            }
        }
        Ok(())
    }

    pub fn write_msg(&self, packet: MessagePacket) -> Result<(), ChannelError> {
        let data_len = packet.data.len();
        if data_len > MAX_CHANNEL_MSG_BYTES {
            return Err(ChannelError::PayloadTooLarge(data_len));
        }
        let total_handles = packet.handles.len().saturating_add(packet.transferred.len());
        if total_handles > MAX_CHANNEL_MSG_HANDLES {
            return Err(ChannelError::TooManyHandles(total_handles));
        }
        // Prevent permanent `Arc` reference cycles by rejecting transfers of self or peer endpoint.
        let graph = if packet.transferred.iter().any(|th| {
            th.object.as_channel().is_some() || th.object.as_service_listener().is_some()
        }) {
            let guard = TRANSFER_GRAPH.lock();
            self.check_cycles(&packet)?;
            Some(guard)
        } else {
            None
        };
        if !try_reserve_global_bytes(data_len) {
            return Err(ChannelError::QuotaExceeded);
        }

        let waker_to_notify = {
            let mut guard = self.outbound_queue().lock();
            if guard.peer_closed {
                release_global_bytes(data_len);
                return Err(ChannelError::PeerClosed);
            }
            if guard.messages.len() >= MAX_CHANNEL_QUEUE_DEPTH {
                release_global_bytes(data_len);
                return Err(ChannelError::QueueFull);
            }
            if guard.messages.try_reserve(1).is_err() {
                release_global_bytes(data_len);
                return Err(ChannelError::OutOfMemory);
            }
            guard.messages.push_back(Arc::new(packet));
            guard.reader_waker.take()
        };
        drop(graph);

        if let Some(waker) = waker_to_notify {
            waker.wake();
        }

        Ok(())
    }

    /// Attempts a non-blocking read from the inbound queue of this channel endpoint.
    pub fn try_read_msg(&self) -> Result<Option<MessagePacket>, ChannelError> {
        self.try_pop_packet_checked(usize::MAX, usize::MAX)
    }

    /// Keep the head visible to cycle detection, depth and quota checks during copyout.
    /// No queue lock crosses the callback. A failed copy needs no allocation or requeue.
    pub fn receive_with<T, E>(
        &self,
        max_data: usize,
        max_handles: usize,
        deliver: impl FnOnce(&MessagePacket) -> Result<T, E>,
    ) -> Result<Option<Result<T, E>>, ChannelError> {
        let packet = {
            let mut q = self.inbound_queue().lock();
            if q.receiving { return Ok(None); }
            let Some(front) = q.messages.front() else {
                return if q.peer_closed { Err(ChannelError::PeerClosed) } else { Ok(None) };
            };
            if front.data.len() > max_data {
                return Err(ChannelError::PayloadTooLarge(front.data.len()));
            }
            if front.transferred.len() > max_handles {
                return Err(ChannelError::TooManyHandles(front.transferred.len()));
            }
            let packet = Arc::clone(front);
            q.receiving = true;
            packet
        };
        let result = deliver(&packet);
        let mut q = self.inbound_queue().lock();
        if result.is_ok() {
            q.messages.pop_front();
            release_global_bytes(packet.data.len());
        }
        drop(packet);
        q.receiving = false;
        let waker = q.reader_waker.take();
        drop(q);
        if let Some(w) = waker { w.wake(); }
        Ok(Some(result))
    }

    /// Peeks the front inbound packet and pops it only if its payload and handle count fit within
    /// `(max_data_len, max_handles)`. Leaves the packet intact on `PayloadTooLarge` / `TooManyHandles`.
    pub fn try_pop_packet_checked(
        &self,
        max_data_len: usize,
        max_handles: usize,
    ) -> Result<Option<MessagePacket>, ChannelError> {
        let mut guard = self.inbound_queue().lock();
        if guard.receiving { return Ok(None); }
        let Some(front) = guard.messages.front() else {
            if guard.peer_closed {
                return Err(ChannelError::PeerClosed);
            }
            return Ok(None);
        };
        if front.data.len() > max_data_len {
            return Err(ChannelError::PayloadTooLarge(front.data.len()));
        }
        if front.transferred.len() > max_handles {
            return Err(ChannelError::TooManyHandles(front.transferred.len()));
        }
        let pkt = Arc::into_inner(guard.messages.pop_front().unwrap()).unwrap();
        release_global_bytes(pkt.data.len());
        Ok(Some(pkt))
    }

    /// Asynchronously waits for the next `MessagePacket` on this endpoint using the kernel `Waker`
    /// without blocking the CPU.
    pub fn read_msg_async(&self) -> ChannelReadFuture<'_> {
        ChannelReadFuture { channel: self }
    }

    /// Atomically extracts capability handles from `sender_table` (enforcing `Rights::TRANSFER` and
    /// optional rights attenuation) and enqueues them onto the channel peer. Rolls back on failure.
    pub fn send_transferred(
        &self,
        sender_table: &mut HandleTable,
        data: Vec<u8>,
        handles: &[(HandleId, Option<Rights>)],
    ) -> Result<(), ChannelTransferError> {
        if data.len() > MAX_CHANNEL_MSG_BYTES {
            return Err(ChannelTransferError::Channel(ChannelError::PayloadTooLarge(
                data.len(),
            )));
        }
        if handles.len() > MAX_CHANNEL_MSG_HANDLES {
            return Err(ChannelTransferError::Channel(ChannelError::TooManyHandles(
                handles.len(),
            )));
        }
        let mut transferred = Vec::new();
        transferred
            .try_reserve_exact(handles.len())
            .map_err(|_| ChannelTransferError::Channel(ChannelError::OutOfMemory))?;
        self.stage_transfer(sender_table, handles, &mut transferred)?;
        let result = self.write_msg(MessagePacket::with_transferred(data, transferred));
        sender_table.finish_outgoing(handles, result.is_ok());
        result.map_err(ChannelTransferError::Channel)
    }

    /// The caller supplies preallocated space and releases the handle lock before enqueue.
    pub fn stage_transfer(
        &self,
        sender_table: &mut HandleTable,
        handles: &[(HandleId, Option<Rights>)],
        transferred: &mut Vec<TransferredHandle>,
    ) -> Result<(), ChannelTransferError> {
        if !transferred.is_empty() || transferred.capacity() < handles.len() {
            return Err(ChannelTransferError::Channel(ChannelError::OutOfMemory));
        }
        for (i, &(hid, attenuation)) in handles.iter().enumerate() {
            if handles[..i].iter().any(|(prev, _)| *prev == hid) {
                return Err(ChannelTransferError::Handle(HandleError::NotFound(hid)));
            }
            let required = Rights::TRANSFER | attenuation.unwrap_or(Rights::empty());
            let entry = sender_table.get(hid, required).map_err(ChannelTransferError::Handle)?;
            let obj_koid = entry.object().koid();
            if obj_koid == self.koid || obj_koid == self.peer_koid {
                return Err(ChannelTransferError::Channel(ChannelError::SelfTransferCycle));
            }
            transferred.push(TransferredHandle {
                object: Arc::clone(entry.object()),
                rights: attenuation.unwrap_or(entry.rights()),
            });
        }
        sender_table.stage_outgoing(handles);
        Ok(())
    }

    /// Reads the next message packet from the inbound queue and installs any transferred
    /// capability handles into `receiver_table`, returning `(data, legacy_ids, installed_ids)`.
    pub fn recv_transferred(
        &self,
        receiver_table: &mut HandleTable,
    ) -> Result<Option<(Vec<u8>, Vec<HandleId>, Vec<HandleId>)>, ChannelError> {
        // Verify destination handle capacity before popping from the queue so no packet is lost on TableFull.
        let mut installed = Vec::new();
        let pkt = {
            let mut guard = self.inbound_queue().lock();
            if guard.receiving { return Ok(None); }
            let Some(front) = guard.messages.front() else {
                if guard.peer_closed {
                    return Err(ChannelError::PeerClosed);
                }
                return Ok(None);
            };
            if receiver_table.len().saturating_add(front.transferred.len()) > MAX_HANDLES_PER_PROCESS {
                return Err(ChannelError::TooManyHandles(front.transferred.len()));
            }
            installed.try_reserve_exact(front.transferred.len())
                .map_err(|_| ChannelError::OutOfMemory)?;
            let pkt = Arc::into_inner(guard.messages.pop_front().unwrap()).unwrap();
            release_global_bytes(pkt.data.len());
            pkt
        };
        for th in pkt.transferred {
            match receiver_table.try_install_transferred(th) {
                Ok(hid) => installed.push(hid),
                Err(_) => {
                    for h in installed {
                        let _ = receiver_table.remove(h);
                    }
                    return Err(ChannelError::TooManyHandles(MAX_HANDLES_PER_PROCESS));
                }
            }
        }
        Ok(Some((pkt.data, pkt.handles, installed)))
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        let waker_to_notify = {
            let mut outbound = self.outbound_queue().lock();
            outbound.peer_closed = true;
            outbound.reader_waker.take()
        };
        // Nobody can read our inbox now. Release byte quota and drop queued capabilities outside locks.
        let discarded = {
            let mut inbound = self.inbound_queue().lock();
            inbound.peer_closed = true;
            core::mem::take(&mut inbound.messages)
        };
        let mut discarded_bytes = 0usize;
        for pkt in &discarded {
            discarded_bytes = discarded_bytes.saturating_add(pkt.data.len());
        }
        release_global_bytes(discarded_bytes);
        drop(discarded);

        if let Some(waker) = waker_to_notify {
            waker.wake();
        }
    }
}

impl fmt::Debug for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Channel")
            .field("koid", &self.koid)
            .field("peer_koid", &self.peer_koid)
            .field("side", &self.side)
            .finish()
    }
}

impl KernelObject for Channel {
    fn koid(&self) -> Koid {
        self.koid
    }

    fn object_type(&self) -> ObjectType {
        ObjectType::Channel
    }

    fn as_channel(&self) -> Option<&Channel> {
        Some(self)
    }
}

/// Future returned by [`Channel::read_msg_async`] that resolves when a [`MessagePacket`]
/// arrives on the channel endpoint or the peer closes.
pub struct ChannelReadFuture<'a> {
    channel: &'a Channel,
}

impl<'a> Future for ChannelReadFuture<'a> {
    type Output = Result<MessagePacket, ChannelError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self.channel.inbound_queue().lock();
        if guard.receiving {
            guard.reader_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        if let Some(packet) = guard.messages.pop_front() {
            let packet = Arc::into_inner(packet).unwrap();
            release_global_bytes(packet.data.len());
            return Poll::Ready(Ok(packet));
        }
        if guard.peer_closed {
            return Poll::Ready(Err(ChannelError::PeerClosed));
        }
        guard.reader_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}
