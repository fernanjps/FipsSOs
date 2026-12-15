#![forbid(unsafe_code)]

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt;
use ostd::sync::SpinLock;

use crate::channel::Channel;
use crate::object::{KernelObject, Koid, ObjectType};

/// Maximum length in bytes of a registered IPC service name.
pub const MAX_SERVICE_NAME_LEN: usize = 48;
/// Maximum number of unaccepted pending client connections queued per service.
pub const MAX_SERVICE_BACKLOG: usize = 16;
/// Maximum number of concurrently registered named services in `SERVICE_REGISTRY` (`L0-33`).
pub const MAX_REGISTERED_SERVICES: usize = 64;

/// Errors returned by named IPC service registration and connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceError {
    InvalidName,
    AlreadyExists,
    NotFound,
    QueueFull,
    RegistryFull,
    AccessDenied,
}

struct ServiceQueue {
    accepting: bool,
    pending: VecDeque<(Arc<Channel>, u64)>,
}

impl ServiceQueue {
    const fn new() -> Self {
        Self {
            accepting: false,
            pending: VecDeque::new(),
        }
    }
}

static SERVICE_REGISTRY: SpinLock<BTreeMap<(u32, String), Arc<SpinLock<ServiceQueue>>>> =
    SpinLock::new(BTreeMap::new());

fn is_valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SERVICE_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
}

/// Named capability IPC listener enabling independent processes to rendezvous via `Channel` pairs.
pub struct ServiceListener {
    koid: Koid,
    namespace_id: u32,
    name: String,
    queue: Arc<SpinLock<ServiceQueue>>,
}

impl ServiceListener {
    pub fn is_gui_service(name: &str) -> bool {
        name.starts_with("fipsos.wm.")
    }

    /// Returns `true` for reserved kernel/system IPC namespaces requiring explicit authority.
    pub fn is_reserved_namespace(name: &str) -> bool {
        name.starts_with("fipsos.") || name.starts_with("sys.") || name.starts_with("kernel.")
    }

    /// Registers a named IPC service listener isolated within `namespace_id` (0 = host, >0 = container).
    pub fn register_in_namespace(
        namespace_id: u32,
        name: &str,
        allow_reserved: bool,
    ) -> Result<Arc<Self>, ServiceError> {
        if !is_valid_service_name(name) {
            return Err(ServiceError::InvalidName);
        }
        if Self::is_reserved_namespace(name) && (!allow_reserved || namespace_id != 0) {
            return Err(ServiceError::AccessDenied);
        }
        let key = (namespace_id, String::from(name));
        let mut reg = SERVICE_REGISTRY.lock();
        if reg.contains_key(&key) {
            return Err(ServiceError::AlreadyExists);
        }
        if reg.len() >= MAX_REGISTERED_SERVICES {
            return Err(ServiceError::RegistryFull);
        }
        let queue = Arc::new(SpinLock::new(ServiceQueue::new()));
        reg.insert(key, Arc::clone(&queue));
        Ok(Arc::new(Self {
            koid: Koid::allocate(),
            namespace_id,
            name: String::from(name),
            queue,
        }))
    }

    /// Registers a named IPC service listener in host namespace 0 enforcing `allow_reserved`.
    pub fn register_with_authority(name: &str, allow_reserved: bool) -> Result<Arc<Self>, ServiceError> {
        Self::register_in_namespace(0, name, allow_reserved)
    }

    /// Registers a named IPC service listener in the kernel namespace (privileged caller).
    pub fn register(name: &str) -> Result<Arc<Self>, ServiceError> {
        Self::register_in_namespace(0, name, true)
    }

    /// Connects a client process (`peer_pid`) to a service inside `namespace_id`.
    pub fn connect_in_namespace(
        namespace_id: u32,
        name: &str,
        peer_pid: u64,
    ) -> Result<Arc<Channel>, ServiceError> {
        if !is_valid_service_name(name) {
            return Err(ServiceError::InvalidName);
        }
        let key = (namespace_id, String::from(name));
        let registry = SERVICE_REGISTRY.lock();
        let queue = registry.get(&key).ok_or(ServiceError::NotFound)?;
        let mut q = queue.lock();
        if q.pending.len() >= MAX_SERVICE_BACKLOG || q.pending.try_reserve(1).is_err() {
            return Err(ServiceError::QueueFull);
        }
        let (server_ch, client_ch) = Channel::create_service_pair(Self::is_gui_service(name));
        q.pending.push_back((server_ch, peer_pid));
        Ok(client_ch)
    }

    /// Connects a client process (`peer_pid`) to a registered service in host namespace 0.
    pub fn connect(name: &str, peer_pid: u64) -> Result<Arc<Channel>, ServiceError> {
        Self::connect_in_namespace(0, name, peer_pid)
    }

    pub(crate) fn visit_pending<E>(
        &self,
        mut visit: impl FnMut(Arc<dyn KernelObject>) -> Result<(), E>,
    ) -> Result<(), E> {
        for (ch, _) in &self.queue.lock().pending {
            visit(ch.clone())?;
        }
        Ok(())
    }

    /// Non-blocking dequeue of an inbound client `(server_channel, client_pid)` connection.
    pub fn try_accept(&self) -> Option<(Arc<Channel>, u64)> {
        self.accept_with(|ch, pid| Ok::<_, ()>((ch, pid)))?.ok()
    }

    /// Keep the backlog slot reserved until both peer PID and handle are delivered.
    pub fn accept_with<T, E>(
        &self,
        deliver: impl FnOnce(Arc<Channel>, u64) -> Result<T, E>,
    ) -> Option<Result<T, E>> {
        let (ch, pid) = {
            let mut q = self.queue.lock();
            if q.accepting { return None; }
            let head = q.pending.front()?.clone();
            q.accepting = true;
            head
        };
        let result = deliver(ch, pid);
        let mut q = self.queue.lock();
        if result.is_ok() {
            q.pending.pop_front();
        }
        q.accepting = false;
        Some(result)
    }

    #[inline]
    pub fn namespace_id(&self) -> u32 {
        self.namespace_id
    }

    /// Registered service name.
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for ServiceListener {
    fn drop(&mut self) {
        let key = (self.namespace_id, self.name.clone());
        let mut reg = SERVICE_REGISTRY.lock();
        if reg.get(&key).is_some_and(|q| Arc::ptr_eq(q, &self.queue)) {
            reg.remove(&key);
        }
        drop(reg);
        let pending = core::mem::take(&mut self.queue.lock().pending);
        drop(pending);
    }
}

impl fmt::Debug for ServiceListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceListener")
            .field("koid", &self.koid)
            .field("name", &self.name)
            .finish()
    }
}

impl KernelObject for ServiceListener {
    fn koid(&self) -> Koid {
        self.koid
    }

    fn object_type(&self) -> ObjectType {
        ObjectType::ServiceListener
    }

    fn as_service_listener(&self) -> Option<&ServiceListener> {
        Some(self)
    }
}
