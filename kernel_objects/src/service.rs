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
    pending: VecDeque<(Arc<Channel>, u64)>,
}

impl ServiceQueue {
    const fn new() -> Self {
        Self {
            pending: VecDeque::new(),
        }
    }
}

static SERVICE_REGISTRY: SpinLock<BTreeMap<String, Arc<SpinLock<ServiceQueue>>>> =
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

    /// Registers a named IPC service listener enforcing `MAX_REGISTERED_SERVICES` and
    /// namespace capability checks (`allow_reserved`).
    pub fn register_with_authority(name: &str, allow_reserved: bool) -> Result<Arc<Self>, ServiceError> {
        if !is_valid_service_name(name) {
            return Err(ServiceError::InvalidName);
        }
        if Self::is_reserved_namespace(name) && !allow_reserved {
            return Err(ServiceError::AccessDenied);
        }
        let mut reg = SERVICE_REGISTRY.lock();
        if reg.contains_key(name) {
            return Err(ServiceError::AlreadyExists);
        }
        if reg.len() >= MAX_REGISTERED_SERVICES {
            return Err(ServiceError::RegistryFull);
        }
        let queue = Arc::new(SpinLock::new(ServiceQueue::new()));
        reg.insert(String::from(name), Arc::clone(&queue));
        Ok(Arc::new(Self {
            koid: Koid::allocate(),
            name: String::from(name),
            queue,
        }))
    }

    /// Registers a named IPC service listener in the kernel namespace (privileged caller).
    pub fn register(name: &str) -> Result<Arc<Self>, ServiceError> {
        Self::register_with_authority(name, true)
    }

    /// Connects a client process (`peer_pid`) to a registered service, returning its `Channel` endpoint.
    pub fn connect(name: &str, peer_pid: u64) -> Result<Arc<Channel>, ServiceError> {
        if !is_valid_service_name(name) {
            return Err(ServiceError::InvalidName);
        }
        let registry = SERVICE_REGISTRY.lock();
        let queue = registry
            .get(name)
            .ok_or(ServiceError::NotFound)?;
        let mut q = queue.lock();
        if q.pending.len() >= MAX_SERVICE_BACKLOG || q.pending.try_reserve(1).is_err() {
            return Err(ServiceError::QueueFull);
        }
        let (server_ch, client_ch) = Channel::create_service_pair(Self::is_gui_service(name));
        q.pending.push_back((server_ch, peer_pid));
        Ok(client_ch)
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
        self.queue.lock().pending.pop_front()
    }

    /// Registered service name.
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for ServiceListener {
    fn drop(&mut self) {
        let mut reg = SERVICE_REGISTRY.lock();
        if reg.get(&self.name).is_some_and(|q| Arc::ptr_eq(q, &self.queue)) {
            reg.remove(&self.name);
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
