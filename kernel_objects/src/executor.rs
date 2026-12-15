#![forbid(unsafe_code)]

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::task::Wake;
use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::task::{Context, Poll, Waker};
use ostd::sync::SpinLock;

/// Maximum poll iterations performed in a single `Executor::run_until_idle` round (`L0-33`).
pub const MAX_POLLS_PER_RUN: usize = 1024;

/// Unique identifier for a kernel asynchronous task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(u64);

static NEXT_TASK_ID: AtomicU64 = AtomicU64::new(1);

impl TaskId {
    /// Allocates a new globally unique `TaskId`.
    pub fn allocate() -> Self {
        Self(NEXT_TASK_ID.fetch_add(1, Ordering::Relaxed))
    }

    #[inline]
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "task:#{}", self.0)
    }
}

/// Stackless asynchronous kernel task wrapping a pinned `Future` and deduplicated wake state.
pub struct Task {
    id: TaskId,
    is_queued: Arc<AtomicBool>,
    future: Pin<Box<dyn Future<Output = ()> + Send + 'static>>,
}

impl Task {
    /// Creates a new asynchronous `Task` from any `Future<Output = ()> + Send + 'static`.
    pub fn new(future: impl Future<Output = ()> + Send + 'static) -> Self {
        Self {
            id: TaskId::allocate(),
            is_queued: Arc::new(AtomicBool::new(false)),
            future: Box::pin(future),
        }
    }

    #[inline]
    pub fn id(&self) -> TaskId {
        self.id
    }

    fn poll(&mut self, context: &mut Context<'_>) -> Poll<()> {
        self.future.as_mut().poll(context)
    }
}

struct TaskWaker {
    task_id: TaskId,
    is_queued: Arc<AtomicBool>,
    ready_queue: Arc<SpinLock<VecDeque<TaskId>>>,
}

impl TaskWaker {
    fn new_waker(
        task_id: TaskId,
        is_queued: Arc<AtomicBool>,
        ready_queue: Arc<SpinLock<VecDeque<TaskId>>>,
    ) -> Waker {
        Waker::from(Arc::new(Self {
            task_id,
            is_queued,
            ready_queue,
        }))
    }

    fn wake_task(&self) {
        // Deduplicate repeated wake calls while this task is already in `ready_queue` (`L0-33`).
        if self
            .is_queued
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let mut q = self.ready_queue.lock();
            if q.try_reserve(1).is_ok() {
                q.push_back(self.task_id);
            } else {
                self.is_queued.store(false, Ordering::Release);
            }
        }
    }
}

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        self.wake_task();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wake_task();
    }
}

/// Cooperative `async/await` kernel executor managing a task table, `Waker` cache, and bounded ready queue.
pub struct Executor {
    tasks: BTreeMap<TaskId, Task>,
    ready_queue: Arc<SpinLock<VecDeque<TaskId>>>,
    waker_cache: BTreeMap<TaskId, Waker>,
}

impl Executor {
    /// Creates a new empty kernel `Executor`.
    pub fn new() -> Self {
        Self {
            tasks: BTreeMap::new(),
            ready_queue: Arc::new(SpinLock::new(VecDeque::new())),
            waker_cache: BTreeMap::new(),
        }
    }

    /// Spawns a new `Future` onto the executor's ready queue without blocking the caller.
    pub fn spawn(&mut self, future: impl Future<Output = ()> + Send + 'static) -> TaskId {
        let task = Task::new(future);
        let id = task.id();
        task.is_queued.store(true, Ordering::Release);
        self.tasks.insert(id, task);
        self.ready_queue.lock().push_back(id);
        id
    }

    /// Polls all currently ready tasks in the queue once without blocking.
    /// Returns the number of `poll` invocations performed.
    pub fn poll_ready(&mut self) -> usize {
        self.poll_budget(MAX_POLLS_PER_RUN)
    }

    fn poll_budget(&mut self, budget: usize) -> usize {
        let mut polled_count = 0;
        let snapshot_len = self.ready_queue.lock().len().min(budget);

        for _ in 0..snapshot_len {
            let Some(task_id) = self.ready_queue.lock().pop_front() else {
                break;
            };

            let Some(task) = self.tasks.get_mut(&task_id) else {
                continue;
            };

            // Clear `is_queued` before polling so a task calling `cx.waker().wake_by_ref()`
            // inside `poll()` can re-enqueue itself cleanly once.
            task.is_queued.store(false, Ordering::Release);
            let queued_flag = Arc::clone(&task.is_queued);
            let waker = self.waker_cache.entry(task_id).or_insert_with(|| {
                TaskWaker::new_waker(task_id, queued_flag, Arc::clone(&self.ready_queue))
            });

            let mut cx = Context::from_waker(waker);
            polled_count += 1;

            match task.poll(&mut cx) {
                Poll::Ready(()) => {
                    // A retained waker must not requeue a finished task.
                    task.is_queued.store(true, Ordering::Release);
                    self.tasks.remove(&task_id);
                    self.waker_cache.remove(&task_id);
                }
                Poll::Pending => {}
            }
        }

        polled_count
    }

    /// Cooperatively drives ready tasks up to `MAX_POLLS_PER_RUN` polls per round (prevents livelock).
    pub fn run_until_idle(&mut self) -> usize {
        let mut total_polls = 0;
        while total_polls < MAX_POLLS_PER_RUN && !self.ready_queue.lock().is_empty() {
            let polled = self.poll_budget(MAX_POLLS_PER_RUN - total_polls);
            if polled == 0 {
                break;
            }
            total_polls = total_polls.saturating_add(polled);
        }
        total_polls
    }

    /// Returns the number of active (unfinished) tasks in the executor.
    #[inline]
    pub fn active_task_count(&self) -> usize {
        self.tasks.len()
    }

    /// Returns the current number of entries waiting in the ready queue.
    #[inline]
    pub fn ready_queue_len(&self) -> usize {
        self.ready_queue.lock().len()
    }
}

impl Default for Executor {
    fn default() -> Self {
        Self::new()
    }
}

/// Future that yields execution once back to the kernel `Executor`, allowing other
/// queued tasks to make progress cooperatively.
pub struct YieldNow {
    yielded: bool,
}

impl Future for YieldNow {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// Cooperatively yields the current asynchronous task once, re-scheduling it via its `Waker`.
pub const fn yield_now() -> YieldNow {
    YieldNow { yielded: false }
}
