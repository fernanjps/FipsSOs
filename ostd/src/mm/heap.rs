use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

static HEAP_TOTAL_BYTES: AtomicUsize = AtomicUsize::new(0);

const MIN_BLOCK_SIZE: usize = core::mem::size_of::<FreeBlock>();
const BLOCK_ALIGN: usize = core::mem::align_of::<FreeBlock>();
const HEADER_SIZE: usize = core::mem::size_of::<AllocHeader>();

#[repr(C)]
struct FreeBlock {
    size: usize,
    next: *mut FreeBlock,
}

/// Metadata stored directly before each allocated payload so `deallocate` recovers
/// the exact chunk bounds (including any < `MIN_BLOCK_SIZE` front/back tail) for full coalescing.
#[repr(C)]
struct AllocHeader {
    chunk_start: usize,
    chunk_size: usize,
}

/// Intrusive Free-List Heap Allocator with block splitting and address-ordered coalescing.
pub struct FreeListHeap {
    head: *mut FreeBlock,
}

// SAFETY: Access to `FreeListHeap` is serialized by `LockedHeap`'s spinlock.
unsafe impl Send for FreeListHeap {}

impl FreeListHeap {
    pub const fn new() -> Self {
        Self { head: null_mut() }
    }

    /// Initializes the heap with a contiguous virtual memory region `[heap_start, heap_start + heap_size)`.
    ///
    /// # Safety
    /// Caller must guarantee the memory range is valid, writable, exclusively owned, and aligned.
    pub unsafe fn init(&mut self, heap_start: usize, heap_size: usize) {
        let aligned_start = align_up(heap_start, BLOCK_ALIGN);
        let aligned_size = heap_size.saturating_sub(aligned_start - heap_start) & !(BLOCK_ALIGN - 1);
        assert!(
            aligned_size >= MIN_BLOCK_SIZE,
            "Region de Heap demasiado pequena."
        );

        let initial_block = aligned_start as *mut FreeBlock;
        // SAFETY: `initial_block` is properly aligned and within the exclusively owned heap region.
        unsafe {
            (*initial_block).size = aligned_size;
            (*initial_block).next = null_mut();
        }
        self.head = initial_block;
        HEAP_TOTAL_BYTES.store(aligned_size, Ordering::Release);
    }

    /// Appends a freshly allocated HHDM memory block to the free list, coalescing adjacent ranges.
    ///
    /// # Safety
    /// Caller must guarantee the region is valid, writable, exclusively owned, and mapped in HHDM.
    pub unsafe fn add_region(&mut self, region_start: usize, region_size: usize) -> usize {
        let aligned_start = align_up(region_start, BLOCK_ALIGN);
        let usable_size = region_size.saturating_sub(aligned_start - region_start);
        let aligned_size = usable_size & !(BLOCK_ALIGN - 1);
        if aligned_size < MIN_BLOCK_SIZE {
            return 0;
        }
        // SAFETY: Inserts and coalesces the new memory region in address order.
        unsafe {
            self.insert_free_block(aligned_start, aligned_size);
        }
        aligned_size
    }

    pub fn allocate(&mut self, layout: Layout) -> *mut u8 {
        let payload_size = align_up(layout.size().max(1), BLOCK_ALIGN);
        let align = layout.align().max(BLOCK_ALIGN);

        let mut prev: *mut FreeBlock = null_mut();
        let mut current = self.head;

        while !current.is_null() {
            // SAFETY: `current` is a valid node in the intrusive free list.
            let block_addr = current as usize;
            let block_size = unsafe { (*current).size };
            let next_block = unsafe { (*current).next };
            let block_end = block_addr.saturating_add(block_size);

            let Some(min_user_start) = block_addr.checked_add(HEADER_SIZE) else {
                prev = current;
                current = next_block;
                continue;
            };
            let Some(user_ptr) = align_up_checked(min_user_start, align) else {
                prev = current;
                current = next_block;
                continue;
            };
            let Some(min_chunk_end) = user_ptr.checked_add(payload_size) else {
                prev = current;
                current = next_block;
                continue;
            };

            if min_chunk_end <= block_end {
                let header_addr = user_ptr - HEADER_SIZE;
                let front_gap = header_addr - block_addr;
                let front_split = front_gap >= MIN_BLOCK_SIZE;
                let chunk_start = if front_split { header_addr } else { block_addr };

                let remaining_back = block_end - min_chunk_end;
                let back_split = remaining_back >= MIN_BLOCK_SIZE;
                let actual_chunk_end = if back_split { min_chunk_end } else { block_end };
                let actual_chunk_size = actual_chunk_end - chunk_start;

                let mut replacement: *mut FreeBlock = next_block;
                if back_split {
                    let back_block = min_chunk_end as *mut FreeBlock;
                    // SAFETY: `min_chunk_end` is aligned to `BLOCK_ALIGN` and has `remaining_back >= MIN_BLOCK_SIZE`.
                    unsafe {
                        (*back_block).size = remaining_back;
                        (*back_block).next = next_block;
                    }
                    replacement = back_block;
                }

                if front_split {
                    // Keep `current` as a shrunk front free block.
                    // SAFETY: `current` remains valid at `block_addr` with `front_gap >= MIN_BLOCK_SIZE`.
                    unsafe {
                        (*current).size = front_gap;
                        (*current).next = replacement;
                    }
                } else if prev.is_null() {
                    self.head = replacement;
                } else {
                    // SAFETY: `prev` is a valid preceding block in the free list.
                    unsafe {
                        (*prev).next = replacement;
                    }
                }

                let header_ptr = header_addr as *mut AllocHeader;
                // SAFETY: `header_addr` is `BLOCK_ALIGN`-aligned and strictly inside `[chunk_start, user_ptr)`.
                unsafe {
                    (*header_ptr).chunk_start = chunk_start;
                    (*header_ptr).chunk_size = actual_chunk_size;
                }
                return user_ptr as *mut u8;
            }

            prev = current;
            current = next_block;
        }

        null_mut()
    }

    /// # Safety
    /// A non-null pointer must refer to a live allocation with its original layout.
    pub unsafe fn deallocate(&mut self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let header_ptr = (ptr as usize - HEADER_SIZE) as *const AllocHeader;
        // SAFETY: Every pointer returned by `allocate` is preceded by an aligned `AllocHeader`.
        let (block_addr, size) = unsafe { ((*header_ptr).chunk_start, (*header_ptr).chunk_size) };
        let header = header_ptr as usize;
        let end = block_addr.checked_add(size).expect("Invalid heap chunk");
        let payload_end = (ptr as usize).checked_add(align_up(layout.size().max(1), BLOCK_ALIGN))
            .expect("Invalid heap layout");
        assert!(block_addr % BLOCK_ALIGN == 0 && size % BLOCK_ALIGN == 0
            && block_addr <= header && header - block_addr < MIN_BLOCK_SIZE
            && payload_end <= end && end - payload_end < MIN_BLOCK_SIZE);
        // SAFETY: Reclaims the full chunk including absorbed front/back tails for full coalescing.
        unsafe {
            self.insert_free_block(block_addr, size);
        }
    }

    unsafe fn insert_free_block(&mut self, block_addr: usize, size: usize) {
        if size < MIN_BLOCK_SIZE {
            return;
        }
        let new_block = block_addr as *mut FreeBlock;

        // Insert in address order to support immediate coalescing of adjacent blocks
        let mut prev: *mut FreeBlock = null_mut();
        let mut current = self.head;

        while !current.is_null() && (current as usize) < block_addr {
            prev = current;
            // SAFETY: `current` is a valid node in the free list.
            current = unsafe { (*current).next };
        }

        // Reject overlapping chunks before overwriting any free-list links.
        assert!(current.is_null() || block_addr + size <= current as usize);
        assert!(prev.is_null() || prev as usize + unsafe { (*prev).size } <= block_addr);
        // SAFETY: `new_block` points to the freed chunk of at least `MIN_BLOCK_SIZE` bytes.
        unsafe {
            (*new_block).size = size;
            (*new_block).next = current;
        }

        if prev.is_null() {
            self.head = new_block;
        } else {
            // SAFETY: `prev` is valid.
            unsafe {
                (*prev).next = new_block;
            }
        }

        // Coalesce with next block if adjacent
        if !current.is_null() && (block_addr + size) == (current as usize) {
            // SAFETY: Both `new_block` and `current` are valid adjacent free blocks.
            unsafe {
                (*new_block).size += (*current).size;
                (*new_block).next = (*current).next;
            }
        }

        // Coalesce with previous block if adjacent
        if !prev.is_null() {
            // SAFETY: `prev` and `new_block` are valid free blocks.
            unsafe {
                if (prev as usize) + (*prev).size == block_addr {
                    (*prev).size += (*new_block).size;
                    (*prev).next = (*new_block).next;
                }
            }
        }
    }

    /// Sums the total free bytes currently available across the intrusive free list.
    pub fn free_bytes(&self) -> usize {
        let mut total = 0usize;
        let mut current = self.head;
        let mut guard = 0usize;
        while !current.is_null() && guard < 131_072 {
            // SAFETY: `current` traverses blocks linked inside `self.head` while holding `LockedHeap`.
            unsafe {
                total = total.saturating_add((*current).size);
                current = (*current).next;
            }
            guard += 1;
        }
        total
    }
}

/// Spinlock-protected Global Heap Allocator for `ostd`.
pub struct LockedHeap {
    lock: AtomicBool,
    heap: core::cell::UnsafeCell<FreeListHeap>,
}

// SAFETY: `LockedHeap` synchronizes all access to `UnsafeCell<FreeListHeap>` using `lock`.
unsafe impl Sync for LockedHeap {}

/// RAII lock guard guaranteeing `LockedHeap::lock` is always released on scope exit or panic.
struct HeapLockGuard<'a> {
    lock: &'a AtomicBool,
}

impl Drop for HeapLockGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.lock.store(false, Ordering::Release);
    }
}

impl LockedHeap {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            heap: core::cell::UnsafeCell::new(FreeListHeap::new()),
        }
    }

    fn with_lock<R>(&self, f: impl FnOnce(&mut FreeListHeap) -> R) -> R {
        crate::arch::without_interrupts(|| {
            while self
                .lock
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
            {
                super::vm_space::service_pending_tlb_shootdown();
                core::hint::spin_loop();
            }
            let _guard = HeapLockGuard { lock: &self.lock };

            // SAFETY: Exclusive access is guaranteed by `self.lock` and disabled interrupts.
            unsafe { f(&mut *self.heap.get()) }
        })
    }
}

unsafe impl GlobalAlloc for LockedHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = self.with_lock(|heap| heap.allocate(layout));
        if !ptr.is_null() {
            return ptr;
        }
        if super::is_initialized() {
            let min_need = align_up(
                layout
                    .size()
                    .saturating_add(layout.align())
                    .saturating_add(HEADER_SIZE + MIN_BLOCK_SIZE),
                super::PAGE_SIZE,
            )
            .max(super::PAGE_SIZE);
            // Adaptive descending growth: 2 MiB -> 256 KiB -> 64 KiB -> max(4 KiB, needed).
            let grow_steps = [2 * 1024 * 1024, 256 * 1024, 64 * 1024, min_need];
            for &step in &grow_steps {
                let grow_bytes = step.max(min_need);
                let grow_frames = grow_bytes.div_ceil(super::PAGE_SIZE);
                if let Some(phys) = super::frame::allocate_contiguous_frames(grow_frames) {
                    let virt = super::phys_to_virt(phys) as usize;
                    let actual_bytes = grow_frames * super::PAGE_SIZE;
                    return self.with_lock(|heap| {
                        // SAFETY: `virt..virt+actual_bytes` is freshly allocated HHDM memory from `frame`.
                        let added = unsafe { heap.add_region(virt, actual_bytes) };
                        HEAP_TOTAL_BYTES.fetch_add(added, Ordering::AcqRel);
                        heap.allocate(layout)
                    });
                }
                if grow_bytes == min_need {
                    break;
                }
            }
        }
        null_mut()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Caller guarantees `ptr` and `layout` match a previous allocation.
        self.with_lock(|heap| unsafe { heap.deallocate(ptr, layout) });
    }
}

#[global_allocator]
static GLOBAL_HEAP: LockedHeap = LockedHeap::new();

#[inline]
const fn align_up(addr: usize, align: usize) -> usize {
    (addr + align - 1) & !(align - 1)
}

#[inline]
const fn align_up_checked(addr: usize, align: usize) -> Option<usize> {
    match addr.checked_add(align - 1) {
        Some(v) => Some(v & !(align - 1)),
        None => None,
    }
}

#[inline]
pub fn total_bytes() -> usize {
    HEAP_TOTAL_BYTES.load(Ordering::Acquire)
}

/// Returns live `(used_bytes, total_bytes)` for the global kernel heap.
pub fn stats() -> (usize, usize) {
    let total = total_bytes();
    let free = GLOBAL_HEAP.with_lock(|heap| heap.free_bytes());
    let used = total.saturating_sub(free);
    (used, total)
}

/// Initializes the global kernel heap allocator.
///
/// # Safety
/// Must be called once during `ostd::mm::init` with a valid, exclusively owned HHDM region.
pub(crate) unsafe fn init(heap_start: usize, heap_size: usize) {
    // SAFETY: Guaranteed by caller (`ostd::mm::init`).
    GLOBAL_HEAP.with_lock(|heap| unsafe { heap.init(heap_start, heap_size) });
}
