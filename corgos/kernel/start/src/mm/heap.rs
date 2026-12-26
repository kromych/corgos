//! Segregated power-of-2 kernel slab allocator in the randomized heap window.
//!
//! Limitations: uses a single IRQ-disabled spinlock across all allocations; slab pages carved
//! into 32..=4096-byte size classes stay on freelists and are not returned to the physical
//! frame allocator. Allocations larger than 4096 bytes use contiguous physical pages via the randomized HHDM.

use crate::mm::phys::{self, PageTag};
use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;
use crate::layout::phys_to_hhdm;
use corgos_abi::vm::{PAGE_SIZE};
use spin::Mutex;

const SIZE_CLASSES: [usize; 8] = [32, 64, 128, 256, 512, 1024, 2048, 4096];

#[repr(C)]
struct FreeNode {
    next: *mut FreeNode,
}

struct SlabAllocator {
    offset: u64,
    heads: [*mut FreeNode; SIZE_CLASSES.len()],
}

// SAFETY: `SlabAllocator` is exclusively accessed behind `KernelHeap`'s IRQ-disabled `Mutex`.
unsafe impl Send for SlabAllocator {}

impl SlabAllocator {
    const fn new() -> Self {
        Self {
            offset: 0,
            heads: [null_mut(); SIZE_CLASSES.len()],
        }
    }

    fn class_for(size: usize) -> Option<usize> {
        SIZE_CLASSES.iter().position(|&c| c >= size)
    }

    fn refill(&mut self, class_idx: usize) -> bool {
        let Some(pa) = phys::alloc_page_tagged(PageTag::KernelHeap) else {
            return false;
        };
        let Some(va) = crate::mm::virt::map_slab(self.offset, pa) else {
            phys::free_page_tagged(pa, PageTag::KernelHeap);
            return false;
        };
        self.offset += PAGE_SIZE as u64;
        let obj_size = SIZE_CLASSES[class_idx];
        let count = PAGE_SIZE / obj_size;
        for i in 0..count {
            let node = (va + i * obj_size) as *mut FreeNode;
            // SAFETY: `pa` is a freshly allocated exclusive physical page mapped RW in the heap,
            // and `i * obj_size` is aligned to >= 32 bytes.
            unsafe {
                (*node).next = self.heads[class_idx];
            }
            self.heads[class_idx] = node;
        }
        true
    }

    fn alloc(&mut self, size: usize) -> *mut u8 {
        let Some(idx) = Self::class_for(size) else {
            let pages = size.div_ceil(PAGE_SIZE);
            return phys::alloc_contiguous_zeroed_tagged(pages, PageTag::KernelHeap)
                .map_or(null_mut(), |pa| phys_to_hhdm(pa) as *mut u8);
        };
        if self.heads[idx].is_null() && !self.refill(idx) {
            return null_mut();
        }
        let node = self.heads[idx];
        // SAFETY: `node` is a non-null slab node pushed by `refill` or `dealloc`.
        unsafe {
            self.heads[idx] = (*node).next;
        }
        node as *mut u8
    }

    fn dealloc(&mut self, ptr: *mut u8, size: usize) {
        let Some(idx) = Self::class_for(size) else {
            let pages = size.div_ceil(PAGE_SIZE);
            let pa = crate::layout::hhdm_to_phys(ptr as u64);
            phys::free_contiguous_tagged(pa, pages, PageTag::KernelHeap);
            return;
        };
        let node = ptr as *mut FreeNode;
        // SAFETY: `ptr` was previously allocated from this slab class (`>= 32` B, aligned >= 8)
        // and is no longer aliased per `GlobalAlloc::dealloc`.
        unsafe {
            (*node).next = self.heads[idx];
        }
        self.heads[idx] = node;
    }
}

pub struct KernelHeap(Mutex<SlabAllocator>);

impl KernelHeap {
    pub const fn new() -> Self {
        Self(Mutex::new(SlabAllocator::new()))
    }
}

// SAFETY: `KernelHeap` disables local IRQs and locks its `Mutex` around every allocation and
// deallocation, returning disjoint, properly aligned pointers or null on OOM.
unsafe impl GlobalAlloc for KernelHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() > PAGE_SIZE {
            return null_mut();
        }
        let size = layout.size().max(layout.align()).max(32);
        let irq = crate::arch::irq_save_disable();
        let ptr = self.0.lock().alloc(size);
        crate::arch::irq_restore(irq);
        ptr
    }

    // SAFETY: GlobalAlloc requires the original pointer and layout from this allocator.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let size = layout.size().max(layout.align()).max(32);
        let irq = crate::arch::irq_save_disable();
        self.0.lock().dealloc(ptr, size);
        crate::arch::irq_restore(irq);
    }
}

#[global_allocator]
static KERNEL_HEAP: KernelHeap = KernelHeap::new();
