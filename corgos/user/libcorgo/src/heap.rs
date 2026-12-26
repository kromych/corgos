//! Userspace global allocator and virtual-address range reserver.
//!
//! Small allocations (<= 4 KiB) use power-of-two slab free lists (`SIZE_CLASSES`)
//! backed by demand-zero anonymous pages mapped via `SYS_VM_MAP(..., CAP_NULL, ...)`
//! in `USER_HEAP_BASE..USER_HEAP_LIMIT`. Larger allocations map and unmap whole
//! pages directly and recycle freed VA intervals in a fixed-size coalescing table
//! (`LARGE_FREE_CAP`).
//!
//! Limitations: slab pages are never returned to the kernel once allocated, and
//! freed VA intervals beyond `LARGE_FREE_CAP` / `MMAP_FREE_CAP` are not recycled
//! (their physical pages are still unmapped).

use crate::sys;
use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;
use corgos_abi::cap::CAP_SELF_ASPACE;
use corgos_abi::vm::{
    VmPerms, PAGE_SIZE, USER_HEAP_BASE, USER_HEAP_LIMIT, USER_MMAP_BASE, USER_MMAP_LIMIT,
};
use spin::Mutex;

const SIZE_CLASSES: [usize; 8] = [32, 64, 128, 256, 512, 1024, 2048, 4096];
const LARGE_FREE_CAP: usize = 512;
const MMAP_FREE_CAP: usize = 128;

#[repr(C)]
struct FreeNode {
    next: *mut FreeNode,
}

struct UserSlab {
    next_va: u64,
    next_mmap_va: u64,
    heads: [*mut FreeNode; SIZE_CLASSES.len()],
    /// Sorted, coalesced free VA intervals `(va, bytes)` recycled from large `dealloc` calls
    /// so long-running servers (`posixd`, `vfsd`) can reuse space below `USER_HEAP_LIMIT`.
    large_free: [(u64, u64); LARGE_FREE_CAP],
    large_free_len: usize,
    /// Sorted, coalesced free VA intervals `(va, bytes)` recycled from `release_va_range`
    /// so repeated `USER_MMAP_BASE` mappings reuse existing L3 page tables.
    mmap_free: [(u64, u64); MMAP_FREE_CAP],
    mmap_free_len: usize,
}

// SAFETY: `UserSlab` is only accessed through `USER_ALLOC: Mutex<UserSlab>`, serializing all
// raw free-list pointer mutations across threads in the same address space.
unsafe impl Send for UserSlab {}

impl UserSlab {
    const fn new() -> Self {
        Self {
            next_va: 0,
            next_mmap_va: 0,
            heads: [null_mut(); SIZE_CLASSES.len()],
            large_free: [(0, 0); LARGE_FREE_CAP],
            large_free_len: 0,
            mmap_free: [(0, 0); MMAP_FREE_CAP],
            mmap_free_len: 0,
        }
    }

    fn alloc_mmap_va_range(&mut self, bytes: u64) -> u64 {
        let aligned = (bytes + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1);
        let total = aligned + PAGE_SIZE as u64; // 1 trailing guard page between mappings
        for i in 0..self.mmap_free_len {
            let (va, len) = self.mmap_free[i];
            if len >= total {
                if len == total {
                    for j in i..self.mmap_free_len - 1 {
                        self.mmap_free[j] = self.mmap_free[j + 1];
                    }
                    self.mmap_free_len -= 1;
                } else {
                    self.mmap_free[i] = (va + total, len - total);
                }
                return va;
            }
        }
        if self.next_mmap_va == 0 {
            self.next_mmap_va = USER_MMAP_BASE + (sys::random_word() & ((256 << 30) - PAGE_SIZE as u64));
        }
        let va = self.next_mmap_va;
        self.next_mmap_va = self.next_mmap_va.saturating_add(total);
        va
    }

    fn free_mmap_va_range(&mut self, va: u64, bytes: u64) {
        let aligned = (bytes + PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1);
        let total = aligned + PAGE_SIZE as u64;
        if aligned == 0 || !(USER_MMAP_BASE..USER_MMAP_LIMIT).contains(&va) || va >= self.next_mmap_va
        {
            return;
        }
        let mut pos = 0usize;
        while pos < self.mmap_free_len && self.mmap_free[pos].0 < va {
            pos += 1;
        }
        let merge_prev = pos > 0 && self.mmap_free[pos - 1].0 + self.mmap_free[pos - 1].1 == va;
        let merge_next = pos < self.mmap_free_len && va + total == self.mmap_free[pos].0;
        if merge_prev && merge_next {
            self.mmap_free[pos - 1].1 += total + self.mmap_free[pos].1;
            for j in pos..self.mmap_free_len - 1 {
                self.mmap_free[j] = self.mmap_free[j + 1];
            }
            self.mmap_free_len -= 1;
        } else if merge_prev {
            self.mmap_free[pos - 1].1 += total;
        } else if merge_next {
            self.mmap_free[pos].0 = va;
            self.mmap_free[pos].1 += total;
        } else if self.mmap_free_len < MMAP_FREE_CAP {
            for j in (pos..self.mmap_free_len).rev() {
                self.mmap_free[j + 1] = self.mmap_free[j];
            }
            self.mmap_free[pos] = (va, total);
            self.mmap_free_len += 1;
        }
        while self.mmap_free_len > 0 {
            let (tail_va, tail_len) = self.mmap_free[self.mmap_free_len - 1];
            if tail_va + tail_len == self.next_mmap_va {
                self.next_mmap_va = tail_va;
                self.mmap_free_len -= 1;
            } else {
                break;
            }
        }
    }

    fn alloc_va_range(&mut self, bytes: u64) -> Option<u64> {
        for i in 0..self.large_free_len {
            let (va, len) = self.large_free[i];
            if len >= bytes {
                if len == bytes {
                    for j in i..self.large_free_len - 1 {
                        self.large_free[j] = self.large_free[j + 1];
                    }
                    self.large_free_len -= 1;
                } else {
                    self.large_free[i] = (va + bytes, len - bytes);
                }
                return Some(va);
            }
        }
        if self.next_va == 0 {
            self.next_va = USER_HEAP_BASE + (sys::random_word() & ((16 << 30) - PAGE_SIZE as u64));
        }
        let end = self.next_va.checked_add(bytes)?;
        if end > USER_HEAP_LIMIT {
            return None;
        }
        let va = self.next_va;
        self.next_va = end;
        Some(va)
    }

    fn free_va_range(&mut self, va: u64, bytes: u64) {
        if bytes == 0 || !(USER_HEAP_BASE..USER_HEAP_LIMIT).contains(&va) {
            return;
        }
        let mut pos = 0usize;
        while pos < self.large_free_len && self.large_free[pos].0 < va {
            pos += 1;
        }
        let merge_prev = pos > 0 && self.large_free[pos - 1].0 + self.large_free[pos - 1].1 == va;
        let merge_next = pos < self.large_free_len && va + bytes == self.large_free[pos].0;
        if merge_prev && merge_next {
            self.large_free[pos - 1].1 += bytes + self.large_free[pos].1;
            for j in pos..self.large_free_len - 1 {
                self.large_free[j] = self.large_free[j + 1];
            }
            self.large_free_len -= 1;
        } else if merge_prev {
            self.large_free[pos - 1].1 += bytes;
        } else if merge_next {
            self.large_free[pos].0 = va;
            self.large_free[pos].1 += bytes;
        } else if self.large_free_len < LARGE_FREE_CAP {
            for j in (pos..self.large_free_len).rev() {
                self.large_free[j + 1] = self.large_free[j];
            }
            self.large_free[pos] = (va, bytes);
            self.large_free_len += 1;
        }
        while self.large_free_len > 0 {
            let (tail_va, tail_len) = self.large_free[self.large_free_len - 1];
            if tail_va + tail_len == self.next_va {
                self.next_va = tail_va;
                self.large_free_len -= 1;
            } else {
                break;
            }
        }
    }

    fn map_pages(&mut self, pages: usize) -> Option<u64> {
        let bytes = (pages as u64).checked_mul(PAGE_SIZE as u64)?;
        let va = self.alloc_va_range(bytes)?;
        // Map demand-zero anonymous pages in 65536-page chunks via `CAP_NULL` so
        // the kernel owns the backing frames directly and reclaims them on `vm_unmap` or exit.
        let mut rem = pages as u64;
        let mut cur = va;
        while rem > 0 {
            let chunk = rem.min(65536);
            if sys::vm_map(
                CAP_SELF_ASPACE,
                corgos_abi::cap::CAP_NULL,
                cur,
                VmPerms::READ | VmPerms::WRITE,
                chunk,
            )
            .is_err()
            {
                if cur > va {
                    let _ = sys::vm_unmap(CAP_SELF_ASPACE, va, (cur - va) / PAGE_SIZE as u64);
                }
                self.free_va_range(va, bytes);
                return None;
            }
            cur += chunk * PAGE_SIZE as u64;
            rem -= chunk;
        }
        Some(va)
    }

    fn refill(&mut self, idx: usize) -> bool {
        let Some(va) = self.map_pages(1) else {
            return false;
        };
        let obj_sz = SIZE_CLASSES[idx];
        let count = PAGE_SIZE / obj_sz;
        for i in 0..count {
            let node = (va as usize + i * obj_sz) as *mut FreeNode;
            // SAFETY: `va` is a freshly mapped 4 KiB RW page and `i * obj_sz` is 32-byte aligned
            // and exclusively owned by `UserSlab`.
            unsafe { (*node).next = self.heads[idx] };
            self.heads[idx] = node;
        }
        true
    }

    fn alloc(&mut self, size: usize) -> *mut u8 {
        if let Some(idx) = SIZE_CLASSES.iter().position(|&c| c >= size) {
            if self.heads[idx].is_null() && !self.refill(idx) {
                return null_mut();
            }
            let node = self.heads[idx];
            // SAFETY: `node` is non-null and came from a valid mapped slab slot pushed by `refill`/`dealloc`.
            unsafe { self.heads[idx] = (*node).next };
            node as *mut u8
        } else {
            let pages = size.div_ceil(PAGE_SIZE);
            self.map_pages(pages).map_or(null_mut(), |va| va as *mut u8)
        }
    }

    fn dealloc(&mut self, ptr: *mut u8, size: usize) {
        if let Some(idx) = SIZE_CLASSES.iter().position(|&c| c >= size) {
            let node = ptr as *mut FreeNode;
            // SAFETY: `ptr` was allocated from this slab class (`>= 32` bytes, aligned to >= 8)
            // and is no longer referenced by the caller per `GlobalAlloc::dealloc` contract.
            unsafe { (*node).next = self.heads[idx] };
            self.heads[idx] = node;
        } else {
            // Unmap physical pages and return the VA interval to the coalescing free table.
            let pages = size.div_ceil(PAGE_SIZE) as u64;
            let mut rem = pages;
            let mut cur = ptr as u64;
            while rem > 0 {
                let chunk = rem.min(65536);
                let _ = sys::vm_unmap(CAP_SELF_ASPACE, cur, chunk);
                cur += chunk * PAGE_SIZE as u64;
                rem -= chunk;
            }
            self.free_va_range(ptr as u64, pages * PAGE_SIZE as u64);
        }
    }
}

static USER_ALLOC: Mutex<UserSlab> = Mutex::new(UserSlab::new());

pub struct UserGlobalAlloc;

// SAFETY: `UserGlobalAlloc` serializes all allocations via `USER_ALLOC: Mutex<UserSlab>` and
// returns non-overlapping, properly aligned pointers backed by RW user pages (or null on OOM).
unsafe impl GlobalAlloc for UserGlobalAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let size = layout.size().max(layout.align()).max(32);
        USER_ALLOC.lock().alloc(size)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let size = layout.size().max(layout.align()).max(32);
        USER_ALLOC.lock().dealloc(ptr, size);
    }

    // SAFETY: Caller upholds `GlobalAlloc::alloc_zeroed` preconditions (`layout.size() > 0`).
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let size = layout.size().max(layout.align()).max(32);
        let ptr = USER_ALLOC.lock().alloc(size);
        // Allocations > 4096 bytes are freshly mapped via `CAP_NULL` (kernel demand-zero pages),
        // so skipping `write_bytes` preserves lazy physical-page materialization for large buffers.
        // Slab allocations <= 4096 bytes may reuse previously freed slots and must be zeroed.
        if !ptr.is_null() && size <= PAGE_SIZE {
            // SAFETY: `ptr` is non-null and exclusively owned for at least `layout.size()` bytes.
            unsafe {
                core::ptr::write_bytes(ptr, 0, layout.size());
            }
        }
        ptr
    }
}

/// Reserve a page-aligned virtual address range in `USER_MMAP_BASE..` (followed by one
/// unmapped guard page) for MMIO, DMA, or shared-memory mappings.
pub fn reserve_va_range(bytes: u64) -> u64 {
    USER_ALLOC.lock().alloc_mmap_va_range(bytes)
}

/// Return a previously unmapped `reserve_va_range(bytes)` interval for reuse so repeated
/// mappings reuse existing user page tables instead of growing monotonically.
pub fn release_va_range(va: u64, bytes: u64) {
    USER_ALLOC.lock().free_mmap_va_range(va, bytes);
}

#[global_allocator]
static GLOBAL_ALLOC: UserGlobalAlloc = UserGlobalAlloc;
