//! Physical 4 KiB frame allocator using per-CPU magazines backed by `DefaultPageBitmap`.
//!
//! Limitations: per-CPU magazines cache up to `PAGE_MAGAZINE_CAP` frames without remote
//! draining under global OOM pressure; shared CoW reference counts are tracked in a
//! mutex-protected `BTreeMap`.

extern crate alloc;

use alloc::collections::BTreeMap;
use crate::percpu::{current_cpu, PAGE_MAGAZINE_BATCH, PAGE_MAGAZINE_CAP};
use crate::sync::CheckedIrqMutex;
use core::sync::atomic::{AtomicU64, Ordering};
use corgos_abi::boot::BootInfo;
use corgos_abi::vm::{phys_to_hhdm, KERNEL_HHDM_BASE, PAGE_SIZE};
use page_bitmap::{DefaultPageBitmap, PageBitmapRelocation, PageFrameNumber};

/// Global immutable zeroed physical page backing demand-zero CoW user mappings (`!OWNED_EXCLUSIVE`).
static ZERO_PAGE_PHYS: AtomicU64 = AtomicU64::new(0);

/// Sparse reference-count map for shared Copy-on-Write (`PTE_COW | PTE_OWNED_EXCLUSIVE`) physical
/// pages (`refcount >= 2`). Unshared owned pages have an implicit refcount of 1 without a map entry.
/// Modeled in `formal/src/models/cow_refcount.rs`.
static COW_REFS: CheckedIrqMutex<BTreeMap<u64, u32>> =
    CheckedIrqMutex::new("COW_REFS", BTreeMap::new());

/// Return the physical address of the global permanently-zeroed 4 KiB page (allocated lazily once).
pub fn zero_page_phys() -> Option<u64> {
    let cur = ZERO_PAGE_PHYS.load(Ordering::Acquire);
    if cur != 0 {
        return Some(cur);
    }
    let pa = alloc_page_zeroed()?;
    match ZERO_PAGE_PHYS.compare_exchange(0, pa, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Some(pa),
        Err(existing) => {
            free_page(pa);
            Some(existing)
        }
    }
}

/// Increment the CoW share reference count of an `OWNED_EXCLUSIVE` physical page (used on `fork`).
pub fn cow_share_inc(pa: u64) {
    let mut map = COW_REFS.lock();
    let entry = map.entry(pa).or_insert(1);
    *entry = entry.saturating_add(1);
}

/// Return `true` if `pa` is currently shared across 2 or more CoW address spaces.
pub fn cow_is_shared(pa: u64) -> bool {
    COW_REFS.lock().get(&pa).copied().unwrap_or(1) > 1
}

/// Attempt to claim sole ownership of a CoW physical page on a write fault.
/// Returns `true` if the caller is now the sole owner (`refcount == 1`, safe to upgrade in place);
/// returns `false` if other address spaces still share `pa` (caller must copy to a fresh page).
pub fn cow_try_take_exclusive(pa: u64) -> bool {
    let mut map = COW_REFS.lock();
    match map.get(&pa).copied() {
        None | Some(1) => {
            map.remove(&pa);
            true
        }
        Some(_) => false,
    }
}

/// Release one reference to an `OWNED_EXCLUSIVE` physical page (on CoW copy, unmap, or process exit).
/// Frees the underlying physical frame to `free_page()` only when the final reference drops.
pub fn release_owned_page(pa: u64) {
    if pa == 0 || pa == ZERO_PAGE_PHYS.load(Ordering::Relaxed) {
        return;
    }
    let should_free = {
        let mut map = COW_REFS.lock();
        if let Some(cnt) = map.get_mut(&pa) {
            if *cnt > 2 {
                *cnt -= 1;
            } else {
                // Dropping from 2 -> 1 leaves one sole owner with implicit refcount 1.
                map.remove(&pa);
            }
            false
        } else {
            true
        }
    };
    if should_free {
        free_page(pa);
    }
}

/// Increment reference counts for `pages` contiguous 4 KiB pages starting at `base_pa`
/// in a single `COW_REFS` lock acquisition (used for `CapKind::Frame` cap and PTE sharing).
pub fn cow_share_inc_range(base_pa: u64, pages: usize) {
    if base_pa == 0 || pages == 0 {
        return;
    }
    let zero_pa = ZERO_PAGE_PHYS.load(Ordering::Relaxed);
    let mut map = COW_REFS.lock();
    for i in 0..pages {
        let pa = base_pa + (i * PAGE_SIZE) as u64;
        if pa != 0 && pa != zero_pa {
            let entry = map.entry(pa).or_insert(1);
            *entry = entry.saturating_add(1);
        }
    }
}

/// Release one reference for each of `pages` contiguous 4 KiB pages starting at `base_pa`,
/// freeing any page whose final reference drops.
pub fn release_owned_range(base_pa: u64, pages: usize) {
    if base_pa == 0 || pages == 0 {
        return;
    }
    let zero_pa = ZERO_PAGE_PHYS.load(Ordering::Relaxed);
    let mut to_free = alloc::vec::Vec::new();
    {
        let mut map = COW_REFS.lock();
        for i in 0..pages {
            let pa = base_pa + (i * PAGE_SIZE) as u64;
            if pa == 0 || pa == zero_pa {
                continue;
            }
            if let Some(cnt) = map.get_mut(&pa) {
                if *cnt > 2 {
                    *cnt -= 1;
                } else {
                    map.remove(&pa);
                }
            } else {
                to_free.push(pa);
            }
        }
    }
    for pa in to_free {
        free_page(pa);
    }
}

struct GlobalPhys {
    bitmap: Option<&'static mut DefaultPageBitmap>,
    total_ram: u64,
}

// SAFETY: Access to `GlobalPhys` is serialized by `GLOBAL_PHYS` (`CheckedIrqMutex`).
unsafe impl Send for GlobalPhys {}

static GLOBAL_PHYS: CheckedIrqMutex<GlobalPhys> = CheckedIrqMutex::new(
    "GLOBAL_PHYS",
    GlobalPhys {
        bitmap: None,
        total_ram: 0,
    },
);

pub fn init(boot_info: &BootInfo) {
    let bm_va = phys_to_hhdm(boot_info.page_bitmap_phys) as *mut u64;
    // SAFETY: `boot_loader` wrote a valid `DefaultPageBitmap` at `page_bitmap_phys` with disjoint
    // physical bitmap buffers; adding `KERNEL_HHDM_BASE` relocates both into mapped upper-half HHDM.
    let bm = unsafe {
        DefaultPageBitmap::from_ptr(
            bm_va,
            PageBitmapRelocation::Relocate(KERNEL_HHDM_BASE as usize),
        )
    }
    .expect("Corrupt PageBitmap signature in BootInfo");

    let mut g = GLOBAL_PHYS.lock();
    g.total_ram = boot_info.total_ram_bytes;
    g.bitmap = Some(bm);
}

/// Allocate one 4 KiB zeroed physical page (uses the CPU-local magazine on the fast path).
pub fn alloc_page_zeroed() -> Option<u64> {
    let pa = alloc_page()?;
    // SAFETY: `pa` is a freshly allocated exclusive 4 KiB RAM page mapped RW via HHDM.
    unsafe {
        core::ptr::write_bytes(phys_to_hhdm(pa) as *mut u8, 0, PAGE_SIZE);
    }
    Some(pa)
}

/// Allocate one 4 KiB physical page from the current CPU's magazine, refilling in batches.
pub fn alloc_page() -> Option<u64> {
    let irq_state = crate::arch::irq_save_disable();
    let cpu = current_cpu();
    // SAFETY: Local IRQs are masked and `cpu.page_mag` is strictly CPU-local, guaranteeing exclusive access.
    let mag = unsafe { &mut *cpu.page_mag.get() };

    if mag.count == 0 {
        let mut g = GLOBAL_PHYS.lock();
        if let Some(bm) = g.bitmap.as_deref_mut() {
            for _ in 0..PAGE_MAGAZINE_BATCH {
                if let Ok(pfn) = bm.allocate_page() {
                    mag.frames[mag.count] = pfn.phys_address() as u64;
                    mag.count += 1;
                } else {
                    break;
                }
            }
        }
    }

    let res = if mag.count > 0 {
        mag.count -= 1;
        Some(mag.frames[mag.count])
    } else {
        None
    };
    crate::arch::irq_restore(irq_state);
    res
}

/// Free one 4 KiB physical page into the current CPU's magazine, draining excess in batches.
pub fn free_page(phys_addr: u64) {
    if phys_addr == 0 || (phys_addr & (PAGE_SIZE as u64 - 1)) != 0 {
        return;
    }
    let irq_state = crate::arch::irq_save_disable();
    let cpu = current_cpu();
    // SAFETY: Local IRQs are masked and `cpu.page_mag` is strictly CPU-local, guaranteeing exclusive access.
    let mag = unsafe { &mut *cpu.page_mag.get() };

    if mag.count >= PAGE_MAGAZINE_CAP {
        let mut g = GLOBAL_PHYS.lock();
        if let Some(bm) = g.bitmap.as_deref_mut() {
            for _ in 0..PAGE_MAGAZINE_BATCH {
                mag.count -= 1;
                let pa = mag.frames[mag.count];
                let _ = bm.free_page(PageFrameNumber::new((pa as usize) / PAGE_SIZE));
            }
        }
    }
    if mag.count < PAGE_MAGAZINE_CAP {
        mag.frames[mag.count] = phys_addr;
        mag.count += 1;
    }
    crate::arch::irq_restore(irq_state);
}

/// Allocate `count` physically contiguous 4 KiB zeroed pages (for DMA rings & large buffers).
pub fn alloc_contiguous_zeroed(count: usize) -> Option<u64> {
    if count == 1 {
        return alloc_page_zeroed();
    }
    let mut g = GLOBAL_PHYS.lock();
    let bm = g.bitmap.as_deref_mut()?;
    let pfn = bm.allocate_contiguous(count).ok()?;
    drop(g);
    let pa = pfn.phys_address() as u64;
    // SAFETY: `pa..pa + count * PAGE_SIZE` is a freshly allocated exclusive contiguous RAM run mapped RW via HHDM.
    unsafe {
        core::ptr::write_bytes(phys_to_hhdm(pa) as *mut u8, 0, count * PAGE_SIZE);
    }
    Some(pa)
}

/// Free `count` physically contiguous 4 KiB pages.
pub fn free_contiguous(phys_addr: u64, count: usize) {
    if count == 0 {
        return;
    }
    if count == 1 {
        free_page(phys_addr);
        return;
    }
    let mut g = GLOBAL_PHYS.lock();
    if let Some(bm) = g.bitmap.as_deref_mut() {
        let _ = bm.free_contiguous(PageFrameNumber::new((phys_addr as usize) / PAGE_SIZE), count);
    }
}

pub fn local_magazine_pages() -> u64 {
    let irq_state = crate::arch::irq_save_disable();
    // SAFETY: Local IRQs are masked and `page_mag` is strictly CPU-local.
    let cnt = unsafe { (*current_cpu().page_mag.get()).count as u64 };
    crate::arch::irq_restore(irq_state);
    cnt
}

pub fn free_bytes_approx() -> u64 {
    let global_pages = {
        let g = GLOBAL_PHYS.lock();
        g.bitmap.as_deref().map_or(0, |b| b.available_pages() as u64)
    };
    (global_pages + local_magazine_pages()) * PAGE_SIZE as u64
}

pub fn total_ram_bytes() -> u64 {
    GLOBAL_PHYS.lock().total_ram
}
