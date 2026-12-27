//! Physical 4 KiB frame allocator using per-CPU magazines backed by `DefaultPageBitmap`.
//!
//! Tracks exact physical-page conservation and live allocation counts across 7 explicit
//! categories (`PageTag`), refcounts shared Copy-on-Write / `Frame` / `DmaFrame` pages in
//! `OWNED_STATE`, and coalesces released contiguous runs back into `DefaultPageBitmap`.
//!
//! Limitations: per-CPU magazines cache up to `PAGE_MAGAZINE_CAP` frames without remote
//! draining under global OOM pressure; shared reference counts and managed frame intervals
//! live in a mutex-protected `BTreeMap`.

extern crate alloc;

use super::shared_refs::{update_prefix, Change};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use crate::percpu::{current_cpu, total_magazine_pages, PAGE_MAGAZINE_BATCH, PAGE_MAGAZINE_CAP};
use crate::sync::CheckedIrqMutex;
use core::sync::atomic::{AtomicU64, Ordering};
use corgos_abi::boot::BootInfo;
use corgos_abi::syscall::KernelMemStats;
use crate::layout::phys_to_hhdm;
use corgos_abi::vm::{PAGE_SIZE};
use page_bitmap::{DefaultPageBitmap, PageBitmapRelocation, PageFrameNumber};

/// Ownership category for every physical 4 KiB page allocated from `DefaultPageBitmap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum PageTag {
    FrameCap = 0,
    DmaCap = 1,
    UserAnon = 2,
    PageTable = 3,
    KernelHeap = 4,
    KernelStack = 5,
    KernelOther = 6,
}

const PAGE_TAG_COUNT: usize = 7;

static PHYS_TOTAL_BYTES: AtomicU64 = AtomicU64::new(0);
static BOOT_USABLE_PAGES: AtomicU64 = AtomicU64::new(0);
static ALLOC_PAGES_TOTAL: AtomicU64 = AtomicU64::new(0);
static FREED_PAGES_TOTAL: AtomicU64 = AtomicU64::new(0);
static ALLOC_CALLS: AtomicU64 = AtomicU64::new(0);
static FREE_CALLS: AtomicU64 = AtomicU64::new(0);
static TAG_LIVE_PAGES: [AtomicU64; PAGE_TAG_COUNT] = [const { AtomicU64::new(0) }; PAGE_TAG_COUNT];

#[inline]
fn record_alloc(pages: u64, tag: PageTag) {
    ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
    ALLOC_PAGES_TOTAL.fetch_add(pages, Ordering::AcqRel);
    TAG_LIVE_PAGES[tag as usize].fetch_add(pages, Ordering::AcqRel);
}

#[inline]
fn record_free(pages: u64, tag: PageTag) {
    FREE_CALLS.fetch_add(1, Ordering::Relaxed);
    FREED_PAGES_TOTAL.fetch_add(pages, Ordering::AcqRel);
    TAG_LIVE_PAGES[tag as usize].fetch_sub(pages, Ordering::AcqRel);
}

/// Global immutable zeroed physical page backing demand-zero CoW user mappings (`!OWNED_EXCLUSIVE`).
static ZERO_PAGE_PHYS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy)]
struct ManagedRun {
    end_pa: u64,
    is_dma: bool,
}

struct OwnedPageState {
    /// Sparse reference-count map for shared CoW / `Frame` / `DmaFrame` physical pages
    /// (`refcount >= 2`). Unshared owned pages have an implicit refcount of 1 without a map entry.
    /// Modeled in `formal/src/models/cow_refcount.rs`.
    refs: BTreeMap<u64, u32>,
    /// Disjoint half-open `[base_pa, end_pa)` physical intervals currently live as `FrameCap` or
    /// `DmaCap`. Pages are removed (splitting the interval if needed) before being returned to
    /// `DefaultPageBitmap`, guaranteeing zero collisions with subsequent re-allocations.
    runs: BTreeMap<u64, ManagedRun>,
}

impl OwnedPageState {
    const fn new() -> Self {
        Self {
            refs: BTreeMap::new(),
            runs: BTreeMap::new(),
        }
    }

    /// Look up the allocation category of `pa` and remove `pa` from `runs` (splitting any
    /// enclosing interval around `pa`) before `pa` is returned to the physical allocator.
    fn take_page_tag(&mut self, pa: u64) -> PageTag {
        let hit = self
            .runs
            .range(..=pa)
            .next_back()
            .and_then(|(&base, &run)| if pa < run.end_pa { Some((base, run)) } else { None });
        let Some((base, run)) = hit else {
            return PageTag::UserAnon;
        };
        self.runs.remove(&base);
        let page_end = pa + PAGE_SIZE as u64;
        if pa > base {
            self.runs.insert(
                base,
                ManagedRun {
                    end_pa: pa,
                    is_dma: run.is_dma,
                },
            );
        }
        if page_end < run.end_pa {
            self.runs.insert(
                page_end,
                ManagedRun {
                    end_pa: run.end_pa,
                    is_dma: run.is_dma,
                },
            );
        }
        if run.is_dma {
            PageTag::DmaCap
        } else {
            PageTag::FrameCap
        }
    }
}

static OWNED_STATE: CheckedIrqMutex<OwnedPageState> =
    CheckedIrqMutex::new("COW_REFS", OwnedPageState::new());

/// Record a newly allocated contiguous `CapKind::Frame` or `CapKind::DmaFrame` run so
/// subsequent final-reference releases attribute freed pages to the exact category.
pub fn register_managed_run(base_pa: u64, pages: usize, is_dma: bool) {
    if base_pa == 0 || pages == 0 {
        return;
    }
    let end_pa = base_pa + (pages * PAGE_SIZE) as u64;
    let mut st = OWNED_STATE.lock();
    st.runs.insert(base_pa, ManagedRun { end_pa, is_dma });
}

/// Return the physical address of the global permanently-zeroed 4 KiB page (allocated lazily once).
pub fn zero_page_phys() -> Option<u64> {
    let cur = ZERO_PAGE_PHYS.load(Ordering::Acquire);
    if cur != 0 {
        return Some(cur);
    }
    let pa = alloc_page_zeroed_tagged(PageTag::KernelOther)?;
    match ZERO_PAGE_PHYS.compare_exchange(0, pa, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Some(pa),
        Err(existing) => {
            free_page_tagged(pa, PageTag::KernelOther);
            Some(existing)
        }
    }
}

/// Increment the CoW share reference count of an `OWNED_EXCLUSIVE` physical page (used on `fork`).
pub fn cow_share_inc(pa: u64) {
    let mut st = OWNED_STATE.lock();
    let entry = st.refs.entry(pa).or_insert(1);
    *entry = entry.saturating_add(1);
}

/// Return `true` if `pa` is currently shared across 2 or more CoW address spaces or capabilities.
pub fn cow_is_shared(pa: u64) -> bool {
    OWNED_STATE.lock().refs.get(&pa).copied().unwrap_or(1) > 1
}

/// Attempt to claim sole ownership of a CoW physical page on a write fault.
/// Returns `true` if the caller is now the sole owner (`refcount == 1`, safe to upgrade in place);
/// returns `false` if other address spaces or capabilities still share `pa`.
pub fn cow_try_take_exclusive(pa: u64) -> bool {
    let mut st = OWNED_STATE.lock();
    match st.refs.get(&pa).copied() {
        None | Some(1) => {
            st.refs.remove(&pa);
            true
        }
        Some(_) => false,
    }
}

/// Coalesce adjacent physical pages sharing the same `PageTag` and return contiguous runs
/// directly to `DefaultPageBitmap` (avoiding 64-page magazine fragmentation of large DMA buffers).
fn free_coalesced_tagged(mut items: Vec<(u64, PageTag)>) {
    if items.is_empty() {
        return;
    }
    let mut sorted = true;
    for w in items.windows(2) {
        if w[0].0 > w[1].0 {
            sorted = false;
            break;
        }
    }
    if !sorted {
        items.sort_unstable_by_key(|&(pa, _)| pa);
    }
    let mut i = 0usize;
    while i < items.len() {
        let (start_pa, tag) = items[i];
        let mut count = 1usize;
        while i + count < items.len()
            && items[i + count].1 == tag
            && items[i + count].0 == start_pa + (count * PAGE_SIZE) as u64
        {
            count += 1;
        }
        free_contiguous_tagged(start_pa, count, tag);
        i += count;
    }
}

/// Release one reference to an `OWNED_EXCLUSIVE` physical page (on CoW copy, unmap, or exit).
/// Frees the underlying physical frame only when the final reference drops.
pub fn release_owned_page(pa: u64) {
    if pa == 0 || pa == ZERO_PAGE_PHYS.load(Ordering::Relaxed) {
        return;
    }
    let freed_tag = {
        let mut st = OWNED_STATE.lock();
        if let Some(cnt) = st.refs.get_mut(&pa) {
            if *cnt > 2 {
                *cnt -= 1;
            } else {
                // Dropping from 2 -> 1 leaves one sole owner with implicit refcount 1.
                st.refs.remove(&pa);
            }
            None
        } else {
            Some(st.take_page_tag(pa))
        }
    };
    if let Some(tag) = freed_tag {
        free_page_tagged(pa, tag);
    }
}

/// Increment reference counts for `pages` contiguous 4 KiB pages starting at `base_pa`
/// in a single `OWNED_STATE` lock acquisition (used for `Frame` and `DmaFrame` cap/PTE sharing).
pub fn cow_share_inc_range(base_pa: u64, pages: usize) {
    if base_pa == 0 || pages == 0 {
        return;
    }
    let zero_pa = ZERO_PAGE_PHYS.load(Ordering::Relaxed);
    let mut st = OWNED_STATE.lock();
    let done = update_prefix(&mut st.refs, base_pa, pages, zero_pa, Change::Share);
    for i in done..pages {
        let pa = base_pa + (i * PAGE_SIZE) as u64;
        if pa != 0 && pa != zero_pa {
            let entry = st.refs.entry(pa).or_insert(1);
            *entry = entry.saturating_add(1);
        }
    }
}

/// Release one reference for each of `pages` contiguous 4 KiB pages starting at `base_pa`,
/// freeing contiguous runs whose final references drop directly back to `DefaultPageBitmap`.
pub fn release_owned_range(base_pa: u64, pages: usize) {
    if base_pa == 0 || pages == 0 {
        return;
    }
    let zero_pa = ZERO_PAGE_PHYS.load(Ordering::Relaxed);
    let mut to_free: Vec<(u64, PageTag)> = Vec::new();
    {
        let mut st = OWNED_STATE.lock();
        let done = update_prefix(&mut st.refs, base_pa, pages, zero_pa, Change::Release);
        if done == pages {
            return;
        }
        // Fast path: releasing an entire unshared managed run in O(log N) without per-page splits.
        let end_pa = base_pa + (pages * PAGE_SIZE) as u64;
        let whole_unshared = st
            .runs
            .get(&base_pa)
            .copied()
            .filter(|r| r.end_pa == end_pa)
            .and_then(|run| {
                let any_shared = st.refs.range(base_pa..end_pa).next().is_some();
                if !any_shared {
                    Some(run)
                } else {
                    None
                }
            });
        if let Some(run) = whole_unshared {
            st.runs.remove(&base_pa);
            let tag = if run.is_dma {
                PageTag::DmaCap
            } else {
                PageTag::FrameCap
            };
            drop(st);
            free_contiguous_tagged(base_pa, pages, tag);
            return;
        }
        for i in done..pages {
            let pa = base_pa + (i * PAGE_SIZE) as u64;
            if pa == 0 || pa == zero_pa {
                continue;
            }
            if let Some(cnt) = st.refs.get_mut(&pa) {
                if *cnt > 2 {
                    *cnt -= 1;
                } else {
                    st.refs.remove(&pa);
                }
            } else {
                let tag = st.take_page_tag(pa);
                to_free.push((pa, tag));
            }
        }
    }
    free_coalesced_tagged(to_free);
}

/// Release one reference for each physical page in `pages` under a single `OWNED_STATE`
/// lock acquisition, coalescing freed contiguous runs back into `DefaultPageBitmap`.
pub fn release_owned_pages_batch(pages: &[u64]) {
    if pages.is_empty() {
        return;
    }
    let zero_pa = ZERO_PAGE_PHYS.load(Ordering::Relaxed);
    let mut to_free: Vec<(u64, PageTag)> = Vec::new();
    {
        let mut st = OWNED_STATE.lock();
        for &pa in pages {
            if pa == 0 || pa == zero_pa {
                continue;
            }
            if let Some(cnt) = st.refs.get_mut(&pa) {
                if *cnt > 2 {
                    *cnt -= 1;
                } else {
                    st.refs.remove(&pa);
                }
            } else {
                let tag = st.take_page_tag(pa);
                to_free.push((pa, tag));
            }
        }
    }
    free_coalesced_tagged(to_free);
}

struct GlobalPhys {
    bitmap: Option<&'static mut DefaultPageBitmap>,
    usable_ram: u64,
}

// SAFETY: Access to `GlobalPhys` is serialized by `GLOBAL_PHYS` (`CheckedIrqMutex`).
unsafe impl Send for GlobalPhys {}

static GLOBAL_PHYS: CheckedIrqMutex<GlobalPhys> = CheckedIrqMutex::new(
    "GLOBAL_PHYS",
    GlobalPhys {
        bitmap: None,
        usable_ram: 0,
    },
);

pub fn init(boot_info: &BootInfo) {
    let bm_va = phys_to_hhdm(boot_info.page_bitmap_phys) as *mut u64;
    // SAFETY: `boot_loader` wrote a valid `DefaultPageBitmap` at `page_bitmap_phys` with disjoint
    // physical bitmap buffers; adding `crate::layout::get().hhdm` relocates both into mapped upper-half HHDM.
    let bm = unsafe {
        DefaultPageBitmap::from_ptr(
            bm_va,
            PageBitmapRelocation::Relocate(crate::layout::get().hhdm as usize),
        )
    }
    .expect("Corrupt PageBitmap signature in BootInfo");

    let boot_usable_pages = bm.available_pages() as u64;
    let usable_ram = boot_usable_pages.saturating_mul(PAGE_SIZE as u64);
    let phys_total = boot_info.total_ram_bytes.max(usable_ram);

    let mut g = GLOBAL_PHYS.lock();
    g.usable_ram = usable_ram;
    g.bitmap = Some(bm);
    PHYS_TOTAL_BYTES.store(phys_total, Ordering::Relaxed);
    BOOT_USABLE_PAGES.store(boot_usable_pages, Ordering::Release);
}

/// Allocate one 4 KiB zeroed physical page tagged with `tag`.
pub fn alloc_page_zeroed_tagged(tag: PageTag) -> Option<u64> {
    let pa = alloc_page_tagged(tag)?;
    // SAFETY: `pa` is a freshly allocated exclusive 4 KiB RAM page mapped RW via HHDM.
    unsafe {
        core::ptr::write_bytes(phys_to_hhdm(pa) as *mut u8, 0, PAGE_SIZE);
    }
    Some(pa)
}

/// Allocate one 4 KiB physical page from the current CPU's magazine, refilling in batches.
pub fn alloc_page_tagged(tag: PageTag) -> Option<u64> {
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
            cpu.page_mag_count.store(mag.count as u64, Ordering::Release);
        }
    }

    let res = if mag.count > 0 {
        mag.count -= 1;
        let pa = mag.frames[mag.count];
        cpu.page_mag_count.store(mag.count as u64, Ordering::Release);
        record_alloc(1, tag);
        Some(pa)
    } else {
        None
    };
    crate::arch::irq_restore(irq_state);
    res
}

/// Free one 4 KiB physical page into the current CPU's magazine, draining excess in batches.
pub fn free_page_tagged(phys_addr: u64, tag: PageTag) {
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
            cpu.page_mag_count.store(mag.count as u64, Ordering::Release);
        }
    }
    if mag.count < PAGE_MAGAZINE_CAP {
        mag.frames[mag.count] = phys_addr;
        mag.count += 1;
        record_free(1, tag);
        cpu.page_mag_count.store(mag.count as u64, Ordering::Release);
    }
    crate::arch::irq_restore(irq_state);
}

/// Allocate `count` physically contiguous 4 KiB zeroed pages tagged with `tag`.
pub fn alloc_contiguous_zeroed_tagged(count: usize, tag: PageTag) -> Option<u64> {
    if count == 0 {
        return None;
    }
    if count == 1 {
        return alloc_page_zeroed_tagged(tag);
    }
    let pa = {
        let mut g = GLOBAL_PHYS.lock();
        let bm = g.bitmap.as_deref_mut()?;
        let pfn = bm.allocate_contiguous(count).ok()?;
        record_alloc(count as u64, tag);
        pfn.phys_address() as u64
    };
    // SAFETY: `pa..pa + count * PAGE_SIZE` is a freshly allocated exclusive contiguous RAM run mapped RW via HHDM.
    unsafe {
        core::ptr::write_bytes(phys_to_hhdm(pa) as *mut u8, 0, count * PAGE_SIZE);
    }
    Some(pa)
}

/// Free `count` physically contiguous 4 KiB pages tagged with `tag`.
pub fn free_contiguous_tagged(phys_addr: u64, count: usize, tag: PageTag) {
    if count == 0 || phys_addr == 0 || (phys_addr & (PAGE_SIZE as u64 - 1)) != 0 {
        return;
    }
    if count == 1 {
        free_page_tagged(phys_addr, tag);
        return;
    }
    let mut g = GLOBAL_PHYS.lock();
    if let Some(bm) = g.bitmap.as_deref_mut() {
        if bm
            .free_contiguous(PageFrameNumber::new((phys_addr as usize) / PAGE_SIZE), count)
            .is_ok()
        {
            record_free(count as u64, tag);
        }
    }
}

pub fn local_magazine_pages() -> u64 {
    current_cpu().page_mag_count.load(Ordering::Acquire)
}

/// Exact free usable RAM across `DefaultPageBitmap` and all CPUs' local magazines.
pub fn free_bytes_exact() -> u64 {
    let (global_pages, mag_pages) = {
        let g = GLOBAL_PHYS.lock();
        let avail = g.bitmap.as_deref().map_or(0, |b| b.available_pages() as u64);
        (avail, total_magazine_pages())
    };
    global_pages
        .saturating_add(mag_pages)
        .saturating_mul(PAGE_SIZE as u64)
}

pub fn free_bytes_approx() -> u64 {
    free_bytes_exact()
}

/// Usable physical RAM managed by `DefaultPageBitmap` at kernel entry (`MemTotal`).
pub fn usable_ram_bytes() -> u64 {
    GLOBAL_PHYS.lock().usable_ram
}

/// Sample (total, usable, free) bytes without locks even if the allocator is
/// interrupted. Clamp skew from concurrent frees to the usable memory range.
pub fn crash_memory_bytes() -> (u64, u64, u64) {
    let usable = BOOT_USABLE_PAGES.load(Ordering::Acquire);
    let total = PHYS_TOTAL_BYTES.load(Ordering::Relaxed);
    let allocated = ALLOC_PAGES_TOTAL.load(Ordering::Acquire);
    let freed = FREED_PAGES_TOTAL.load(Ordering::Acquire);
    let free = usable.saturating_sub(allocated.saturating_sub(freed));
    (total, usable.saturating_mul(PAGE_SIZE as u64), free.saturating_mul(PAGE_SIZE as u64))
}

/// Capture an exact physical memory accounting and conservation snapshot for `SYS_MEM_STATS`.
/// Retries briefly if a remote CPU was mid-update between its local magazine counter and
/// global page counters so SMP snapshots do not report transient 1-page tearing.
pub fn mem_stats(initrd_bytes: u64, active_aspaces: u64, active_threads: u64) -> KernelMemStats {
    let mut best = KernelMemStats::default();
    for attempt in 0..16usize {
        let (
            phys_total,
            usable_ram,
            boot_usable_pages,
            bitmap_free_pages,
            magazine_free_pages,
            alloc_pages_total,
            freed_pages_total,
            alloc_calls,
            free_calls,
            tags,
        ) = {
            let g = GLOBAL_PHYS.lock();
            let avail = g.bitmap.as_deref().map_or(0, |b| b.available_pages() as u64);
            let mag = total_magazine_pages();
            let alloc_tot = ALLOC_PAGES_TOTAL.load(Ordering::Acquire);
            let freed_tot = FREED_PAGES_TOTAL.load(Ordering::Acquire);
            let ac = ALLOC_CALLS.load(Ordering::Relaxed);
            let fc = FREE_CALLS.load(Ordering::Relaxed);
            let mut t = [0u64; PAGE_TAG_COUNT];
            for (i, slot) in t.iter_mut().enumerate() {
                *slot = TAG_LIVE_PAGES[i].load(Ordering::Acquire);
            }
            (
                PHYS_TOTAL_BYTES.load(Ordering::Relaxed),
                g.usable_ram,
                BOOT_USABLE_PAGES.load(Ordering::Acquire),
                avail,
                mag,
                alloc_tot,
                freed_tot,
                ac,
                fc,
                t,
            )
        };

        let (cow_ref_entries, managed_frame_runs) = {
            let st = OWNED_STATE.lock();
            (st.refs.len() as u64, st.runs.len() as u64)
        };

        let live_allocated_pages = alloc_pages_total.saturating_sub(freed_pages_total);
        let free_ram_bytes = bitmap_free_pages
            .saturating_add(magazine_free_pages)
            .saturating_mul(PAGE_SIZE as u64);
        let accounted_pages = bitmap_free_pages
            .saturating_add(magazine_free_pages)
            .saturating_add(live_allocated_pages);
        let conservation_delta_pages =
            (boot_usable_pages as i64).saturating_sub(accounted_pages as i64);
        let tag_sum: u64 = tags.iter().copied().sum();
        let category_delta_pages = (live_allocated_pages as i64).saturating_sub(tag_sum as i64);

        best = KernelMemStats {
            phys_total_bytes: phys_total,
            usable_ram_bytes: usable_ram,
            boot_reserved_bytes: phys_total.saturating_sub(usable_ram),
            free_ram_bytes,
            initrd_bytes,
            boot_usable_pages,
            bitmap_free_pages,
            magazine_free_pages,
            live_allocated_pages,
            alloc_pages_total,
            freed_pages_total,
            alloc_calls,
            free_calls,
            frame_cap_pages: tags[PageTag::FrameCap as usize],
            dma_cap_pages: tags[PageTag::DmaCap as usize],
            user_anon_pages: tags[PageTag::UserAnon as usize],
            page_table_pages: tags[PageTag::PageTable as usize],
            kernel_heap_pages: tags[PageTag::KernelHeap as usize],
            kernel_stack_pages: tags[PageTag::KernelStack as usize],
            other_kernel_pages: tags[PageTag::KernelOther as usize],
            cow_ref_entries,
            managed_frame_runs,
            active_aspaces,
            active_threads,
            conservation_delta_pages,
            category_delta_pages,
        };
        if conservation_delta_pages == 0 && category_delta_pages == 0 {
            break;
        }
        if attempt + 1 < 16 {
            core::hint::spin_loop();
        }
    }
    best
}
