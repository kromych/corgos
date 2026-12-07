//! Verification of CorgOS's physical page allocator (`DefaultPageBitmap` and per-CPU `PageMagazine`).
//!
//! 1. Explicit-state BFS check of a 2-CPU, 6-page `PageMagazine` + global `PageBitmap` model
//!    with single alloc, contiguous alloc, magazine refill/drain, and free:
//!    - Checks that no physical frame is simultaneously owned by two allocations, two magazines,
//!      or a live allocation and a free pool (disjoint ownership).
//!    - Checks page conservation (`free_global + sum(magazines) + live_owned + reserved == total`).
//! 2. Property test of `page_bitmap::DefaultPageBitmap` across low-phys (x86-64) and
//!    high-phys 1 GiB+ (ARM64) fragmented UEFI memory maps:
//!    - Checks no duplicate allocations and no reserved-page allocations across interleaved
//!      `allocate_page`, `allocate_contiguous`, and `free_page` operations.

use crate::model_checker::FormalModel;
use core::num::NonZero;
use page_bitmap::{DefaultPageBitmap, PageBitmapError, PageFrameNumber, PageRange};
use std::collections::BTreeSet;

const NUM_PAGES: usize = 6;
const NUM_CPUS: usize = 2;
const MAG_CAP: usize = 2;

/// Explicit-state model of 2 independent per-CPU page magazines backed by a global bitmap.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PhysAllocState {
    /// Bitmask of pages marked free in the global `PageBitmap`.
    pub global_free: u8,
    /// Bitmask of pages cached in each CPU's private PageMagazine.
    pub cpu_mag: [u8; NUM_CPUS],
    /// Bitmask of pages currently owned by live kernel/user objects (e.g. page tables / stacks).
    pub live_owned: u8,
    /// Bitmask of permanently reserved pages (firmware / kernel image / MMIO).
    pub reserved: u8,
}

pub struct PhysAllocModel;

impl FormalModel for PhysAllocModel {
    type State = PhysAllocState;

    fn name(&self) -> &'static str {
        "PhysAllocModel(PageBitmap+PerCpuMagazines)"
    }

    fn initial_states(&self) -> Vec<Self::State> {
        // Page 0 is reserved (e.g. kernel/firmware), pages 1..6 are usable RAM.
        vec![PhysAllocState {
            global_free: 0b0011_1110,
            cpu_mag: [0; NUM_CPUS],
            live_owned: 0,
            reserved: 0b0000_0001,
        }]
    }

    fn next_states(&self, s: &Self::State) -> Vec<(&'static str, Self::State)> {
        let mut out = Vec::new();

        for cpu in 0..NUM_CPUS {
            // 1. CPU fast-path single page alloc from local magazine
            if s.cpu_mag[cpu] != 0 {
                let p = s.cpu_mag[cpu].trailing_zeros() as usize;
                let bit = 1u8 << p;
                let mut n = s.clone();
                n.cpu_mag[cpu] &= !bit;
                n.live_owned |= bit;
                out.push(("alloc_from_mag", n));
            }

            // 2. CPU magazine refill batch (up to 2 pages) from global bitmap
            if s.cpu_mag[cpu] == 0 && s.global_free != 0 {
                let mut n = s.clone();
                let mut moved = 0;
                for p in 0..NUM_PAGES {
                    let bit = 1u8 << p;
                    if (n.global_free & bit) != 0 && moved < MAG_CAP {
                        n.global_free &= !bit;
                        n.cpu_mag[cpu] |= bit;
                        moved += 1;
                    }
                }
                out.push(("refill_mag", n));
            }

            // 3. Contiguous 2-page allocation directly from global bitmap
            for p in 0..(NUM_PAGES - 1) {
                let run = (1u8 << p) | (1u8 << (p + 1));
                if (s.global_free & run) == run && (s.reserved & run) == 0 {
                    let mut n = s.clone();
                    n.global_free &= !run;
                    n.live_owned |= run;
                    out.push(("alloc_contiguous2", n));
                    break;
                }
            }

            // 4. Free a live owned page into CPU magazine (draining to global if full)
            for p in 0..NUM_PAGES {
                let bit = 1u8 << p;
                if (s.live_owned & bit) != 0 {
                    let mut n = s.clone();
                    n.live_owned &= !bit;
                    if n.cpu_mag[cpu].count_ones() as usize >= MAG_CAP {
                        // Drain one cached page back to global bitmap before caching newly freed page.
                        let victim = n.cpu_mag[cpu].trailing_zeros() as usize;
                        let vbit = 1u8 << victim;
                        n.cpu_mag[cpu] &= !vbit;
                        n.global_free |= vbit;
                    }
                    n.cpu_mag[cpu] |= bit;
                    out.push(("free_to_mag", n));
                }
            }
        }

        // 5. Free a contiguous 2-page run directly to global bitmap
        for p in 0..(NUM_PAGES - 1) {
            let run = (1u8 << p) | (1u8 << (p + 1));
            if (s.live_owned & run) == run {
                let mut n = s.clone();
                n.live_owned &= !run;
                n.global_free |= run;
                out.push(("free_contiguous2", n));
            }
        }

        out
    }

    fn check_invariants(&self, s: &Self::State) -> Result<(), String> {
        let all_pages_mask: u8 = (1u8 << NUM_PAGES) - 1;
        let pools = [s.global_free, s.cpu_mag[0], s.cpu_mag[1], s.live_owned, s.reserved];

        // 1. Pairwise disjointness (no aliasing, double allocation, or use-after-free).
        for i in 0..pools.len() {
            for j in (i + 1)..pools.len() {
                if (pools[i] & pools[j]) != 0 {
                    return Err(format!(
                        "PHYSICAL FRAME ALIASING between pool {i} ({:#b}) and pool {j} ({:#b})",
                        pools[i], pools[j]
                    ));
                }
            }
        }

        // 2. Conservation: every physical frame exists in exactly one pool.
        let union = pools.iter().fold(0u8, |acc, &m| acc | m);
        if union != all_pages_mask {
            return Err(format!(
                "PHYSICAL FRAME LEAK OR CORRUPTION: union={union:#b} != {all_pages_mask:#b}"
            ));
        }

        // 3. Magazine capacity bound respected on every CPU.
        for (cpu, &mag) in s.cpu_mag.iter().enumerate() {
            if mag.count_ones() as usize > MAG_CAP {
                return Err(format!("CPU {cpu} magazine overflow: {}", mag.count_ones()));
            }
        }
        Ok(())
    }
}

pub fn verify_real_page_bitmap_uniqueness() {
    // Test `DefaultPageBitmap` on both low-phys (x86-64) and high-phys 1 GiB+ (ARM64)
    // fragmented UEFI layouts across 64 GiB max memory with interleaved single/contiguous alloc+free.
    let max_memory = 64usize << 30;
    let bitmap_size = DefaultPageBitmap::bitmap_storage_size(max_memory);
    let mut alloc_storage = vec![0u64; bitmap_size / 8];
    let mut reserved_storage = vec![0u64; bitmap_size / 8];

    let high_base = 0x4000_0000usize / 4096; // 1 GiB (ARM64 QEMU virt)
    let ranges = [
        PageRange::new(PageFrameNumber::new(0x100), NonZero::new(0x105).unwrap()),
        PageRange::new(PageFrameNumber::new(0x210), NonZero::new(0x137).unwrap()),
        PageRange::new(PageFrameNumber::new(high_base + 0x03), NonZero::new(0x11D).unwrap()),
        PageRange::new(PageFrameNumber::new(high_base + 0x125), NonZero::new(0x240).unwrap()),
        PageRange::new(PageFrameNumber::new(high_base + 0x400), NonZero::new(0x300).unwrap()),
    ];
    let total_usable: usize = ranges.iter().map(|r| r.page_count()).sum();
    let mut it = ranges.into_iter();
    let mut bm = DefaultPageBitmap::new(
        max_memory,
        [alloc_storage.as_mut_ptr(), reserved_storage.as_mut_ptr()],
        || it.next(),
    );
    assert_eq!(bm.available_pages(), total_usable);

    let mut owned: BTreeSet<usize> = BTreeSet::new();
    for step in 0..1800usize {
        match step % 7 {
            0 => {
                if let Ok(base) = bm.allocate_contiguous(4) {
                    for k in 0..4 {
                        let pfn = base.pfn() + k;
                        assert!(!bm.is_page_reserved(PageFrameNumber::new(pfn)));
                        assert!(!bm.is_page_free(PageFrameNumber::new(pfn)));
                        assert!(owned.insert(pfn), "DOUBLE ALLOC contiguous pfn={pfn:#x}");
                    }
                }
            }
            1 => {
                if let Ok(base) = bm.allocate_contiguous(3) {
                    for k in 0..3 {
                        let pfn = base.pfn() + k;
                        assert!(owned.insert(pfn), "DOUBLE ALLOC contiguous3 pfn={pfn:#x}");
                    }
                }
            }
            5 if owned.len() > 20 => {
                let victim = *owned.iter().nth(step % 17).unwrap();
                bm.free_page(PageFrameNumber::new(victim)).expect("free owned page");
                assert!(bm.is_page_free(PageFrameNumber::new(victim)));
                owned.remove(&victim);
            }
            _ => {
                if let Ok(p) = bm.allocate_page() {
                    assert!(!bm.is_page_reserved(p));
                    assert!(!bm.is_page_free(p));
                    assert!(owned.insert(p.pfn()), "DOUBLE ALLOC single pfn={:#x}", p.pfn());
                }
            }
        }
        assert_eq!(
            bm.available_pages() + owned.len(),
            total_usable,
            "PAGE CONSERVATION VIOLATED at step {step}"
        );
    }

    let all_owned: Vec<usize> = owned.iter().copied().collect();
    for pfn in all_owned {
        bm.free_page(PageFrameNumber::new(pfn)).expect("reclaim page");
        assert_eq!(
            bm.free_page(PageFrameNumber::new(pfn)),
            Err(PageBitmapError::PageIsNotAllocated)
        );
    }
    assert_eq!(bm.available_pages(), total_usable);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model_checker::check_model;

    #[test]
    fn formal_model_phys_allocator_disjoint_ownership_and_conservation() {
        let stats = check_model(&PhysAllocModel, 100_000).expect("PhysAllocModel failed");
        assert!(stats.states_explored > 50);
    }

    #[test]
    fn formal_page_bitmap_real_impl_uniqueness_and_boundaries() {
        verify_real_page_bitmap_uniqueness();
    }
}
