#![cfg(test)]

use crate::*;

#[test]
fn test_page_bitmap_size() {
    let max_memory = 4096;
    let size = page_bitmap_level_size(max_memory);
    assert!(size == [8, 8, 8, 8, 8, 8, 8, 8]);

    let max_memory = 4096 * 7;
    let size = page_bitmap_level_size(max_memory);
    assert!(size == [8, 8, 8, 8, 8, 8, 8, 8]);

    let max_memory = 4096 * 9;
    let size = page_bitmap_level_size(max_memory);
    assert!(size == [8, 8, 8, 8, 8, 8, 8, 8]);

    let max_memory = (1 << 20) + 4096;
    let size = page_bitmap_level_size(max_memory);
    assert!(size == [40, 8, 8, 8, 8, 8, 8, 8]);

    let max_memory = 1 << 21;
    let size = page_bitmap_level_size(max_memory);
    assert!(size == [64, 8, 8, 8, 8, 8, 8, 8]);

    let max_memory = (1 << 21) + 4096;
    let size = page_bitmap_level_size(max_memory);
    assert!(size == [72, 8, 8, 8, 8, 8, 8, 8]);

    let max_memory = 1 << 30;
    let size = page_bitmap_level_size(max_memory);
    assert!(size == [32768, 4096, 512, 64, 8, 8, 8, 8]);

    let max_memory = (1 << 30) + 4096;
    let size = page_bitmap_level_size(max_memory);
    assert!(size == [32776, 4096, 512, 64, 8, 8, 8, 8]);

    let max_memory = 64 << 30;
    let size = page_bitmap_level_size(max_memory);
    assert!(size == [2097152, 262144, 32768, 4096, 512, 64, 8, 8]);
}

#[test]
fn test_alloc_page() {
    let max_memory = 4096;
    let bitmap_size = DefaultPageBitmap::bitmap_storage_size(max_memory);

    {
        let mut alloc_storage = vec![0xaaaaaaaaaaaaaaaau64; bitmap_size / 8];
        let mut reserved_storage = vec![0xaaaaaaaaaaaaaaaau64; bitmap_size / 8];

        let mut bitmap = DefaultPageBitmap::new(
            max_memory,
            [alloc_storage.as_mut_ptr(), reserved_storage.as_mut_ptr()],
            || {
                // No free pages
                None
            },
        );
        bitmap.dump_to_stdout();
        assert!(bitmap.available_pages() == 0);
        assert!(bitmap.allocate_page() == Err(PageBitmapError::OutOfMemory));
    }

    {
        let available_pages = [PageRange::new(PageFrameNumber(0), NonZero::new(1).unwrap())];
        let mut available_pages_iter = available_pages.into_iter();
        let mut alloc_storage = vec![0u64; bitmap_size / 8];
        let mut reserved_storage = vec![0u64; bitmap_size / 8];
        let mut bitmap = DefaultPageBitmap::new(
            max_memory,
            [alloc_storage.as_mut_ptr(), reserved_storage.as_mut_ptr()],
            || available_pages_iter.next(),
        );
        bitmap.dump_to_stdout();
        assert!(bitmap.available_pages() == 1);
        assert!(bitmap.allocate_page() == Ok(PageFrameNumber(0)));
    }
}

#[test]
fn test_alloc_free_pages() {
    let pages = 777;
    let max_memory = pages * 4096;
    let bitmap_size = DefaultPageBitmap::bitmap_storage_size(max_memory);

    {
        let available_pages = [
            PageRange::new(PageFrameNumber(0), NonZero::new(1).unwrap()),
            PageRange::new(PageFrameNumber(63), NonZero::new(2).unwrap()),
            PageRange::new(PageFrameNumber(91), NonZero::new(4).unwrap()),
            PageRange::new(PageFrameNumber(97), NonZero::new(7).unwrap()),
            PageRange::new(PageFrameNumber(125), NonZero::new(17).unwrap()),
            PageRange::new(PageFrameNumber(193), NonZero::new(177).unwrap()),
        ];
        let reserved_pages = [
            PageRange::new(PageFrameNumber(1), NonZero::new(62).unwrap()),
            PageRange::new(PageFrameNumber(65), NonZero::new(26).unwrap()),
            PageRange::new(PageFrameNumber(95), NonZero::new(2).unwrap()),
            PageRange::new(PageFrameNumber(104), NonZero::new(21).unwrap()),
            PageRange::new(PageFrameNumber(142), NonZero::new(51).unwrap()),
            PageRange::new(PageFrameNumber(370), NonZero::new(407).unwrap()),
        ];
        let available_pages_count: usize = available_pages.iter().map(|r| r.page_count.get()).sum();
        let non_available_pages_count: usize =
            reserved_pages.iter().map(|r| r.page_count.get()).sum();
        assert!(available_pages_count + non_available_pages_count == pages);

        let mut available_pages_iter = available_pages.into_iter();
        let mut alloc_storage = vec![0u64; bitmap_size / 8];
        let mut reserved_storage = vec![0u64; bitmap_size / 8];
        let mut bitmap = DefaultPageBitmap::new(
            max_memory,
            [alloc_storage.as_mut_ptr(), reserved_storage.as_mut_ptr()],
            || available_pages_iter.next(),
        );
        bitmap.dump_to_stdout();

        for range in available_pages.iter() {
            for pfn in range.start_pfn.pfn()..range.start_pfn.pfn() + range.page_count.get() {
                assert!(bitmap.is_page_free(PageFrameNumber(pfn)));
            }
        }
        for range in reserved_pages.iter() {
            for pfn in range.start_pfn.pfn()..range.start_pfn.pfn() + range.page_count.get() {
                assert!(!bitmap.is_page_free(PageFrameNumber(pfn)));
            }
        }

        // Build vector of available pages
        let mut available_pages_vec = Vec::new();
        for range in available_pages.iter() {
            for pfn in range.start_pfn.pfn()..range.start_pfn.pfn() + range.page_count.get() {
                available_pages_vec.push(PageFrameNumber(pfn));
            }
        }

        // Check that we can allocate all available pages
        for (i, &expected_pfn) in available_pages_vec.iter().enumerate() {
            assert!(bitmap.available_pages() == available_pages_count - i);
            assert!(bitmap.allocate_page() == Ok(expected_pfn));
            bitmap.dump_to_stdout();
        }
        assert!(bitmap.available_pages() == 0);
        assert!(bitmap.allocate_page() == Err(PageBitmapError::OutOfMemory));
        assert!(bitmap.available_pages() == 0);

        // Build array of non available pages
        let mut non_available_pages_vec = Vec::new();
        for range in reserved_pages.iter() {
            for pfn in range.start_pfn.pfn()..range.start_pfn.pfn() + range.page_count.get() {
                non_available_pages_vec.push(PageFrameNumber(pfn));
            }
        }

        // Check that we can't free non available pages
        for pfn in non_available_pages_vec.iter() {
            assert!(bitmap.is_page_reserved(*pfn));
            assert!(bitmap.free_page(*pfn) == Err(PageBitmapError::PageIsReserved));
        }

        // Check that we can free all available pages
        for &pfn in &available_pages_vec {
            assert!(bitmap.free_page(pfn) == Ok(()));
            assert!(bitmap.is_page_free(pfn));
        }

        // Check that we can't free already freed pages
        for &pfn in &available_pages_vec {
            assert!(
                bitmap.free_page(pfn)
                    == Err(PageBitmapError::PageIsNotAllocated)
            );
            assert!(bitmap.is_page_free(pfn));
        }

        // Check that we can't free non available pages
        for pfn in non_available_pages_vec.iter() {
            assert!(bitmap.is_page_reserved(*pfn));
            assert!(bitmap.free_page(*pfn) == Err(PageBitmapError::PageIsReserved));
        }

        // Check the amount of available pages
        assert!(bitmap.available_pages() == available_pages_count);
    }
}

#[test]
fn test_cross_byte_boundary_and_contiguous() {
    let pages = 256;
    let max_memory = pages * 4096;
    let bitmap_size = DefaultPageBitmap::bitmap_storage_size(max_memory);
    let mut alloc_storage = vec![0u64; bitmap_size / 8];
    let mut reserved_storage = vec![0u64; bitmap_size / 8];

    // Cross-byte boundary range: 7..10 spans byte 0 (bit 7) and byte 1 (bits 8, 9).
    let ranges = [
        PageRange::new(PageFrameNumber(7), NonZero::new(3).unwrap()),
        PageRange::new(PageFrameNumber(60), NonZero::new(12).unwrap()),
    ];
    let mut it = ranges.into_iter();
    let mut bm = DefaultPageBitmap::new(
        max_memory,
        [alloc_storage.as_mut_ptr(), reserved_storage.as_mut_ptr()],
        || it.next(),
    );

    assert_eq!(bm.available_pages(), 15);
    assert_eq!(bm.allocate_page(), Ok(PageFrameNumber(7)));
    assert_eq!(bm.allocate_page(), Ok(PageFrameNumber(8)));
    assert_eq!(bm.allocate_page(), Ok(PageFrameNumber(9)));

    // Contiguous 8-page allocation crossing a 64-bit word boundary (60..68)
    let base = bm.allocate_contiguous(8).expect("contiguous 8 pages");
    assert_eq!(base, PageFrameNumber(60));
    assert_eq!(bm.available_pages(), 4);
    assert_eq!(bm.free_contiguous(base, 8), Ok(()));
    assert_eq!(bm.available_pages(), 12);
}

#[test]
fn test_arm64_high_phys_stress_uniqueness() {
    use std::collections::HashSet;
    // Simulate ARM64 QEMU virt 64 GiB max_memory with RAM starting at 1 GiB (0x4000_0000),
    // including fragmented UEFI regions and interleaved single and contiguous allocations.
    let max_memory = 64usize << 30; // 64 GiB (exact bootloader CORGOS_MAX_MEMORY_BYTES)
    let bitmap_size = DefaultPageBitmap::bitmap_storage_size(max_memory);
    let mut alloc_storage = vec![0u64; bitmap_size / 8];
    let mut reserved_storage = vec![0u64; bitmap_size / 8];

    let base_pfn = 0x4000_0000usize / 4096; // 0x40000 = 262,144
    let ranges = [
        PageRange::new(PageFrameNumber(base_pfn + 0x10), NonZero::new(0x123).unwrap()),
        PageRange::new(PageFrameNumber(base_pfn + 0x200), NonZero::new(0x350).unwrap()),
        PageRange::new(PageFrameNumber(base_pfn + 0x600), NonZero::new(0x800).unwrap()),
    ];
    let mut it = ranges.into_iter();
    let mut bm = DefaultPageBitmap::new(
        max_memory,
        [alloc_storage.as_mut_ptr(), reserved_storage.as_mut_ptr()],
        || it.next(),
    );

    let mut owned = HashSet::new();
    for step in 0..2000usize {
        if step.is_multiple_of(17) {
            if let Ok(p) = bm.allocate_contiguous(4) {
                for k in 0..4 {
                    let pfn = p.pfn() + k;
                    assert!(owned.insert(pfn), "DUPLICATE contiguous pfn {pfn:#x} at step {step}");
                }
            }
        } else if let Ok(p) = bm.allocate_page() {
            assert!(owned.insert(p.pfn()), "DUPLICATE single pfn {:#x} at step {step}", p.pfn());
        }
        // Periodically free a contiguous run to mimic KernelHeap deallocation.
        if step % 31 == 15 {
            if let Some(&first) = owned.iter().next() {
                if owned.contains(&(first + 1)) && owned.contains(&(first + 2)) && owned.contains(&(first + 3)) {
                    bm.free_contiguous(PageFrameNumber(first), 4).unwrap();
                    for k in 0..4 {
                        owned.remove(&(first + k));
                    }
                }
            }
        }
    }
}
