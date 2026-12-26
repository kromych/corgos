//! Canonical 48-bit upper-half virtual address layout and page permission model.
//!
//! Identical canonical regions are enforced on both x86-64-v3 (4-level paging)
//! and ARMv8.4-A (4-level 4 KiB granule, T0SZ=16 / T1SZ=16, TTBR0_EL1 / TTBR1_EL1).

use bitflags::bitflags;

pub const PAGE_SHIFT: usize = 12;
pub const PAGE_SIZE: usize = 1 << PAGE_SHIFT;
pub const PAGE_MASK: usize = PAGE_SIZE - 1;
pub const MAX_PHYS_MEMORY: u64 = 64 << 30; // 64 GiB

// Lower half: User address space (Ring 3 / EL0)
pub const USER_GUARD_END: u64 = 0x0000_0000_0001_0000;
pub const USER_ELF_BASE: u64 = 512 << 30;
pub const USER_LINUX_MMAP_BASE: u64 = 4096 << 30;
pub const USER_HEAP_BASE: u64 = 0x0000_0000_4000_0000;
pub const USER_HEAP_LIMIT: u64 = 0x0000_0008_0000_0000;
pub const USER_MMAP_BASE: u64 = 0x0000_0010_0000_0000;
pub const USER_MMAP_LIMIT: u64 = 0x0000_7000_0000_0000;
pub const USER_STACK_TOP: u64 = 0x0000_7FFF_FFFF_F000;
/// Top 16 TiB are reserved for independently selected stack slots. Each
/// slot has guard pages that even fixed mappings cannot overwrite.
pub const STACK_STRIDE: u64 = 4 << 20;
/// The lower stack band reserves short stacks for low-memory Linux jails.
pub const STACK_BAND_SIZE: u64 = 8 << 40;
pub const SMALL_STACK_PAGES: usize = 64;
pub const USER_STACK_PAGES: usize = 512; // 2 MiB demand-zero user stack (sized for deep compiler recursion)
pub const USER_STACK_BOTTOM: u64 = USER_STACK_TOP - (USER_STACK_PAGES as u64 * PAGE_SIZE as u64);
/// Permanently unmapped 4 KiB overflow guard page strictly below every user stack.
pub const USER_STACK_GUARD_LOWER: u64 = USER_STACK_BOTTOM - PAGE_SIZE as u64;
/// Permanently unmapped 4 KiB underflow guard page strictly above every user stack (`USER_STACK_TOP..USER_SPACE_MAX`).
pub const USER_STACK_GUARD_UPPER: u64 = USER_STACK_TOP;
pub const USER_SPACE_MAX: u64 = 0x0000_7FFF_FFFF_FFFF;

// Upper half: Microkernel address space (Ring 0 / EL1)
pub const KERNEL_UPPER_MIN: u64 = 0xFFFF_8000_0000_0000;
pub const KERNEL_HHDM_BASE: u64 = 0xFFFF_8000_0000_0000;
pub const KERNEL_HHDM_SIZE: u64 = 0x0000_0100_0000_0000; // 1 TiB
pub const KERNEL_MMIO_BASE: u64 = 0xFFFF_9000_0000_0000;
pub const KERNEL_MMIO_SIZE: u64 = 0x0000_0100_0000_0000; // 1 TiB
pub const KERNEL_PERCPU_BASE: u64 = 0xFFFF_A000_0000_0000;
pub const KERNEL_PERCPU_SIZE: u64 = 0x0000_0100_0000_0000; // 1 TiB
pub const KERNEL_HEAP_BASE: u64 = 0xFFFF_B000_0000_0000;
pub const KERNEL_HEAP_SIZE: u64 = 0x0000_0100_0000_0000; // 1 TiB
pub const KERNEL_KSTACK_BASE: u64 = 0xFFFF_C000_0000_0000;
pub const KERNEL_KSTACK_SIZE: u64 = 0x0000_0100_0000_0000; // 1 TiB (hardware-guarded stacks)
pub const KERNEL_FB_WC_BASE: u64 = 0xFFFF_D000_0000_0000;
pub const KERNEL_FB_WC_SIZE: u64 = 0x0000_0100_0000_0000; // 1 TiB (Write-Combining framebuffer window)
/// 64 KiB slot layout: `[+0..+4K)` unmapped overflow guard | `[+4K..+4K+N*4K)` RW NX stack | `[+4K+N*4K..+64K)` unmapped underflow guard.
pub const KERNEL_KSTACK_STRIDE: u64 = 64 * 1024;
/// Dedicated fault/IST/SError stack slots start after `MAX_THREADS` (slots `256..512`, 4 slots/CPU).
pub const FAULT_STACK_SLOT_BASE: u32 = 256;
/// Dedicated SMP AP boot/idle stack slots (`512..576`, 1 slot/CPU, each with overflow + underflow guards).
pub const AP_STACK_SLOT_BASE: u32 = 512;

/// BSP boot stack layout in `KERNEL_PERCPU_BASE`:
/// - `[KERNEL_PERCPU_BASE, +4K)` = unmapped overflow guard page
/// - `[BOOT_STACK_VA_BASE, BOOT_STACK_TOP_VA)` = 64 KiB mapped RW NX boot stack
/// - `[BOOT_STACK_GUARD_UPPER, +4K)` = unmapped underflow guard page
pub const BOOT_STACK_PAGES: usize = 16;
pub const BOOT_STACK_GUARD_LOWER: u64 = KERNEL_PERCPU_BASE;
pub const BOOT_STACK_VA_BASE: u64 = KERNEL_PERCPU_BASE + PAGE_SIZE as u64;
pub const BOOT_STACK_TOP_VA: u64 = BOOT_STACK_VA_BASE + (BOOT_STACK_PAGES * PAGE_SIZE) as u64;
pub const BOOT_STACK_GUARD_UPPER: u64 = BOOT_STACK_TOP_VA;

/// Recursive 4-level page-table mapping L0 (PML4 / TTBR1 L0) slots in the canonical upper half:
/// - Slot 508: transient per-CPU scratch page slot inside `CPU_ROOT_RW` only (zeroes fresh PT frames before publication).
/// - Slot 509: foreign/target address-space recursive window (`0xFFFF_FE80_0000_0000..`).
/// - Slot 510: self-recursive active page-table window (`0xFFFF_FF00_0000_0000..`, R/O in debug mode outside `PtWriteGuard`).
pub const RECURSIVE_SCRATCH_SLOT: usize = 508;
pub const RECURSIVE_FOREIGN_SLOT: usize = 509;
pub const RECURSIVE_SELF_SLOT: usize = 510;
pub const KERNEL_RECURSIVE_FOREIGN_BASE: u64 = 0xFFFF_FE80_0000_0000;
pub const KERNEL_RECURSIVE_FOREIGN_SIZE: u64 = 0x0000_0080_0000_0000; // 512 GiB (L0 slot 509)
pub const KERNEL_RECURSIVE_SELF_BASE: u64 = 0xFFFF_FF00_0000_0000;
pub const KERNEL_RECURSIVE_SELF_SIZE: u64 = 0x0000_0080_0000_0000; // 512 GiB (L0 slot 510)

pub const KERNEL_IMAGE_BASE: u64 = 0xFFFF_FFFF_8000_0000;
pub const KERNEL_IMAGE_MAX: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Virtual address range descriptor for formal layout validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaRegion {
    pub name: &'static str,
    pub start: u64,
    pub end_inclusive: u64,
    pub is_kernel: bool,
}

pub const CANONICAL_REGIONS: &[VaRegion] = &[
    VaRegion {
        name: "user_guard",
        start: 0,
        end_inclusive: USER_GUARD_END - 1,
        is_kernel: false,
    },
    VaRegion {
        name: "user_heap",
        start: USER_HEAP_BASE,
        end_inclusive: USER_HEAP_LIMIT - 1,
        is_kernel: false,
    },
    VaRegion {
        name: "user_mmap",
        start: USER_MMAP_BASE,
        end_inclusive: USER_ELF_BASE - 1,
        is_kernel: false,
    },
    VaRegion {
        name: "user_images_and_boot_data",
        start: USER_ELF_BASE,
        end_inclusive: USER_LINUX_MMAP_BASE - 1,
        is_kernel: false,
    },
    VaRegion {
        name: "linux_mmap",
        start: USER_LINUX_MMAP_BASE,
        end_inclusive: USER_MMAP_LIMIT - 1,
        is_kernel: false,
    },
    VaRegion {
        name: "user_stack",
        start: USER_MMAP_LIMIT,
        end_inclusive: USER_STACK_TOP - 1,
        is_kernel: false,
    },
    VaRegion {
        name: "kernel_hhdm",
        start: KERNEL_HHDM_BASE,
        end_inclusive: KERNEL_HHDM_BASE + KERNEL_HHDM_SIZE - 1,
        is_kernel: true,
    },
    VaRegion {
        name: "kernel_mmio",
        start: KERNEL_MMIO_BASE,
        end_inclusive: KERNEL_MMIO_BASE + KERNEL_MMIO_SIZE - 1,
        is_kernel: true,
    },
    VaRegion {
        name: "kernel_percpu",
        start: KERNEL_PERCPU_BASE,
        end_inclusive: KERNEL_PERCPU_BASE + KERNEL_PERCPU_SIZE - 1,
        is_kernel: true,
    },
    VaRegion {
        name: "kernel_heap",
        start: KERNEL_HEAP_BASE,
        end_inclusive: KERNEL_HEAP_BASE + KERNEL_HEAP_SIZE - 1,
        is_kernel: true,
    },
    VaRegion {
        name: "kernel_kstack",
        start: KERNEL_KSTACK_BASE,
        end_inclusive: KERNEL_KSTACK_BASE + KERNEL_KSTACK_SIZE - 1,
        is_kernel: true,
    },
    VaRegion {
        name: "kernel_fb_wc",
        start: KERNEL_FB_WC_BASE,
        end_inclusive: KERNEL_FB_WC_BASE + KERNEL_FB_WC_SIZE - 1,
        is_kernel: true,
    },
    VaRegion {
        name: "kernel_recursive_foreign",
        start: KERNEL_RECURSIVE_FOREIGN_BASE,
        end_inclusive: KERNEL_RECURSIVE_FOREIGN_BASE + KERNEL_RECURSIVE_FOREIGN_SIZE - 1,
        is_kernel: true,
    },
    VaRegion {
        name: "kernel_recursive_self",
        start: KERNEL_RECURSIVE_SELF_BASE,
        end_inclusive: KERNEL_RECURSIVE_SELF_BASE + KERNEL_RECURSIVE_SELF_SIZE - 1,
        is_kernel: true,
    },
    VaRegion {
        name: "kernel_image",
        start: KERNEL_IMAGE_BASE,
        end_inclusive: KERNEL_IMAGE_MAX,
        is_kernel: true,
    },
];

bitflags! {
    /// Architecture-neutral page permissions with strict W^X enforcement.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VmPerms: u64 {
        const READ     = 1 << 0;
        const WRITE    = 1 << 1;
        const EXEC     = 1 << 2;
        const USER     = 1 << 3;
        const DEVICE   = 1 << 4;
        const UNCACHED = 1 << 5;
        const GLOBAL   = 1 << 6;
        /// Shared IPC/SHM frame mapping: preserved directly writable across `fork()`
        /// without Copy-on-Write detachment (still reference-counted on unmap/exit).
        const SHARED   = 1 << 7;
        /// Write-Combining (WC) memory type (x86_64 PAT entry 1 `PWT=1,PCD=0`) for
        /// high-bandwidth linear framebuffer / display scanout writes.
        const WRITE_COMBINE = 1 << 8;
    }
}

impl VmPerms {
    /// Strict W^X invariant: a page may never be simultaneously writable and executable.
    #[inline]
    pub const fn satisfies_wx(self) -> bool {
        !(self.contains(Self::WRITE) && self.contains(Self::EXEC))
    }

    /// Device/MMIO and Write-Combining mappings must never be executable.
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.satisfies_wx()
            && !(self.contains(Self::DEVICE) && self.contains(Self::EXEC))
            && !(self.contains(Self::WRITE_COMBINE) && self.contains(Self::EXEC))
    }
}

#[inline]
pub const fn is_canonical_48(va: u64) -> bool {
    let top = va >> 47;
    top == 0 || top == 0x1_FFFF
}

#[inline]
pub const fn is_user_va(va: u64) -> bool {
    va >= USER_GUARD_END && va <= USER_SPACE_MAX
}

/// Validates that `va` is a mappable user page VA (excluding the null guard region,
/// lower user-stack overflow guard `USER_STACK_GUARD_LOWER`, and upper user-stack
/// underflow guard `USER_STACK_GUARD_UPPER..=USER_SPACE_MAX`).
#[inline]
pub const fn is_user_mappable_va(va: u64) -> bool {
    va >= USER_GUARD_END
        && va < USER_STACK_GUARD_UPPER
        && (va < USER_MMAP_LIMIT || {
            let within = va % STACK_STRIDE;
            let pages = if va < USER_MMAP_LIMIT + STACK_BAND_SIZE {
                SMALL_STACK_PAGES
            } else {
                USER_STACK_PAGES
            };
            within >= STACK_STRIDE - (pages as u64 + 1) * PAGE_SIZE as u64
                && within < STACK_STRIDE - PAGE_SIZE as u64
        })
}

#[inline]
pub const fn is_kernel_va(va: u64) -> bool {
    va >= KERNEL_UPPER_MIN
}

#[inline]
pub const fn align_up(val: u64, align: u64) -> u64 {
    (val + align - 1) & !(align - 1)
}

/// Overflow-checked power-of-two `align_up` for untrusted syscall / ELF64 / mmap inputs.
#[inline]
pub const fn checked_align_up(val: u64, align: u64) -> Option<u64> {
    if align == 0 || !align.is_power_of_two() {
        return None;
    }
    match val.checked_add(align - 1) {
        Some(v) => Some(v & !(align - 1)),
        None => None,
    }
}

#[inline]
pub const fn align_down(val: u64, align: u64) -> u64 {
    val & !(align - 1)
}

#[inline]
pub const fn phys_to_hhdm(phys: u64) -> u64 {
    KERNEL_HHDM_BASE.wrapping_add(phys)
}

#[inline]
pub const fn hhdm_to_phys(va: u64) -> u64 {
    va.wrapping_sub(KERNEL_HHDM_BASE)
}

#[inline]
pub const fn page_indices_4level(va: u64) -> [usize; 4] {
    [
        ((va >> 39) & 0x1FF) as usize,
        ((va >> 30) & 0x1FF) as usize,
        ((va >> 21) & 0x1FF) as usize,
        ((va >> 12) & 0x1FF) as usize,
    ]
}

/// Construct a canonical 48-bit virtual address from 4-level page-table indices.
#[inline]
pub const fn canonical_va_from_indices(i0: usize, i1: usize, i2: usize, i3: usize) -> u64 {
    let lo = (((i0 & 0x1FF) as u64) << 39)
        | (((i1 & 0x1FF) as u64) << 30)
        | (((i2 & 0x1FF) as u64) << 21)
        | (((i3 & 0x1FF) as u64) << 12);
    if (i0 & 0x100) != 0 {
        0xFFFF_0000_0000_0000 | lo
    } else {
        lo
    }
}

/// Self-recursive virtual address of the active L0 (PML4 / TTBR1 L0) table.
#[inline]
pub const fn recursive_l0_va() -> u64 {
    canonical_va_from_indices(
        RECURSIVE_SELF_SLOT,
        RECURSIVE_SELF_SLOT,
        RECURSIVE_SELF_SLOT,
        RECURSIVE_SELF_SLOT,
    )
}

/// Self-recursive virtual address of the active L1 (PDPT / L1) table at `i0`.
#[inline]
pub const fn recursive_l1_va(i0: usize) -> u64 {
    canonical_va_from_indices(
        RECURSIVE_SELF_SLOT,
        RECURSIVE_SELF_SLOT,
        RECURSIVE_SELF_SLOT,
        i0,
    )
}

/// Self-recursive virtual address of the active L2 (PD / L2) table at `(i0, i1)`.
#[inline]
pub const fn recursive_l2_va(i0: usize, i1: usize) -> u64 {
    canonical_va_from_indices(RECURSIVE_SELF_SLOT, RECURSIVE_SELF_SLOT, i0, i1)
}

/// Self-recursive virtual address of the active L3 (PT / L3) table at `(i0, i1, i2)`.
#[inline]
pub const fn recursive_l3_va(i0: usize, i1: usize, i2: usize) -> u64 {
    canonical_va_from_indices(RECURSIVE_SELF_SLOT, i0, i1, i2)
}

/// Foreign-recursive virtual address of the target root L0 table mounted in slot `509`.
#[inline]
pub const fn foreign_l0_va() -> u64 {
    canonical_va_from_indices(
        RECURSIVE_SELF_SLOT,
        RECURSIVE_SELF_SLOT,
        RECURSIVE_SELF_SLOT,
        RECURSIVE_FOREIGN_SLOT,
    )
}

/// Foreign-recursive virtual address of the target L1 table at `i0`.
#[inline]
pub const fn foreign_l1_va(i0: usize) -> u64 {
    canonical_va_from_indices(
        RECURSIVE_SELF_SLOT,
        RECURSIVE_SELF_SLOT,
        RECURSIVE_FOREIGN_SLOT,
        i0,
    )
}

/// Foreign-recursive virtual address of the target L2 table at `(i0, i1)`.
#[inline]
pub const fn foreign_l2_va(i0: usize, i1: usize) -> u64 {
    canonical_va_from_indices(RECURSIVE_SELF_SLOT, RECURSIVE_FOREIGN_SLOT, i0, i1)
}

/// Foreign-recursive virtual address of the target L3 table at `(i0, i1, i2)`.
#[inline]
pub const fn foreign_l3_va(i0: usize, i1: usize, i2: usize) -> u64 {
    canonical_va_from_indices(RECURSIVE_FOREIGN_SLOT, i0, i1, i2)
}

/// Per-CPU transient recursive scratch-page VA (via `L0[508]` inside `CPU_ROOT_RW` only)
/// used to zero newly allocated page-table frames before linking them into a live table.
#[inline]
pub const fn recursive_scratch_va() -> u64 {
    canonical_va_from_indices(
        RECURSIVE_SELF_SLOT,
        RECURSIVE_SELF_SLOT,
        RECURSIVE_SELF_SLOT,
        RECURSIVE_SCRATCH_SLOT,
    )
}
