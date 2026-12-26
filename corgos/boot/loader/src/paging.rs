//! Upper-half 4-level page table construction and kernel handoff for x86_64 and aarch64.

use crate::cpu_check::VerifiedCpuFeatures;
use crate::loader::LoadedKernel;
pub use corgos_abi::vm::{
    BOOT_STACK_PAGES, PAGE_SIZE, RECURSIVE_SELF_SLOT,
};

/// Bump allocator over pre-allocated zeroed 4 KiB physical pages for page tables.
pub struct PtPool {
    base_phys: u64,
    total_pages: usize,
    next_page: usize,
}

impl PtPool {
    pub fn new(base_phys: u64, total_pages: usize) -> Self {
        Self {
            base_phys,
            total_pages,
            next_page: 0,
        }
    }

    pub fn alloc_zeroed(&mut self) -> u64 {
        assert!(self.next_page < self.total_pages, "Boot page table pool exhausted");
        let phys = self.base_phys + (self.next_page * PAGE_SIZE) as u64;
        self.next_page += 1;
        // SAFETY: `phys` is a freshly allocated, page-aligned 4 KiB frame inside the exclusive
        // identity-mapped UEFI `PtPool` allocation (`next_page <= total_pages`).
        unsafe {
            core::ptr::write_bytes(phys as *mut u8, 0, PAGE_SIZE);
        }
        phys
    }
}

#[cfg(target_arch = "aarch64")]
use arm64 as arch;
#[cfg(target_arch = "x86_64")]
use x64 as arch;

/// The new tables are still private to the loader. Split a large mapping
/// without changing cacheability or permissions of its neighbours.
fn split_block(pool: &mut PtPool, entry: &mut u64, stride: u64) -> u64 {
    if arch::block(*entry) {
        let child = pool.alloc_zeroed();
        let first = if stride == PAGE_SIZE as u64 { arch::small_page(*entry) } else { *entry };
        for (i, e) in arch::table_mut(child).iter_mut().enumerate() {
            *e = first + i as u64 * stride;
        }
        *entry = child | arch::BRANCH;
    }
    *entry & arch::ADDR_MASK
}

/// Keep a read-only NX direct alias for stack walks. Remove the image
/// entirely from uncached, trampoline and firmware identity mappings.
/// Only the two boundary blocks need 4 KiB page tables.
fn protect_image(pool: &mut PtPool, root: u64, base: u64, kernel: &LoadedKernel, direct: bool) {
    const BLOCK: u64 = 2 << 20;
    let mut pa = kernel.phys_base;
    let end = pa + kernel.total_size;
    let restrict = |e| if direct { arch::read_only(e) } else { 0 };
    while pa < end {
        let [i, j, k, _] = corgos_abi::vm::page_indices_4level(base + pa);
        let l1 = arch::table_mut(root)[i] & arch::ADDR_MASK;
        if l1 == 0 || arch::table_mut(l1)[j] == 0 {
            assert!(!direct, "kernel outside direct map");
            return;
        }
        let l2 = split_block(pool, &mut arch::table_mut(l1)[j], BLOCK);
        let e = &mut arch::table_mut(l2)[k];
        assert!(arch::block(*e), "expected boot block mapping");
        if pa.is_multiple_of(BLOCK) && end - pa >= BLOCK {
            *e = restrict(*e);
            pa += BLOCK;
        } else {
            let l3 = split_block(pool, e, PAGE_SIZE as u64);
            let limit = end.min((pa & !(BLOCK - 1)) + BLOCK);
            while pa < limit {
                let leaf = &mut arch::table_mut(l3)[(pa % BLOCK) as usize / PAGE_SIZE];
                *leaf = restrict(*leaf);
                pa += PAGE_SIZE as u64;
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod x64 {
    use super::{PtPool, BOOT_STACK_PAGES};
    use crate::cpu_check::VerifiedCpuFeatures;
    use crate::loader::LoadedKernel;
    use core::arch::asm;
    use corgos_abi::vm::{
        page_indices_4level, VmPerms, PAGE_SIZE,
    };

    const PTE_PRESENT: u64 = 1 << 0;
    const PTE_WRITABLE: u64 = 1 << 1;
    const PTE_PWT: u64 = 1 << 3;
    const PTE_PCD: u64 = 1 << 4;
    const PTE_HUGE: u64 = 1 << 7;
    const PTE_GLOBAL: u64 = 1 << 8;
    const PTE_NX: u64 = 1 << 63;
    pub(super) const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    pub(super) fn table_mut(phys: u64) -> &'static mut [u64; 512] {
        // SAFETY: Under UEFI identity mapping, `phys` is a page-aligned 4 KiB page table owned by
        // the single-threaded bootloader (`PtPool`) with no overlapping live mutable references.
        unsafe { &mut *(phys as *mut [u64; 512]) }
    }

    pub(super) const BRANCH: u64 = PTE_PRESENT | PTE_WRITABLE;
    pub(super) fn block(entry: u64) -> bool { entry & PTE_HUGE != 0 }
    pub(super) fn small_page(entry: u64) -> u64 { entry & !PTE_HUGE }
    pub(super) fn read_only(entry: u64) -> u64 { (entry & !PTE_WRITABLE) | PTE_NX }

    fn ensure_subtable(pool: &mut PtPool, table_phys: u64, idx: usize) -> u64 {
        let tbl = table_mut(table_phys);
        if (tbl[idx] & PTE_PRESENT) == 0 {
            let child = pool.alloc_zeroed();
            tbl[idx] = child | PTE_PRESENT | PTE_WRITABLE;
            child
        } else {
            tbl[idx] & ADDR_MASK
        }
    }

    fn map_4k(pool: &mut PtPool, pml4: u64, va: u64, pa: u64, perms: VmPerms) {
        assert!(perms.is_valid(), "W^X or invalid page permissions");
        let [l4, l3, l2, l1] = page_indices_4level(va);
        let pdpt = ensure_subtable(pool, pml4, l4);
        let pd = ensure_subtable(pool, pdpt, l3);
        let pt = ensure_subtable(pool, pd, l2);

        let mut flags = PTE_PRESENT;
        if perms.contains(VmPerms::WRITE) {
            flags |= PTE_WRITABLE;
        }
        if !perms.contains(VmPerms::EXEC) {
            flags |= PTE_NX;
        }
        if perms.contains(VmPerms::DEVICE) || perms.contains(VmPerms::UNCACHED) {
            flags |= PTE_PWT | PTE_PCD;
        }
        if perms.contains(VmPerms::GLOBAL) {
            flags |= PTE_GLOBAL;
        }
        table_mut(pt)[l1] = (pa & ADDR_MASK) | flags;
    }

    fn map_1g(pool: &mut PtPool, pml4: u64, va: u64, pa: u64, flags: u64) {
        let [l4, l3, _, _] = page_indices_4level(va);
        let pdpt = ensure_subtable(pool, pml4, l4);
        table_mut(pdpt)[l3] = (pa & 0x000F_FFFF_C000_0000) | flags | PTE_HUGE | PTE_PRESENT;
    }

    fn map_2m(pool: &mut PtPool, pml4: u64, va: u64, pa: u64, flags: u64) {
        let [l4, l3, l2, _] = page_indices_4level(va);
        let pdpt = ensure_subtable(pool, pml4, l4);
        let pd = ensure_subtable(pool, pdpt, l3);
        table_mut(pd)[l2] = (pa & 0x000F_FFFF_FFE0_0000) | flags | PTE_HUGE | PTE_PRESENT;
    }

    fn map_phys_span(
        pool: &mut PtPool,
        pml4: u64,
        va_base: u64,
        pa_base: u64,
        gib_count: u64,
        flags: u64,
        use_1g: bool,
    ) {
        if use_1g {
            for g in 0..gib_count {
                let off = g << 30;
                map_1g(pool, pml4, va_base + off, pa_base + off, flags);
            }
        } else {
            let total_2m = gib_count * 512;
            for m in 0..total_2m {
                let off = m << 21;
                map_2m(pool, pml4, va_base + off, pa_base + off, flags);
            }
        }
    }

    pub fn build_upper_half_tables(
        pool: &mut PtPool,
        kernel: &LoadedKernel,
        layout: &corgos_abi::layout::KernelLayout,
        boot_stack_phys: u64,
        max_phys_gib: u64,
        features: &VerifiedCpuFeatures,
    ) -> u64 {
        let pml4 = pool.alloc_zeroed();
        let map_gibs = max_phys_gib.clamp(4, 64);

        // 1. Direct physical map (HHDM) in upper half: RW, NX, WB.
        map_phys_span(
            pool,
            pml4,
            layout.hhdm,
            0,
            map_gibs,
            PTE_WRITABLE | PTE_NX,
            features.has_1gib_pages,
        );

        // 2. MMIO uncached remap window: map up to 512 GiB (capped by CPU PA width) in a
        //    single 1 GiB-page PDPT when 1 GiB pages are supported so 64-bit PCIe BARs (such as
        //    Intel Z370 xHCI at 0x2fff010000) are directly addressable; otherwise map lower 4 GiB.
        let mmio_gibs = if features.has_1gib_pages {
            (1u64 << features.pa_range_bits.saturating_sub(30).min(9)).clamp(4, 512)
        } else {
            4
        };
        map_phys_span(
            pool,
            pml4,
            layout.mmio,
            0,
            mmio_gibs,
            PTE_WRITABLE | PTE_NX | PTE_PWT | PTE_PCD,
            features.has_1gib_pages,
        );

        // 3. Temporary lower-half identity map (executable for trampoline only;
        //    kernel_start immediately unmaps PML4[0..256] after switching stacks).
        map_phys_span(
            pool,
            pml4,
            0,
            0,
            map_gibs,
            PTE_WRITABLE,
            features.has_1gib_pages,
        );

        // 4. Upper-half kernel ELF segments with strict W^X at 4 KiB granularity.
        for seg in &kernel.segments[..kernel.segment_count] {
            for p in 0..seg.page_count {
                let off = p * PAGE_SIZE as u64;
                map_4k(pool, pml4, seg.vaddr + off, seg.paddr + off, seg.perms);
            }
        }

        // 5. Guarded upper-half kernel boot stack:
        //    - Overflow guard `[BOOT_STACK_GUARD_LOWER, BOOT_STACK_VA_BASE)` stays unmapped.
        //    - Underflow guard `[BOOT_STACK_GUARD_UPPER, +4K)` stays unmapped.
        for p in 0..BOOT_STACK_PAGES {
            let off = (p * PAGE_SIZE) as u64;
            map_4k(
                pool,
                pml4,
                layout.boot_stack_base() + off,
                boot_stack_phys + off,
                VmPerms::READ | VmPerms::WRITE,
            );
        }

        // 6. Self-recursive page-table mapping at L0 slot 510 (`0xFFFF_FF00_0000_0000..`).
        //    Kernel initializes per-CPU debug R/O recursive roots immediately on startup.
        table_mut(pml4)[super::RECURSIVE_SELF_SLOT] =
            (pml4 & ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_NX;

        pml4
    }

    /// Build a dedicated 4-level page table below 4 GiB that mirrors the upper half of
    /// `root_pt_phys` and identity-maps `0..4 GiB` in 2 MiB pages (marking regions overlapping
    /// UEFI MMIO descriptors uncached) so `kernel_start` can call physical-mode UEFI Runtime
    /// Services (`SetVariable`) during crash/reboot archival without invoking `SetVirtualAddressMap`.
    pub fn build_efi_runtime_tables(
        pool: &mut PtPool,
        root_pt_phys: u64,
        regions: &[corgos_abi::boot::MemRegion],
    ) -> u64 {
        let efi_pml4 = pool.alloc_zeroed();
        let src = table_mut(root_pt_phys);
        let dst = table_mut(efi_pml4);
        dst[256..512].copy_from_slice(&src[256..512]);

        let total_2m = 4u64 * 512; // 4 GiB in 2 MiB pages (1 PDPT + 4 PDs = 5 pages)
        for m in 0..total_2m {
            let start = m << 21;
            let end = start + (1u64 << 21);
            let mut is_mmio = false;
            for r in regions {
                if r.kind == corgos_abi::boot::MemRegionKind::Mmio as u32 && r.page_count > 0 {
                    let rs = r.phys_start;
                    let re = rs.saturating_add(r.page_count.saturating_mul(PAGE_SIZE as u64));
                    if rs < end && re > start {
                        is_mmio = true;
                        break;
                    }
                }
            }
            let flags = if is_mmio {
                PTE_WRITABLE | PTE_PWT | PTE_PCD
            } else {
                PTE_WRITABLE
            };
            map_2m(pool, efi_pml4, start, start, flags);
        }
        efi_pml4
    }

    /// Switch to the upper-half page tables and transfer control to `kernel_start`.
    ///
    /// # Safety
    /// `root_pt_phys` must map the current instruction stream (identity map), `stack_top`,
    /// `boot_info_va`, and `entry_va` with valid executable kernel permissions.
    pub unsafe fn jump_to_kernel(
        root_pt_phys: u64,
        entry_va: u64,
        boot_info_va: u64,
        stack_top: u64,
    ) -> ! {
        // SAFETY: Bootloader owns the BSP after `ExitBootServices`, `root_pt_phys` maps both the
        // identity trampoline and upper-half kernel/stack/BootInfo, and this function never returns.
        unsafe {
            // Enable IA32_EFER.NXE (bit 11) and CR0.WP (bit 16) before activating W^X tables.
            // Pin inputs to r8..r11 so rax/rcx/rdx used by rdmsr/wrmsr never collide.
            asm!(
                "cli",
                "mov ecx, 0xC0000080",
                "rdmsr",
                "or eax, (1 << 11)",
                "wrmsr",
                "mov rax, cr0",
                "or rax, (1 << 16)",
                "mov cr0, rax",
                "mov cr3, r8",
                "mov rsp, r9",
                "xor rbp, rbp",
                "mov rdi, r10",
                "jmp r11",
                in("r8") root_pt_phys,
                in("r9") stack_top,
                in("r10") boot_info_va,
                in("r11") entry_va,
                options(noreturn),
            );
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod arm64 {
    use super::{PtPool, BOOT_STACK_PAGES};
    use crate::cpu_check::VerifiedCpuFeatures;
    use crate::loader::LoadedKernel;
    use core::arch::asm;
    use corgos_abi::vm::{
        page_indices_4level, VmPerms, PAGE_SIZE,
    };

    // MAIR_EL1 matching EDK2 ArmPkg indices so live TTBR0 remains valid across handoff:
    // Attr0 = 0x00 (Device_nGnRnE), Attr1 = 0x44 (Normal_NC),
    // Attr2 = 0xBB (Normal_WT),     Attr3 = 0xFF (Normal_WB_RA_WA)
    const MAIR_VALUE: u64 = 0x0000_0000_FFBB_4400;
    const ATTR_DEVICE: u64 = 0 << 2;
    const ATTR_NORMAL_WB: u64 = 3 << 2;

    const DESC_VALID: u64 = 1 << 0;
    const DESC_TABLE: u64 = 0b11;
    const DESC_PAGE: u64 = 0b11;
    const DESC_BLOCK: u64 = 0b01;
    const DESC_AF: u64 = 1 << 10;
    const DESC_SH_INNER: u64 = 0b11 << 8;
    const DESC_SH_NONE: u64 = 0b00 << 8;
    const DESC_AP_RW_EL1: u64 = 0b00 << 6;
    const DESC_AP_RO_EL1: u64 = 0b10 << 6;
    const DESC_PXN: u64 = 1 << 53;
    const DESC_UXN: u64 = 1 << 54;
    const DESC_PXN_TABLE: u64 = 1 << 59;
    const DESC_UXN_TABLE: u64 = 1 << 60;
    pub(super) const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

    /// Table descriptor carrying valid L3 leaf attributes (ignored by hardware at L0/L1/L2,
    /// honored when accessed as a 4 KiB page through recursive mapping at L3).
    const RECURSIVE_BRANCH_ATTRS: u64 = DESC_TABLE
        | DESC_AF
        | ATTR_NORMAL_WB
        | DESC_SH_INNER
        | DESC_AP_RW_EL1
        | DESC_PXN
        | DESC_UXN;

    pub(super) fn table_mut(phys: u64) -> &'static mut [u64; 512] {
        // SAFETY: Under UEFI identity mapping, `phys` is a page-aligned 4 KiB page table owned by
        // the single-threaded bootloader (`PtPool`) with no overlapping live mutable references.
        unsafe { &mut *(phys as *mut [u64; 512]) }
    }

    pub(super) const BRANCH: u64 = RECURSIVE_BRANCH_ATTRS;
    pub(super) fn block(entry: u64) -> bool { entry & DESC_TABLE == DESC_BLOCK }
    pub(super) fn small_page(entry: u64) -> u64 { entry | DESC_PAGE }
    pub(super) fn read_only(entry: u64) -> u64 { entry | DESC_AP_RO_EL1 | DESC_PXN | DESC_UXN }

    fn ensure_subtable(pool: &mut PtPool, table_phys: u64, idx: usize) -> u64 {
        let tbl = table_mut(table_phys);
        if (tbl[idx] & DESC_VALID) == 0 {
            let child = pool.alloc_zeroed();
            tbl[idx] = (child & ADDR_MASK) | RECURSIVE_BRANCH_ATTRS;
            child
        } else {
            tbl[idx] & ADDR_MASK
        }
    }

    fn map_4k(pool: &mut PtPool, l0: u64, va: u64, pa: u64, perms: VmPerms) {
        assert!(perms.is_valid(), "W^X or invalid page permissions");
        let [i0, i1, i2, i3] = page_indices_4level(va);
        let l1 = ensure_subtable(pool, l0, i0);
        let l2 = ensure_subtable(pool, l1, i1);
        let l3 = ensure_subtable(pool, l2, i2);

        let mut desc = (pa & ADDR_MASK) | DESC_PAGE | DESC_AF | DESC_UXN;
        if perms.contains(VmPerms::DEVICE) {
            desc |= ATTR_DEVICE | DESC_SH_NONE | DESC_AP_RW_EL1 | DESC_PXN;
        } else {
            desc |= ATTR_NORMAL_WB | DESC_SH_INNER;
            if perms.contains(VmPerms::WRITE) {
                desc |= DESC_AP_RW_EL1 | DESC_PXN;
            } else if perms.contains(VmPerms::EXEC) {
                desc |= DESC_AP_RO_EL1;
            } else {
                desc |= DESC_AP_RO_EL1 | DESC_PXN;
            }
        }
        table_mut(l3)[i3] = desc;
    }

    fn map_1g_block(pool: &mut PtPool, l0: u64, va: u64, pa: u64, device: bool) {
        let [i0, i1, _, _] = page_indices_4level(va);
        let l1 = ensure_subtable(pool, l0, i0);
        let base = (pa & 0x0000_FFFF_C000_0000) | DESC_BLOCK | DESC_AF | DESC_PXN | DESC_UXN;
        let desc = if device {
            base | ATTR_DEVICE | DESC_SH_NONE | DESC_AP_RW_EL1
        } else {
            base | ATTR_NORMAL_WB | DESC_SH_INNER | DESC_AP_RW_EL1
        };
        table_mut(l1)[i1] = desc;
    }

    pub fn build_upper_half_tables(
        pool: &mut PtPool,
        kernel: &LoadedKernel,
        layout: &corgos_abi::layout::KernelLayout,
        boot_stack_phys: u64,
        max_phys_gib: u64,
        _features: &VerifiedCpuFeatures,
    ) -> u64 {
        let ttbr1_l0 = pool.alloc_zeroed();
        let map_gibs = max_phys_gib.clamp(4, 64);

        // 1. Direct physical map (HHDM) at 0xFFFF_8000_0000_0000 (Normal WB, NX).
        for g in 0..map_gibs {
            let off = g << 30;
            map_1g_block(pool, ttbr1_l0, layout.hhdm + off, off, false);
        }

        // 2. MMIO Device_nGnRnE remap window at 0xFFFF_9000_0000_0000 for 0..4 GiB
        //    (covers GIC at 0x0800_0000, PL011 at 0x0900_0000, PCIe MMIO/ECAM at 0x1000_0000..).
        for g in 0..4u64 {
            let off = g << 30;
            map_1g_block(pool, ttbr1_l0, layout.mmio + off, off, true);
        }
        // Also map high PCIe ECAM window (QEMU virt puts ECAM at 0x40_1000_0000 = 256 GiB)
        // only when the CPU's physical address width can address bit 38 (PA >= 39 bits).
        if _features.pa_range_bits >= 39 {
            for g in 256u64..260u64 {
                let off = g << 30;
                map_1g_block(pool, ttbr1_l0, layout.mmio + off, off, true);
            }
        }

        // 3. Upper-half kernel ELF segments at 4 KiB granularity with strict W^X.
        for seg in &kernel.segments[..kernel.segment_count] {
            for p in 0..seg.page_count {
                let off = p * PAGE_SIZE as u64;
                map_4k(pool, ttbr1_l0, seg.vaddr + off, seg.paddr + off, seg.perms);
            }
        }

        // 4. Guarded upper-half kernel boot stack (overflow guard below + underflow guard above unmapped).
        for p in 0..BOOT_STACK_PAGES {
            let off = (p * PAGE_SIZE) as u64;
            map_4k(
                pool,
                ttbr1_l0,
                layout.boot_stack_base() + off,
                boot_stack_phys + off,
                VmPerms::READ | VmPerms::WRITE,
            );
        }

        // 5. Self-recursive page-table mapping at TTBR1 L0 slot 510 (`0xFFFF_FF00_0000_0000..`).
        table_mut(ttbr1_l0)[super::RECURSIVE_SELF_SLOT] =
            (ttbr1_l0 & ADDR_MASK) | RECURSIVE_BRANCH_ATTRS | DESC_PXN_TABLE | DESC_UXN_TABLE;

        ttbr1_l0
    }

    /// Build a standalone 4 GiB 1:1 `TTBR0_EL1` page table for physical-mode UEFI Runtime
    /// Services calls (`GetVariable`, `GetNextVariableName`, `SetVariable`, `QueryVariableInfo`),
    /// mapping UEFI MMIO descriptors as `Device_nGnRnE` and RAM as executable `Normal_WB` EL1.
    pub fn build_efi_runtime_tables(
        pool: &mut PtPool,
        regions: &[corgos_abi::boot::MemRegion],
    ) -> u64 {
        let l0 = pool.alloc_zeroed();
        let l1 = pool.alloc_zeroed();
        table_mut(l0)[0] = (l1 & ADDR_MASK) | DESC_TABLE;

        for gb in 0..4usize {
            let l2 = pool.alloc_zeroed();
            table_mut(l1)[gb] = (l2 & ADDR_MASK) | DESC_TABLE;
            let l2_tbl = table_mut(l2);
            for (m, entry) in l2_tbl.iter_mut().enumerate() {
                let start = ((gb as u64) << 30) | ((m as u64) << 21);
                let end = start + (1u64 << 21);
                let mut is_mmio = false;
                for r in regions {
                    if r.kind == corgos_abi::boot::MemRegionKind::Mmio as u32 && r.page_count > 0 {
                        let rs = r.phys_start;
                        let re = rs.saturating_add(r.page_count.saturating_mul(PAGE_SIZE as u64));
                        if rs < end && re > start {
                            is_mmio = true;
                            break;
                        }
                    }
                }
                *entry = if is_mmio {
                    (start & 0x0000_FFFF_FFE0_0000)
                        | DESC_BLOCK
                        | DESC_AF
                        | ATTR_DEVICE
                        | DESC_SH_NONE
                        | DESC_AP_RW_EL1
                        | DESC_PXN
                        | DESC_UXN
                } else {
                    (start & 0x0000_FFFF_FFE0_0000)
                        | DESC_BLOCK
                        | DESC_AF
                        | ATTR_NORMAL_WB
                        | DESC_SH_INNER
                        | DESC_AP_RW_EL1
                        | DESC_UXN
                };
            }
        }
        l0
    }

    /// Activate `TTBR1_EL1` upper-half tables and branch into `kernel_start`.
    ///
    /// # Safety
    /// `root_pt_phys` must be a valid 4-level AArch64 TTBR1 table mapping `stack_top`,
    /// `boot_info_va`, and `entry_va`.
    pub unsafe fn jump_to_kernel(
        root_pt_phys: u64,
        entry_va: u64,
        boot_info_va: u64,
        stack_top: u64,
    ) -> ! {
        // SAFETY: Bootloader owns the BSP at EL1 after `ExitBootServices`; `TTBR0_EL1` remains
        // valid during the switch while `TTBR1_EL1` activates the upper-half kernel, and never returns.
        unsafe {
            // Preserve UEFI's TTBR0 half of TCR_EL1 (bits 0..15) while configuring TTBR1_EL1:
            // T1SZ=16 (48-bit upper half), IRGN1=WB(01), ORGN1=WB(01), SH1=Inner(11),
            // TG1=4KB(10), EPD1=0, AS=16-bit(1).
            let mut old_tcr: u64;
            let mut mmfr0: u64;
            asm!("mrs {}, TCR_EL1", out(reg) old_tcr, options(nomem, nostack));
            asm!("mrs {}, ID_AA64MMFR0_EL1", out(reg) mmfr0, options(nomem, nostack));
            let ips = (mmfr0 & 0x7).min(5); // up to 48-bit `IPA`/PA

            let ttbr0_part = old_tcr & 0xFFFF;
            let ttbr1_part: u64 = (16u64 << 16)       // T1SZ = 16, EPD1 = 0 (enable TTBR1 walks)
                | (0b01u64 << 24)                     // IRGN1 = WB WA
                | (0b01u64 << 26)                     // ORGN1 = WB WA
                | (0b11u64 << 28)                     // SH1 = Inner Shareable
                | (0b10u64 << 30)                     // TG1 = 4 KiB
                | (ips << 32)                         // `IPS` (intermediate physical address size)
                | (1u64 << 36);                       // AS = 16-bit ASID
            let new_tcr = ttbr0_part | ttbr1_part;

            asm!(
                "msr daifset, #0xf",
                "msr TPIDR_EL1, xzr",
                "msr TPIDR_EL0, xzr",
                "msr MAIR_EL1, {mair}",
                "msr TTBR1_EL1, {ttbr1}",
                "msr TCR_EL1, {tcr}",
                "dsb ish",
                "isb",
                "tlbi vmalle1",
                "dsb ish",
                "isb",
                "mov sp, {stack}",
                "mov x29, xzr",
                "mov x30, xzr",
                "mov x0, {boot_info}",
                "br {entry}",
                mair = in(reg) MAIR_VALUE,
                ttbr1 = in(reg) root_pt_phys,
                tcr = in(reg) new_tcr,
                stack = in(reg) stack_top,
                boot_info = in(reg) boot_info_va,
                entry = in(reg) entry_va,
                options(noreturn),
            );
        }
    }
}

pub fn build_upper_half_tables(
    pool: &mut PtPool,
    kernel: &LoadedKernel,
        layout: &corgos_abi::layout::KernelLayout,
    boot_stack_phys: u64,
    max_phys_gib: u64,
    features: &VerifiedCpuFeatures,
) -> u64 {
    let root = arch::build_upper_half_tables(pool, kernel, layout, boot_stack_phys, max_phys_gib, features);
    protect_image(pool, root, layout.hhdm, kernel, true);
    protect_image(pool, root, layout.mmio, kernel, false);
    #[cfg(target_arch = "x86_64")]
    protect_image(pool, root, 0, kernel, false);
    root
}

pub fn build_efi_runtime_tables(
    pool: &mut PtPool,
    root_pt_phys: u64,
    regions: &[corgos_abi::boot::MemRegion],
    kernel: &LoadedKernel,
) -> u64 {
    #[cfg(target_arch = "x86_64")]
    let root = x64::build_efi_runtime_tables(pool, root_pt_phys, regions);
    #[cfg(target_arch = "aarch64")]
    let root = {
        let _ = root_pt_phys;
        arm64::build_efi_runtime_tables(pool, regions)
    };
    protect_image(pool, root, 0, kernel, false);
    root
}

/// Transfer execution from UEFI to the upper-half microkernel entry point.
///
/// # Safety
/// `root_pt_phys` must be a valid upper-half page-table root mapping `entry_va`, `boot_info_va`,
/// and `stack_top`, called strictly after `ExitBootServices`.
pub unsafe fn jump_to_kernel(root_pt_phys: u64, entry_va: u64, boot_info_va: u64, stack_top: u64) -> ! {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: Forwarded from caller's `jump_to_kernel` preconditions.
    unsafe {
        x64::jump_to_kernel(root_pt_phys, entry_va, boot_info_va, stack_top)
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Forwarded from caller's `jump_to_kernel` preconditions.
    unsafe {
        arm64::jump_to_kernel(root_pt_phys, entry_va, boot_info_va, stack_top)
    }
}
