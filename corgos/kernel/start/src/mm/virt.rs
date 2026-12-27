//! 4-level virtual memory manager for `x86_64` and `aarch64`.
//!
//! Uses recursive page-table mapping (`PtWriteGuard` / `PtForeignReadGuard`), W^X enforcement,
//! guarded upper-half kernel stack slots, Copy-on-Write (`PTE_COW`) and demand-zero user
//! mappings, and per-ASID address spaces.
//!
//! Limitations:
//! - Fixed 255-entry ASID pool (`1..=255`).
//! - Remote TLB shootdowns enqueue messages and send IPIs asynchronously without waiting for
//!   remote `tlb_ack_seq` acknowledgements.
//! - `read_u64_user_no_fault` walks user page tables via HHDM without locking `AddressSpace`
//!   so the timer-ISR stack profiler can run lock-free.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use crate::mm::phys::{self, PageTag};
#[cfg(target_arch = "x86_64")]
use crate::mm::pt_protect::recursive_entry_for_mode;
use crate::mm::pt_protect::{
    self, flush_local_va, publish_pt_store_barrier, table_ref_va, PtForeignReadGuard,
    PtWriteGuard, TargetScope,
};
use crate::percpu::{cpu_by_id, current_cpu, current_cpu_id, total_cpus, CrossCpuMsg};
use crate::sync::{CheckedIrqMutex, CheckedMutex};
use core::sync::atomic::{AtomicU64, Ordering};
use corgos_abi::syscall::SysError;
#[cfg(target_arch = "aarch64")]
use corgos_abi::vm::foreign_l0_va;
use crate::layout::phys_to_hhdm;
use corgos_abi::vm::{foreign_l1_va, foreign_l2_va, foreign_l3_va, is_canonical_48, is_kernel_va, is_user_mappable_va, is_user_va, page_indices_4level, recursive_l0_va, recursive_l1_va, recursive_l2_va, recursive_l3_va, VmPerms, KERNEL_KSTACK_STRIDE, PAGE_SIZE, RECURSIVE_FOREIGN_SLOT, RECURSIVE_SCRATCH_SLOT, RECURSIVE_SELF_SLOT};

static KERNEL_ROOT_PT_PHYS: AtomicU64 = AtomicU64::new(0);
/// Bitmap-backed ASID allocator (`1..=255`, compatible with 8-bit and 16-bit ARMv8 ASID
/// hardware and x86-64; modeled in `formal/src/models/asid_allocator.rs`):
/// - No two concurrently live `AddressSpace` instances share an ASID.
/// - `free_asid()` is called only after `AddressSpace::reclaim_exclusive_and_tables()` broadcasts
///   a TLB flush.
struct AsidPool {
    in_use: [u64; 4], // bits 1..=255
    next_hint: u16,
}

static ASID_ALLOC: CheckedIrqMutex<AsidPool> = CheckedIrqMutex::new(
    "ASID_ALLOC",
    AsidPool {
        in_use: [1, 0, 0, 0], // bit 0 reserved (ASID 0 is kernel/invalid)
        next_hint: 1,
    },
);
struct KernelPtState {
    fb_pages: usize,
}

static KERNEL_PT_LOCK: CheckedIrqMutex<KernelPtState> =
    CheckedIrqMutex::new("KERNEL_PT", KernelPtState { fb_pages: 0 });

fn alloc_asid() -> Result<u16, SysError> {
    let mut pool = ASID_ALLOC.lock();
    for offset in 0..255u16 {
        let cand = ((pool.next_hint - 1 + offset) % 255) + 1;
        let word = (cand as usize) / 64;
        let bit = 1u64 << ((cand as usize) % 64);
        if (pool.in_use[word] & bit) == 0 {
            pool.in_use[word] |= bit;
            pool.next_hint = (cand % 255) + 1;
            return Ok(cand);
        }
    }
    Err(SysError::OutOfMemory)
}

fn free_asid(asid: u16) {
    if asid == 0 || asid > 255 {
        return;
    }
    let mut pool = ASID_ALLOC.lock();
    let word = (asid as usize) / 64;
    let bit = 1u64 << ((asid as usize) % 64);
    pool.in_use[word] &= !bit;
}

pub fn init_kernel_root_pt(root_pt_phys: u64) {
    KERNEL_ROOT_PT_PHYS.store(root_pt_phys, Ordering::Release);
}

pub fn kernel_root_pt_phys() -> u64 {
    KERNEL_ROOT_PT_PHYS.load(Ordering::Acquire)
}

#[cfg(target_arch = "x86_64")]
mod pte {
    use corgos_abi::vm::VmPerms;

    pub const VALID: u64 = 1 << 0;
    pub const WRITABLE: u64 = 1 << 1;
    pub const USER: u64 = 1 << 2;
    pub const PWT: u64 = 1 << 3;
    pub const PCD: u64 = 1 << 4;
    pub const HUGE: u64 = 1 << 7;
    /// Software-available bit 9 marking RAM pages owned by an `AddressSpace`
    /// (safe to release via `phys::release_owned_page` when unmapped or reclaimed).
    pub const OWNED_EXCLUSIVE: u64 = 1 << 9;
    /// Software-available bit 10 marking Copy-on-Write / demand-zero user pages.
    pub const COW: u64 = 1 << 10;
    /// Software-available bit 11 marking shared IPC/SHM pages (`VmPerms::SHARED`)
    /// that stay directly shared across `fork()` rather than CoW-splitting.
    pub const SHARED: u64 = 1 << 11;
    pub const NX: u64 = 1 << 63;
    pub const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    pub fn branch_entry(child_phys: u64, user: bool) -> u64 {
        let u = if user { USER } else { 0 };
        (child_phys & ADDR_MASK) | VALID | WRITABLE | u
    }

    pub fn leaf_entry_ex(pa: u64, perms: VmPerms, owned_exclusive: bool, cow: bool) -> u64 {
        let mut f = VALID;
        if perms.contains(VmPerms::WRITE) && !cow {
            f |= WRITABLE;
        }
        if perms.contains(VmPerms::USER) {
            f |= USER;
        }
        if !perms.contains(VmPerms::EXEC) {
            f |= NX;
        }
        if perms.contains(VmPerms::WRITE_COMBINE) {
            f |= PWT;
        } else if perms.contains(VmPerms::DEVICE) || perms.contains(VmPerms::UNCACHED) {
            f |= PWT | PCD;
        }
        if owned_exclusive {
            f |= OWNED_EXCLUSIVE;
        }
        if cow {
            f |= COW;
        }
        if perms.contains(VmPerms::SHARED) {
            f |= SHARED;
        }
        (pa & ADDR_MASK) | f
    }

    pub fn leaf_entry(pa: u64, perms: VmPerms, owned_exclusive: bool) -> u64 {
        leaf_entry_ex(pa, perms, owned_exclusive, false)
    }

    pub fn decode_perms(entry: u64) -> VmPerms {
        let mut p = VmPerms::READ;
        if (entry & WRITABLE) != 0 {
            p |= VmPerms::WRITE;
        }
        if (entry & NX) == 0 {
            p |= VmPerms::EXEC;
        }
        if (entry & USER) != 0 {
            p |= VmPerms::USER;
        }
        if (entry & (PWT | PCD)) == PWT {
            p |= VmPerms::DEVICE | VmPerms::WRITE_COMBINE;
        } else if (entry & PCD) != 0 {
            p |= VmPerms::DEVICE;
        }
        if (entry & SHARED) != 0 {
            p |= VmPerms::SHARED;
        }
        p
    }

    #[inline]
    pub fn is_valid(entry: u64) -> bool {
        (entry & VALID) != 0
    }

    #[inline]
    pub fn is_huge(entry: u64) -> bool {
        (entry & HUGE) != 0
    }

    #[inline]
    pub fn is_owned_exclusive(entry: u64) -> bool {
        (entry & OWNED_EXCLUSIVE) != 0
    }

    #[inline]
    pub fn is_cow(entry: u64) -> bool {
        (entry & COW) != 0
    }

    #[inline]
    pub fn is_shared(entry: u64) -> bool {
        (entry & SHARED) != 0
    }
}

#[cfg(target_arch = "aarch64")]
mod pte {
    use corgos_abi::vm::VmPerms;

    pub const VALID: u64 = 1 << 0;
    pub const TABLE_OR_PAGE: u64 = 0b11;
    pub const ATTR_DEVICE: u64 = 0 << 2;
    pub const ATTR_NORMAL_WB: u64 = 3 << 2;
    pub const AP_RW_EL1: u64 = 0b00 << 6;
    pub const AP_RW_ALL: u64 = 0b01 << 6;
    pub const AP_RO_EL1: u64 = 0b10 << 6;
    pub const AP_RO_ALL: u64 = 0b11 << 6;
    pub const SH_INNER: u64 = 0b11 << 8;
    pub const AF: u64 = 1 << 10;
    pub const NG: u64 = 1 << 11;
    pub const PXN: u64 = 1 << 53;
    pub const UXN: u64 = 1 << 54;
    /// Software-available bit 55 marking RAM pages owned by an `AddressSpace` (released via `phys::release_owned_page`).
    pub const OWNED_EXCLUSIVE: u64 = 1 << 55;
    /// Software-available bit 56 marking Copy-on-Write / demand-zero user pages.
    pub const COW: u64 = 1 << 56;
    /// Software-available bit 57 marking shared IPC/SHM pages (`VmPerms::SHARED`).
    pub const SHARED: u64 = 1 << 57;
    pub const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;

    /// Table descriptor carrying valid L3 leaf attributes (ignored at L0/L1/L2 by ARMv8 MMU,
    /// honored when the table itself is accessed as a 4 KiB page via recursive mapping).
    pub fn branch_entry(child_phys: u64, _user: bool) -> u64 {
        (child_phys & ADDR_MASK)
            | TABLE_OR_PAGE
            | ATTR_NORMAL_WB
            | AP_RW_EL1
            | SH_INNER
            | AF
            | PXN
            | UXN
    }

    pub fn leaf_entry_ex(pa: u64, perms: VmPerms, owned_exclusive: bool, cow: bool) -> u64 {
        let is_user = perms.contains(VmPerms::USER);
        let mut d = (pa & ADDR_MASK) | TABLE_OR_PAGE | AF;
        if is_user {
            d |= NG | PXN; // Kernel never executes user pages
            if !perms.contains(VmPerms::EXEC) {
                d |= UXN;
            }
            if perms.contains(VmPerms::WRITE) && !cow {
                d |= AP_RW_ALL;
            } else {
                d |= AP_RO_ALL;
            }
        } else {
            d |= UXN;
            if !perms.contains(VmPerms::EXEC) {
                d |= PXN;
            }
            if perms.contains(VmPerms::WRITE) {
                d |= AP_RW_EL1;
            } else {
                d |= AP_RO_EL1;
            }
        }
        if perms.contains(VmPerms::DEVICE) {
            d |= ATTR_DEVICE;
        } else {
            // Coherent Normal Write-Back Inner-Shareable RAM (matches ARMv8.4 HVF/ACPI `_CCA=1`
            // coherent DMA attributes to avoid mismatched-cacheability reads).
            d |= ATTR_NORMAL_WB | SH_INNER;
        }
        if owned_exclusive {
            d |= OWNED_EXCLUSIVE;
        }
        if cow {
            d |= COW;
        }
        if perms.contains(VmPerms::SHARED) {
            d |= SHARED;
        }
        d
    }

    pub fn leaf_entry(pa: u64, perms: VmPerms, owned_exclusive: bool) -> u64 {
        leaf_entry_ex(pa, perms, owned_exclusive, false)
    }

    pub fn decode_perms(entry: u64) -> VmPerms {
        let mut p = VmPerms::READ;
        let ap = (entry >> 6) & 0b11;
        if ap == 0b01 || ap == 0b11 {
            p |= VmPerms::USER;
        }
        if ap == 0b00 || ap == 0b01 {
            p |= VmPerms::WRITE;
        }
        let exec = if p.contains(VmPerms::USER) {
            (entry & UXN) == 0
        } else {
            (entry & PXN) == 0
        };
        if exec {
            p |= VmPerms::EXEC;
        }
        if ((entry >> 2) & 0x7) == 0 {
            p |= VmPerms::DEVICE;
        }
        if (entry & SHARED) != 0 {
            p |= VmPerms::SHARED;
        }
        p
    }

    #[inline]
    pub fn is_valid(entry: u64) -> bool {
        (entry & VALID) != 0
    }

    #[inline]
    pub fn is_huge(entry: u64) -> bool {
        (entry & 0b11) == 0b01
    }

    #[inline]
    pub fn is_owned_exclusive(entry: u64) -> bool {
        (entry & OWNED_EXCLUSIVE) != 0
    }

    #[inline]
    pub fn is_cow(entry: u64) -> bool {
        (entry & COW) != 0
    }

    #[inline]
    pub fn is_shared(entry: u64) -> bool {
        (entry & SHARED) != 0
    }
}

/// Purge temporary lower-half bootloader identity mappings once running in upper half.
pub fn unmap_boot_trampoline() {
    #[cfg(target_arch = "x86_64")]
    {
        let mut guard = PtWriteGuard::kernel();
        let l0 = guard.self_l0_mut();
        for entry in l0.iter_mut().take(256) {
            *entry = 0;
        }
        drop(guard);
        crate::arch::flush_tlb_all();
    }
    #[cfg(target_arch = "aarch64")]
    {
        // Clear TTBR0_EL1 (UEFI lower-half table) while TTBR1_EL1 stays active for upper half.
        crate::arch::clear_user_ttbr0();
    }
}

/// Temporarily map/unmap a single 2 MiB physical region at identity VA in `MASTER_ROOT`
/// during x86_64 SMP AP real-mode -> long-mode bring-up via recursive mapping.
#[cfg(target_arch = "x86_64")]
pub fn set_temp_identity_2m(phys_2m_aligned: u64, enable: bool) {
    let root = kernel_root_pt_phys();
    let [l4, l3, l2, _] = page_indices_4level(phys_2m_aligned);
    let _lk = KERNEL_PT_LOCK.lock();
    {
        let mut guard = PtWriteGuard::for_target(root);
        if !enable {
            guard.target_l0_mut()[l4] = 0;
        } else {
            if !pte::is_valid(guard.target_l0_mut()[l4]) {
                let pdpt = phys::alloc_page_tagged(PageTag::PageTable).expect("alloc temp id pdpt");
                guard.zero_new_pt_frame(pdpt);
                guard.target_l0_mut()[l4] = pte::branch_entry(pdpt, false);
                flush_local_va(foreign_l1_va(l4));
            }
            if !pte::is_valid(guard.target_l1_mut(l4)[l3]) {
                let pd = phys::alloc_page_tagged(PageTag::PageTable).expect("alloc temp id pd");
                guard.zero_new_pt_frame(pd);
                guard.target_l1_mut(l4)[l3] = pte::branch_entry(pd, false);
                flush_local_va(foreign_l2_va(l4, l3));
            }
            guard.target_l2_mut(l4, l3)[l2] =
                (phys_2m_aligned & 0x000F_FFFF_FFE0_0000) | 0x83; // `P` | `W` | `PS` (2 MiB)
        }
    }
    crate::arch::flush_tlb_all();
}

/// The AP consumes its parameters with the MMU off. After SCTLR_EL1.M
/// changes only its trampoline page needs an identity mapping, RX at EL1.
/// Return all four table frames for reclamation once every AP has left TTBR0.
#[cfg(target_arch = "aarch64")]
pub fn build_ap_identity_ttbr0(tramp_phys: u64) -> Option<[u64; 4]> {
    assert!(tramp_phys.is_multiple_of(PAGE_SIZE as u64), "unaligned AP trampoline");
    let mut tables = [0; 4];
    for i in 0..tables.len() {
        let Some(pa) = phys::alloc_page_tagged(PageTag::PageTable) else {
            for &frame in &tables[..i] {
                phys::free_page_tagged(frame, PageTag::PageTable);
            }
            return None;
        };
        tables[i] = pa;
    }

    let [l0, l1, l2, l3] = tables;
    let [i, j, k, n] = page_indices_4level(tramp_phys);
    let mut guard = PtWriteGuard::for_target(l0);
    for frame in tables {
        guard.zero_new_pt_frame(frame);
    }
    guard.target_l0_mut()[i] = pte::branch_entry(l1, false);
    flush_local_va(foreign_l1_va(i));
    guard.target_l1_mut(i)[j] = pte::branch_entry(l2, false);
    flush_local_va(foreign_l2_va(i, j));
    guard.target_l2_mut(i, j)[k] = pte::branch_entry(l3, false);
    flush_local_va(foreign_l3_va(i, j, k));
    guard.target_l3_mut(i, j, k)[n] = pte::leaf_entry(tramp_phys, VmPerms::READ | VmPerms::EXEC, false);
    publish_pt_store_barrier();
    Some(tables)
}

/// Pre-allocate top-level kernel L0 branch entries covering `crate::layout::get().heap` and
/// `crate::layout::get().kstack` before `init_recursive_roots()`, AP startup, or user `AddressSpace` creation.
pub fn init_guarded_kstack_root() {
    let _g = KERNEL_PT_LOCK.lock();
    {
        let mut guard = PtWriteGuard::kernel();
        for base in [crate::layout::get().heap, crate::layout::get().kstack, crate::layout::get().fb_wc] {
            let [i0, _, _, _] = page_indices_4level(base);
            if !pte::is_valid(guard.self_l0_mut()[i0]) {
                let child = phys::alloc_page_tagged(PageTag::PageTable).expect("alloc upper-half L1 table");
                guard.zero_new_pt_frame(child);
                guard.self_l0_mut()[i0] = pte::branch_entry(child, false);
                flush_local_va(recursive_l1_va(i0));
            }
        }
    }
}

/// Called only from the slab allocator with local IRQs off and the heap locked.
pub(super) fn map_slab(offset: u64, pa: u64) -> Option<usize> {
    if offset >= corgos_abi::vm::MAX_PHYS_MEMORY {
        return None;
    }
    let va = crate::layout::get().heap + offset;
    pt_protect::publish_slab(va, pte::leaf_entry(pa, VmPerms::READ | VmPerms::WRITE, false))?;
    Some(va as usize)
}

/// Map a 4 KiB kernel virtual page in the shared upper-half page tables via recursive mapping.
pub fn map_kernel_page(va: u64, pa: u64, perms: VmPerms) -> Result<(), SysError> {
    if !is_canonical_48(va) || !is_kernel_va(va) || !perms.is_valid() || perms.contains(VmPerms::USER)
    {
        return Err(SysError::WxViolation);
    }
    let _g = KERNEL_PT_LOCK.lock();
    let [i0, i1, i2, i3] = page_indices_4level(va);
    let mut new_l0_entry: Option<u64> = None;
    let res = {
        let mut guard = PtWriteGuard::kernel();
        (|| {
            if !pte::is_valid(guard.self_l0_mut()[i0]) {
                let child = phys::alloc_page_tagged(PageTag::PageTable).ok_or(SysError::OutOfMemory)?;
                guard.zero_new_pt_frame(child);
                let ent = pte::branch_entry(child, false);
                guard.self_l0_mut()[i0] = ent;
                flush_local_va(recursive_l1_va(i0));
                new_l0_entry = Some(ent);
            }
            if !pte::is_valid(guard.self_l1_mut(i0)[i1]) {
                let child = phys::alloc_page_tagged(PageTag::PageTable).ok_or(SysError::OutOfMemory)?;
                guard.zero_new_pt_frame(child);
                guard.self_l1_mut(i0)[i1] = pte::branch_entry(child, false);
                flush_local_va(recursive_l2_va(i0, i1));
            }
            if !pte::is_valid(guard.self_l2_mut(i0, i1)[i2]) {
                let child = phys::alloc_page_tagged(PageTag::PageTable).ok_or(SysError::OutOfMemory)?;
                guard.zero_new_pt_frame(child);
                guard.self_l2_mut(i0, i1)[i2] = pte::branch_entry(child, false);
                flush_local_va(recursive_l3_va(i0, i1, i2));
            }
            guard.self_l3_mut(i0, i1, i2)[i3] = pte::leaf_entry(pa, perms, false);
            publish_pt_store_barrier();
            crate::arch::flush_tlb_page(va, 0);
            Ok(())
        })()
    };
    if let Some(ent) = new_l0_entry {
        pt_protect::propagate_kernel_l0_entry(kernel_root_pt_phys(), i0, ent);
    }
    res
}

/// Replace the shared console mapping. The caller holds FB across this call
/// and invalidates stale local translations before each other CPU first paints.
pub fn map_kernel_fb_wc(fb_phys: u64, fb_bytes: u64) -> Option<u64> {
    const LEAVES: usize = 512;
    // Cover the largest pitch and height accepted by the console syscall.
    const MAX_PAGES: usize = 8192 * 4320 * 4 / PAGE_SIZE;
    if fb_phys == 0 || fb_bytes == 0 {
        return None;
    }
    let pa_base = fb_phys & !(PAGE_SIZE as u64 - 1);
    let page_off = fb_phys - pa_base;
    let pages = page_off.checked_add(fb_bytes)?.div_ceil(PAGE_SIZE as u64) as usize;
    if pages > MAX_PAGES || fb_phys.checked_add(fb_bytes).is_none() {
        return None;
    }
    let base = crate::layout::get().fb_wc;
    let indices = |page: usize| page_indices_4level(base + (page * PAGE_SIZE) as u64);
    let mut state = KERNEL_PT_LOCK.lock();
    let mut guard = PtWriteGuard::kernel();

    // The layout gives this window a 2 MiB-aligned base in a shared L0
    // branch. Count missing L3 tables and at most two L2 tables across a
    // possible 1 GiB boundary. Reserve all frames before changing any PTE.
    let [i0, _, _, _] = indices(0);
    if !pte::is_valid(guard.self_l0_mut()[i0]) {
        return None;
    }
    let mut needed = 0;
    for page in (0..pages).step_by(LEAVES) {
        let [_, i1, i2, _] = indices(page);
        let e1 = guard.self_l1_mut(i0)[i1];
        if !pte::is_valid(e1) {
            needed += 1 + usize::from(page == 0 || i2 == 0);
        } else if pte::is_huge(e1) {
            return None;
        } else {
            let e2 = guard.self_l2_mut(i0, i1)[i2];
            if pte::is_huge(e2) {
                return None;
            }
            needed += usize::from(!pte::is_valid(e2));
        }
    }
    let mut frames = [0; MAX_PAGES.div_ceil(LEAVES) + 2];
    for i in 0..needed {
        let Some(pa) = phys::alloc_page_tagged(PageTag::PageTable) else {
            for &frame in &frames[..i] {
                phys::free_page_tagged(frame, PageTag::PageTable);
            }
            return None;
        };
        frames[i] = pa;
    }

    // Retire the entire old range, including any tail beyond a smaller
    // scanout. AArch64 requires break-before-make for changes of output PA.
    for page in (0..state.fb_pages).step_by(LEAVES) {
        let [_, i1, i2, _] = indices(page);
        guard.self_l3_mut(i0, i1, i2).fill(0);
    }
    #[cfg(target_arch = "aarch64")]
    if state.fb_pages != 0 {
        publish_pt_store_barrier();
        crate::arch::flush_tlb_all();
    }

    let perms = VmPerms::READ | VmPerms::WRITE | VmPerms::WRITE_COMBINE;
    for page in (0..pages).step_by(LEAVES) {
        let [_, i1, i2, _] = indices(page);
        if !pte::is_valid(guard.self_l1_mut(i0)[i1]) {
            needed -= 1;
            let child = frames[needed];
            guard.zero_new_pt_frame(child);
            guard.self_l1_mut(i0)[i1] = pte::branch_entry(child, false);
            flush_local_va(recursive_l2_va(i0, i1));
        }
        if !pte::is_valid(guard.self_l2_mut(i0, i1)[i2]) {
            needed -= 1;
            let child = frames[needed];
            guard.zero_new_pt_frame(child);
            guard.self_l2_mut(i0, i1)[i2] = pte::branch_entry(child, false);
            flush_local_va(recursive_l3_va(i0, i1, i2));
        }
        let table = guard.self_l3_mut(i0, i1, i2);
        for (idx, entry) in table.iter_mut().take(pages - page).enumerate() {
            let pa = pa_base + ((page + idx) * PAGE_SIZE) as u64;
            *entry = pte::leaf_entry(pa, perms, false);
        }
    }
    state.fb_pages = pages;
    // Both callers run after init_recursive_roots. Dropping the guard
    // publishes stores and restores the root with a local TLB flush.
    drop(guard);
    Some(base + page_off)
}

/// Unmap a 4 KiB kernel virtual page via recursive mapping and return its old physical address.
/// Set `broadcast_shootdown = false` when batching multiple unmaps followed by `shootdown_kernel_tlb_all()`.
pub fn unmap_kernel_page(va: u64, broadcast_shootdown: bool) -> Option<u64> {
    if !is_canonical_48(va) || !is_kernel_va(va) {
        return None;
    }
    let _g = KERNEL_PT_LOCK.lock();
    let [i0, i1, i2, i3] = page_indices_4level(va);
    let old_pa = {
        let mut guard = PtWriteGuard::kernel();
        let e0 = guard.self_l0_mut()[i0];
        if !pte::is_valid(e0) {
            None
        } else {
            let e1 = guard.self_l1_mut(i0)[i1];
            if !pte::is_valid(e1) || pte::is_huge(e1) {
                None
            } else {
                let e2 = guard.self_l2_mut(i0, i1)[i2];
                if !pte::is_valid(e2) || pte::is_huge(e2) {
                    None
                } else {
                    let l3 = guard.self_l3_mut(i0, i1, i2);
                    let old = l3[i3];
                    if pte::is_valid(old) {
                        l3[i3] = 0;
                        publish_pt_store_barrier();
                        crate::arch::flush_tlb_page(va, 0);
                        Some(old & pte::ADDR_MASK)
                    } else {
                        None
                    }
                }
            }
        }
    };
    if broadcast_shootdown && old_pa.is_some() {
        let my_cpu = current_cpu_id();
        let n_cpus = total_cpus();
        for cpu_id in 0..n_cpus {
            if cpu_id != my_cpu && cpu_by_id(cpu_id).online.load(Ordering::Acquire) {
                let _ = cpu_by_id(cpu_id)
                    .inbox
                    .push(CrossCpuMsg::TlbShootdown { asid: 0, va });
                crate::arch::send_tlb_ipi(cpu_id);
            }
        }
    }
    old_pa
}

/// Broadcast one batched `TlbShootdownAll` to all other online CPUs after batch kernel unmaps.
pub fn shootdown_kernel_tlb_all() {
    crate::arch::flush_tlb_all();
    let my_cpu = current_cpu_id();
    let n_cpus = total_cpus();
    for cpu_id in 0..n_cpus {
        if cpu_id != my_cpu && cpu_by_id(cpu_id).online.load(Ordering::Acquire) {
            let _ = cpu_by_id(cpu_id)
                .inbox
                .push(CrossCpuMsg::TlbShootdownAll { asid: 0 });
            crate::arch::send_tlb_ipi(cpu_id);
        }
    }
}

/// Walk the active upper-half page tables via RO recursive mapping to translate a kernel VA
/// (supports 4 KiB, 2 MiB, and 1 GiB pages). Used by `gdbstub` and the stack profiler to
/// inspect kernel memory without faulting on unmapped guard pages.
pub fn translate_kernel_va(va: u64) -> Option<(u64, VmPerms)> {
    if !is_canonical_48(va) || !is_kernel_va(va) {
        return None;
    }
    let [i0, i1, i2, i3] = page_indices_4level(va);
    if i0 == RECURSIVE_SCRATCH_SLOT || i0 == RECURSIVE_FOREIGN_SLOT || i0 == RECURSIVE_SELF_SLOT {
        return None;
    }
    // SAFETY: Active root always maps slot 510 recursively; each lower level is checked valid & non-huge before descent.
    unsafe {
        let e0 = table_ref_va(recursive_l0_va())[i0];
        if !pte::is_valid(e0) {
            return None;
        }
        let e1 = table_ref_va(recursive_l1_va(i0))[i1];
        if !pte::is_valid(e1) {
            return None;
        }
        if pte::is_huge(e1) {
            let pa = (e1 & 0x0000_FFFF_C000_0000) | (va & 0x3FFF_FFFF);
            return Some((pa, pte::decode_perms(e1)));
        }
        let e2 = table_ref_va(recursive_l2_va(i0, i1))[i2];
        if !pte::is_valid(e2) {
            return None;
        }
        if pte::is_huge(e2) {
            let pa = (e2 & 0x0000_FFFF_FFE0_0000) | (va & 0x001F_FFFF);
            return Some((pa, pte::decode_perms(e2)));
        }
        let e3 = table_ref_va(recursive_l3_va(i0, i1, i2))[i3];
        if !pte::is_valid(e3) {
            return None;
        }
        let pa = (e3 & pte::ADDR_MASK) | (va & (PAGE_SIZE as u64 - 1));
        Some((pa, pte::decode_perms(e3)))
    }
}

/// Lock-free, zero-fault read of an aligned 64-bit word from a kernel virtual address.
/// Used by the timer-ISR stack backtrace unwinder; returns `None` on unmapped/guard/device pages.
pub fn read_u64_kernel_no_fault(va: u64) -> Option<u64> {
    if (va & 7) != 0 {
        return None;
    }
    let (pa, perms) = translate_kernel_va(va)?;
    if perms.contains(VmPerms::DEVICE) || pa.saturating_add(8) > corgos_abi::vm::MAX_PHYS_MEMORY {
        return None;
    }
    // SAFETY: `translate_kernel_va` verified `va` maps normal RAM at `pa`, aligned to 8 bytes
    // and strictly within the HHDM window (`pa + 8 <= MAX_PHYS_MEMORY`).
    Some(unsafe { core::ptr::read_volatile(phys_to_hhdm(pa) as *const u64) })
}

/// Lock-free, non-faulting, SMAP/PAN-safe read of an aligned 64-bit word from a user virtual
/// address given its 4-level page-table root physical address (`root_phys`).
///
/// Walks `L0 -> L1 -> L2 -> L3` read-only via HHDM without locks or root switches so it can
/// run inside local timer ISRs on `x86-64-v3` and `ARMv8.4-A`.
pub fn read_u64_user_no_fault(root_phys: u64, user_va: u64) -> Option<u64> {
    if root_phys == 0
        || (root_phys & 0xFFF) != 0
        || root_phys >= corgos_abi::vm::MAX_PHYS_MEMORY
        || !is_canonical_48(user_va)
        || !is_user_va(user_va)
        || (user_va & 7) != 0
    {
        return None;
    }
    let [i0, i1, i2, i3] = page_indices_4level(user_va);
    let read_entry = |tbl_pa: u64, idx: usize| -> Option<u64> {
        if tbl_pa == 0 || (tbl_pa & 0xFFF) != 0 || tbl_pa.saturating_add(4096) > corgos_abi::vm::MAX_PHYS_MEMORY {
            return None;
        }
        // SAFETY: `tbl_pa` is a 4 KiB-aligned page-table physical frame within HHDM RAM and `idx < 512`.
        let ptr = (phys_to_hhdm(tbl_pa) as *const u64).wrapping_add(idx);
        Some(unsafe { core::ptr::read_volatile(ptr) })
    };
    let e0 = read_entry(root_phys, i0)?;
    if !pte::is_valid(e0) {
        return None;
    }
    let e1 = read_entry(e0 & pte::ADDR_MASK, i1)?;
    if !pte::is_valid(e1) || pte::is_huge(e1) {
        return None;
    }
    let e2 = read_entry(e1 & pte::ADDR_MASK, i2)?;
    if !pte::is_valid(e2) || pte::is_huge(e2) {
        return None;
    }
    let e3 = read_entry(e2 & pte::ADDR_MASK, i3)?;
    if !pte::is_valid(e3) {
        return None;
    }
    let perms = pte::decode_perms(e3);
    if !perms.contains(VmPerms::USER) || perms.contains(VmPerms::DEVICE) {
        return None;
    }
    let pa = (e3 & pte::ADDR_MASK) | (user_va & (PAGE_SIZE as u64 - 1));
    if pa.saturating_add(8) > corgos_abi::vm::MAX_PHYS_MEMORY {
        return None;
    }
    // SAFETY: Verified `user_va` maps an 8-byte aligned user RAM page within HHDM.
    Some(unsafe { core::ptr::read_volatile(phys_to_hhdm(pa) as *const u64) })
}

/// The boot-enabled debugger may patch text through a temporary private
/// writable NX mapping. The permanent direct alias stays read-only.
pub fn gdb_write_kernel_byte(va: u64, byte: u8) -> bool {
    let Some((pa, perms)) = translate_kernel_va(va) else {
        return false;
    };
    if perms.intersects(VmPerms::DEVICE | VmPerms::UNCACHED) {
        return false;
    }
    let mut guard = PtWriteGuard::kernel();
    let scratch = corgos_abi::vm::recursive_scratch_va();
    guard.self_l0_mut()[RECURSIVE_SCRATCH_SLOT] = pt_protect::recursive_entry_rw(pa);
    flush_local_va(scratch);
    let ptr = (scratch + (pa % PAGE_SIZE as u64)) as *mut u8;
    // SAFETY: The guard owns the CPU-local scratch mapping until it is removed below.
    unsafe {
        core::ptr::write_volatile(ptr, byte);
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: Clean the scratch alias and invalidate the target instruction line before resuming.
    unsafe {
        core::arch::asm!(
            "dc cvau, {h}", "dsb ish", "ic ivau, {v}", "dsb ish", "isb",
            h = in(reg) ptr, v = in(reg) va, options(nostack),
        );
    }
    guard.self_l0_mut()[RECURSIVE_SCRATCH_SLOT] = 0;
    flush_local_va(scratch);
    true
}

static STACK_PLACEMENT: CheckedIrqMutex<corgos_abi::layout::StackSlots> = CheckedIrqMutex::new(
    "STACK_PLACEMENT", corgos_abi::layout::StackSlots::EMPTY,
);

/// Owners are TIDs or reserved fault/AP identifiers. Both ends of each
/// mapping stay unmapped. Never hold the placement lock while updating PTEs.
pub fn map_guarded_stack_slot(owner: u32, pages: usize) -> Result<u64, SysError> {
    if pages == 0 || pages > KERNEL_KSTACK_STRIDE as usize / PAGE_SIZE - 2 {
        return Err(SysError::InvalidArg);
    }
    let random = crate::random::word();
    let offset = STACK_PLACEMENT.lock().reserve(owner, random).ok_or(SysError::InvalidArg)?;
    let base = crate::layout::get().kstack + offset + PAGE_SIZE as u64;
    for p in 0..pages {
        let result = phys::alloc_page_zeroed_tagged(PageTag::KernelStack)
            .ok_or(SysError::OutOfMemory)
            .and_then(|pa| {
                let va = base + (p * PAGE_SIZE) as u64;
                map_kernel_page(va, pa, VmPerms::READ | VmPerms::WRITE)
                    .inspect_err(|_| phys::free_page_tagged(pa, PageTag::KernelStack))
            });
        if let Err(err) = result {
            // This stack was never published to another CPU.
            for i in 0..p {
                let pa = unmap_kernel_page(base + (i * PAGE_SIZE) as u64, false).expect("stack rollback");
                phys::free_page_tagged(pa, PageTag::KernelStack);
            }
            release_stack_slot(owner);
            return Err(err);
        }
    }
    Ok(base + (pages * PAGE_SIZE) as u64)
}

pub fn map_guarded_kernel_stack(tid: u32, pages: usize) -> Result<u64, SysError> {
    map_guarded_stack_slot(tid, pages)
}

pub fn detach_stack<const N: usize>(owner: u32) -> [u64; N] {
    let offset = STACK_PLACEMENT.lock().offset(owner).expect("missing stack");
    let base = crate::layout::get().kstack + offset + PAGE_SIZE as u64;
    core::array::from_fn(|i| unmap_kernel_page(base + (i * PAGE_SIZE) as u64, false).expect("missing stack page"))
}

pub fn release_stack_slot(owner: u32) {
    STACK_PLACEMENT.lock().release(owner).expect("missing stack owner");
}

/// Per-process isolated lower-half virtual address space.
pub struct AddressSpace {
    pub root_phys: u64,
    pub asid: u16,
    pub active_cpus: AtomicU64,
    lock: CheckedMutex<()>,
}

/// Outcome of resolving a user write page fault on a `PTE_COW` / demand-zero page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowFaultResult {
    /// Page was converted/copied to writable RAM; retry the faulting instruction.
    Resolved,
    /// Faulting VA is not a valid `PTE_COW` page (genuine `SIGSEGV`).
    NotCow,
    /// Valid `PTE_COW` page could not be materialized due to physical memory exhaustion.
    Oom,
}

impl AddressSpace {
    pub fn create() -> Result<Self, SysError> {
        let asid = alloc_asid()?;
        let Some(root_phys) = phys::alloc_page_tagged(PageTag::PageTable) else {
            free_asid(asid);
            return Err(SysError::OutOfMemory);
        };
        {
            let mut guard = PtWriteGuard::for_target(root_phys);
            guard.zero_new_pt_frame(root_phys);
            #[cfg(target_arch = "x86_64")]
            {
                // Share upper-half kernel PML4 entries (256..512) with every process,
                // while mapping slot 510 recursively to `root_phys` (RO in debug mode).
                let mut upper = [0u64; 256];
                upper.copy_from_slice(&guard.self_l0_mut()[256..512]);
                let dst = guard.target_l0_mut();
                dst[256..512].copy_from_slice(&upper);
                dst[RECURSIVE_SCRATCH_SLOT] = 0;
                dst[RECURSIVE_FOREIGN_SLOT] = 0;
                dst[RECURSIVE_SELF_SLOT] = recursive_entry_for_mode(root_phys);
            }
            publish_pt_store_barrier();
        }
        Ok(Self {
            root_phys,
            asid,
            active_cpus: AtomicU64::new(0),
            lock: CheckedMutex::new("AddressSpace", ()),
        })
    }

    pub fn map_user_page(&self, va: u64, pa: u64, perms: VmPerms) -> Result<(), SysError> {
        self.map_user_range_internal(va, pa, 1, perms, false)
    }

    /// Map `page_count` contiguous physical pages at `va_base..` under a single `PtWriteGuard`
    /// acquisition, validating `is_user_mappable_va` and W^X on every page.
    pub fn map_user_range(
        &self,
        va_base: u64,
        pa_base: u64,
        page_count: u64,
        perms: VmPerms,
    ) -> Result<(), SysError> {
        self.map_user_range_internal(va_base, pa_base, page_count, perms, false)
    }

    /// Map `page_count` reference-counted RAM pages whose PTEs participate in `phys::release_owned_page`.
    pub fn map_user_range_owned(
        &self,
        va_base: u64,
        pa_base: u64,
        page_count: u64,
        perms: VmPerms,
    ) -> Result<(), SysError> {
        if perms.contains(VmPerms::DEVICE) {
            return Err(SysError::WxViolation);
        }
        self.map_user_range_internal(va_base, pa_base, page_count, perms, true)
    }

    /// Map `page_count` demand-zero anonymous user pages backed by the shared zero page
    /// (`PTE_COW`, `!OWNED_EXCLUSIVE`). Frame allocation is deferred until the first write
    /// fault, when `resolve_cow_fault()` allocates a private `OWNED_EXCLUSIVE` 4 KiB page.
    pub fn map_anon_user_range(
        &self,
        va_base: u64,
        page_count: u64,
        perms: VmPerms,
    ) -> Result<(), SysError> {
        if page_count == 0 || page_count > 65536 || (va_base & (PAGE_SIZE as u64 - 1)) != 0 {
            return Err(SysError::InvalidArg);
        }
        if !perms.is_valid() || perms.contains(VmPerms::DEVICE) {
            return Err(SysError::WxViolation);
        }
        for p in 0..page_count {
            let off = p.checked_mul(PAGE_SIZE as u64).ok_or(SysError::InvalidArg)?;
            let va = va_base.checked_add(off).ok_or(SysError::InvalidArg)?;
            if !is_user_mappable_va(va) {
                return Err(SysError::InvalidArg);
            }
        }
        let zero_pa = phys::zero_page_phys().ok_or(SysError::OutOfMemory)?;
        let is_writable = perms.contains(VmPerms::WRITE);
        let mut leaf_perms = perms | VmPerms::USER;
        if is_writable {
            leaf_perms.remove(VmPerms::WRITE);
        }
        let _g = self.lock.lock();
        let mut displaced: Vec<u64> = Vec::new();
        let mut mapped = 0u64;
        let mut map_err: Option<SysError> = None;
        {
            let mut guard = PtWriteGuard::for_target(self.root_phys);
            for p in 0..page_count {
                let va = va_base + p * PAGE_SIZE as u64;
                match Self::map_one_in_guard_ex(&mut guard, va, zero_pa, leaf_perms, false, is_writable) {
                    Ok((old_pa, _)) => {
                        if let Some(old) = old_pa {
                            displaced.push(old);
                        }
                        mapped = p + 1;
                    }
                    Err(e) => {
                        for rb in 0..mapped {
                            let [i0, i1, i2, i3] =
                                page_indices_4level(va_base + rb * PAGE_SIZE as u64);
                            guard.target_l3_mut(i0, i1, i2)[i3] = 0;
                        }
                        map_err = Some(e);
                        break;
                    }
                }
            }
            publish_pt_store_barrier();
        }
        if self.active_cpus.load(Ordering::Acquire) != 0 && (!displaced.is_empty() || map_err.is_some()) {
            if mapped <= 16 {
                let mut vas = [0u64; 16];
                for (p, slot) in vas.iter_mut().enumerate().take(mapped as usize) {
                    *slot = va_base + (p as u64) * PAGE_SIZE as u64;
                }
                self.shootdown_pages(&vas[..mapped as usize]);
            } else {
                self.shootdown_aspace_all();
            }
        }
        for old_pa in displaced {
            phys::release_owned_page(old_pa);
        }
        if let Some(e) = map_err {
            return Err(e);
        }
        Ok(())
    }

    fn map_one_in_guard(
        guard: &mut PtWriteGuard<TargetScope>,
        va: u64,
        pa: u64,
        user_perms: VmPerms,
        owned_exclusive: bool,
    ) -> Result<(Option<u64>, bool), SysError> {
        Self::map_one_in_guard_ex(guard, va, pa, user_perms, owned_exclusive, false)
    }

    fn map_one_in_guard_ex(
        guard: &mut PtWriteGuard<TargetScope>,
        va: u64,
        pa: u64,
        user_perms: VmPerms,
        owned_exclusive: bool,
        cow: bool,
    ) -> Result<(Option<u64>, bool), SysError> {
        let [i0, i1, i2, i3] = page_indices_4level(va);
        if !pte::is_valid(guard.target_l0_mut()[i0]) {
            let child = phys::alloc_page_tagged(PageTag::PageTable).ok_or(SysError::OutOfMemory)?;
            guard.zero_new_pt_frame(child);
            guard.target_l0_mut()[i0] = pte::branch_entry(child, true);
            flush_local_va(foreign_l1_va(i0));
        }
        if !pte::is_valid(guard.target_l1_mut(i0)[i1]) {
            let child = phys::alloc_page_tagged(PageTag::PageTable).ok_or(SysError::OutOfMemory)?;
            guard.zero_new_pt_frame(child);
            guard.target_l1_mut(i0)[i1] = pte::branch_entry(child, true);
            flush_local_va(foreign_l2_va(i0, i1));
        }
        if !pte::is_valid(guard.target_l2_mut(i0, i1)[i2]) {
            let child = phys::alloc_page_tagged(PageTag::PageTable).ok_or(SysError::OutOfMemory)?;
            guard.zero_new_pt_frame(child);
            guard.target_l2_mut(i0, i1)[i2] = pte::branch_entry(child, true);
            flush_local_va(foreign_l3_va(i0, i1, i2));
        }
        let l3 = guard.target_l3_mut(i0, i1, i2);
        let old = l3[i3];
        let was_valid = pte::is_valid(old);
        // `OWNED_EXCLUSIVE` is exclusively set on refcounted RAM frames (`Frame`, `DmaFrame`,
        // private/CoW user pages) and never on MMIO BARs; `DmaFrame` mappings may carry
        // `WRITE_COMBINE` or `UNCACHED` cache bits and must still release on overwrite.
        let displaced = if was_valid && pte::is_owned_exclusive(old) {
            Some(old & pte::ADDR_MASK)
        } else {
            None
        };
        l3[i3] = pte::leaf_entry_ex(pa, user_perms, owned_exclusive, cow);
        Ok((displaced, was_valid))
    }

    fn map_user_range_internal(
        &self,
        va_base: u64,
        pa_base: u64,
        page_count: u64,
        perms: VmPerms,
        owned_exclusive: bool,
    ) -> Result<(), SysError> {
        if page_count == 0 || (va_base & (PAGE_SIZE as u64 - 1)) != 0 {
            return Err(SysError::InvalidArg);
        }
        if !perms.is_valid() {
            return Err(SysError::WxViolation);
        }
        // Validate every page VA up-front (checked arithmetic + user overflow/underflow guards).
        for p in 0..page_count {
            let off = p.checked_mul(PAGE_SIZE as u64).ok_or(SysError::InvalidArg)?;
            let va = va_base.checked_add(off).ok_or(SysError::InvalidArg)?;
            let _pa = pa_base.checked_add(off).ok_or(SysError::InvalidArg)?;
            if !is_user_mappable_va(va) {
                return Err(SysError::InvalidArg);
            }
        }
        let user_perms = perms | VmPerms::USER;
        let _g = self.lock.lock();
        let mut displaced_exclusive: Vec<u64> = Vec::new();
        let mut had_existing = false;
        let mut mapped = 0u64;
        let mut map_err: Option<SysError> = None;
        {
            let mut guard = PtWriteGuard::for_target(self.root_phys);
            for p in 0..page_count {
                let off = p * PAGE_SIZE as u64;
                match Self::map_one_in_guard(
                    &mut guard,
                    va_base + off,
                    pa_base + off,
                    user_perms,
                    owned_exclusive,
                ) {
                    Ok((old_pa, was_valid)) => {
                        if was_valid {
                            had_existing = true;
                        }
                        if let Some(old) = old_pa {
                            displaced_exclusive.push(old);
                        }
                        mapped = p + 1;
                    }
                    Err(e) => {
                        // Roll back any pages already installed during this range call.
                        for rb in 0..mapped {
                            let [i0, i1, i2, i3] =
                                page_indices_4level(va_base + rb * PAGE_SIZE as u64);
                            guard.target_l3_mut(i0, i1, i2)[i3] = 0;
                        }
                        map_err = Some(e);
                        break;
                    }
                }
            }
            publish_pt_store_barrier();
        }
        // Only invalidate TLB entries when overwriting existing PTEs or rolling back;
        // newly mapped previously-invalid PTEs cannot reside in hardware TLBs.
        if (had_existing || map_err.is_some()) && self.active_cpus.load(Ordering::Acquire) != 0 {
            if mapped <= 16 {
                let mut vas = [0u64; 16];
                for (p, slot) in vas.iter_mut().enumerate().take(mapped as usize) {
                    *slot = va_base + (p as u64) * PAGE_SIZE as u64;
                }
                self.shootdown_pages(&vas[..mapped as usize]);
            } else {
                self.shootdown_aspace_all();
            }
        }
        for old_pa in displaced_exclusive {
            phys::release_owned_page(old_pa);
        }
        if let Some(e) = map_err {
            return Err(e);
        }
        Ok(())
    }

    /// Unmap up to 65536 user pages under a single `PtWriteGuard` acquisition with batched TLB shootdown.
    pub fn unmap_user_range(&self, va_base: u64, page_count: u64) -> Result<(), SysError> {
        if page_count == 0 || page_count > 65536 || (va_base & (PAGE_SIZE as u64 - 1)) != 0 {
            return Err(SysError::InvalidArg);
        }
        let end_off = page_count
            .checked_mul(PAGE_SIZE as u64)
            .ok_or(SysError::InvalidArg)?;
        let end_va = va_base.checked_add(end_off).ok_or(SysError::InvalidArg)?;
        if !is_user_va(va_base) || (end_va > 0 && !is_user_va(end_va - 1)) {
            return Err(SysError::InvalidArg);
        }
        let _g = self.lock.lock();
        let mut to_release: Vec<u64> = Vec::new();
        let mut unmapped_vas: Vec<u64> = Vec::new();
        {
            let mut guard = PtWriteGuard::for_target(self.root_phys);
            for p in 0..page_count {
                let va = va_base + p * PAGE_SIZE as u64;
                let [i0, i1, i2, i3] = page_indices_4level(va);
                let e0 = guard.target_l0_mut()[i0];
                if !pte::is_valid(e0) {
                    continue;
                }
                let e1 = guard.target_l1_mut(i0)[i1];
                if !pte::is_valid(e1) || pte::is_huge(e1) {
                    continue;
                }
                let e2 = guard.target_l2_mut(i0, i1)[i2];
                if !pte::is_valid(e2) || pte::is_huge(e2) {
                    continue;
                }
                let l3 = guard.target_l3_mut(i0, i1, i2);
                let old = l3[i3];
                if !pte::is_valid(old) {
                    continue;
                }
                l3[i3] = 0;
                if unmapped_vas.len() <= 16 {
                    unmapped_vas.push(va);
                }
                if pte::is_owned_exclusive(old) {
                    to_release.push(old & pte::ADDR_MASK);
                }
            }
            if !unmapped_vas.is_empty() {
                publish_pt_store_barrier();
            }
        }
        if !unmapped_vas.is_empty() {
            if unmapped_vas.len() <= 16 {
                self.shootdown_pages(&unmapped_vas);
            } else {
                self.shootdown_aspace_all();
            }
        }
        phys::release_owned_pages_batch(&to_release);
        Ok(())
    }

    #[cfg(target_arch = "aarch64")]
    fn sync_icache_for_exec_pages(phys_pages: &[u64]) {
        if phys_pages.is_empty() {
            return;
        }
        // Clean D-cache lines to PoU for every newly executable page via HHDM, then
        // broadcast Inner-Shareable I-cache invalidation so EL0 fetches freshly written code.
        for &pa in phys_pages {
            let base = phys_to_hhdm(pa);
            let mut off = 0usize;
            while off < PAGE_SIZE {
                // SAFETY: `base + off` lies inside a mapped 4 KiB RAM page in HHDM; `dc cvau` is non-destructive.
                unsafe {
                    core::arch::asm!("dc cvau, {addr}", addr = in(reg) (base + off as u64), options(nostack));
                }
                off += 64;
            }
        }
        // SAFETY: Barrier + broadcast I-cache invalidation across Inner-Shareable SMP domain.
        unsafe {
            core::arch::asm!("dsb ish", "ic ialluis", "dsb ish", "isb", options(nostack));
        }
    }

    /// Update protection on up to 65536 user pages under a single `PtWriteGuard` acquisition.
    /// Strictly preserves W^X, keeps shared CoW/zero pages hardware-R/O with `PTE_COW`,
    /// and maintains ARM64 D-cache -> I-cache coherency whenever `VmPerms::EXEC` is granted.
    pub fn protect_user_range(
        &self,
        va_base: u64,
        page_count: u64,
        perms: VmPerms,
    ) -> Result<(), SysError> {
        if page_count == 0 || page_count > 65536 || (va_base & (PAGE_SIZE as u64 - 1)) != 0 {
            return Err(SysError::InvalidArg);
        }
        if !perms.is_valid() || perms.contains(VmPerms::DEVICE) {
            return Err(SysError::WxViolation);
        }
        for p in 0..page_count {
            let off = p.checked_mul(PAGE_SIZE as u64).ok_or(SysError::InvalidArg)?;
            let va = va_base.checked_add(off).ok_or(SysError::InvalidArg)?;
            if !is_user_mappable_va(va) {
                return Err(SysError::WxViolation);
            }
        }
        let zero_pa = phys::zero_page_phys().unwrap_or(0);
        let _g = self.lock.lock();
        let mut updated_vas: Vec<u64> = Vec::new();
        #[cfg(target_arch = "aarch64")]
        let mut exec_pas: Vec<u64> = Vec::new();
        {
            let mut guard = PtWriteGuard::for_target(self.root_phys);
            for p in 0..page_count {
                let va = va_base + p * PAGE_SIZE as u64;
                let [i0, i1, i2, i3] = page_indices_4level(va);
                let e0 = guard.target_l0_mut()[i0];
                if !pte::is_valid(e0) {
                    if page_count == 1 {
                        return Err(SysError::NotFound);
                    }
                    continue;
                }
                let e1 = guard.target_l1_mut(i0)[i1];
                if !pte::is_valid(e1) || pte::is_huge(e1) {
                    if page_count == 1 {
                        return Err(SysError::NotFound);
                    }
                    continue;
                }
                let e2 = guard.target_l2_mut(i0, i1)[i2];
                if !pte::is_valid(e2) || pte::is_huge(e2) {
                    if page_count == 1 {
                        return Err(SysError::NotFound);
                    }
                    continue;
                }
                let l3 = guard.target_l3_mut(i0, i1, i2);
                let old = l3[i3];
                if !pte::is_valid(old) {
                    if page_count == 1 {
                        return Err(SysError::NotFound);
                    }
                    continue;
                }
                let pa = old & pte::ADDR_MASK;
                let owned = pte::is_owned_exclusive(old);
                let old_cow = pte::is_cow(old);
                let old_shared = pte::is_shared(old);
                let shared_cow = !old_shared
                    && ((owned && phys::cow_is_shared(pa))
                        || (pa == zero_pa && zero_pa != 0)
                        || old_cow);
                let keep_cow = perms.contains(VmPerms::WRITE) && shared_cow;
                let mut leaf_perms = perms | VmPerms::USER;
                if old_shared {
                    leaf_perms |= VmPerms::SHARED;
                }
                if keep_cow {
                    leaf_perms.remove(VmPerms::WRITE);
                }
                l3[i3] = pte::leaf_entry_ex(pa, leaf_perms, owned, keep_cow);
                if updated_vas.len() <= 16 {
                    updated_vas.push(va);
                }
                #[cfg(target_arch = "aarch64")]
                if perms.contains(VmPerms::EXEC) {
                    exec_pas.push(pa);
                }
            }
            if !updated_vas.is_empty() {
                publish_pt_store_barrier();
            }
        }
        #[cfg(target_arch = "aarch64")]
        Self::sync_icache_for_exec_pages(&exec_pas);
        if !updated_vas.is_empty() && self.active_cpus.load(Ordering::Acquire) != 0 {
            if updated_vas.len() <= 16 {
                self.shootdown_pages(&updated_vas);
            } else {
                self.shootdown_aspace_all();
            }
        }
        Ok(())
    }

    /// Resolve a user write page-fault on a Copy-on-Write or demand-zero page (`PTE_COW`).
    pub fn resolve_cow_fault(&self, fault_va: u64) -> CowFaultResult {
        let va = fault_va & !(PAGE_SIZE as u64 - 1);
        if !is_user_mappable_va(va) {
            return CowFaultResult::NotCow;
        }
        let zero_pa = phys::zero_page_phys().unwrap_or(0);
        let [i0, i1, i2, i3] = page_indices_4level(va);
        let _g = self.lock.lock();

        let (old_pa, old_perms, old_owned) = {
            let rg = PtForeignReadGuard::acquire(self.root_phys);
            let e0 = rg.target_l0()[i0];
            if !pte::is_valid(e0) {
                return CowFaultResult::NotCow;
            }
            let e1 = rg.target_l1(i0)[i1];
            if !pte::is_valid(e1) || pte::is_huge(e1) {
                return CowFaultResult::NotCow;
            }
            let e2 = rg.target_l2(i0, i1)[i2];
            if !pte::is_valid(e2) || pte::is_huge(e2) {
                return CowFaultResult::NotCow;
            }
            let e3 = rg.target_l3(i0, i1, i2)[i3];
            if !pte::is_valid(e3) || !pte::is_cow(e3) {
                return CowFaultResult::NotCow;
            }
            (e3 & pte::ADDR_MASK, pte::decode_perms(e3), pte::is_owned_exclusive(e3))
        };

        let mut new_perms = old_perms | VmPerms::READ | VmPerms::WRITE | VmPerms::USER;
        new_perms.remove(VmPerms::EXEC);

        if old_owned && old_pa != zero_pa && phys::cow_try_take_exclusive(old_pa) {
            {
                let mut guard = PtWriteGuard::for_target(self.root_phys);
                guard.target_l3_mut(i0, i1, i2)[i3] = pte::leaf_entry_ex(old_pa, new_perms, true, false);
                publish_pt_store_barrier();
            }
            self.shootdown_page(va);
            return CowFaultResult::Resolved;
        }

        let Some(new_pa) = phys::alloc_page_tagged(PageTag::UserAnon) else {
            return CowFaultResult::Oom;
        };
        if old_pa == zero_pa && zero_pa != 0 {
            // SAFETY: `new_pa` is a freshly allocated exclusive 4 KiB RAM page mapped RW via HHDM.
            unsafe {
                core::ptr::write_bytes(phys_to_hhdm(new_pa) as *mut u8, 0, PAGE_SIZE);
            }
        } else {
            // SAFETY: `old_pa` and `new_pa` are distinct live 4 KiB RAM pages mapped via HHDM.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    phys_to_hhdm(old_pa) as *const u8,
                    phys_to_hhdm(new_pa) as *mut u8,
                    PAGE_SIZE,
                );
            }
        }
        {
            let mut guard = PtWriteGuard::for_target(self.root_phys);
            guard.target_l3_mut(i0, i1, i2)[i3] = pte::leaf_entry_ex(new_pa, new_perms, true, false);
            publish_pt_store_barrier();
        }
        self.shootdown_page(va);
        if old_owned {
            phys::release_owned_page(old_pa);
        }
        CowFaultResult::Resolved
    }

    /// Walk lower-half user page tables read-only and return up to `max_regions` coalesced
    /// materialized RAM regions for ELF64 core dump generation (`SYS_ASPACE_INSPECT`).
    pub fn collect_user_regions(
        &self,
        max_regions: usize,
    ) -> Vec<corgos_abi::crash::VmMapRegion> {
        let mut out = Vec::new();
        if max_regions == 0 {
            return out;
        }
        let zero_pa = phys::zero_page_phys().unwrap_or(0);
        let _g = self.lock.lock();
        let mut l0_snap = Box::new([0u64; 256]);
        let mut l1_snap = Box::new([0u64; 512]);
        let mut l2_snap = Box::new([0u64; 512]);
        let mut l3_snap = Box::new([0u64; 512]);

        {
            let rg = PtForeignReadGuard::acquire(self.root_phys);
            l0_snap.copy_from_slice(&rg.target_l0()[..256]);
        }

        'walk: for i0 in 0..256 {
            if !pte::is_valid(l0_snap[i0]) {
                continue;
            }
            {
                let rg = PtForeignReadGuard::acquire(self.root_phys);
                l1_snap.copy_from_slice(rg.target_l1(i0));
            }
            for i1 in 0..512 {
                if !pte::is_valid(l1_snap[i1]) || pte::is_huge(l1_snap[i1]) {
                    continue;
                }
                {
                    let rg = PtForeignReadGuard::acquire(self.root_phys);
                    l2_snap.copy_from_slice(rg.target_l2(i0, i1));
                }
                for i2 in 0..512 {
                    if !pte::is_valid(l2_snap[i2]) || pte::is_huge(l2_snap[i2]) {
                        continue;
                    }
                    {
                        let rg = PtForeignReadGuard::acquire(self.root_phys);
                        l3_snap.copy_from_slice(rg.target_l3(i0, i1, i2));
                    }
                    for i3 in 0..512 {
                        let e3 = l3_snap[i3];
                        if !pte::is_valid(e3) {
                            continue;
                        }
                        let mut perms = pte::decode_perms(e3);
                        if !perms.contains(VmPerms::USER) || perms.contains(VmPerms::DEVICE) {
                            continue;
                        }
                        let pa = e3 & pte::ADDR_MASK;
                        if !pte::is_owned_exclusive(e3) && zero_pa != 0 && pa == zero_pa {
                            // Omit untouched demand-zero reservation pages (e.g. unused 8 MiB stack tail).
                            continue;
                        }
                        let va = ((i0 as u64) << 39)
                            | ((i1 as u64) << 30)
                            | ((i2 as u64) << 21)
                            | ((i3 as u64) << 12);
                        if !is_user_mappable_va(va) {
                            continue;
                        }
                        if pte::is_cow(e3) && !perms.contains(VmPerms::EXEC) {
                            perms |= VmPerms::WRITE;
                        }
                        let norm = (perms & (VmPerms::READ | VmPerms::WRITE | VmPerms::EXEC)).bits();
                        let end = va + PAGE_SIZE as u64;
                        if let Some(last) = out.last_mut() {
                            if last.end == va && last.perms == norm {
                                last.end = end;
                                continue;
                            }
                        }
                        if out.len() >= max_regions {
                            break 'walk;
                        }
                        out.push(corgos_abi::crash::VmMapRegion {
                            start: va,
                            end,
                            perms: norm,
                        });
                    }
                }
            }
        }
        out
    }

    /// Translate a user VA strictly through R/O recursive page-table mapping, returning
    /// `(pa, perms, is_cow)`.
    pub fn translate_ex(&self, va: u64) -> Option<(u64, VmPerms, bool)> {
        if !is_user_va(va) {
            return None;
        }
        let _g = self.lock.lock();
        let [i0, i1, i2, i3] = page_indices_4level(va);
        let is_active = current_cpu().active_user_root_phys.load(Ordering::Relaxed) == self.root_phys;

        #[cfg(target_arch = "x86_64")]
        if is_active {
            // Fast path on x86_64: `CR3 == self.root_phys`, whose slot 510 is self-recursive (RO).
            // SAFETY: `self.lock` is held and `self.root_phys` is active in CR3 on this CPU.
            unsafe {
                let e0 = table_ref_va(recursive_l0_va())[i0];
                if !pte::is_valid(e0) {
                    return None;
                }
                let e1 = table_ref_va(recursive_l1_va(i0))[i1];
                if !pte::is_valid(e1) || pte::is_huge(e1) {
                    return None;
                }
                let e2 = table_ref_va(recursive_l2_va(i0, i1))[i2];
                if !pte::is_valid(e2) || pte::is_huge(e2) {
                    return None;
                }
                let e3 = table_ref_va(recursive_l3_va(i0, i1, i2))[i3];
                if !pte::is_valid(e3) {
                    return None;
                }
                let pa = (e3 & pte::ADDR_MASK) + (va & (PAGE_SIZE as u64 - 1));
                return Some((pa, pte::decode_perms(e3), pte::is_cow(e3)));
            }
        }

        #[cfg(target_arch = "aarch64")]
        if is_active {
            // Fast path on aarch64: `CPU_ROOT_RO[cpu][509]` mounts active TTBR0_EL1 RO.
            // SAFETY: `self.lock` is held and `activate()` mounted `self.root_phys` R/O at slot 509.
            unsafe {
                let e0 = table_ref_va(foreign_l0_va())[i0];
                if !pte::is_valid(e0) {
                    return None;
                }
                let e1 = table_ref_va(foreign_l1_va(i0))[i1];
                if !pte::is_valid(e1) || pte::is_huge(e1) {
                    return None;
                }
                let e2 = table_ref_va(foreign_l2_va(i0, i1))[i2];
                if !pte::is_valid(e2) || pte::is_huge(e2) {
                    return None;
                }
                let e3 = table_ref_va(foreign_l3_va(i0, i1, i2))[i3];
                if !pte::is_valid(e3) {
                    return None;
                }
                let pa = (e3 & pte::ADDR_MASK) + (va & (PAGE_SIZE as u64 - 1));
                return Some((pa, pte::decode_perms(e3), pte::is_cow(e3)));
            }
        }

        // Slow path: inactive/foreign `AddressSpace` inspected via R/O `PtForeignReadGuard`.
        let rg = PtForeignReadGuard::acquire(self.root_phys);
        let e0 = rg.target_l0()[i0];
        if !pte::is_valid(e0) {
            return None;
        }
        let e1 = rg.target_l1(i0)[i1];
        if !pte::is_valid(e1) || pte::is_huge(e1) {
            return None;
        }
        let e2 = rg.target_l2(i0, i1)[i2];
        if !pte::is_valid(e2) || pte::is_huge(e2) {
            return None;
        }
        let e3 = rg.target_l3(i0, i1, i2)[i3];
        if !pte::is_valid(e3) {
            return None;
        }
        let pa = (e3 & pte::ADDR_MASK) + (va & (PAGE_SIZE as u64 - 1));
        Some((pa, pte::decode_perms(e3), pte::is_cow(e3)))
    }

    pub fn translate(&self, va: u64) -> Option<(u64, VmPerms)> {
        self.translate_ex(va).map(|(pa, perms, _)| (pa, perms))
    }

    /// Copy-on-Write (CoW) `fork()` clone of all lower-half user pages:
    /// - Owned RAM pages (`PTE_OWNED_EXCLUSIVE`) are shared via `phys::cow_share_inc`, with
    ///   writable pages demoted to read-only + `PTE_COW` in both parent and child.
    /// - Demand-zero pages (`zero_page_phys()`) are re-mapped to the shared zero page without refcounting.
    /// - Non-exclusive external frames are copied into private pages so the child does not alias them.
    pub fn clone_for_fork(&self) -> Result<Self, SysError> {
        let child = Self::create()?;
        let zero_pa = phys::zero_page_phys().unwrap_or(0);
        let _g = self.lock.lock();
        let mut parent_demoted = false;

        let mut l0_snap = Box::new([0u64; 256]);
        let mut l1_snap = Box::new([0u64; 512]);
        let mut l2_snap = Box::new([0u64; 512]);
        let mut l3_snap = Box::new([0u64; 512]);

        {
            let rg = PtForeignReadGuard::acquire(self.root_phys);
            l0_snap.copy_from_slice(&rg.target_l0()[..256]);
        }

        for i0 in 0..256 {
            if !pte::is_valid(l0_snap[i0]) {
                continue;
            }
            {
                let rg = PtForeignReadGuard::acquire(self.root_phys);
                l1_snap.copy_from_slice(rg.target_l1(i0));
            }
            for i1 in 0..512 {
                if !pte::is_valid(l1_snap[i1]) || pte::is_huge(l1_snap[i1]) {
                    continue;
                }
                {
                    let rg = PtForeignReadGuard::acquire(self.root_phys);
                    l2_snap.copy_from_slice(rg.target_l2(i0, i1));
                }
                for i2 in 0..512 {
                    if !pte::is_valid(l2_snap[i2]) || pte::is_huge(l2_snap[i2]) {
                        continue;
                    }
                    {
                        let rg = PtForeignReadGuard::acquire(self.root_phys);
                        l3_snap.copy_from_slice(rg.target_l3(i0, i1, i2));
                    }
                    let mut child_batch: Vec<(u64, u64, VmPerms, bool, bool)> = Vec::new();
                    let mut parent_demote_idx: Vec<(usize, u64)> = Vec::new();
                    for i3 in 0..512 {
                        let e3 = l3_snap[i3];
                        if !pte::is_valid(e3) {
                            continue;
                        }
                        let src_pa = e3 & pte::ADDR_MASK;
                        let perms = pte::decode_perms(e3);
                        let owned = pte::is_owned_exclusive(e3);
                        let was_cow = pte::is_cow(e3);
                        let va = ((i0 as u64) << 39)
                            | ((i1 as u64) << 30)
                            | ((i2 as u64) << 21)
                            | ((i3 as u64) << 12);
                        if perms.contains(VmPerms::DEVICE) || !is_user_mappable_va(va) {
                            continue;
                        }
                        if !owned && src_pa == zero_pa && zero_pa != 0 {
                            child_batch.push((va, zero_pa, perms | VmPerms::USER, false, was_cow));
                        } else if owned && pte::is_shared(e3) {
                            // Shared IPC/SHM frames (`VmPerms::SHARED`, e.g. Wayland `wl_shm`)
                            // remain directly mapped and writable in both parent and child across
                            // `fork()`, with refcounted release on unmap/exit.
                            phys::cow_share_inc(src_pa);
                            child_batch.push((va, src_pa, perms | VmPerms::USER, true, false));
                        } else if owned {
                            let make_cow = was_cow || perms.contains(VmPerms::WRITE);
                            let mut shared_perms = perms | VmPerms::USER;
                            shared_perms.remove(VmPerms::WRITE);
                            phys::cow_share_inc(src_pa);
                            if perms.contains(VmPerms::WRITE) {
                                parent_demote_idx.push((
                                    i3,
                                    pte::leaf_entry_ex(src_pa, shared_perms, true, make_cow),
                                ));
                            }
                            child_batch.push((va, src_pa, shared_perms, true, make_cow));
                        } else {
                            let Some(dst_pa) = phys::alloc_page_tagged(PageTag::UserAnon) else {
                                for &(_, r_pa, _, r_owned, _) in &child_batch {
                                    if r_owned {
                                        phys::release_owned_page(r_pa);
                                    }
                                }
                                child.reclaim_exclusive_and_tables();
                                return Err(SysError::OutOfMemory);
                            };
                            // SAFETY: `src_pa` and `dst_pa` are distinct live 4 KiB RAM pages mapped via HHDM.
                            unsafe {
                                core::ptr::copy_nonoverlapping(
                                    phys_to_hhdm(src_pa) as *const u8,
                                    phys_to_hhdm(dst_pa) as *mut u8,
                                    PAGE_SIZE,
                                );
                            }
                            child_batch.push((va, dst_pa, perms | VmPerms::USER, true, false));
                        }
                    }
                    if !parent_demote_idx.is_empty() {
                        let mut pguard = PtWriteGuard::for_target(self.root_phys);
                        let l3 = pguard.target_l3_mut(i0, i1, i2);
                        for &(idx3, new_e) in &parent_demote_idx {
                            l3[idx3] = new_e;
                        }
                        publish_pt_store_barrier();
                        parent_demoted = true;
                    }
                    if !child_batch.is_empty() {
                        let mut cguard = PtWriteGuard::for_target(child.root_phys);
                        for (idx, &(va, pa, perms, owned, cow)) in child_batch.iter().enumerate() {
                            if let Err(e) = Self::map_one_in_guard_ex(&mut cguard, va, pa, perms, owned, cow) {
                                drop(cguard);
                                // Release unmapped batch items' CoW/private page refs before reclaiming child.
                                for &(_, r_pa, _, r_owned, _) in &child_batch[idx..] {
                                    if r_owned {
                                        phys::release_owned_page(r_pa);
                                    }
                                }
                                child.reclaim_exclusive_and_tables();
                                return Err(e);
                            }
                        }
                        publish_pt_store_barrier();
                    }
                }
            }
        }
        if parent_demoted && self.active_cpus.load(Ordering::Acquire) != 0 {
            shootdown_kernel_tlb_all();
        }
        Ok(child)
    }

    /// Reclaim all exclusively owned user RAM pages (`PTE_OWNED_EXCLUSIVE`) and all lower-half
    /// page-table frames (L3, L2, L1, and L0 root) after verifying zero CPUs remain active.
    pub fn reclaim_exclusive_and_tables(&self) {
        debug_assert_eq!(
            self.active_cpus.load(Ordering::Acquire),
            0,
            "Cannot reclaim AddressSpace while CPUs still have it active!"
        );
        let _g = self.lock.lock();
        let mut l0_snap = Box::new([0u64; 256]);
        let mut l1_snap = Box::new([0u64; 512]);
        let mut l2_snap = Box::new([0u64; 512]);
        let mut l3_snap = Box::new([0u64; 512]);

        {
            let rg = PtForeignReadGuard::acquire(self.root_phys);
            l0_snap.copy_from_slice(&rg.target_l0()[..256]);
        }

        for i0 in 0..256 {
            if !pte::is_valid(l0_snap[i0]) {
                continue;
            }
            {
                let rg = PtForeignReadGuard::acquire(self.root_phys);
                l1_snap.copy_from_slice(rg.target_l1(i0));
            }
            for i1 in 0..512 {
                if !pte::is_valid(l1_snap[i1]) || pte::is_huge(l1_snap[i1]) {
                    continue;
                }
                {
                    let rg = PtForeignReadGuard::acquire(self.root_phys);
                    l2_snap.copy_from_slice(rg.target_l2(i0, i1));
                }
                for i2 in 0..512 {
                    if !pte::is_valid(l2_snap[i2]) || pte::is_huge(l2_snap[i2]) {
                        continue;
                    }
                    {
                        let rg = PtForeignReadGuard::acquire(self.root_phys);
                        l3_snap.copy_from_slice(rg.target_l3(i0, i1, i2));
                    }
                    let mut owned_batch: Vec<u64> = Vec::new();
                    for i3 in 0..512 {
                        let e3 = l3_snap[i3];
                        if pte::is_valid(e3) && pte::is_owned_exclusive(e3) {
                            owned_batch.push(e3 & pte::ADDR_MASK);
                        }
                    }
                    phys::release_owned_pages_batch(&owned_batch);
                    phys::free_page_tagged(l2_snap[i2] & pte::ADDR_MASK, PageTag::PageTable);
                }
                phys::free_page_tagged(l1_snap[i1] & pte::ADDR_MASK, PageTag::PageTable);
            }
            phys::free_page_tagged(l0_snap[i0] & pte::ADDR_MASK, PageTag::PageTable);
        }
        phys::free_page_tagged(self.root_phys, PageTag::PageTable);
        // Broadcast a TLB flush for `self.asid` across all CPUs before releasing the ASID.
        shootdown_kernel_tlb_all();
        free_asid(self.asid);
    }

    /// Targeted full-ASID TLB shootdown: interrupts only remote CPUs currently active in this ASID.
    fn shootdown_aspace_all(&self) {
        let my_cpu = current_cpu_id();
        crate::arch::flush_tlb_all();

        let mask = self.active_cpus.load(Ordering::Acquire);
        let n_cpus = total_cpus();
        for cpu_id in 0..n_cpus {
            if cpu_id == my_cpu {
                continue;
            }
            if (mask & (1u64 << cpu_id)) != 0 {
                let target = cpu_by_id(cpu_id);
                if target.online.load(Ordering::Acquire) {
                    let _ = target
                        .inbox
                        .push(CrossCpuMsg::TlbShootdownAll { asid: self.asid });
                    crate::arch::send_tlb_ipi(cpu_id);
                }
            }
        }
    }

    /// Batched targeted TLB shootdown across `vas`.
    /// On AArch64, `tlbi vale1` (local) / `tlbi vale1is` (broadcast) handles coherency in hardware
    /// with a single barrier pair and zero software IPIs; on x86_64, batches `invlpg` and sends at
    /// most one IPI per remote CPU active in this ASID.
    fn shootdown_pages(&self, vas: &[u64]) {
        if vas.is_empty() {
            return;
        }
        let my_cpu = current_cpu_id();
        let mask = self.active_cpus.load(Ordering::Acquire);
        let remote_mask = mask & !(1u64 << my_cpu);
        crate::arch::flush_tlb_pages(vas, self.asid, remote_mask != 0);

        #[cfg(target_arch = "x86_64")]
        if remote_mask != 0 {
            let n_cpus = total_cpus();
            for cpu_id in 0..n_cpus {
                if cpu_id == my_cpu || (remote_mask & (1u64 << cpu_id)) == 0 {
                    continue;
                }
                let target = cpu_by_id(cpu_id);
                if target.online.load(Ordering::Acquire) {
                    if vas.len() <= 4 {
                        for &va in vas {
                            let _ = target.inbox.push(CrossCpuMsg::TlbShootdown {
                                asid: self.asid,
                                va,
                            });
                        }
                    } else {
                        let _ = target
                            .inbox
                            .push(CrossCpuMsg::TlbShootdownAll { asid: self.asid });
                    }
                    crate::arch::send_tlb_ipi(cpu_id);
                }
            }
        }
    }

    /// Targeted TLB shootdown for a single VA.
    fn shootdown_page(&self, va: u64) {
        self.shootdown_pages(&[va]);
    }

    pub fn activate(&self) {
        let my_cpu = current_cpu_id();
        self.active_cpus
            .fetch_or(1u64 << my_cpu, Ordering::AcqRel);
        current_cpu()
            .active_user_root_phys
            .store(self.root_phys, Ordering::Release);
        #[cfg(target_arch = "aarch64")]
        pt_protect::set_cpu_active_user_ro(self.root_phys);
        crate::arch::switch_user_address_space(self.root_phys, self.asid);
    }

    pub fn deactivate(&self) {
        let my_cpu = current_cpu_id();
        current_cpu()
            .active_user_root_phys
            .store(0, Ordering::Release);
        #[cfg(target_arch = "x86_64")]
        {
            let ro = pt_protect::cpu_ro_root(my_cpu);
            if ro != 0 {
                pt_protect::load_active_root(ro);
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            crate::arch::clear_user_ttbr0();
            pt_protect::set_cpu_active_user_ro(0);
        }
        self.active_cpus
            .fetch_and(!(1u64 << my_cpu), Ordering::AcqRel);
    }
}

/// Copy from user virtual memory into a kernel buffer after validating user VA, read permission, and non-MMIO RAM.
pub fn copy_from_user(aspace: &AddressSpace, user_va: u64, dst: &mut [u8]) -> Result<(), SysError> {
    let mut off = 0usize;
    while off < dst.len() {
        let va = user_va.checked_add(off as u64).ok_or(SysError::Fault)?;
        let (pa, perms) = aspace.translate(va).ok_or(SysError::Fault)?;
        if !perms.contains(VmPerms::USER)
            || !perms.contains(VmPerms::READ)
            || perms.contains(VmPerms::DEVICE)
        {
            return Err(SysError::Fault);
        }
        let page_rem = PAGE_SIZE - ((va as usize) & (PAGE_SIZE - 1));
        let chunk = page_rem.min(dst.len() - off);
        // SAFETY: `translate` proved `[pa, pa + chunk)` is mapped user-readable non-MMIO RAM inside one page,
        // and `dst[off..off + chunk]` is a valid non-overlapping kernel slice.
        unsafe {
            core::ptr::copy_nonoverlapping(
                phys_to_hhdm(pa) as *const u8,
                dst.as_mut_ptr().add(off),
                chunk,
            );
        }
        off += chunk;
    }
    Ok(())
}

/// Copy from a kernel buffer into user virtual memory after validating user VA, write/CoW permission,
/// and non-MMIO RAM; resolves Copy-on-Write or demand-zero pages before writing.
pub fn copy_to_user(aspace: &AddressSpace, user_va: u64, src: &[u8]) -> Result<(), SysError> {
    let mut off = 0usize;
    while off < src.len() {
        let va = user_va.checked_add(off as u64).ok_or(SysError::Fault)?;
        let (mut pa, mut perms, is_cow) = aspace.translate_ex(va).ok_or(SysError::Fault)?;
        if !perms.contains(VmPerms::USER) || perms.contains(VmPerms::DEVICE) {
            return Err(SysError::Fault);
        }
        if !perms.contains(VmPerms::WRITE) {
            if is_cow {
                match aspace.resolve_cow_fault(va) {
                    CowFaultResult::Resolved => {
                        let (new_pa, new_perms, _) =
                            aspace.translate_ex(va).ok_or(SysError::Fault)?;
                        pa = new_pa;
                        perms = new_perms;
                    }
                    CowFaultResult::Oom => return Err(SysError::OutOfMemory),
                    CowFaultResult::NotCow => {}
                }
            }
            if !perms.contains(VmPerms::WRITE) {
                return Err(SysError::Fault);
            }
        }
        let page_rem = PAGE_SIZE - ((va as usize) & (PAGE_SIZE - 1));
        let chunk = page_rem.min(src.len() - off);
        // SAFETY: `translate_ex` (plus CoW break if needed) proved `[pa, pa + chunk)` is mapped
        // exclusively user-writable non-MMIO RAM inside one page, and `src[off..off + chunk]` is valid.
        unsafe {
            core::ptr::copy_nonoverlapping(
                src.as_ptr().add(off),
                phys_to_hhdm(pa) as *mut u8,
                chunk,
            );
        }
        off += chunk;
    }
    Ok(())
}
