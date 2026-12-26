//! Recursive 4-level page-table access and debug-mode read-only page-table protection.
//!
//! Page-table mutations and normal lookups use three dedicated L0 slots rather than HHDM
//! (the sole exception is the timer-ISR profiler walk in `virt::read_u64_user_no_fault`,
//! which reads user PTEs via HHDM to avoid locking or switching roots in interrupt context):
//! - L0 slot `510` (`RECURSIVE_SELF_SLOT`): self-recursive window (`0xFFFF_FF00_0000_0000..`).
//! - L0 slot `509` (`RECURSIVE_FOREIGN_SLOT`): foreign/target address-space recursive window
//!   (`0xFFFF_FE80_0000_0000..`).
//! - L0 slot `508` (`RECURSIVE_SCRATCH_SLOT`): transient per-CPU scratch slot in `CPU_ROOT_RW`
//!   used to zero freshly allocated PT frames before linking them into live tables.
//!
//! When `DEBUG_PT_PROTECT` is enabled (`debug_assertions` or `feature = "debug_pt_protect"`),
//! each CPU runs on its per-CPU `CPU_ROOT_RO[cpu]` (or a user `CR3` with slot `510` marked RO),
//! keeping the recursive window read-only (`x86_64`: `WRITABLE = 0` with `CR0.WP = 1`; `aarch64`:
//! `AP_RO_EL1` and `APTable = RO`). `PtWriteGuard` temporarily loads `CPU_ROOT_RW[cpu]` on the
//! calling CPU with IRQs disabled and restores the previous root plus a local TLB flush on `Drop`.
//!
//! Limitation: `PtWriteGuard` and `PtForeignReadGuard` cannot be nested on the same CPU and
//! incur a local root reload and TLB flush per guard acquisition.

use crate::mm::phys;
use crate::percpu::{current_cpu_id, total_cpus, MAX_CPUS};
use core::arch::asm;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use corgos_abi::vm::{
    foreign_l0_va, foreign_l1_va, foreign_l2_va, foreign_l3_va, recursive_l0_va, recursive_l1_va,
    recursive_l2_va, recursive_l3_va, recursive_scratch_va, RECURSIVE_FOREIGN_SLOT,
    RECURSIVE_SCRATCH_SLOT, RECURSIVE_SELF_SLOT,
};

/// True whenever hardware R/O page-table protection is enforced outside `PtWriteGuard`.
pub const DEBUG_PT_PROTECT: bool = cfg!(any(debug_assertions, feature = "debug_pt_protect"));

static CPU_ROOT_RO: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static CPU_ROOT_RW: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static RECURSIVE_ROOTS_READY: AtomicBool = AtomicBool::new(false);

// Live boot self-test state verifying that an unauthorized write to a R/O recursive page table
// genuinely triggers a hardware write page-fault / Data Abort and recovers.
static PT_RO_PROBE_EXPECTED_VA: AtomicU64 = AtomicU64::new(0);
static PT_RO_PROBE_RESUME_PC: AtomicU64 = AtomicU64::new(0);
static PT_RO_PROBE_FAULTED: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "x86_64")]
mod hw {
    use core::arch::asm;

    pub const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    const VALID: u64 = 1 << 0;
    const WRITABLE: u64 = 1 << 1;
    const NX: u64 = 1 << 63;

    #[inline]
    pub const fn recursive_entry_rw(pa: u64) -> u64 {
        (pa & ADDR_MASK) | VALID | WRITABLE | NX
    }

    #[inline]
    pub const fn recursive_entry_ro(pa: u64) -> u64 {
        (pa & ADDR_MASK) | VALID | NX
    }

    #[inline]
    pub const fn is_entry_readonly(entry: u64) -> bool {
        (entry & VALID) != 0 && (entry & WRITABLE) == 0
    }

    #[inline]
    pub fn read_active_root() -> u64 {
        let cr3: u64;
        // SAFETY: Reading CR3 in Ring 0 has no memory side effects.
        unsafe {
            asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack));
        }
        cr3 & ADDR_MASK
    }

    #[inline]
    pub fn load_active_root(root_phys: u64) {
        // SAFETY: `root_phys` is a valid 4 KiB-aligned PML4 sharing all upper-half kernel mappings;
        // writing CR3 flushes all non-global TLB entries (slots 508..510 are non-global).
        unsafe {
            asm!("mov cr3, {}", in(reg) (root_phys & ADDR_MASK), options(nostack));
        }
    }

    #[inline]
    pub fn flush_local_recursive_tlb() {
        let cr3 = read_active_root();
        load_active_root(cr3);
    }

    #[inline]
    pub fn flush_local_va(va: u64) {
        // SAFETY: `invlpg` safely invalidates any cached TLB translation for `va` on this CPU.
        unsafe {
            asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
        }
    }

    #[inline]
    pub fn publish_pt_store_barrier() {
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    }
}

#[cfg(target_arch = "aarch64")]
mod hw {
    use core::arch::asm;

    pub const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
    const TABLE_OR_PAGE: u64 = 0b11;
    const ATTR_NORMAL_WB: u64 = 3 << 2;
    const AP_RW_EL1: u64 = 0b00 << 6;
    const AP_RO_EL1: u64 = 0b10 << 6;
    const SH_INNER: u64 = 0b11 << 8;
    const AF: u64 = 1 << 10;
    const PXN: u64 = 1 << 53;
    const UXN: u64 = 1 << 54;
    const PXN_TABLE: u64 = 1 << 59;
    const UXN_TABLE: u64 = 1 << 60;
    const AP_TABLE_RO: u64 = 0b10 << 61;

    #[inline]
    pub const fn recursive_entry_rw(pa: u64) -> u64 {
        (pa & ADDR_MASK)
            | TABLE_OR_PAGE
            | ATTR_NORMAL_WB
            | AP_RW_EL1
            | SH_INNER
            | AF
            | PXN
            | UXN
            | PXN_TABLE
            | UXN_TABLE
    }

    #[inline]
    pub const fn recursive_entry_ro(pa: u64) -> u64 {
        (pa & ADDR_MASK)
            | TABLE_OR_PAGE
            | ATTR_NORMAL_WB
            | AP_RO_EL1
            | SH_INNER
            | AF
            | PXN
            | UXN
            | PXN_TABLE
            | UXN_TABLE
            | AP_TABLE_RO
    }

    #[inline]
    pub const fn is_entry_readonly(entry: u64) -> bool {
        (entry & 0b11) == 0b11
            && ((entry >> 6) & 0b11) == 0b10
            && ((entry >> 61) & 0b11) == 0b10
    }

    #[inline]
    pub fn read_active_root() -> u64 {
        let ttbr1: u64;
        // SAFETY: Reading TTBR1_EL1 in EL1 has no memory side effects.
        unsafe {
            asm!("mrs {}, TTBR1_EL1", out(reg) ttbr1, options(nomem, nostack));
        }
        ttbr1 & ADDR_MASK
    }

    #[inline]
    pub fn load_active_root(root_phys: u64) {
        // SAFETY: `root_phys` is a valid 4 KiB-aligned TTBR1 L0 sharing all kernel mappings.
        // `tlbi vmalle1` invalidates only this CPU's EL1 TLB so recursive permissions update immediately.
        unsafe {
            asm!(
                "dsb ishst",
                "msr TTBR1_EL1, {}",
                "isb",
                "tlbi vmalle1",
                "dsb nsh",
                "isb",
                in(reg) (root_phys & ADDR_MASK),
                options(nostack),
            );
        }
    }

    #[inline]
    pub fn flush_local_recursive_tlb() {
        // SAFETY: Local EL1 TLB invalidation affects only cached translations on this CPU.
        unsafe {
            asm!(
                "dsb nshst",
                "tlbi vmalle1",
                "dsb nsh",
                "isb",
                options(nostack),
            );
        }
    }

    #[inline]
    pub fn flush_local_va(va: u64) {
        let arg = (va >> 12) & 0x0000_0FFF_FFFF_FFFF;
        // SAFETY: `tlbi vaae1` invalidates this CPU's cached EL1 translation for `va` across all ASIDs.
        unsafe {
            asm!(
                "dsb nshst",
                "tlbi vaae1, {}",
                "dsb nsh",
                "isb",
                in(reg) arg,
                options(nostack),
            );
        }
    }

    #[inline]
    pub fn publish_pt_store_barrier() {
        // SAFETY: `dsb ishst` orders all prior page-table stores across the Inner Shareable domain.
        unsafe {
            asm!("dsb ishst", options(nostack));
        }
    }
}

pub use hw::{
    flush_local_recursive_tlb, flush_local_va, is_entry_readonly, load_active_root,
    publish_pt_store_barrier, read_active_root, recursive_entry_ro, recursive_entry_rw,
};

#[inline]
pub const fn recursive_entry_for_mode(pa: u64) -> u64 {
    if DEBUG_PT_PROTECT {
        recursive_entry_ro(pa)
    } else {
        recursive_entry_rw(pa)
    }
}

/// Read-only recursive reference to any valid 4 KiB page-table virtual address.
///
/// # Safety
/// Caller must ensure `va` is a currently mapped recursive page-table address (4 KiB-aligned).
#[inline]
pub unsafe fn table_ref_va(va: u64) -> &'static [u64; 512] {
    // SAFETY: Caller guarantees `va` resolves through active recursive page-table slots to a live 4 KiB PT frame.
    unsafe { &*(va as *const [u64; 512]) }
}

/// Mutable recursive reference to a 4 KiB page-table virtual address (only valid inside `PtWriteGuard`).
///
/// # Safety
/// Caller must hold `PtWriteGuard` (ensuring R/W recursive mapping & exclusive mutation lock)
/// and guarantee `va` is a currently mapped recursive page-table address.
#[inline]
unsafe fn table_mut_va(va: u64) -> &'static mut [u64; 512] {
    // SAFETY: Caller holds `PtWriteGuard` and guarantees `va` maps a writable 4 KiB PT frame.
    unsafe { &mut *(va as *mut [u64; 512]) }
}

/// Returns `true` if the currently active L0 recursive slot (`510`) is mapped Read-Only.
pub fn is_current_recursive_readonly() -> bool {
    // SAFETY: Slot 510 is always self-recursively mapped in every kernel and user root table.
    let l0 = unsafe { table_ref_va(recursive_l0_va()) };
    is_entry_readonly(l0[RECURSIVE_SELF_SLOT])
}

/// Initialize per-CPU `CPU_ROOT_RO[cpu]` and `CPU_ROOT_RW[cpu]` tables via recursive
/// mapping, seal `MASTER_ROOT[510]` as RO in debug mode, and switch BSP to `CPU_ROOT_RO[0]`.
pub fn init_recursive_roots(master_root_phys: u64) {
    let n_cpus = (total_cpus() as usize).clamp(1, MAX_CPUS);
    let irq = crate::arch::irq_save_disable();

    // At this BSP boot point, `MASTER_ROOT` is active with slot 510 RW.
    // Build each CPU's private RO and RW L0 tables through recursive slot 509.
    for cpu in 0..n_cpus {
        let ro_phys = phys::alloc_page_tagged(phys::PageTag::PageTable).expect("OOM alloc CPU_ROOT_RO");
        let rw_phys = phys::alloc_page_tagged(phys::PageTag::PageTable).expect("OOM alloc CPU_ROOT_RW");

        for (target_phys, is_rw) in [(rw_phys, true), (ro_phys, false)] {
            // SAFETY: Early single-CPU BSP boot on R/W `MASTER_ROOT`.
            let master_l0 = unsafe { table_mut_va(recursive_l0_va()) };
            master_l0[RECURSIVE_FOREIGN_SLOT] = recursive_entry_rw(target_phys);
            flush_local_recursive_tlb();

            // SAFETY: `foreign_l0_va()` maps `target_phys` via `MASTER_ROOT[509]`.
            let dst = unsafe { table_mut_va(foreign_l0_va()) };
            for slot in dst.iter_mut().take(256) {
                *slot = 0;
            }
            dst[256..512].copy_from_slice(&master_l0[256..512]);
            dst[RECURSIVE_SCRATCH_SLOT] = 0;
            dst[RECURSIVE_FOREIGN_SLOT] = 0;
            dst[RECURSIVE_SELF_SLOT] = if is_rw {
                recursive_entry_rw(target_phys)
            } else {
                recursive_entry_for_mode(target_phys)
            };
            publish_pt_store_barrier();

            master_l0[RECURSIVE_FOREIGN_SLOT] = 0;
            flush_local_recursive_tlb();
        }

        CPU_ROOT_RO[cpu].store(ro_phys, Ordering::Release);
        CPU_ROOT_RW[cpu].store(rw_phys, Ordering::Release);
    }

    RECURSIVE_ROOTS_READY.store(true, Ordering::Release);

    // Switch BSP (`cpu 0`) to its private R/O recursive root immediately.
    load_active_root(CPU_ROOT_RO[0].load(Ordering::Acquire));

    // Set `MASTER_ROOT[510]` according to `DEBUG_PT_PROTECT` (RO in debug mode) via `PtWriteGuard`.
    {
        let mut guard = PtWriteGuard::for_target(master_root_phys);
        let m_l0 = guard.target_l0_mut();
        m_l0[RECURSIVE_FOREIGN_SLOT] = 0;
        m_l0[RECURSIVE_SELF_SLOT] = recursive_entry_for_mode(master_root_phys);
        publish_pt_store_barrier();
    }

    crate::arch::irq_restore(irq);
}

/// Activate this AP's private `CPU_ROOT_RO[cpu_id]` table so all CPUs enforce debug R/O page tables.
pub fn activate_cpu_ro_root(cpu_id: u32) {
    if !RECURSIVE_ROOTS_READY.load(Ordering::Acquire) {
        return;
    }
    let ro = CPU_ROOT_RO[(cpu_id as usize).min(MAX_CPUS - 1)].load(Ordering::Acquire);
    if ro != 0 {
        load_active_root(ro);
    }
}

/// Return the physical address of `cpu_id`'s private R/O root table (or `0` before init).
#[cfg(target_arch = "x86_64")]
pub fn cpu_ro_root(cpu_id: u32) -> u64 {
    CPU_ROOT_RO[(cpu_id as usize).min(MAX_CPUS - 1)].load(Ordering::Acquire)
}

/// Propagate a newly populated kernel upper-half L0 branch entry (`i0 in 256..508`) to `MASTER_ROOT`
/// and every CPU's `CPU_ROOT_RO` and `CPU_ROOT_RW` tables so all CPUs share the same L1 tables.
pub fn propagate_kernel_l0_entry(master_root_phys: u64, i0: usize, entry: u64) {
    if !RECURSIVE_ROOTS_READY.load(Ordering::Acquire) {
        return;
    }
    let n_cpus = (total_cpus() as usize).clamp(1, MAX_CPUS);
    {
        let mut g = PtWriteGuard::for_target(master_root_phys);
        g.target_l0_mut()[i0] = entry;
        publish_pt_store_barrier();
    }
    for cpu in 0..n_cpus {
        let ro = CPU_ROOT_RO[cpu].load(Ordering::Acquire);
        if ro != 0 {
            let mut g = PtWriteGuard::for_target(ro);
            g.target_l0_mut()[i0] = entry;
            publish_pt_store_barrier();
        }
        let rw = CPU_ROOT_RW[cpu].load(Ordering::Acquire);
        if rw != 0 {
            let mut g = PtWriteGuard::for_target(rw);
            g.target_l0_mut()[i0] = entry;
            publish_pt_store_barrier();
        }
    }
}

/// On `aarch64`, mount the active user `TTBR0_EL1` root table read-only in this CPU's private
/// `CPU_ROOT_RO[cpu][509]` so `AddressSpace::translate()` can walk active user tables directly.
#[cfg(target_arch = "aarch64")]
pub fn set_cpu_active_user_ro(user_root_phys: u64) {
    if !RECURSIVE_ROOTS_READY.load(Ordering::Acquire) {
        return;
    }
    let cpu_id = current_cpu_id() as usize;
    let ro = CPU_ROOT_RO[cpu_id.min(MAX_CPUS - 1)].load(Ordering::Acquire);
    if ro == 0 {
        return;
    }
    let mut guard = PtWriteGuard::for_target(ro);
    let ro_l0 = guard.target_l0_mut();
    ro_l0[RECURSIVE_FOREIGN_SLOT] = if user_root_phys == 0 {
        0
    } else {
        recursive_entry_ro(user_root_phys)
    };
    publish_pt_store_barrier();
    // Dropping `guard` restores `CPU_ROOT_RO[cpu]` and flushes this CPU's local EL1 TLB.
}

/// Type-level scope marker: `PtWriteGuard<KernelScope>` grants RW access only to self slot 510
/// and scratch slot 508; `target_l*_mut()` is only implemented for `TargetScope`.
pub struct KernelScope;

/// Type-level scope marker: `PtWriteGuard<TargetScope>` grants RW access to self slot 510,
/// scratch slot 508, and the foreign target root mounted in slot 509.
pub struct TargetScope;

/// Zero-cost trait distinguishing `KernelScope` vs `TargetScope` for uniform `Drop` cleanup.
pub trait PtWriteScope {
    const HAS_TARGET: bool;
}

impl PtWriteScope for KernelScope {
    const HAS_TARGET: bool = false;
}

impl PtWriteScope for TargetScope {
    const HAS_TARGET: bool = true;
}

/// Scoped RAII guard that maps page tables RW only on the calling CPU via its private
/// `CPU_ROOT_RW[cpu]` table, restoring the previous root and flushing the local TLB on `Drop`.
pub struct PtWriteGuard<S: PtWriteScope = KernelScope> {
    saved_irq: u64,
    saved_root: u64,
    switched_root: bool,
    _scope: PhantomData<S>,
}

impl PtWriteGuard<KernelScope> {
    /// Open R/W recursive access to the kernel page-table hierarchy (`recursive_l*`).
    pub fn kernel() -> Self {
        Self::acquire_internal(None)
    }
}

impl PtWriteGuard<TargetScope> {
    /// Open R/W recursive access to both the kernel hierarchy (`recursive_l*`) and a specific
    /// target root table (`foreign_l*` via slot `509`).
    pub fn for_target(target_root_phys: u64) -> Self {
        Self::acquire_internal(Some(target_root_phys))
    }

    #[inline]
    pub fn target_l0_mut(&mut self) -> &mut [u64; 512] {
        // SAFETY: `TargetScope` guarantees `for_target()` mounted target root R/W at slot 509.
        unsafe { table_mut_va(foreign_l0_va()) }
    }

    #[inline]
    pub fn target_l1_mut(&mut self, i0: usize) -> &mut [u64; 512] {
        // SAFETY: `TargetScope` guarantees slot 509 is mounted R/W and caller verified L0[i0] is valid.
        unsafe { table_mut_va(foreign_l1_va(i0)) }
    }

    #[inline]
    pub fn target_l2_mut(&mut self, i0: usize, i1: usize) -> &mut [u64; 512] {
        // SAFETY: `TargetScope` guarantees slot 509 is mounted R/W and caller verified L1[i1] is valid non-huge.
        unsafe { table_mut_va(foreign_l2_va(i0, i1)) }
    }

    #[inline]
    pub fn target_l3_mut(&mut self, i0: usize, i1: usize, i2: usize) -> &mut [u64; 512] {
        // SAFETY: `TargetScope` guarantees slot 509 is mounted R/W and caller verified L2[i2] is valid non-huge.
        unsafe { table_mut_va(foreign_l3_va(i0, i1, i2)) }
    }
}

impl<S: PtWriteScope> PtWriteGuard<S> {
    fn acquire_internal(target_root_phys: Option<u64>) -> Self {
        let saved_irq = crate::arch::irq_save_disable();
        let saved_root = read_active_root();
        let mut switched_root = false;

        if RECURSIVE_ROOTS_READY.load(Ordering::Acquire) {
            let cpu_id = (current_cpu_id() as usize).min(MAX_CPUS - 1);
            let rw_root = CPU_ROOT_RW[cpu_id].load(Ordering::Acquire);
            assert!(
                rw_root != 0 && saved_root != rw_root,
                "PtWriteGuard: nested or uninitialized CPU_ROOT_RW on cpu={cpu_id}"
            );
            load_active_root(rw_root);
            switched_root = true;
        }

        if let Some(target_pa) = target_root_phys {
            // SAFETY: Active root (`CPU_ROOT_RW` or early-boot `MASTER_ROOT`) has slot 510 R/W
            // and is private to this CPU while IRQs are disabled.
            let l0 = unsafe { table_mut_va(recursive_l0_va()) };
            l0[RECURSIVE_FOREIGN_SLOT] = recursive_entry_rw(target_pa);
            flush_local_recursive_tlb();
        }

        Self {
            saved_irq,
            saved_root,
            switched_root,
            _scope: PhantomData,
        }
    }

    /// Zero a freshly allocated 4 KiB physical page-table frame through this CPU's
    /// private recursive scratch slot (`L0[508]`) before linking it into any live page table.
    pub fn zero_new_pt_frame(&mut self, frame_phys: u64) {
        // SAFETY: We hold `PtWriteGuard` with IRQs disabled on our private `CPU_ROOT_RW[cpu]`.
        let l0 = unsafe { table_mut_va(recursive_l0_va()) };
        l0[RECURSIVE_SCRATCH_SLOT] = recursive_entry_rw(frame_phys);
        flush_local_va(recursive_scratch_va());

        // SAFETY: `recursive_scratch_va()` maps the newly allocated exclusive 4 KiB frame via slot 508.
        let scratch = unsafe { table_mut_va(recursive_scratch_va()) };
        for entry in scratch.iter_mut() {
            *entry = 0;
        }
        publish_pt_store_barrier();

        l0[RECURSIVE_SCRATCH_SLOT] = 0;
        flush_local_va(recursive_scratch_va());
    }

    #[inline]
    pub fn self_l0_mut(&mut self) -> &mut [u64; 512] {
        // SAFETY: `PtWriteGuard` guarantees active slot 510 is R/W.
        unsafe { table_mut_va(recursive_l0_va()) }
    }

    #[inline]
    pub fn self_l1_mut(&mut self, i0: usize) -> &mut [u64; 512] {
        // SAFETY: Caller verified `L0[i0]` is a valid table entry while holding `PtWriteGuard`.
        unsafe { table_mut_va(recursive_l1_va(i0)) }
    }

    #[inline]
    pub fn self_l2_mut(&mut self, i0: usize, i1: usize) -> &mut [u64; 512] {
        // SAFETY: Caller verified `L1[i1]` is a valid non-huge table entry while holding `PtWriteGuard`.
        unsafe { table_mut_va(recursive_l2_va(i0, i1)) }
    }

    #[inline]
    pub fn self_l3_mut(&mut self, i0: usize, i1: usize, i2: usize) -> &mut [u64; 512] {
        // SAFETY: Caller verified `L2[i2]` is a valid non-huge table entry while holding `PtWriteGuard`.
        unsafe { table_mut_va(recursive_l3_va(i0, i1, i2)) }
    }
}

impl<S: PtWriteScope> Drop for PtWriteGuard<S> {
    fn drop(&mut self) {
        publish_pt_store_barrier();
        // SAFETY: Still running on `CPU_ROOT_RW[cpu]` (or early-boot R/W root) with IRQs disabled.
        let l0 = unsafe { table_mut_va(recursive_l0_va()) };
        l0[RECURSIVE_SCRATCH_SLOT] = 0;
        if S::HAS_TARGET {
            l0[RECURSIVE_FOREIGN_SLOT] = 0;
        }
        if self.switched_root {
            // Restoring `saved_root` returns this CPU to its previous root and flushes the local TLB.
            load_active_root(self.saved_root);
        } else if S::HAS_TARGET {
            flush_local_recursive_tlb();
        }
        crate::arch::irq_restore(self.saved_irq);
    }
}

/// Scoped RAII guard for read-only recursive inspection of an inactive/foreign `AddressSpace`.
/// Mounts the target root read-only in slot `509` and restores the previous root on `Drop`.
pub struct PtForeignReadGuard {
    saved_irq: u64,
    saved_root: u64,
    switched_root: bool,
}

impl PtForeignReadGuard {
    pub fn acquire(target_root_phys: u64) -> Self {
        let saved_irq = crate::arch::irq_save_disable();
        let saved_root = read_active_root();
        let mut switched_root = false;

        if RECURSIVE_ROOTS_READY.load(Ordering::Acquire) {
            let cpu_id = (current_cpu_id() as usize).min(MAX_CPUS - 1);
            let rw_root = CPU_ROOT_RW[cpu_id].load(Ordering::Acquire);
            assert!(
                rw_root != 0 && saved_root != rw_root,
                "PtForeignReadGuard: nested inside active PtWriteGuard/PtForeignReadGuard on cpu={cpu_id}"
            );
            load_active_root(rw_root);
            switched_root = true;
        }

        // Mount the target root read-only in slot 509.
        // SAFETY: Active root is private `CPU_ROOT_RW[cpu]` with IRQs disabled.
        let l0 = unsafe { table_mut_va(recursive_l0_va()) };
        l0[RECURSIVE_FOREIGN_SLOT] = recursive_entry_ro(target_root_phys);
        flush_local_recursive_tlb();

        Self {
            saved_irq,
            saved_root,
            switched_root,
        }
    }

    #[inline]
    pub fn target_l0(&self) -> &[u64; 512] {
        // SAFETY: Slot 509 maps target root R/O for the lifetime of `&self`.
        unsafe { table_ref_va(foreign_l0_va()) }
    }

    #[inline]
    pub fn target_l1(&self, i0: usize) -> &[u64; 512] {
        // SAFETY: Caller verified target L0[i0] is valid.
        unsafe { table_ref_va(foreign_l1_va(i0)) }
    }

    #[inline]
    pub fn target_l2(&self, i0: usize, i1: usize) -> &[u64; 512] {
        // SAFETY: Caller verified target L1[i1] is valid non-huge.
        unsafe { table_ref_va(foreign_l2_va(i0, i1)) }
    }

    #[inline]
    pub fn target_l3(&self, i0: usize, i1: usize, i2: usize) -> &[u64; 512] {
        // SAFETY: Caller verified target L2[i2] is valid non-huge.
        unsafe { table_ref_va(foreign_l3_va(i0, i1, i2)) }
    }
}

impl Drop for PtForeignReadGuard {
    fn drop(&mut self) {
        // SAFETY: Still on private `CPU_ROOT_RW[cpu]` with IRQs disabled.
        let l0 = unsafe { table_mut_va(recursive_l0_va()) };
        l0[RECURSIVE_FOREIGN_SLOT] = 0;
        if self.switched_root {
            load_active_root(self.saved_root);
        } else {
            flush_local_recursive_tlb();
        }
        crate::arch::irq_restore(self.saved_irq);
    }
}

/// Publish one never-before-used slab page. The IRQ-safe heap lock is the
/// sole writer of this preallocated L0 subtree. A user mapping may allocate
/// a Vec with a foreign root already mounted. In that case reuse the active
/// write scope and never touch its foreign or scratch slots.
pub(super) fn publish_slab(va: u64, leaf: u64) -> Option<()> {
    let [i, j, k, n] = corgos_abi::vm::page_indices_4level(va);
    let in_scope = RECURSIVE_ROOTS_READY.load(Ordering::Acquire)
        && read_active_root() == CPU_ROOT_RW[current_cpu_id() as usize].load(Ordering::Acquire);
    let _guard = (!in_scope).then(PtWriteGuard::kernel);
    for (table, index, next) in [
        (recursive_l1_va(i), j, recursive_l2_va(i, j)),
        (recursive_l2_va(i, j), k, recursive_l3_va(i, j, k)),
    ] {
        // SAFETY: The heap owns this branch, and the parent is already
        // installed. Fresh child tables are zeroed before publication.
        let entry = unsafe { &mut table_mut_va(table)[index] };
        if *entry == 0 {
            let pa = phys::alloc_page_zeroed_tagged(phys::PageTag::PageTable)?;
            *entry = recursive_entry_rw(pa);
            publish_pt_store_barrier();
            flush_local_va(next);
        }
    }
    // SAFETY: Both levels now exist under the private heap branch.
    let entry = unsafe { &mut table_mut_va(recursive_l3_va(i, j, k))[n] };
    assert!(*entry == 0, "slab page already mapped");
    *entry = leaf;
    publish_pt_store_barrier();
    flush_local_va(va);
    Some(())
}

/// Fault-handler hook for the boot-time hardware R/O page-table verification probe.
/// Returns `Some(resume_pc)` only when `fault_va` matches the armed probe address and `is_write` is true.
pub fn try_handle_ro_probe_fault(fault_va: u64, is_write: bool) -> Option<u64> {
    let expected = PT_RO_PROBE_EXPECTED_VA.load(Ordering::Acquire);
    if expected != 0 && is_write && fault_va == expected {
        PT_RO_PROBE_EXPECTED_VA.store(0, Ordering::Release);
        PT_RO_PROBE_FAULTED.store(true, Ordering::Release);
        let resume = PT_RO_PROBE_RESUME_PC.load(Ordering::Acquire);
        if resume != 0 {
            return Some(resume);
        }
    }
    None
}

/// Verify recursive page-table mapping and (in debug mode) hardware RO write-fault enforcement at boot.
pub fn verify_boot_self_test() {
    let active_root = read_active_root();
    // SAFETY: Recursive slot 510 is mapped in the active root table.
    let self_entry = unsafe { table_ref_va(recursive_l0_va())[RECURSIVE_SELF_SLOT] };
    assert_eq!(
        self_entry & hw::ADDR_MASK,
        active_root,
        "Recursive L0[510] physical address mismatch!"
    );

    if DEBUG_PT_PROTECT {
        assert!(
            is_current_recursive_readonly(),
            "Debug mode requires recursive page tables to be Read-Only outside PtWriteGuard!"
        );

        // Hardware fault test: attempt a write to L0[0] via `recursive_l0_va()`
        // outside `PtWriteGuard` and assert that the MMU raises a write fault.
        let probe_va = recursive_l0_va();
        PT_RO_PROBE_FAULTED.store(false, Ordering::Release);
        PT_RO_PROBE_RESUME_PC.store(0, Ordering::Release);
        PT_RO_PROBE_EXPECTED_VA.store(probe_va, Ordering::Release);

        #[cfg(target_arch = "x86_64")]
        // SAFETY: Controlled fault-recovery probe targeting entry 0 (already 0) of active R/O L0.
        // The `#PF` handler on IST4 catches `cr2 == probe_va` and resumes execution at label `2:`.
        unsafe {
            asm!(
                "lea {resume}, [rip + 2f]",
                "mov [{slot}], {resume}",
                "mov qword ptr [{target}], 0",
                "2:",
                resume = out(reg) _,
                slot = in(reg) PT_RO_PROBE_RESUME_PC.as_ptr(),
                target = in(reg) probe_va,
                options(nostack),
            );
        }

        #[cfg(target_arch = "aarch64")]
        // SAFETY: Controlled fault-recovery probe targeting entry 0 (already 0) of active R/O TTBR1 L0.
        // The EL1 Data Abort handler catches `FAR == probe_va && WnR` and resumes at label `2:`.
        unsafe {
            asm!(
                "adr {resume}, 2f",
                "str {resume}, [{slot}]",
                "str xzr, [{target}]",
                "2:",
                resume = out(reg) _,
                slot = in(reg) PT_RO_PROBE_RESUME_PC.as_ptr(),
                target = in(reg) probe_va,
                options(nostack),
            );
        }

        PT_RO_PROBE_EXPECTED_VA.store(0, Ordering::Release);
        assert!(
            PT_RO_PROBE_FAULTED.load(Ordering::Acquire),
            "Hardware MMU did NOT fault on unauthorized write to R/O recursive page table!"
        );

        // Verify RAII R/O -> R/W -> R/O transition across `PtWriteGuard`.
        {
            let _g = PtWriteGuard::kernel();
            assert!(
                !is_current_recursive_readonly(),
                "Page tables must be R/W inside PtWriteGuard!"
            );
        }
        assert!(
            is_current_recursive_readonly(),
            "Page tables must return to R/O immediately after PtWriteGuard drops!"
        );

        crate::kprintln!(
            "[mm] Recursive PT mapping active (slots 510/509); debug hardware R/O write-fault probe PASSED"
        );
    } else {
        crate::kprintln!(
            "[mm] Recursive PT mapping active (slots 510/509; release mode)"
        );
    }
}
