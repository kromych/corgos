//! Per-CPU GDT, TSS (with IST stacks), SYSCALL/SYSRET MSRs, GS_BASE, and x86-64-v3 XSAVE/AVX2 setup.

use crate::percpu::{CpuLocal, MAX_CPUS};
use core::arch::asm;
use core::arch::x86_64::{__cpuid, __cpuid_count};

/// Identify the BSP once, before any per-CPU log traffic. A hypervisor may
/// advertise a physical vendor while trapping the corresponding MSRs.
pub fn print_cpu_identity() {
    let id = __cpuid(0);
    let mut vendor = [0u8; 12];
    for (chunk, word) in vendor.as_chunks_mut::<4>().0.iter_mut().zip([id.ebx, id.edx, id.ecx]) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    let mut brand = [0u8; 48];
    if __cpuid(0x8000_0000).eax >= 0x8000_0004 {
        for (i, dst) in brand.as_chunks_mut::<16>().0.iter_mut().enumerate() {
            let leaf = __cpuid(0x8000_0002 + i as u32);
            for (chunk, word) in dst.as_chunks_mut::<4>().0.iter_mut().zip([leaf.eax, leaf.ebx, leaf.ecx, leaf.edx]) {
                chunk.copy_from_slice(&word.to_le_bytes());
            }
        }
    }
    let info = __cpuid(1);
    let signature = info.eax;
    let family = (signature >> 8) & 0xf;
    let revision = if info.ecx & (1 << 31) != 0 || info.edx & (1 << 5) == 0 {
        None
    } else {
        match &vendor {
            // IA32_BIOS_SIGN_ID is latched by CPUID.01H after clearing the MSR.
            b"GenuineIntel" if family == 6 || family == 15 => {
                wrmsr(0x8b, 0);
                let _ = __cpuid(1);
                Some((rdmsr(0x8b) >> 32) as u32)
            }
            // AMD exposes a read-only patch level in the low half instead.
            b"AuthenticAMD" if family == 15 => Some(rdmsr(0x8b) as u32),
            _ => None,
        }
    };
    let name = corgos_abi::boot::display_label(&brand);
    let name = if name.is_empty() { corgos_abi::boot::display_label(&vendor) } else { name };
    match revision {
        Some(rev) => crate::bootln!("[cpu] {name} CPUID={signature:#010x} microcode={rev:#010x}"),
        None => crate::bootln!("[cpu] {name} CPUID={signature:#010x} microcode=unavailable"),
    }
}

pub const MSR_EFER: u32 = 0xC000_0080;
pub const MSR_STAR: u32 = 0xC000_0081;
pub const MSR_LSTAR: u32 = 0xC000_0082;
pub const MSR_FMASK: u32 = 0xC000_0084;
pub const MSR_FS_BASE: u32 = 0xC000_0100;
pub const MSR_GS_BASE: u32 = 0xC000_0101;
pub const MSR_KERNEL_GS_BASE: u32 = 0xC000_0102;

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Tss64 {
    _res0: u32,
    rsp: [u64; 3],
    _res1: u64,
    ist: [u64; 7],
    _res2: u64,
    _res3: u16,
    iomap_base: u16,
}

impl Tss64 {
    const fn new() -> Self {
        Self {
            _res0: 0,
            rsp: [0; 3],
            _res1: 0,
            ist: [0; 7],
            _res2: 0,
            _res3: 0,
            iomap_base: core::mem::size_of::<Self>() as u16,
        }
    }
}

const FAULT_STACK_SIZE: usize = 16384; // 16 KiB per dedicated IST fault stack

#[repr(C, align(16))]
struct PerCpuGdt {
    entries: [u64; 8], // 0:null, 1:kcode, 2:kdata, 3:u32code, 4:udata, 5:u64code, 6-7:TSS
    tss: Tss64,
}

// Keep the zero-filled bootstrap stacks in BSS, separate from the initialized
// GDT and TSS descriptors. Each CPU switches to guarded stacks after paging setup.
#[repr(C, align(16))]
struct EarlyIstStacks {
    ist1_df_stack: [u8; FAULT_STACK_SIZE],    // IST1: #DF Double Fault
    ist2_nmi_stack: [u8; FAULT_STACK_SIZE],   // IST2: NMI
    ist3_mc_db_stack: [u8; FAULT_STACK_SIZE], // IST3: #MC Machine Check / #DB / #BP
    ist4_fault_stack: [u8; FAULT_STACK_SIZE], // IST4: #PF / #GP / #SS / sync CPU faults
}

impl PerCpuGdt {
    const fn new() -> Self {
        Self {
            entries: [
                0x0000_0000_0000_0000, // 0x00: null
                0x00AF_9A00_0000_FFFF, // 0x08: kernel 64-bit code
                0x00CF_9200_0000_FFFF, // 0x10: kernel data
                0x00CF_FA00_0000_FFFF, // 0x18: compat user code (STAR base)
                0x00CF_F200_0000_FFFF, // 0x20: user data (SYSRET SS = 0x23)
                0x00AF_FA00_0000_FFFF, // 0x28: user 64-bit code (SYSRET CS = 0x2B)
                0,                     // 0x30: TSS low
                0,                     // 0x38: TSS high
            ],
            tss: Tss64::new(),
        }
    }
}

#[repr(C, packed)]
struct DescriptorTablePtr {
    limit: u16,
    base: u64,
}

static mut CPU_GDTS: [PerCpuGdt; MAX_CPUS] = [const { PerCpuGdt::new() }; MAX_CPUS];
static mut EARLY_IST_STACKS: [EarlyIstStacks; MAX_CPUS] = [const {
    EarlyIstStacks {
        ist1_df_stack: [0; FAULT_STACK_SIZE],
        ist2_nmi_stack: [0; FAULT_STACK_SIZE],
        ist3_mc_db_stack: [0; FAULT_STACK_SIZE],
        ist4_fault_stack: [0; FAULT_STACK_SIZE],
    }
}; MAX_CPUS];

extern "C" {
    fn x64_syscall_entry();
}

#[inline]
pub fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: Executes in Ring 0 for architectural x86-64 MSRs without touching memory.
    unsafe {
        asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack));
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
pub fn wrmsr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    // SAFETY: Executes in Ring 0 to configure architectural x86-64 MSRs (GS/FS/SYSCALL/APIC).
    unsafe {
        asm!("wrmsr", in("ecx") msr, in("eax") lo, in("edx") hi, options(nomem, nostack));
    }
}

pub fn set_tss_rsp0(cpu_id: u32, rsp0: u64) {
    // SAFETY: Each CPU exclusively updates its own `CPU_GDTS[cpu_id]` slot.
    unsafe {
        CPU_GDTS[cpu_id as usize].tss.rsp[0] = rsp0;
    }
}

/// Upgrade this CPU's IST1..IST4 fault stacks from static BSS fallback stacks to dedicated
/// upper-half virtual slots with unmapped overflow and underflow guard pages.
pub fn upgrade_fault_stacks_guarded(cpu_id: u32) {
    use crate::mm::virt;
    use crate::percpu::cpu_by_id;
    use core::sync::atomic::Ordering;
    use corgos_abi::vm::FAULT_STACK_SLOT_BASE;

    const FAULT_PAGES: usize = 4; // 16 KiB per IST stack + 4 KiB overflow guard + 44 KiB underflow guard
    let base_slot = FAULT_STACK_SLOT_BASE + cpu_id * 4;
    let ist1 = virt::map_guarded_stack_slot(base_slot, FAULT_PAGES)
        .expect("OOM mapping guarded IST1 (#DF) stack");
    let ist2 = virt::map_guarded_stack_slot(base_slot + 1, FAULT_PAGES)
        .expect("OOM mapping guarded IST2 (NMI) stack");
    let ist3 = virt::map_guarded_stack_slot(base_slot + 2, FAULT_PAGES)
        .expect("OOM mapping guarded IST3 (#MC/#DB/#BP) stack");
    let ist4 = virt::map_guarded_stack_slot(base_slot + 3, FAULT_PAGES)
        .expect("OOM mapping guarded IST4 (#PF/#GP) stack");

    let irq = crate::arch::irq_save_disable();
    // SAFETY: Only `cpu_id` accesses `CPU_GDTS[cpu_id]` with IRQs disabled while updating its TSS IST pointers.
    unsafe {
        let g = &mut CPU_GDTS[cpu_id as usize];
        g.tss.ist[0] = ist1;
        g.tss.ist[1] = ist2;
        g.tss.ist[2] = ist3;
        g.tss.ist[3] = ist4;
    }
    let cpu_local = cpu_by_id(cpu_id);
    cpu_local.fault_stack_top.store(ist4, Ordering::Release);
    cpu_local.serror_stack_top.store(ist1, Ordering::Release);
    crate::arch::irq_restore(irq);
}

pub fn init_cpu(cpu_id: u32, cpu_local: &'static CpuLocal, kstack_top: u64) {
    let idx = cpu_id as usize;
    // SAFETY: Called once per CPU. Each CPU exclusively initializes its own GDT,
    // TSS and four disjoint, statically allocated IST stacks before lgdt/ltr.
    unsafe {
        let g = &mut CPU_GDTS[idx];
        let stacks = &mut EARLY_IST_STACKS[idx];
        g.tss.rsp[0] = kstack_top;
        let ist1_top = stacks.ist1_df_stack.as_mut_ptr_range().end as u64;
        let ist2_top = stacks.ist2_nmi_stack.as_mut_ptr_range().end as u64;
        let ist3_top = stacks.ist3_mc_db_stack.as_mut_ptr_range().end as u64;
        let ist4_top = stacks.ist4_fault_stack.as_mut_ptr_range().end as u64;
        g.tss.ist[0] = ist1_top;
        g.tss.ist[1] = ist2_top;
        g.tss.ist[2] = ist3_top;
        g.tss.ist[3] = ist4_top;
        cpu_local
            .fault_stack_top
            .store(ist4_top, core::sync::atomic::Ordering::Release);
        cpu_local
            .serror_stack_top
            .store(ist1_top, core::sync::atomic::Ordering::Release);

        let tss_addr = &g.tss as *const Tss64 as u64;
        let tss_limit = (core::mem::size_of::<Tss64>() - 1) as u64;
        let low = (tss_limit & 0xFFFF)
            | ((tss_addr & 0x00FF_FFFF) << 16)
            | (0x89u64 << 40) // Present, 64-bit available TSS
            | (((tss_limit >> 16) & 0xF) << 48)
            | (((tss_addr >> 24) & 0xFF) << 56);
        let high = tss_addr >> 32;
        g.entries[6] = low;
        g.entries[7] = high;

        let gdtr = DescriptorTablePtr {
            limit: (core::mem::size_of::<[u64; 8]>() - 1) as u16,
            base: g.entries.as_ptr() as u64,
        };
        asm!(
            "lgdt [{gdtr}]",
            "push 0x08",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            "mov ax, 0x10",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "xor ax, ax",
            "mov fs, ax",
            "mov gs, ax",
            "mov ax, 0x30",
            "ltr ax",
            gdtr = in(reg) &gdtr,
            out("rax") _,
        );
    }

    // Bind per-CPU GS_BASE (and clear KERNEL_GS_BASE for Ring-3 swapgs).
    let percpu_addr = cpu_local as *const CpuLocal as u64;
    wrmsr(MSR_GS_BASE, percpu_addr);
    wrmsr(MSR_KERNEL_GS_BASE, 0);
    crate::arch::x86_64::GS_BASE_READY.store(true, core::sync::atomic::Ordering::Release);

    // Probe CPUID for XSAVE/XSAVEOPT, AVX, SMEP, and SMAP.
    // Let the intrinsic preserve RBX. A separate inline-asm output can
    // alias RBX and lose the feature word when the old register is restored.
    let ecx1 = __cpuid(1).ecx;
    let ebx7 = __cpuid(7).ebx;
    let has_xsave = (ecx1 & (1 << 26)) != 0;
    let has_avx = has_xsave && (ecx1 & (1 << 28)) != 0;
    let has_smep = (ebx7 & (1 << 7)) != 0;
    let has_smap = (ebx7 & (1 << 20)) != 0;

    let (xcr0_bits, fp_mode, area_bytes) = if has_xsave {
        let xcr0_hw = __cpuid(0x0D).eax;
        let xsave_ext = __cpuid_count(0x0D, 1).eax;
        let desired = if has_avx { 7u32 } else { 3u32 }; // x87 | SSE [| AVX]
        let active = (desired & xcr0_hw) | 3;
        let mode = if (xsave_ext & 1) != 0 {
            crate::arch::x86_64::FP_MODE_XSAVEOPT
        } else {
            crate::arch::x86_64::FP_MODE_XSAVE
        };
        (active, mode, 576u32)
    } else {
        (3u32, crate::arch::x86_64::FP_MODE_FXSAVE, 512u32)
    };

    // SAFETY: Executes in Ring 0 during CPU init to enable WP, SMEP, SMAP, PGE, OSFXSR,
    // and (when CPUID advertises XSAVE) `OSXSAVE` + `XCR0`.
    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        cr0 &= !(1 << 2); // Clear `EM`
        cr0 |= (1 << 1) | (1 << 16); // `MP` | `WP`
        asm!("mov cr0, {}", in(reg) cr0, options(nostack));

        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        cr4 |= (1 << 7) | (1 << 9) | (1 << 10); // `PGE` | `OSFXSR` | `OSXMMEXCPT`
        if has_xsave {
            cr4 |= 1 << 18; // `OSXSAVE`
        }
        if has_smep {
            cr4 |= 1 << 20;
        }
        if has_smap {
            cr4 |= 1 << 21;
        }
        asm!("mov cr4, {}", in(reg) cr4, options(nostack));

        if has_xsave {
            // Enable x87 (bit 0) + SSE (bit 1) [+ AVX (bit 2) if supported] in XCR0.
            // Pin `xcr0_bits` to `esi` so it cannot alias `eax`/`ecx`/`edx` written by `xgetbv`.
            asm!(
                "xor ecx, ecx",
                "xgetbv",
                "or eax, esi",
                "xsetbv",
                in("esi") xcr0_bits,
                out("eax") _,
                out("ecx") _,
                out("edx") _,
                options(nomem, nostack),
            );
        }
    }

    // Read the architectural save-area byte size required for the now-active `XCR0` mask
    // (`CPUID.(EAX=0Dh,ECX=0):EBX`) and fall back to FXSAVE if it ever exceeds `FpState` (1024 B).
    let (final_mode, final_area) = if has_xsave {
        let req_bytes = __cpuid(0x0D).ebx;
        if req_bytes as usize <= core::mem::size_of::<crate::arch::x86_64::FpState>() {
            (fp_mode, req_bytes.max(area_bytes))
        } else {
            (crate::arch::x86_64::FP_MODE_FXSAVE, 512)
        }
    } else {
        (crate::arch::x86_64::FP_MODE_FXSAVE, 512)
    };
    crate::arch::x86_64::configure_fp_engine(final_mode, xcr0_bits, final_area);

    // Program IA32_PAT (MSR 0x277) so PAT1 (`PWT=1, PCD=0, PAT=0`) selects Write-Combining (`WC=0x01`)
    // while preserving PAT0=`WB(6)`, PAT2=`UC-(7)`, and PAT3=`UC(0)` for normal RAM and MMIO.
    const MSR_IA32_PAT: u32 = 0x0000_0277;
    wrmsr(MSR_IA32_PAT, 0x0007_0106_0007_0106);

    // Configure SYSCALL/SYSRET MSRs:
    // STAR[47:32] = 0x08 (Kernel CS=0x08, SS=0x10)
    // STAR[63:48] = 0x18 (`sysretq` SS=0x23, CS=0x2B)
    let efer = rdmsr(MSR_EFER) | (1 << 0) | (1 << 11); // `SCE` | `NXE`
    wrmsr(MSR_EFER, efer);
    wrmsr(MSR_STAR, (0x0018u64 << 48) | (0x0008u64 << 32));
    wrmsr(MSR_LSTAR, x64_syscall_entry as *const () as usize as u64);
    wrmsr(MSR_FMASK, (1 << 9) | (1 << 10)); // Mask `IF` and `DF` on SYSCALL entry

    // Configure bare-metal Intel power management (MONITOR/MWAIT deep C-states + HWP / EPB).
    // Never enable MWAIT or HWP under a hypervisor (`CPUID.01H:ECX[31] == 1`) so KVM/QEMU vCPUs
    // keep yielding via `HLT`.
    let is_hypervisor = (ecx1 & (1 << 31)) != 0;
    if !is_hypervisor {
        let max_leaf = __cpuid(0).eax;
        let has_monitor = (ecx1 & (1 << 3)) != 0;
        let mut arat = false;
        if max_leaf >= 6 {
            let thermal = __cpuid(6);
            arat = (thermal.eax & (1 << 2)) != 0;
            // Intel Hardware P-States (`IA32_PM_ENABLE` / `IA32_HWP_REQUEST`): autonomous
            // frequency scaling from lowest to highest with balanced-power EPP (`0x90`).
            if (thermal.eax & (1 << 7)) != 0 {
                const MSR_IA32_PM_ENABLE: u32 = 0x770;
                const MSR_IA32_HWP_CAPABILITIES: u32 = 0x771;
                const MSR_IA32_HWP_REQUEST: u32 = 0x774;
                wrmsr(MSR_IA32_PM_ENABLE, 1);
                let cap = rdmsr(MSR_IA32_HWP_CAPABILITIES);
                let highest = (cap & 0xFF) as u8;
                let lowest = ((cap >> 24) & 0xFF) as u8;
                if highest > 0 && lowest > 0 && lowest <= highest {
                    let epp: u64 = if (thermal.eax & (1 << 10)) != 0 { 0x90 } else { 0 };
                    let req = (lowest as u64) | ((highest as u64) << 8) | (epp << 24);
                    wrmsr(MSR_IA32_HWP_REQUEST, req);
                    if cpu_id == 0 {
                        crate::arch::x86_64::record_hwp_info(lowest, highest, epp as u8);
                    }
                }
            }
            // Energy-Performance Bias (`IA32_ENERGY_PERF_BIAS` 0..=15; 9 = balance-power).
            if (thermal.ecx & (1 << 3)) != 0 {
                const MSR_IA32_ENERGY_PERF_BIAS: u32 = 0x1B0;
                wrmsr(MSR_IA32_ENERGY_PERF_BIAS, 9);
            }
        }
        // Discover deepest safe MWAIT hardware C-state hint up to C8 (`0x40`) when ARAT keeps
        // the Local APIC timer ticking across deep package C-states.
        if has_monitor && arat && max_leaf >= 5 {
            let mwait = __cpuid(5);
            let mwait_ext_irq = (mwait.ecx & 0x3) == 0x3;
            if mwait_ext_irq {
                // CPUID.05H:EDX nibbles: [7:4]=C1(0x00), [11:8]=C2/C3(0x10), [15:12]=C6(0x20),
                // [19:16]=C7(0x30), [23:20]=C8(0x40). Cap at C8 to avoid BIOS-specific C9/C10
                // wake latencies while still achieving sub-watt Package C8 idle on Kaby Lake-R.
                let mut best_hint = 0u32;
                for (nibble, hint) in [
                    ((mwait.edx >> 20) & 0xF, 0x40u32),
                    ((mwait.edx >> 16) & 0xF, 0x30u32),
                    ((mwait.edx >> 12) & 0xF, 0x20u32),
                    ((mwait.edx >> 8) & 0xF, 0x10u32),
                ] {
                    if nibble > 0 {
                        best_hint = hint;
                        break;
                    }
                }
                if best_hint > 0 && cpu_id == 0 {
                    crate::arch::x86_64::configure_mwait_idle(true, best_hint);
                }
            }
        }
    }
}
