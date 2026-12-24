//! Boot-time ISA baseline verification:
//! - x86_64: requires x86-64-v3 (AVX, AVX2, `BMI1`, BMI2, `F16C`, `FMA`, LZCNT, `MOVBE`, POPCNT, `SSE4.2`, XSAVE).
//! - aarch64: requires ARMv8.4-A (LSE atomics, `DotProd`, `FlagM`, `RCPC2`, `DIT`, 4 KiB granule).

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct VerifiedCpuFeatures {
    pub lo: u64,
    pub hi: u64,
    pub has_1gib_pages: bool,
    pub pa_range_bits: u8,
}

#[cfg(target_arch = "x86_64")]
mod x64 {
    use super::VerifiedCpuFeatures;
    use core::arch::asm;

    fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
        let eax: u32;
        let ebx: u32;
        let ecx: u32;
        let edx: u32;
        // SAFETY: `cpuid` is side-effect free; `rbx` is preserved around the instruction.
        unsafe {
            asm!(
                "push rbx",
                "cpuid",
                "mov {ebx_out:e}, ebx",
                "pop rbx",
                inout("eax") leaf => eax,
                inout("ecx") subleaf => ecx,
                ebx_out = out(reg) ebx,
                lateout("edx") edx,
                options(preserves_flags),
            );
        }
        (eax, ebx, ecx, edx)
    }

    pub fn verify_isa() -> VerifiedCpuFeatures {
        let (max_leaf, b0, c0, d0) = cpuid(0, 0);
        let mut vendor = [0u8; 12];
        vendor[0..4].copy_from_slice(&b0.to_le_bytes());
        vendor[4..8].copy_from_slice(&d0.to_le_bytes());
        vendor[8..12].copy_from_slice(&c0.to_le_bytes());
        let vendor_str = core::str::from_utf8(&vendor).unwrap_or("Unknown");
        log::info!("Boot CPU vendor: {vendor_str}, max CPUID leaf={max_leaf:#x}");

        let (_, _, ecx1, edx1) = cpuid(1, 0);
        let (_, ebx7, ecx7, _) = if max_leaf >= 7 {
            cpuid(7, 0)
        } else {
            (0, 0, 0, 0)
        };
        let (max_ext, _, _, _) = cpuid(0x8000_0000, 0);
        let (_, _, ext_ecx1, ext_edx1) = if max_ext >= 0x8000_0001 {
            cpuid(0x8000_0001, 0)
        } else {
            (0, 0, 0, 0)
        };

        // Required x86-64 baseline feature bits (`x86-64-v2` when `feature = "x86_64_v2"` is set,
        // otherwise `x86-64-v3`).
        #[cfg(feature = "x86_64_v2")]
        const REQ_ECX1: u32 = (1 << 0) // `SSE3`
            | (1 << 9)  // `SSSE3`
            | (1 << 13) // `CX16`
            | (1 << 19) // `SSE4.1`
            | (1 << 20) // `SSE4.2`
            | (1 << 23) // `POPCNT`
            | (1 << 26); // `XSAVE`
        #[cfg(not(feature = "x86_64_v2"))]
        const REQ_ECX1: u32 = (1 << 0)
            | (1 << 9)
            | (1 << 12)
            | (1 << 13)
            | (1 << 19)
            | (1 << 20)
            | (1 << 22)
            | (1 << 23)
            | (1 << 26)
            | (1 << 28)
            | (1 << 29);

        #[cfg(feature = "x86_64_v2")]
        const REQ_EBX7: u32 = 0;
        #[cfg(not(feature = "x86_64_v2"))]
        const REQ_EBX7: u32 = (1 << 3) | (1 << 5) | (1 << 8);

        #[cfg(feature = "x86_64_v2")]
        const REQ_EXT_ECX1: u32 = 1 << 0; // `LAHF`/`SAHF`
        #[cfg(not(feature = "x86_64_v2"))]
        const REQ_EXT_ECX1: u32 = (1 << 0) | (1 << 5);

        // Extended leaf 0x80000001 `EDX`: `NX`(20), `LongMode`(29).
        const REQ_EXT_EDX1: u32 = (1 << 20) | (1 << 29);

        let missing_ecx1 = REQ_ECX1 & !ecx1;
        let missing_ebx7 = REQ_EBX7 & !ebx7;
        let missing_ext_ecx1 = REQ_EXT_ECX1 & !ext_ecx1;
        let missing_ext_edx1 = REQ_EXT_EDX1 & !ext_edx1;

        let isa_label = if cfg!(feature = "x86_64_v2") {
            "x86-64-v2"
        } else {
            "x86-64-v3"
        };

        if missing_ecx1 != 0
            || missing_ebx7 != 0
            || missing_ext_ecx1 != 0
            || missing_ext_edx1 != 0
        {
            panic!(
                "CPU does not meet {isa_label} requirement: missing ecx1={missing_ecx1:#x} ebx7={missing_ebx7:#x} ext_ecx1={missing_ext_ecx1:#x} ext_edx1={missing_ext_edx1:#x}"
            );
        }

        let has_1gib_pages = (ext_edx1 & (1 << 26)) != 0;
        let pa_bits = if max_ext >= 0x8000_0008 {
            (cpuid(0x8000_0008, 0).0 & 0xFF) as u8
        } else {
            39
        };
        let has_x2apic = (ecx1 & (1 << 21)) != 0;
        let has_smep = (ebx7 & (1 << 7)) != 0;
        let has_smap = (ebx7 & (1 << 20)) != 0;

        log::info!(
            "{isa_label} verified: 1GiB_pages={has_1gib_pages}, PA_bits={pa_bits}, x2APIC={has_x2apic}, SMEP={has_smep}, SMAP={has_smap}"
        );

        let lo = (ecx1 as u64) | ((edx1 as u64) << 32);
        let hi = (ebx7 as u64) | ((ecx7 as u64) << 32);
        VerifiedCpuFeatures {
            lo,
            hi,
            has_1gib_pages,
            pa_range_bits: pa_bits,
        }
    }
}

#[cfg(target_arch = "aarch64")]
mod arm64 {
    use super::VerifiedCpuFeatures;
    use core::arch::asm;

    #[inline]
    fn read_sysreg(val: &mut u64, which: u32) {
        // SAFETY: Bootloader executes at EL1; reading architectural AArch64 ID/CurrentEL registers is side-effect free.
        unsafe {
            match which {
                0 => asm!("mrs {}, CurrentEL", out(reg) *val, options(nomem, nostack)),
                1 => asm!("mrs {}, ID_AA64ISAR0_EL1", out(reg) *val, options(nomem, nostack)),
                2 => asm!("mrs {}, ID_AA64ISAR1_EL1", out(reg) *val, options(nomem, nostack)),
                3 => asm!("mrs {}, ID_AA64PFR0_EL1", out(reg) *val, options(nomem, nostack)),
                4 => asm!("mrs {}, ID_AA64MMFR0_EL1", out(reg) *val, options(nomem, nostack)),
                5 => asm!("mrs {}, ID_AA64MMFR1_EL1", out(reg) *val, options(nomem, nostack)),
                6 => asm!("mrs {}, MIDR_EL1", out(reg) *val, options(nomem, nostack)),
                _ => *val = 0,
            }
        }
    }

    pub fn verify_isa() -> VerifiedCpuFeatures {
        let mut current_el = 0u64;
        let mut isar0 = 0u64;
        let mut isar1 = 0u64;
        let mut pfr0 = 0u64;
        let mut mmfr0 = 0u64;
        let mut mmfr1 = 0u64;
        let mut midr = 0u64;

        read_sysreg(&mut current_el, 0);
        read_sysreg(&mut isar0, 1);
        read_sysreg(&mut isar1, 2);
        read_sysreg(&mut pfr0, 3);
        read_sysreg(&mut mmfr0, 4);
        read_sysreg(&mut mmfr1, 5);
        read_sysreg(&mut midr, 6);

        let el = (current_el >> 2) & 0x3;
        log::info!(
            "Boot CPU ARM64: CurrentEL=EL{el}, MIDR={midr:#016x}, ISAR0={isar0:#016x}, ISAR1={isar1:#016x}, PFR0={pfr0:#016x}, MMFR0={mmfr0:#016x}"
        );
        assert!(
            el == 1,
            "CorgOS expects UEFI handoff at EL1 (got EL{el})"
        );

        // ARMv8.4-A mandatory feature verification:
        let atomic = (isar0 >> 20) & 0xF; // LSE atomics (v8.1): >= 2
        let dp = (isar0 >> 44) & 0xF;     // DotProd (v8.2/v8.4): >= 1
        let ts = (isar0 >> 52) & 0xF;     // FlagM (v8.4): >= 1
        let lrcpc = (isar1 >> 20) & 0xF;  // RCPC2 (v8.4): >= 2
        let dit = (pfr0 >> 48) & 0xF;     // `DIT` (v8.4): >= 1
        let tgran4 = (mmfr0 >> 28) & 0xF; // 4 KiB granule supported: != 0xF
        let pan = (mmfr1 >> 20) & 0xF;    // PAN (v8.1): >= 1

        if atomic < 2 || dp < 1 || ts < 1 || lrcpc < 2 || dit < 1 || tgran4 == 0xF {
            panic!(
                "CPU does not meet ARMv8.4-A requirement! atomic={atomic} dp={dp} ts={ts} lrcpc={lrcpc} dit={dit} tgran4={tgran4}"
            );
        }

        let pa_code = (mmfr0 & 0xF) as u8;
        let pa_bits = match pa_code {
            0 => 32,
            1 => 36,
            2 => 40,
            3 => 42,
            4 => 44,
            5 => 48,
            6 => 52,
            _ => 48,
        };
        log::info!(
            "ARMv8.4-A verified: LSE={atomic}, DP={dp}, FlagM={ts}, RCPC2={lrcpc}, DIT={dit}, PAN={pan}, PA_bits={pa_bits}"
        );

        VerifiedCpuFeatures {
            lo: isar0,
            hi: isar1 | ((dit & 0xF) << 60),
            has_1gib_pages: true,
            pa_range_bits: pa_bits,
        }
    }
}

pub fn verify_boot_cpu() -> VerifiedCpuFeatures {
    #[cfg(target_arch = "x86_64")]
    {
        x64::verify_isa()
    }
    #[cfg(target_arch = "aarch64")]
    {
        arm64::verify_isa()
    }
}
