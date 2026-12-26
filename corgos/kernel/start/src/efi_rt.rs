//! Physical-mode UEFI Runtime Services bridge (`GetVariable`, `GetNextVariableName`,
//! `SetVariable`, `QueryVariableInfo`) without invoking `SetVirtualAddressMap`.
//!
//! Serializes firmware calls with local IRQs disabled, preserves the active thread's
//! FP/SIMD registers, switches temporarily to the 1:1 lower-4 GiB runtime page table
//! (`CR3` on `x86_64` or `TTBR0_EL1` on `aarch64`), marshals arguments through the
//! 8 KiB `<4 GiB` scratch page, and restores the kernel address space on return.

extern crate alloc;

use alloc::vec::Vec;
use crate::arch::{self, FpState};
use crate::sync::CheckedIrqMutex;
use core::sync::atomic::{AtomicU64, Ordering};
use corgos_abi::boot::BootInfo;
use corgos_abi::efi::{
    EfiVarStorageInfo, EFI_BUFFER_TOO_SMALL, EFI_INVALID_PARAMETER, EFI_SUCCESS, EFI_UNSUPPORTED,
    EFI_VAR_MAX_DATA_BYTES, EFI_VAR_MAX_NAME_BYTES,
};
use corgos_abi::vm::phys_to_hhdm;

const EFI_RT_SIG: u64 = 0x5652_4553_544E_5552; // "RUNTSERV"
const OFF_GET_VARIABLE: usize = 0x48;
const OFF_GET_NEXT_VAR_NAME: usize = 0x50;
const OFF_SET_VARIABLE: usize = 0x58;
const OFF_QUERY_VAR_INFO: usize = 0x80;

// Disjoint layout inside the 8 KiB (<4 GiB) `EFI_SCRATCH_PHYS` identity-mapped buffer:
const SCRATCH_NAME_OFF: usize = 0; // 512 B (up to 256 UTF-16 code units)
const SCRATCH_GUID_OFF: usize = 512; // 16 B
const SCRATCH_NAME_SIZE_OFF: usize = 528; // 8 B (usize)
const SCRATCH_DATA_SIZE_OFF: usize = 536; // 8 B (usize)
const SCRATCH_ATTRS_OFF: usize = 544; // 4 B (u32)
const SCRATCH_MAX_STOR_OFF: usize = 560; // 8 B (u64)
const SCRATCH_REM_STOR_OFF: usize = 568; // 8 B (u64)
const SCRATCH_MAX_VAR_OFF: usize = 576; // 8 B (u64)
const SCRATCH_DATA_OFF: usize = 1024; // 7168 B (`EFI_VAR_MAX_DATA_BYTES`)

static EFI_RT_SERVICES_PHYS: AtomicU64 = AtomicU64::new(0);
static EFI_RT_PT_PHYS: AtomicU64 = AtomicU64::new(0);
static EFI_SCRATCH_PHYS: AtomicU64 = AtomicU64::new(0);
static EFI_RT_LOCK: CheckedIrqMutex<()> = CheckedIrqMutex::new("EFI_RT", ());

pub fn init(boot_info: &BootInfo) {
    EFI_RT_SERVICES_PHYS.store(boot_info.efi_rt_services_phys, Ordering::Release);
    EFI_RT_PT_PHYS.store(boot_info.efi_rt_pt_phys, Ordering::Release);
    EFI_SCRATCH_PHYS.store(boot_info.efi_scratch_phys, Ordering::Release);
}

pub fn is_available() -> bool {
    let rt = EFI_RT_SERVICES_PHYS.load(Ordering::Acquire);
    let pt = EFI_RT_PT_PHYS.load(Ordering::Acquire);
    let sc = EFI_SCRATCH_PHYS.load(Ordering::Acquire);
    rt != 0 && pt != 0 && sc != 0 && rt < (4u64 << 30) && sc < (4u64 << 30)
}

fn read_rt_fn_addr(rt_phys: u64, offset: usize) -> Option<u64> {
    let rt_hhdm = phys_to_hhdm(rt_phys) as *const u64;
    // SAFETY: `rt_phys` points to the UEFI `EFI_RUNTIME_SERVICES` table preserved in reserved RAM.
    let (sig, fn_addr) = unsafe {
        (
            core::ptr::read_volatile(rt_hhdm),
            core::ptr::read_volatile(rt_hhdm.byte_add(offset)),
        )
    };
    if sig != EFI_RT_SIG || fn_addr == 0 || fn_addr >= (4u64 << 30) {
        None
    } else {
        Some(fn_addr)
    }
}

fn utf8_to_utf16_nul(name: &[u8], out: &mut [u16; 256]) -> Option<usize> {
    let s = core::str::from_utf8(name).ok()?;
    let mut n = 0usize;
    for ch in s.chars() {
        let mut enc = [0u16; 2];
        let units = ch.encode_utf16(&mut enc);
        if n + units.len() >= out.len() {
            return None;
        }
        for &u in &*units {
            out[n] = u;
            n += 1;
        }
    }
    out[n] = 0;
    Some(n)
}

fn utf16_nul_to_utf8(units: &[u16]) -> Vec<u8> {
    let len = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    let mut out = Vec::with_capacity(len);
    for ch in core::char::decode_utf16(units[..len].iter().copied()) {
        let c = ch.unwrap_or('\u{FFFD}');
        let mut buf = [0u8; 4];
        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }
    out
}

/// Execute `f(rt_phys, scratch_phys, scratch_hhdm)` while the 1:1 `<4 GiB` UEFI runtime
/// address map is active, local IRQs are masked, and FP/SIMD registers are preserved.
fn with_efi_rt_env<R>(
    f: impl FnOnce(u64, u64, *mut u8) -> R,
) -> Option<R> {
    let rt_phys = EFI_RT_SERVICES_PHYS.load(Ordering::Acquire);
    let rt_pt = EFI_RT_PT_PHYS.load(Ordering::Acquire);
    let scratch_phys = EFI_SCRATCH_PHYS.load(Ordering::Acquire);
    if rt_phys == 0
        || rt_pt == 0
        || scratch_phys == 0
        || rt_phys >= (4u64 << 30)
        || scratch_phys >= (4u64 << 30)
    {
        return None;
    }
    let scratch_hhdm = phys_to_hhdm(scratch_phys) as *mut u8;

    let irq = arch::irq_save_disable();
    let mut saved_fp = FpState::new_clean();
    // SAFETY: Local IRQs are disabled; saving FP/SIMD state protects userspace XMM/YMM/NEON
    // registers across UEFI Runtime Services execution.
    unsafe {
        arch::save_fp_state(&mut saved_fp as *mut FpState);
    }

    #[cfg(target_arch = "x86_64")]
    let res = {
        let old_cr3: u64;
        // SAFETY: Reading `cr3` in Ring 0 with interrupts disabled.
        unsafe {
            core::arch::asm!("mov {}, cr3", out(reg) old_cr3, options(nomem, nostack));
        }
        let cur_pml4_phys = old_cr3 & 0x000F_FFFF_FFFF_F000;
        // Sync live upper-half PML4 entries (kernel heap, guarded stacks, per-CPU mappings)
        // into `rt_pt` while preserving `rt_pt[0]` (the 1:1 lower 4 GiB UEFI identity map).
        // SAFETY: Both `cur_pml4_phys` and `rt_pt` are valid 4 KiB page tables mapped RW via HHDM
        // and caller holds `EFI_RT_LOCK` with interrupts disabled.
        unsafe {
            let src = phys_to_hhdm(cur_pml4_phys) as *const u64;
            let dst = phys_to_hhdm(rt_pt) as *mut u64;
            core::ptr::copy_nonoverlapping(src.add(256), dst.add(256), 256);
            core::arch::asm!("mov cr3, {}", in(reg) rt_pt, options(nostack));
        }
        let r = f(rt_phys, scratch_phys, scratch_hhdm);
        // SAFETY: Restoring the previous kernel/process `cr3` with interrupts disabled.
        unsafe {
            core::arch::asm!("mov cr3, {}", in(reg) old_cr3, options(nostack));
        }
        r
    };

    #[cfg(target_arch = "aarch64")]
    let res = {
        let old_ttbr0: u64;
        // SAFETY: Switching `TTBR0_EL1` to the 1:1 `<4 GiB` UEFI runtime table while `TTBR1_EL1`
        // keeps all upper-half kernel code/stacks mapped; IRQs are masked under `EFI_RT_LOCK`.
        unsafe {
            core::arch::asm!("mrs {}, TTBR0_EL1", out(reg) old_ttbr0, options(nomem, nostack));
            core::arch::asm!(
                "msr TTBR0_EL1, {rt}",
                "dsb ish",
                "tlbi vmalle1",
                "dsb ish",
                "isb",
                rt = in(reg) rt_pt,
                options(nostack),
            );
        }
        let r = f(rt_phys, scratch_phys, scratch_hhdm);
        // SAFETY: Restoring the prior `TTBR0_EL1` and flushing local TLB entries.
        unsafe {
            core::arch::asm!(
                "msr TTBR0_EL1, {old}",
                "dsb ish",
                "tlbi vmalle1",
                "dsb ish",
                "isb",
                old = in(reg) old_ttbr0,
                options(nostack),
            );
        }
        r
    };

    // SAFETY: Local IRQs remain disabled while restoring saved FP/SIMD register state.
    unsafe {
        arch::restore_fp_state(&saved_fp as *const FpState);
    }
    arch::irq_restore(irq);
    Some(res)
}

/// Call `EFI_RUNTIME_SERVICES.GetVariable`.
/// Returns `(efi_status, attributes, reported_size, payload_bytes)`.
pub fn get_variable(name_utf8: &[u8], guid: &[u8; 16], max_out: usize) -> (u64, u32, usize, Vec<u8>) {
    if name_utf8.is_empty() || name_utf8.len() > EFI_VAR_MAX_NAME_BYTES {
        return (EFI_INVALID_PARAMETER, 0, 0, Vec::new());
    }
    let mut name_u16 = [0u16; 256];
    let Some(u16_len) = utf8_to_utf16_nul(name_utf8, &mut name_u16) else {
        return (EFI_INVALID_PARAMETER, 0, 0, Vec::new());
    };
    let req_cap = max_out.min(EFI_VAR_MAX_DATA_BYTES);
    let _lk = EFI_RT_LOCK.lock();

    let Some(res) = with_efi_rt_env(|rt_phys, scratch_phys, scratch_hhdm| {
        let Some(fn_addr) = read_rt_fn_addr(rt_phys, OFF_GET_VARIABLE) else {
            return (EFI_UNSUPPORTED, 0, 0, Vec::new());
        };
        // SAFETY: Function pointer type matches UEFI `EFI_GET_VARIABLE` ABI (`efiapi`).
        type GetVarFn = unsafe extern "efiapi" fn(
            *const u16,
            *const [u8; 16],
            *mut u32,
            *mut usize,
            *mut u8,
        ) -> usize;
        // SAFETY: `fn_addr` was validated from `EFI_RUNTIME_SERVICES` (`+0x48`, `<4 GiB`).
        let get_var: GetVarFn = unsafe { core::mem::transmute(fn_addr as usize) };

        // SAFETY: Disjoint regions inside the 8 KiB identity-mapped `<4 GiB` scratch page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                name_u16.as_ptr() as *const u8,
                scratch_hhdm.add(SCRATCH_NAME_OFF),
                (u16_len + 1) * 2,
            );
            core::ptr::copy_nonoverlapping(guid.as_ptr(), scratch_hhdm.add(SCRATCH_GUID_OFF), 16);
            core::ptr::write_volatile(scratch_hhdm.add(SCRATCH_ATTRS_OFF) as *mut u32, 0);
            core::ptr::write_volatile(
                scratch_hhdm.add(SCRATCH_DATA_SIZE_OFF) as *mut usize,
                req_cap,
            );
            let status = get_var(
                (scratch_phys + SCRATCH_NAME_OFF as u64) as *const u16,
                (scratch_phys + SCRATCH_GUID_OFF as u64) as *const [u8; 16],
                (scratch_phys + SCRATCH_ATTRS_OFF as u64) as *mut u32,
                (scratch_phys + SCRATCH_DATA_SIZE_OFF as u64) as *mut usize,
                if req_cap > 0 {
                    (scratch_phys + SCRATCH_DATA_OFF as u64) as *mut u8
                } else {
                    core::ptr::null_mut()
                },
            ) as u64;
            let attrs = core::ptr::read_volatile(scratch_hhdm.add(SCRATCH_ATTRS_OFF) as *const u32);
            let out_len =
                core::ptr::read_volatile(scratch_hhdm.add(SCRATCH_DATA_SIZE_OFF) as *const usize);
            let mut data = Vec::new();
            if status == EFI_SUCCESS && out_len > 0 {
                let copy_len = out_len.min(req_cap);
                data.resize(copy_len, 0);
                core::ptr::copy_nonoverlapping(
                    scratch_hhdm.add(SCRATCH_DATA_OFF),
                    data.as_mut_ptr(),
                    copy_len,
                );
            }
            (status, attrs, out_len, data)
        }
    }) else {
        return (EFI_UNSUPPORTED, 0, 0, Vec::new());
    };
    res
}

/// Call `EFI_RUNTIME_SERVICES.GetNextVariableName`.
/// Pass empty `cur_name_utf8` to retrieve the first variable; pass the previous `(name, guid)`
/// to advance until `EFI_NOT_FOUND`.
pub fn get_next_variable_name(
    cur_name_utf8: &[u8],
    cur_guid: &[u8; 16],
) -> (u64, Vec<u8>, [u8; 16]) {
    let mut name_u16 = [0u16; 256];
    let Some(u16_len) = utf8_to_utf16_nul(cur_name_utf8, &mut name_u16) else {
        return (EFI_INVALID_PARAMETER, Vec::new(), [0; 16]);
    };
    let _lk = EFI_RT_LOCK.lock();

    let Some(res) = with_efi_rt_env(|rt_phys, scratch_phys, scratch_hhdm| {
        let Some(fn_addr) = read_rt_fn_addr(rt_phys, OFF_GET_NEXT_VAR_NAME) else {
            return (EFI_UNSUPPORTED, Vec::new(), [0; 16]);
        };
        // SAFETY: Function pointer type matches UEFI `EFI_GET_NEXT_VARIABLE_NAME` ABI (`efiapi`).
        type GetNextFn =
            unsafe extern "efiapi" fn(*mut usize, *mut u16, *mut [u8; 16]) -> usize;
        // SAFETY: `fn_addr` was validated from `EFI_RUNTIME_SERVICES` (`+0x50`, `<4 GiB`).
        let get_next: GetNextFn = unsafe { core::mem::transmute(fn_addr as usize) };

        // SAFETY: Disjoint regions inside the 8 KiB identity-mapped `<4 GiB` scratch page.
        unsafe {
            core::ptr::write_bytes(scratch_hhdm.add(SCRATCH_NAME_OFF), 0, 512);
            core::ptr::copy_nonoverlapping(
                name_u16.as_ptr() as *const u8,
                scratch_hhdm.add(SCRATCH_NAME_OFF),
                (u16_len + 1) * 2,
            );
            core::ptr::copy_nonoverlapping(
                cur_guid.as_ptr(),
                scratch_hhdm.add(SCRATCH_GUID_OFF),
                16,
            );
            core::ptr::write_volatile(scratch_hhdm.add(SCRATCH_NAME_SIZE_OFF) as *mut usize, 512);
            let status = get_next(
                (scratch_phys + SCRATCH_NAME_SIZE_OFF as u64) as *mut usize,
                (scratch_phys + SCRATCH_NAME_OFF as u64) as *mut u16,
                (scratch_phys + SCRATCH_GUID_OFF as u64) as *mut [u8; 16],
            ) as u64;
            if status != EFI_SUCCESS {
                return (status, Vec::new(), [0; 16]);
            }
            let mut next_u16 = [0u16; 256];
            core::ptr::copy_nonoverlapping(
                scratch_hhdm.add(SCRATCH_NAME_OFF),
                next_u16.as_mut_ptr() as *mut u8,
                512,
            );
            let mut next_guid = [0u8; 16];
            core::ptr::copy_nonoverlapping(
                scratch_hhdm.add(SCRATCH_GUID_OFF),
                next_guid.as_mut_ptr(),
                16,
            );
            (EFI_SUCCESS, utf16_nul_to_utf8(&next_u16), next_guid)
        }
    }) else {
        return (EFI_UNSUPPORTED, Vec::new(), [0; 16]);
    };
    res
}

/// Internal `SetVariable` helper shared by normal syscalls and panic-time crash archival.
fn set_variable_locked(name_utf8: &[u8], guid: &[u8; 16], attrs: u32, data: &[u8]) -> u64 {
    if name_utf8.is_empty() || name_utf8.len() > EFI_VAR_MAX_NAME_BYTES {
        return EFI_INVALID_PARAMETER;
    }
    if data.len() > EFI_VAR_MAX_DATA_BYTES {
        return EFI_BUFFER_TOO_SMALL;
    }
    let mut name_u16 = [0u16; 256];
    let Some(u16_len) = utf8_to_utf16_nul(name_utf8, &mut name_u16) else {
        return EFI_INVALID_PARAMETER;
    };

    with_efi_rt_env(|rt_phys, scratch_phys, scratch_hhdm| {
        let Some(fn_addr) = read_rt_fn_addr(rt_phys, OFF_SET_VARIABLE) else {
            return EFI_UNSUPPORTED;
        };
        // SAFETY: Function pointer type matches UEFI `EFI_SET_VARIABLE` ABI (`efiapi`).
        type SetVarFn =
            unsafe extern "efiapi" fn(*const u16, *const [u8; 16], u32, usize, *const u8) -> usize;
        // SAFETY: `fn_addr` was validated from `EFI_RUNTIME_SERVICES` (`+0x58`, `<4 GiB`).
        let set_var: SetVarFn = unsafe { core::mem::transmute(fn_addr as usize) };

        // SAFETY: Disjoint regions inside the 8 KiB identity-mapped `<4 GiB` scratch page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                name_u16.as_ptr() as *const u8,
                scratch_hhdm.add(SCRATCH_NAME_OFF),
                (u16_len + 1) * 2,
            );
            core::ptr::copy_nonoverlapping(guid.as_ptr(), scratch_hhdm.add(SCRATCH_GUID_OFF), 16);
            if !data.is_empty() {
                core::ptr::copy_nonoverlapping(
                    data.as_ptr(),
                    scratch_hhdm.add(SCRATCH_DATA_OFF),
                    data.len(),
                );
            }
            set_var(
                (scratch_phys + SCRATCH_NAME_OFF as u64) as *const u16,
                (scratch_phys + SCRATCH_GUID_OFF as u64) as *const [u8; 16],
                attrs,
                data.len(),
                if data.is_empty() {
                    core::ptr::null()
                } else {
                    (scratch_phys + SCRATCH_DATA_OFF as u64) as *const u8
                },
            ) as u64
        }
    })
    .unwrap_or(EFI_UNSUPPORTED)
}

/// Call `EFI_RUNTIME_SERVICES.SetVariable` (create, update, or delete when `data.is_empty()`).
pub fn set_variable(name_utf8: &[u8], guid: &[u8; 16], attrs: u32, data: &[u8]) -> u64 {
    let _lk = EFI_RT_LOCK.lock();
    set_variable_locked(name_utf8, guid, attrs, data)
}

/// Non-blocking panic-path wrapper used by `crash.rs` so panicking while `EFI_RT_LOCK` is held
/// skips NVRAM archival rather than deadlocking.
pub fn set_variable_panic_safe(name_utf8: &[u8], guid: &[u8; 16], attrs: u32, data: &[u8]) -> u64 {
    let Some(_lk) = EFI_RT_LOCK.try_lock() else {
        return EFI_UNSUPPORTED;
    };
    set_variable_locked(name_utf8, guid, attrs, data)
}

/// Call `EFI_RUNTIME_SERVICES.QueryVariableInfo` for attribute mask `attributes`.
pub fn query_variable_info(attributes: u32) -> EfiVarStorageInfo {
    let _lk = EFI_RT_LOCK.lock();
    let Some(info) = with_efi_rt_env(|rt_phys, scratch_phys, scratch_hhdm| {
        let Some(fn_addr) = read_rt_fn_addr(rt_phys, OFF_QUERY_VAR_INFO) else {
            return EfiVarStorageInfo {
                attributes,
                supported: 0,
                efi_status: EFI_UNSUPPORTED,
                ..EfiVarStorageInfo::default()
            };
        };
        // SAFETY: Function pointer type matches UEFI `EFI_QUERY_VARIABLE_INFO` ABI (`efiapi`).
        type QueryInfoFn =
            unsafe extern "efiapi" fn(u32, *mut u64, *mut u64, *mut u64) -> usize;
        // SAFETY: `fn_addr` was validated from `EFI_RUNTIME_SERVICES` (`+0x80`, `<4 GiB`).
        let query_fn: QueryInfoFn = unsafe { core::mem::transmute(fn_addr as usize) };

        // SAFETY: Disjoint 8-byte slots inside the 8 KiB identity-mapped `<4 GiB` scratch page.
        unsafe {
            core::ptr::write_volatile(scratch_hhdm.add(SCRATCH_MAX_STOR_OFF) as *mut u64, 0);
            core::ptr::write_volatile(scratch_hhdm.add(SCRATCH_REM_STOR_OFF) as *mut u64, 0);
            core::ptr::write_volatile(scratch_hhdm.add(SCRATCH_MAX_VAR_OFF) as *mut u64, 0);
            let status = query_fn(
                attributes,
                (scratch_phys + SCRATCH_MAX_STOR_OFF as u64) as *mut u64,
                (scratch_phys + SCRATCH_REM_STOR_OFF as u64) as *mut u64,
                (scratch_phys + SCRATCH_MAX_VAR_OFF as u64) as *mut u64,
            ) as u64;
            EfiVarStorageInfo {
                attributes,
                supported: if status == EFI_SUCCESS { 1 } else { 0 },
                max_storage_bytes: core::ptr::read_volatile(
                    scratch_hhdm.add(SCRATCH_MAX_STOR_OFF) as *const u64,
                ),
                remaining_storage_bytes: core::ptr::read_volatile(
                    scratch_hhdm.add(SCRATCH_REM_STOR_OFF) as *const u64,
                ),
                max_variable_bytes: core::ptr::read_volatile(
                    scratch_hhdm.add(SCRATCH_MAX_VAR_OFF) as *const u64,
                ),
                efi_status: status,
            }
        }
    }) else {
        return EfiVarStorageInfo {
            attributes,
            supported: 0,
            efi_status: EFI_UNSUPPORTED,
            ..EfiVarStorageInfo::default()
        };
    };
    info
}
