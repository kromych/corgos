//! Published once on the BSP, before any address translation or console I/O.
use corgos_abi::{boot::BootInfo, layout::KernelLayout};
use spin::Once;

// SAFETY: These section boundaries are defined by build/kernel.lds.
unsafe extern "C" {
    static _kernel_start: u8;
    static _kernel_end: u8;
    static _text_start: u8;
    static _text_end: u8;
    static _data_start: u8;
}

static RUNNING: Once<KernelLayout> = Once::new();

pub(super) fn init(info: &BootInfo) {
    assert!(
        image_base() == info.layout.image && image_size() == info.kernel_size,
        "kernel image disagrees with boot layout"
    );
    RUNNING.call_once(|| info.layout);
}

#[inline]
pub fn get() -> &'static KernelLayout {
    RUNNING.get().expect("kernel layout not initialized")
}

#[inline]
pub fn phys_to_hhdm(pa: u64) -> u64 {
    get().phys_to_hhdm(pa)
}

#[inline]
pub fn hhdm_to_phys(va: u64) -> u64 {
    get().hhdm_to_phys(va)
}

pub fn image_base() -> u64 {
    core::ptr::addr_of!(_kernel_start) as u64
}

pub fn image_size() -> u64 {
    core::ptr::addr_of!(_kernel_end) as u64 - image_base()
}

pub fn image_rva(va: u64) -> Option<u64> {
    let text = core::ptr::addr_of!(_text_start) as u64..core::ptr::addr_of!(_text_end) as u64;
    text.contains(&va).then(|| va - image_base())
}

/// Verify the active tables including huge-page aliases and both BSP guards.
/// Diagnostics identify the failed invariant without exposing its address.
pub(super) fn verify(info: &BootInfo) {
    use crate::mm::virt::translate_kernel_va as lookup;
    use corgos_abi::vm::{VmPerms, PAGE_SIZE};
    let text_end = core::ptr::addr_of!(_text_end) as u64;
    let data = core::ptr::addr_of!(_data_start) as u64;
    let l = get();
    let access = VmPerms::READ | VmPerms::WRITE | VmPerms::EXEC | VmPerms::USER;
    for offset in (0..info.kernel_size).step_by(PAGE_SIZE) {
        let va = l.image + offset;
        let pa = info.kernel_phys_base + offset;
        let expected = if va < text_end {
            VmPerms::READ | VmPerms::EXEC
        } else if va < data {
            VmPerms::READ
        } else {
            VmPerms::READ | VmPerms::WRITE
        };
        let (addr, perms) = lookup(va).expect("missing kernel page");
        assert!(
            addr == pa && perms & access == expected,
            "kernel segment mismatch"
        );
        let (addr, perms) = lookup(l.phys_to_hhdm(pa)).expect("missing direct alias");
        assert!(
            addr == pa && perms & access == VmPerms::READ,
            "unsafe direct alias"
        );
        assert!(lookup(l.mmio + pa).is_none(), "unexpected MMIO alias");
    }
    assert!(
        lookup(l.percpu).is_none() && lookup(l.boot_stack_top()).is_none(),
        "boot stack guards"
    );
    crate::kprintln!(
        "[mm] Verified kernel segment permissions, direct aliases and boot stack guards"
    );
}
