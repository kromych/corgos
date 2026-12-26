//! Adversarial property checks for the production ELF64 loader (`corgos_elf_posix`).
//!
//! Exercises `plan_elf64_load` and `build_initial_stack_pages` against hostile
//! ELF64 images: W^X violations, overlapping `PT_LOAD` segments, `u64` address wraparound,
//! upper-half kernel VA targeting, user-stack guard collision, and non-executable entry points.

use corgos_abi::elf64::{ElfError, EM_X86_64, PF_R, PF_W, PF_X, PT_LOAD};
use corgos_abi::vm::{is_user_mappable_va, PAGE_SIZE, USER_STACK_GUARD_LOWER, USER_STACK_TOP};
use corgos_elf_posix::elf_loader::{
    build_initial_stack_pages, plan_elf64_load, ET_DYN, ET_EXEC, Layout,
};

fn build_synthetic_elf(e_type: u16, entry: u64, segs: &[(u32, u64, u64, u64)]) -> Vec<u8> {
    let phoff = 64u64;
    let phentsize = 56u16;
    let phnum = segs.len() as u16;
    let code_off = 0x1000usize;
    let mut img = vec![0u8; 0x3000];
    img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&e_type.to_le_bytes());
    img[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&entry.to_le_bytes());
    img[32..40].copy_from_slice(&phoff.to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&phentsize.to_le_bytes());
    img[56..58].copy_from_slice(&phnum.to_le_bytes());

    for (idx, &(flags, vaddr, filesz, memsz)) in segs.iter().enumerate() {
        let base = (phoff as usize) + idx * (phentsize as usize);
        img[base..base + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        img[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
        let off = code_off as u64 + vaddr % PAGE_SIZE as u64;
        img[base + 8..base + 16].copy_from_slice(&off.to_le_bytes());
        img[base + 16..base + 24].copy_from_slice(&vaddr.to_le_bytes());
        img[base + 24..base + 32].copy_from_slice(&vaddr.to_le_bytes());
        img[base + 32..base + 40].copy_from_slice(&filesz.to_le_bytes());
        img[base + 40..base + 48].copy_from_slice(&memsz.to_le_bytes());
        img[base + 48..base + 56].copy_from_slice(&(PAGE_SIZE as u64).to_le_bytes());
    }
    img
}

pub fn verify_adversarial_elf_loader() {
    // 1. Valid W^X ELF64 succeeds with disjoint user-mappable segments and 16-byte aligned SP.
    let good = build_synthetic_elf(
        ET_DYN,
        0x0040_0000,
        &[
            (PF_R | PF_X, 0x0040_0000, 0x100, 0x100),
            (PF_R | PF_W, 0x0040_2000, 0x100, 0x200),
        ],
    );
    let plan = plan_elf64_load(&good, None, EM_X86_64).expect("valid ELF must load");
    for seg in &plan.segments {
        assert!(seg.perms.is_valid());
        assert!(is_user_mappable_va(seg.va_start));
    }
    let fixed = build_synthetic_elf(ET_EXEC, 0x400000, &[(PF_R | PF_X, 0x400000, 16, 16)]);
    assert!(plan_elf64_load(&fixed, None, EM_X86_64).is_err());
    use corgos_abi::vm::{USER_STACK_PAGES, USER_MMAP_LIMIT};
    for value in [0, 1, 4095, 4096, u64::MAX] {
        let layout = Layout::random(|| value).aligned(plan.alignment);
        assert!(layout.image + (1 << 30) + layout.brk_gap < layout.interp);
        assert!(layout.interp + (1 << 30) < layout.config);
        assert!(layout.config < layout.ramdisk && layout.ramdisk < layout.mmap);
        assert!(layout.mmap < USER_MMAP_LIMIT);
        let bottom = layout.stack - (USER_STACK_PAGES * PAGE_SIZE) as u64;
        assert!(!is_user_mappable_va(bottom - 1));
        assert!(!is_user_mappable_va(layout.stack));
        for i in 0..USER_STACK_PAGES {
            assert!(is_user_mappable_va(bottom + (i * PAGE_SIZE) as u64));
        }
    }
    let args: Vec<String> = (0..64).map(|i| format!("--arg-{i}=value")).collect();
    let envs = vec![String::from("PATH=/usr/bin"), String::from("HOME=/")];
    let (stack_buf, sp) =
        build_initial_stack_pages(USER_STACK_TOP, 4, &args, &envs, &plan, [0x5Au8; 16]);
    assert_eq!(stack_buf.len(), 4 * PAGE_SIZE);
    assert_eq!(sp & 0xF, 0, "Initial SP MUST be 16-byte aligned!");

    // 2. Hostile W^X segment (RWX) rejected.
    let wx = build_synthetic_elf(ET_DYN, 0x0040_0000, &[(PF_R | PF_W | PF_X, 0x0040_0000, 0x10, 0x10)]);
    assert_eq!(plan_elf64_load(&wx, None, EM_X86_64).unwrap_err(), ElfError::WxSegment);

    // 3. Hostile overlapping RX + RW segments rejected (prevents W^X bypass by overlap).
    let overlap = build_synthetic_elf(
        ET_DYN,
        0x0040_0000,
        &[
            (PF_R | PF_X, 0x0040_0000, 0x100, 0x100),
            (PF_R | PF_W, 0x0040_0800, 0x100, 0x100),
        ],
    );
    assert_eq!(
        plan_elf64_load(&overlap, None, EM_X86_64).unwrap_err(),
        ElfError::OverlappingSegments
    );

    // 4. Hostile kernel-half VA rejected.
    let kern = build_synthetic_elf(
        ET_DYN,
        0xFFFF_8000_0000_0000,
        &[(PF_R | PF_X, 0xFFFF_8000_0000_0000, 0x10, 0x10)],
    );
    assert_eq!(
        plan_elf64_load(&kern, None, EM_X86_64).unwrap_err(),
        ElfError::InvalidAddress
    );

    // 5. Hostile u64 wraparound (`vaddr + memsz`) rejected.
    let wrap = build_synthetic_elf(
        ET_DYN,
        0xFFFF_FFFF_FFFF_F000,
        &[(PF_R | PF_X, 0xFFFF_FFFF_FFFF_F000, 0x10, 0x2000)],
    );
    assert_eq!(
        plan_elf64_load(&wrap, None, EM_X86_64).unwrap_err(),
        ElfError::InvalidAddress
    );

    // 6. Hostile segment colliding with user stack guard rejected.
    let guard = build_synthetic_elf(
        ET_DYN,
        USER_STACK_GUARD_LOWER,
        &[(PF_R | PF_X, USER_STACK_GUARD_LOWER, 0x10, 0x10)],
    );
    assert_eq!(
        plan_elf64_load(&guard, None, EM_X86_64).unwrap_err(),
        ElfError::InvalidAddress
    );

    // 7. Hostile entry point inside RW (non-executable) segment rejected.
    let bad_entry = build_synthetic_elf(
        ET_DYN,
        0x0040_2000,
        &[
            (PF_R | PF_X, 0x0040_0000, 0x10, 0x10),
            (PF_R | PF_W, 0x0040_2000, 0x10, 0x10),
        ],
    );
    assert_eq!(
        plan_elf64_load(&bad_entry, None, EM_X86_64).unwrap_err(),
        ElfError::InvalidAddress
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formal_adversarial_elf64_layout_and_stack_alignment() {
        verify_adversarial_elf_loader();
    }
}
