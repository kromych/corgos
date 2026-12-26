//! Kernel-only ELF layout shared by the UEFI loader and the Live installer.

use crate::elf64::{Elf64, ElfError, PT_LOAD};
use crate::vm::{align_down, checked_align_up, VmPerms, KERNEL_IMAGE_BASE, PAGE_SIZE};

pub const MAX_KERNEL_SEGMENTS: usize = 16;

#[derive(Clone, Copy)]
pub struct KernelSegment<'a> {
    pub page_start: u64,
    pub page_end: u64,
    pub perms: VmPerms,
    pub vaddr: u64,
    pub data: &'a [u8],
}

pub struct KernelImage<'a> {
    pub entry: u64,
    pub start: u64,
    pub end: u64,
    segments: [KernelSegment<'a>; MAX_KERNEL_SEGMENTS],
    count: usize,
}

impl<'a> KernelImage<'a> {
    /// Validate before allocating the image or changing the installation target.
    /// Hardware enforces permissions per page. Even disjoint byte ranges must
    /// not share a page, as the second mapping would replace the first.
    pub fn parse(data: &'a [u8], machine: u16) -> Result<Self, ElfError> {
        let elf = Elf64::parse(data, machine)?;
        let mut image = Self {
            entry: elf.header().e_entry,
            start: u64::MAX,
            end: 0,
            segments: [KernelSegment {
                page_start: 0,
                page_end: 0,
                vaddr: 0,
                perms: VmPerms::empty(),
                data: &[],
            }; MAX_KERNEL_SEGMENTS],
            count: 0,
        };
        let mut executable_entry = false;
        for i in 0..elf.phdr_count() {
            let ph = elf.phdr(i)?;
            if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
                continue;
            }
            let perms = ph.vm_perms(false)?;
            // Both kernel page-table formats grant read access on every mapped page.
            if image.count == MAX_KERNEL_SEGMENTS || !perms.contains(VmPerms::READ) {
                return Err(ElfError::BadProgramHeader);
            }
            let page_start = align_down(ph.p_vaddr, PAGE_SIZE as u64);
            if page_start < KERNEL_IMAGE_BASE {
                return Err(ElfError::InvalidAddress);
            }
            let page_end = ph
                .p_vaddr
                .checked_add(ph.p_memsz)
                .and_then(|end| checked_align_up(end, PAGE_SIZE as u64))
                .ok_or(ElfError::InvalidAddress)?;
            if image
                .segments()
                .iter()
                .any(|prev| page_start < prev.page_end && prev.page_start < page_end)
            {
                return Err(ElfError::OverlappingSegments);
            }
            // ELF parsing already requires filesz <= memsz. The entry must be
            // backed by executable file bytes, excluding BSS and page padding.
            executable_entry |= perms.contains(VmPerms::EXEC)
                && (ph.p_vaddr..ph.p_vaddr + ph.p_filesz).contains(&image.entry);
            image.start = image.start.min(page_start);
            image.end = image.end.max(page_end);
            image.segments[image.count] = KernelSegment {
                page_start,
                page_end,
                perms,
                vaddr: ph.p_vaddr,
                data: elf.segment_bytes(&ph)?,
            };
            image.count += 1;
        }
        if !executable_entry {
            return Err(ElfError::InvalidAddress);
        }
        Ok(image)
    }

    pub fn segments(&self) -> &[KernelSegment<'a>] {
        &self.segments[..self.count]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf64::{EM_AARCH64, EM_X86_64, PF_R, PF_W, PF_X};
    use crate::vm::BOOT_STACK_VA_BASE;

    const BASE: u64 = KERNEL_IMAGE_BASE;
    const PAGE: u64 = PAGE_SIZE as u64;
    const RX: u32 = PF_R | PF_X;
    const RW: u32 = PF_R | PF_W;

    /// Four bytes of file content per PT_LOAD, with the rest zero-filled.
    fn make_elf(machine: u16, entry: u64, loads: &[(u64, u64, u32)]) -> Vec<u8> {
        let mut data = vec![0u8; 4096];
        data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        data[16..18].copy_from_slice(&2u16.to_le_bytes());
        data[18..20].copy_from_slice(&machine.to_le_bytes());
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[24..32].copy_from_slice(&entry.to_le_bytes());
        data[32..40].copy_from_slice(&64u64.to_le_bytes());
        data[52..54].copy_from_slice(&64u16.to_le_bytes());
        data[54..56].copy_from_slice(&56u16.to_le_bytes());
        data[56..58].copy_from_slice(&(loads.len() as u16).to_le_bytes());
        for (i, &(addr, size, flags)) in loads.iter().enumerate() {
            let at = 64 + i * 56;
            data[at..at + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            data[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
            data[at + 8..at + 16].copy_from_slice(&2048u64.to_le_bytes());
            data[at + 16..at + 24].copy_from_slice(&addr.to_le_bytes());
            data[at + 32..at + 40].copy_from_slice(&4u64.to_le_bytes());
            data[at + 40..at + 48].copy_from_slice(&size.to_le_bytes());
        }
        data[2048..2052].copy_from_slice(b"test");
        data
    }

    #[test]
    fn text_rodata_and_data_have_independent_kernel_permissions() {
        let loads = [
            (BASE, PAGE, RX),
            (BASE + PAGE, PAGE, PF_R),
            (BASE + 2 * PAGE, PAGE + 1, RW),
        ];
        for machine in [EM_X86_64, EM_AARCH64] {
            let data = make_elf(machine, BASE, &loads);
            let image = KernelImage::parse(&data, machine).unwrap();
            assert_eq!((image.start, image.end), (BASE, BASE + 4 * PAGE));
            let segs = image.segments();
            assert_eq!(segs[0].perms, VmPerms::READ | VmPerms::EXEC);
            assert_eq!(segs[1].perms, VmPerms::READ);
            assert_eq!(segs[2].perms, VmPerms::READ | VmPerms::WRITE);
            assert_eq!(segs[2].data, b"test");
        }
    }

    #[test]
    fn reject_page_sharing_regardless_of_header_order() {
        let text = (BASE, 64, RX);
        let data = (BASE + 64, 64, RW);
        for loads in [[text, data], [data, text]] {
            let bytes = make_elf(EM_X86_64, BASE, &loads);
            assert!(matches!(
                KernelImage::parse(&bytes, EM_X86_64),
                Err(ElfError::OverlappingSegments)
            ));
        }
    }

    #[test]
    fn entry_requires_file_backed_executable_code() {
        let loads = [(BASE, PAGE, RX), (BASE + PAGE, PAGE, RW)];
        for entry in [BASE + 4, BASE + PAGE, BASE + 2 * PAGE] {
            let data = make_elf(EM_AARCH64, entry, &loads);
            assert!(KernelImage::parse(&data, EM_AARCH64).is_err());
        }
    }

    #[test]
    fn reject_incompatible_flags_reserved_regions_and_wrapping_ranges() {
        for load in [
            (BASE, PAGE, RX | PF_W),
            (BASE, PAGE, PF_X),
            (BOOT_STACK_VA_BASE, PAGE, RX),
            (u64::MAX - PAGE + 1, PAGE, RX),
            (u64::MAX - PAGE + 1, 4, RX),
        ] {
            let data = make_elf(EM_X86_64, load.0, &[load]);
            assert!(KernelImage::parse(&data, EM_X86_64).is_err());
        }
    }
}
