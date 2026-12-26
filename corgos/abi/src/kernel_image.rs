//! Static kernel PIE contract shared by the UEFI loader and the Live installer.
//!
//! Validate every segment and relocation against the original ELF before
//! allocating or writing the image. Only image-relative offsets escape parsing.

use crate::elf64::{
    Elf64, Elf64Phdr, ElfError, EM_AARCH64, EM_X86_64, PF_R, PF_W, PF_X, PT_DYNAMIC, PT_LOAD,
};
use crate::layout::{valid_image_base, MAX_IMAGE_SIZE};
use crate::vm::{checked_align_up, VmPerms, KERNEL_IMAGE_BASE as BASE, PAGE_SIZE};

const PAGE: u64 = PAGE_SIZE as u64;
const ET_DYN: u16 = 3;
const LOAD_FLAGS: [u32; 3] = [PF_R | PF_X, PF_R, PF_R | PF_W];
pub const MAX_KERNEL_SEGMENTS: usize = LOAD_FLAGS.len();
const R_X86_64_RELATIVE: u64 = 8;
const R_AARCH64_RELATIVE: u64 = 1027;
const RELA_SIZE: usize = 24;
const MAX_RELOCATIONS: u64 = 1 << 18;

#[derive(Clone, Copy)]
pub struct KernelSegment<'a> {
    pub offset: u64,
    pub page_count: u64,
    pub perms: VmPerms,
    data: &'a [u8],
}

pub struct KernelImage<'a> {
    entry_offset: u64,
    size: u64,
    segments: [KernelSegment<'a>; MAX_KERNEL_SEGMENTS],
    rela: &'a [u8],
}

impl<'a> KernelImage<'a> {
    /// Accept exactly the RX, R, RW and nested PT_DYNAMIC emitted by kernel.lds.
    pub fn parse(data: &'a [u8], machine: u16) -> Result<Self, ElfError> {
        let elf = Elf64::parse(data, machine)?;
        let relative = match machine {
            EM_X86_64 => R_X86_64_RELATIVE,
            EM_AARCH64 => R_AARCH64_RELATIVE,
            _ => return Err(ElfError::WrongMachine),
        };
        let h = elf.header();
        if h.e_type != ET_DYN
            || h.e_version != 1
            || data[6] != 1
            || h.e_flags != 0
            || h.e_ehsize != 64
            || h.e_phoff != 64
            || h.e_phentsize != 56
            || h.e_phnum != 4
        {
            return Err(ElfError::BadProgramHeader);
        }
        let loads = [elf.phdr(0)?, elf.phdr(1)?, elf.phdr(2)?];
        let mut segments = [KernelSegment {
            offset: 0,
            page_count: 0,
            perms: VmPerms::empty(),
            data: &[],
        }; MAX_KERNEL_SEGMENTS];
        let mut next_va = BASE;
        let mut file_end = PAGE;
        for (i, ph) in loads.iter().enumerate() {
            let perms = ph.vm_perms(false)?;
            if ph.p_type != PT_LOAD
                || ph.p_flags != LOAD_FLAGS[i]
                || ph.p_filesz == 0
                || (i != 2 && ph.p_filesz != ph.p_memsz)
                || ph.p_paddr != ph.p_vaddr
                || !ph.p_align.is_power_of_two()
                || !(PAGE..=65536).contains(&ph.p_align)
                || !ph.p_offset.is_multiple_of(PAGE)
                || ph.p_offset % ph.p_align != ph.p_vaddr % ph.p_align
            {
                return Err(ElfError::BadProgramHeader);
            }
            if ph.p_vaddr < next_va || ph.p_offset < file_end {
                return Err(ElfError::OverlappingSegments);
            }
            if ph.p_vaddr != next_va {
                return Err(ElfError::InvalidAddress);
            }
            next_va = ph
                .p_vaddr
                .checked_add(ph.p_memsz)
                .and_then(|end| checked_align_up(end, PAGE))
                .filter(|&end| end - BASE <= MAX_IMAGE_SIZE)
                .ok_or(ElfError::InvalidAddress)?;
            // Elf64 bounds-checks both file size and file range of each PT_LOAD.
            file_end = ph.p_offset + ph.p_filesz;
            segments[i] = KernelSegment {
                offset: ph.p_vaddr - BASE,
                page_count: (next_va - ph.p_vaddr) / PAGE,
                perms,
                data: elf.segment_bytes(ph)?,
            };
        }
        if !(BASE..BASE + loads[0].p_filesz).contains(&h.e_entry)
            || (machine == EM_AARCH64 && !h.e_entry.is_multiple_of(4))
        {
            return Err(ElfError::InvalidAddress);
        }

        let dynamic = elf.phdr(3)?;
        let rela = relocation_table(&loads[1], segments[1].data, &dynamic)?;
        // The read-only tail after .dynamic holds .data.rel.ro and the GOT.
        // Never patch text, the initrd, relocation metadata, holes or BSS.
        let mut next_target = dynamic.p_vaddr + dynamic.p_filesz;
        for (target, info, addend) in relocations(rela) {
            if info != relative || target < next_target || !target.is_multiple_of(8) {
                return Err(ElfError::BadProgramHeader);
            }
            let end = target.checked_add(8).ok_or(ElfError::InvalidAddress)?;
            // The linker emits _kernel_end as the exclusive upper bound,
            // exactly one byte beyond the last mapped page.
            let image_end = addend == next_va && next_va == loads[2].p_vaddr + loads[2].p_memsz;
            if !loads[1..]
                .iter()
                .any(|ph| target >= ph.p_vaddr && end <= ph.p_vaddr + ph.p_filesz)
                || (!image_end
                    && !loads
                        .iter()
                        .any(|ph| (ph.p_vaddr..ph.p_vaddr + ph.p_memsz).contains(&addend)))
            {
                return Err(ElfError::InvalidAddress);
            }
            next_target = end;
        }
        Ok(Self {
            entry_offset: h.e_entry - BASE,
            size: next_va - BASE,
            segments,
            rela,
        })
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn segments(&self) -> &[KernelSegment<'a>] {
        &self.segments
    }

    pub fn relocation_count(&self) -> usize {
        self.rela.len() / RELA_SIZE
    }

    /// Populate private pages before mapping them with their final permissions.
    /// A negative slide is normal. Subtract link-time addresses first so that
    /// neither the slide nor the signed RELA addend requires wrapping arithmetic.
    pub fn load_into(&self, base: u64, memory: &mut [u8]) -> Result<u64, ElfError> {
        if !valid_image_base(base) || base.checked_add(self.size).is_none() {
            return Err(ElfError::InvalidAddress);
        }
        if memory.len() as u64 != self.size {
            return Err(ElfError::SegmentOutOfBounds);
        }
        memory.fill(0);
        for seg in &self.segments {
            let start = seg.offset as usize;
            memory[start..start + seg.data.len()].copy_from_slice(seg.data);
        }
        for (target, _, addend) in relocations(self.rela) {
            let start = (target - BASE) as usize;
            let value = base + (addend - BASE);
            memory[start..start + 8].copy_from_slice(&value.to_le_bytes());
        }
        Ok(base + self.entry_offset)
    }
}

fn relocations(table: &[u8]) -> impl Iterator<Item = (u64, u64, u64)> + '_ {
    table.as_chunks::<RELA_SIZE>().0.iter().map(|row| {
        let (words, _) = row.as_chunks::<8>();
        (
            u64::from_le_bytes(words[0]),
            u64::from_le_bytes(words[1]),
            u64::from_le_bytes(words[2]),
        )
    })
}

fn relocation_table<'a>(
    ro: &Elf64Phdr,
    bytes: &'a [u8],
    dynamic: &Elf64Phdr,
) -> Result<&'a [u8], ElfError> {
    let bad = ElfError::BadProgramHeader;
    let start = dynamic.p_vaddr.checked_sub(ro.p_vaddr).ok_or(bad)?;
    if dynamic.p_type != PT_DYNAMIC
        || dynamic.p_flags != PF_R
        || dynamic.p_paddr != dynamic.p_vaddr
        || dynamic.p_align != 8
        || !start.is_multiple_of(8)
        || start > ro.p_filesz
        || dynamic.p_offset != ro.p_offset + start
        || dynamic.p_filesz != dynamic.p_memsz
        || dynamic.p_filesz > ro.p_filesz - start
        || !dynamic.p_filesz.is_multiple_of(16)
        || !(16..=PAGE).contains(&dynamic.p_filesz)
    {
        return Err(bad);
    }
    let table = &bytes[start as usize..(start + dynamic.p_filesz) as usize];
    let (tags, terminator) = table.split_last_chunk::<16>().ok_or(bad)?;
    if *terminator != [0; 16] {
        return Err(bad);
    }

    // Only static PIE metadata. No interpreter, dependencies, symbol lookups,
    // text relocations or alternate relocation formats are supported.
    const DT_RELA: u64 = 7;
    const DT_RELASZ: u64 = 8;
    const DT_RELAENT: u64 = 9;
    const DT_RELACOUNT: u64 = 0x6fff_fff9;
    const DT_FLAGS_1: u64 = 0x6fff_fffb;
    const DF_1_PIE: u64 = 0x0800_0000;
    const DT_GNU_HASH: u64 = 0x6fff_fef5;
    const TAGS: [u64; 13] = [
        DT_RELA,
        DT_RELASZ,
        DT_RELAENT,
        DT_RELACOUNT,
        DT_FLAGS_1,
        4,
        5,
        6,
        DT_GNU_HASH,
        10,
        11,
        21,
        30,
    ];
    let mut values = [None; TAGS.len()];
    for row in tags.as_chunks::<16>().0 {
        let (words, _) = row.as_chunks::<8>();
        let tag = u64::from_le_bytes(words[0]);
        let val = u64::from_le_bytes(words[1]);
        let index = TAGS.iter().position(|&t| t == tag).ok_or(bad)?;
        if values[index].replace(val).is_some() {
            return Err(bad);
        }
        match tag {
            DT_RELA | DT_RELASZ | DT_RELACOUNT => (),
            DT_RELAENT if val == RELA_SIZE as u64 => (),
            DT_FLAGS_1 if val & !1 == DF_1_PIE => (), // optional DF_1_NOW
            30 if val == 8 => (),                     // DF_BIND_NOW
            21 if val == 0 => (),                     // DT_DEBUG
            10 if val == 1 => (),                     // empty string table
            11 if val == 24 => (),                    // ELF64 symbol size
            // DT_HASH, DT_STRTAB, DT_SYMTAB and DT_GNU_HASH are never dereferenced.
            4 | 5 | 6 | DT_GNU_HASH if (ro.p_vaddr..dynamic.p_vaddr).contains(&val) => (),
            _ => return Err(bad),
        }
    }
    let [Some(rela), Some(size), Some(_), Some(count), Some(_), ..] = values else {
        return Err(bad);
    };
    if !(1..=MAX_RELOCATIONS).contains(&count)
        || size != count * RELA_SIZE as u64
        || rela < ro.p_vaddr
        || rela.checked_add(size) != Some(dynamic.p_vaddr)
    {
        return Err(bad);
    }
    Ok(&bytes[(rela - ro.p_vaddr) as usize..start as usize])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::IMAGE_MIN;

    const TEXT: usize = 64;
    const RO: usize = TEXT + 56;
    const RW: usize = RO + 56;
    const DYN: usize = RW + 56;
    const RELA: usize = 2 * PAGE_SIZE + 48;
    const TAGS: usize = RELA + 2 * RELA_SIZE;
    const RELRO: u64 = BASE + PAGE + 216;
    const DATA: u64 = BASE + 2 * PAGE;

    fn put(data: &mut [u8], at: usize, value: u64) {
        data[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    // One pointer in each of .data.rel.ro and .data, referring to code and BSS.
    fn pie(machine: u16) -> Vec<u8> {
        let mut elf = vec![0; 3 * PAGE_SIZE + 16];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        elf[18..20].copy_from_slice(&machine.to_le_bytes());
        elf[20] = 1;
        put(&mut elf, 24, BASE + 4);
        put(&mut elf, 32, 64);
        elf[52] = 64;
        elf[54] = 56;
        elf[56] = 4;
        for (at, kind, flags, offset, size, mem, align) in [
            (TEXT, PT_LOAD, PF_R | PF_X, PAGE, 16, 16, PAGE),
            (RO, PT_LOAD, PF_R, 2 * PAGE, 256, 256, PAGE),
            (RW, PT_LOAD, PF_R | PF_W, 3 * PAGE, 16, PAGE + 1, PAGE),
            (DYN, PT_DYNAMIC, PF_R, TAGS as u64, 112, 112, 8),
        ] {
            let va = BASE + offset - PAGE;
            elf[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            elf[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
            for (i, value) in [offset, va, va, size, mem, align].into_iter().enumerate() {
                put(&mut elf, at + 8 + i * 8, value);
            }
        }
        elf[PAGE_SIZE..PAGE_SIZE + 4].copy_from_slice(b"code");
        let info = if machine == EM_X86_64 {
            R_X86_64_RELATIVE
        } else {
            R_AARCH64_RELATIVE
        };
        for (i, value) in [RELRO, info, BASE + 4, DATA + 8, info, DATA + PAGE]
            .into_iter()
            .enumerate()
        {
            put(&mut elf, RELA + i * 8, value);
        }
        for (i, (tag, value)) in [
            (7, BASE + PAGE + 48),
            (8, 48),
            (9, 24),
            (0x6fff_fff9, 2),
            (0x6fff_fffb, 0x0800_0000),
            (21, 0),
            (0, 0),
        ]
        .into_iter()
        .enumerate()
        {
            put(&mut elf, TAGS + i * 16, tag);
            put(&mut elf, TAGS + i * 16 + 8, value);
        }
        elf
    }

    #[test]
    fn relocate_at_both_extremes_preserving_permissions_and_zero_fill() {
        for machine in [EM_X86_64, EM_AARCH64] {
            let elf = pie(machine);
            let image = KernelImage::parse(&elf, machine).unwrap();
            assert_eq!(image.size(), 4 * PAGE);
            let segs = image.segments();
            assert_eq!(segs[0].perms, VmPerms::READ | VmPerms::EXEC);
            assert_eq!(segs[1].perms, VmPerms::READ);
            assert_eq!(segs[2].perms, VmPerms::READ | VmPerms::WRITE);
            assert_eq!(segs[2].page_count, 2);
            assert_eq!(image.relocation_count(), 2);
            for base in [IMAGE_MIN, BASE - MAX_IMAGE_SIZE] {
                let mut mem = vec![0xff; image.size() as usize];
                assert_eq!(image.load_into(base, &mut mem), Ok(base + 4));
                assert_eq!(&mem[..4], b"code");
                assert_eq!(
                    &mem[PAGE_SIZE + 216..PAGE_SIZE + 224],
                    &(base + 4).to_le_bytes()
                );
                assert_eq!(
                    &mem[2 * PAGE_SIZE + 8..2 * PAGE_SIZE + 16],
                    &(base + 3 * PAGE).to_le_bytes()
                );
                assert!(mem[2 * PAGE_SIZE + 16..].iter().all(|&b| b == 0));
                assert_eq!(
                    &mem[TAGS - PAGE_SIZE..TAGS - PAGE_SIZE + 112],
                    &elf[TAGS..TAGS + 112]
                );
            }
        }
    }

    #[test]
    fn reject_invalid_placement_before_any_write() {
        let elf = pie(EM_X86_64);
        let image = KernelImage::parse(&elf, EM_X86_64).unwrap();
        let mut mem = vec![0xaa; image.size() as usize];
        for base in [0, IMAGE_MIN - PAGE, IMAGE_MIN + PAGE, BASE, u64::MAX] {
            assert!(image.load_into(base, &mut mem).is_err());
        }
        assert!(image.load_into(IMAGE_MIN, &mut mem[1..]).is_err());
        assert!(mem.iter().all(|&b| b == 0xaa));
    }

    #[test]
    fn single_bit_metadata_changes_cannot_redirect_writes_into_code() {
        for machine in [EM_X86_64, EM_AARCH64] {
            let mut elf = pie(machine);
            let mut dest = vec![0; 4 * PAGE_SIZE];
            for i in (0..DYN + 56).chain(RELA..TAGS + 112) {
                for bit in 0..8 {
                    elf[i] ^= 1 << bit;
                    if let Ok(image) = KernelImage::parse(&elf, machine) {
                        dest.fill(0xaa);
                        // Never allocate according to a mutated BSS size.
                        if image.size() != dest.len() as u64 {
                            assert!(image.load_into(IMAGE_MIN, &mut dest).is_err());
                            assert!(dest.iter().all(|&b| b == 0xaa));
                        } else {
                            image.load_into(IMAGE_MIN, &mut dest).unwrap();
                            assert_eq!(&dest[..16], &elf[PAGE_SIZE..PAGE_SIZE + 16]);
                        }
                    }
                    elf[i] ^= 1 << bit;
                }
            }
        }
    }

    fn reject_edits(edits: &[(usize, u64)]) {
        for &(offset, value) in edits {
            let mut elf = pie(EM_X86_64);
            put(&mut elf, offset, value);
            assert!(
                KernelImage::parse(&elf, EM_X86_64).is_err(),
                "accepted edit at {offset}: {value}"
            );
        }
    }

    #[test]
    fn require_exact_nonoverlapping_loads_and_file_backed_entry() {
        for (at, val) in [
            (16, 2),
            (56, 3),
            (TEXT + 4, 7),
            (TEXT + 4, 1),
            (RO + 4, 6),
            (RW + 4, 4),
            (DYN, 3),
        ] {
            let mut elf = pie(EM_X86_64);
            elf[at] = val;
            assert!(KernelImage::parse(&elf, EM_X86_64).is_err());
        }
        reject_edits(&[
            (24, BASE + 16),
            (24, BASE + PAGE),
            (24, DATA),
            (TEXT + 48, 8),
            (RO + 8, PAGE),
            (RW + 8, u64::MAX),
            (RW + 40, u64::MAX),
            (RW + 40, MAX_IMAGE_SIZE),
        ]);
        let mut elf = pie(EM_AARCH64);
        put(&mut elf, 24, BASE + 1);
        assert!(KernelImage::parse(&elf, EM_AARCH64).is_err());
        let mut elf = pie(EM_X86_64);
        for offset in [16, 24] {
            put(&mut elf, RO + offset, BASE);
        }
        assert!(matches!(
            KernelImage::parse(&elf, EM_X86_64),
            Err(ElfError::OverlappingSegments)
        ));
        let elf = pie(EM_X86_64);
        for len in 0..elf.len() {
            assert!(KernelImage::parse(&elf[..len], EM_X86_64).is_err());
        }
    }

    #[test]
    fn require_bounded_unambiguous_dynamic_metadata() {
        reject_edits(&[
            (DYN + 8, TAGS as u64 + 8),
            (DYN + 32, u64::MAX),
            (TAGS + 8, BASE),
            (TAGS + 8, u64::MAX),
            (TAGS + 24, 49),
            (TAGS + 40, 16),
            (TAGS + 56, 1),
            (TAGS + 56, u64::MAX),
            (TAGS + 72, 1),
            (TAGS + 80, 1),  // DT_NEEDED
            (TAGS + 80, 22), // DT_TEXTREL
            (TAGS + 80, 7),  // duplicate DT_RELA
            (TAGS + 80, 36), // DT_RELR
            (TAGS + 96, 8),  // missing DT_NULL
        ]);
    }

    #[test]
    fn reject_wrong_machine_symbolic_and_out_of_image_relocations() {
        reject_edits(&[
            (RELA + 8, R_AARCH64_RELATIVE),
            (RELA + 8, (1 << 32) | R_X86_64_RELATIVE),
            (RELA + 16, BASE - 1),
            (RELA + 16, BASE + 16),
            (RELA + 16, DATA + PAGE + 1),
            (RELA + 40, u64::MAX),
        ]);
    }

    #[test]
    fn allow_exclusive_linker_end_pointer_but_no_write_there() {
        let mut elf = pie(EM_X86_64);
        put(&mut elf, RW + 40, 2 * PAGE);
        put(&mut elf, RELA + 40, BASE + 4 * PAGE);
        let image = KernelImage::parse(&elf, EM_X86_64).unwrap();
        let mut mem = vec![0; image.size() as usize];
        image.load_into(IMAGE_MIN, &mut mem).unwrap();
        assert_eq!(
            &mem[2 * PAGE_SIZE + 8..2 * PAGE_SIZE + 16],
            &(IMAGE_MIN + 4 * PAGE).to_le_bytes()
        );
        put(&mut elf, RELA + 24, BASE + 4 * PAGE);
        assert!(KernelImage::parse(&elf, EM_X86_64).is_err());
    }

    #[test]
    fn reject_relocation_into_text_metadata_padding_bss_or_duplicate_word() {
        reject_edits(&[
            (RELA, BASE),
            (RELA, BASE + PAGE),
            (RELA, BASE + PAGE + 48),
            (RELA, BASE + PAGE + 96),
            (RELA, RELRO + 1),
            (RELA, BASE + PAGE + 256),
            (RELA + 24, RELRO),
            (RELA + 24, RELRO - 8),
            (RELA + 24, DATA + 16),
            (RELA + 24, u64::MAX - 7),
        ]);
    }
}
