//! Shared userspace ELF loader. Plan and validate segments once, then
//! apply a fresh layout on every launch, including hits in the exec cache.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::elf64::{Elf64, ElfError, PT_DYNAMIC, PT_INTERP, PT_LOAD, PT_PHDR};
use corgos_abi::perm::Credentials;
use corgos_abi::vm::{
    align_down, align_up, checked_align_up, is_user_mappable_va, VmPerms, PAGE_SIZE,
    USER_STACK_GUARD_LOWER,
};

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

pub const ELFOSABI_SYSV: u8 = 0;
pub const ELFOSABI_LINUX: u8 = 3;
pub const ELFOSABI_FREEBSD: u8 = 9;

/// The executable's ABI determines both the initial stack and how traps are handled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageAbi {
    Native,
    Linux,
    FreeBsd,
}

impl ImageAbi {
    pub fn confined(self) -> bool {
        self != Self::Native
    }
}

/// Template biases for position-independent objects.
pub const PIE_LOAD_BIAS: u64 = 0x0000_0000_0040_0000;
pub const INTERP_LOAD_BIAS: u64 = 0x0000_0001_0000_0000;
/// Upper bound on any single `PT_LOAD` segment and cumulative ELF image size (256 MiB)
/// to defend against OOM DoS from hostile multi-segment ELF64 binaries.
pub const MAX_ELF_SEG_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_ELF_PHDRS: usize = 128;

/// OS-specific program header describing the native RELA table.
const PT_CORGOS_RELA: u32 = 0x6f43_4f52;
const GIB: u64 = 1 << 30;
pub const CONFIG_BASE: u64 = 2048 * GIB;
pub const CONFIG_LIMIT: u64 = CONFIG_BASE + 512 * GIB;

#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub image: u64,
    pub interp: u64,
    pub stack: u64,
    pub mmap: u64,
    pub brk_gap: u64,
    pub config: u64,
    pub ramdisk: u64,
}

impl Layout {
    pub fn random(mut draw: impl FnMut() -> u64) -> Self {
        use corgos_abi::vm::{STACK_BAND_SIZE, STACK_STRIDE, USER_ELF_BASE, USER_LINUX_MMAP_BASE, USER_STACK_TOP};
        // Independent draws in disjoint windows. Leave space between each
        // window for the largest allowed image and for heap growth.
        let mut page = |width: u64| draw() & (width - PAGE_SIZE as u64);
        let image = USER_ELF_BASE + page(512 * GIB);
        let interp = 1280 * GIB + page(512 * GIB);
        let mmap = USER_LINUX_MMAP_BASE + page(8192 * GIB);
        let brk_gap = PAGE_SIZE as u64 + page(4 * GIB);
        let config = CONFIG_BASE + page(CONFIG_LIMIT - CONFIG_BASE);
        let ramdisk = 3072 * GIB + page(512 * GIB);
        let stack = USER_STACK_TOP - (draw() & (STACK_BAND_SIZE - STACK_STRIDE));
        Self {
            image,
            interp,
            stack,
            mmap,
            brk_gap,
            config,
            ramdisk,
        }
    }

    pub fn aligned(mut self, alignment: u64) -> Self {
        self.image = align_down(self.image, alignment);
        self.interp = align_down(self.interp, alignment);
        self
    }

    pub fn slide(self, va: u64) -> u64 {
        if va >= INTERP_LOAD_BIAS {
            self.interp - INTERP_LOAD_BIAS
        } else if self.image == 0 {
            0 // A jailed Linux ET_EXEC main already uses linked addresses.
        } else {
            self.image - PIE_LOAD_BIAS
        }
    }
}

/// Standard Linux/SysV ELF Auxiliary Vector tags.
pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_HWCAP: u64 = 16;
pub const AT_CLKTCK: u64 = 17;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;
pub const AT_HWCAP2: u64 = 26;
pub const AT_EXECFN: u64 = 31;

#[derive(Debug, Clone)]
pub struct MappedSegment {
    pub va_start: u64,
    pub file_offset: u64,
    alignment: u64,
    start: u64,
    file_end: u64,
    mem_end: u64,
    /// Sorted word offsets into this segment. Template pages already
    /// contain the pointer values for PIE_LOAD_BIAS.
    pub relocations: Vec<u32>,
    pub perms: VmPerms,
    pub pages: Vec<Vec<u8>>, // 4 KiB page-aligned backing images ready to copy into frames
}

#[derive(Debug, Clone)]
pub struct LoadedElfPlan {
    pub alignment: u64,
    pub fixed_main: bool,
    pub entry_va: u64,
    pub program_entry_va: u64,
    pub phdr_va: u64,
    pub phent: u64,
    pub phnum: u64,
    pub interp_base: u64,
    pub brk_initial: u64,
    pub abi: ImageAbi,
    pub segments: Vec<MappedSegment>,
}

impl LoadedElfPlan {
    /// Preserve independent ASLR draws for the linker, stack, heap gap and
    /// mmap even when the Linux main executable requires zero load bias.
    pub fn layout(&self, draw: impl FnMut() -> u64) -> Layout {
        let mut layout = Layout::random(draw).aligned(self.alignment);
        if self.fixed_main {
            layout.image = 0;
        }
        layout
    }

    pub fn image_end(&self) -> u64 {
        self.segments
            .iter()
            .map(|s| s.va_start + (s.pages.len() * PAGE_SIZE) as u64)
            .max()
            .unwrap_or(0)
    }
}

/// Inspect raw ELF64 header/phdrs to extract `PT_INTERP` path (if dynamically linked).
pub fn extract_interp_path(
    elf_bytes: &[u8],
    expected_machine: u16,
) -> Result<Option<String>, ElfError> {
    let elf = Elf64::parse(elf_bytes, expected_machine)?;
    for i in 0..elf.phdr_count() {
        let ph = elf.phdr(i)?;
        if ph.p_type == PT_INTERP && ph.p_filesz > 0 {
            let raw = elf.segment_bytes(&ph)?;
            let trimmed = raw.split(|&b| b == 0).next().unwrap_or(&[]);
            if let Ok(s) = core::str::from_utf8(trimmed) {
                if !s.is_empty() {
                    return Ok(Some(String::from(s)));
                }
            }
        }
    }
    Ok(None)
}

/// Detect whether an ELF64 image expects the Foreign Linux syscall personality
/// (e.g. Debian/Fedora `.deb`/`.rpm` ELF64 binaries, `PT_INTERP`, `ET_DYN` PIE, or `EI_OSABI == Linux`).
pub fn is_foreign_linux_elf(elf_bytes: &[u8], expected_machine: u16) -> bool {
    if elf_bytes.len() < 64 || elf_bytes[7] == ELFOSABI_FREEBSD {
        return false;
    }
    if elf_bytes[7] == ELFOSABI_LINUX {
        return true;
    }
    if let Ok(elf) = Elf64::parse(elf_bytes, expected_machine) {
        let mut native = false;
        for i in 0..elf.phdr_count() {
            if let Ok(ph) = elf.phdr(i) {
                native |= ph.p_type == PT_CORGOS_RELA;
                if ph.p_type == PT_INTERP {
                    return true;
                }
            }
        }
        return !native;
    }
    false
}

fn collect_load_segments(
    elf: &Elf64<'_>,
    load_bias: u64,
    occupied_ranges: &mut Vec<(u64, u64)>,
    total_allocated: &mut u64,
) -> Result<(Vec<MappedSegment>, u64, u64), ElfError> {
    if elf.phdr_count() > MAX_ELF_PHDRS {
        return Err(ElfError::BadProgramHeader);
    }
    let mut segs = Vec::new();
    let mut max_end = 0u64;
    let mut phdr_va = 0u64;
    let mut first_load_va = None;

    for i in 0..elf.phdr_count() {
        let ph = elf.phdr(i)?;
        if ph.p_type == PT_PHDR {
            if ph.p_vaddr >= GIB {
                return Err(ElfError::InvalidAddress);
            }
            phdr_va = load_bias
                .checked_add(ph.p_vaddr)
                .ok_or(ElfError::InvalidAddress)?;
            continue;
        }
        if ph.p_type != PT_LOAD || ph.p_memsz == 0 {
            continue;
        }
        if ph.p_memsz > MAX_ELF_SEG_BYTES {
            return Err(ElfError::SegmentOutOfBounds);
        }
        if ph
            .p_vaddr
            .checked_add(ph.p_memsz)
            .is_none_or(|end| end > GIB)
            || ph.p_align > 2 << 20
            || (ph.p_align > 1
                && (!ph.p_align.is_power_of_two()
                    || ph.p_offset % ph.p_align != ph.p_vaddr % ph.p_align))
        {
            return Err(ElfError::InvalidAddress);
        }
        let perms = ph.vm_perms(true)?;
        if !perms.contains(VmPerms::READ) {
            return Err(ElfError::BadProgramHeader);
        }
        let vaddr = load_bias
            .checked_add(ph.p_vaddr)
            .ok_or(ElfError::InvalidAddress)?;
        if first_load_va.is_none() {
            first_load_va = Some(vaddr.saturating_sub(ph.p_offset));
        }
        let seg_start = align_down(vaddr, PAGE_SIZE as u64);
        let raw_end = vaddr
            .checked_add(ph.p_memsz)
            .ok_or(ElfError::InvalidAddress)?;
        let seg_end =
            checked_align_up(raw_end, PAGE_SIZE as u64).ok_or(ElfError::InvalidAddress)?;
        if seg_end <= seg_start
            || !is_user_mappable_va(seg_start)
            || seg_end > USER_STACK_GUARD_LOWER
        {
            return Err(ElfError::InvalidAddress);
        }
        let seg_bytes = seg_end - seg_start;
        *total_allocated = total_allocated
            .checked_add(seg_bytes)
            .ok_or(ElfError::SegmentOutOfBounds)?;
        if *total_allocated > MAX_ELF_SEG_BYTES {
            return Err(ElfError::SegmentOutOfBounds);
        }
        // Reject overlapping `PT_LOAD` page ranges to prevent W^X bypass and silent clobbering.
        for &(occ_s, occ_e) in occupied_ranges.iter() {
            if seg_start < occ_e && occ_s < seg_end {
                return Err(ElfError::OverlappingSegments);
            }
        }
        occupied_ranges.push((seg_start, seg_end));

        max_end = max_end.max(seg_end);
        let src = elf.segment_bytes(&ph)?;
        let file_end = vaddr
            .checked_add(ph.p_filesz)
            .ok_or(ElfError::InvalidAddress)?;

        let mut pages = Vec::new();
        let mut va = seg_start;
        while va < seg_end {
            let mut page = vec![0u8; PAGE_SIZE];
            let cs = va.max(vaddr);
            let ce = (va + PAGE_SIZE as u64).min(file_end);
            if ce > cs {
                let doff = (cs - va) as usize;
                let soff = (cs - vaddr) as usize;
                let len = (ce - cs) as usize;
                page[doff..doff + len].copy_from_slice(&src[soff..soff + len]);
            }
            pages.push(page);
            va += PAGE_SIZE as u64;
        }
        segs.push(MappedSegment {
            va_start: seg_start,
            file_offset: align_down(ph.p_offset, PAGE_SIZE as u64),
            alignment: ph.p_align.max(PAGE_SIZE as u64),
            start: vaddr,
            file_end,
            mem_end: raw_end,
            relocations: Vec::new(),
            perms,
            pages,
        });
    }

    if segs.is_empty() {
        return Err(ElfError::BadProgramHeader);
    }

    if phdr_va == 0 {
        if let Some(base) = first_load_va {
            phdr_va = base
                .checked_add(elf.header().e_phoff)
                .ok_or(ElfError::InvalidAddress)?;
        }
    }
    Ok((segs, phdr_va, max_end))
}

fn entry_in_executable_segment(entry_va: u64, segments: &[MappedSegment]) -> bool {
    segments.iter().any(|s| {
        if !s.perms.contains(VmPerms::EXEC) {
            return false;
        }
        entry_va >= s.start && entry_va < s.file_end
    })
}

/// Validate the native static PIE relocation table once, while the pages
/// are private loader buffers. A Linux dynamic linker handles its own RELA.
fn prepare_relocations(
    elf: &Elf64<'_>,
    segs: &mut [MappedSegment],
    has_interp: bool,
) -> Result<(), ElfError> {
    let mut seen = false;
    for i in 0..elf.phdr_count() {
        let ph = elf.phdr(i)?;
        if ph.p_type != PT_CORGOS_RELA {
            continue;
        }
        if seen || has_interp || ph.p_filesz % 24 != 0 || ph.p_filesz > MAX_ELF_SEG_BYTES / 4 {
            return Err(ElfError::BadProgramHeader);
        }
        seen = true;
        let relative = if elf.header().e_machine == corgos_abi::elf64::EM_X86_64 {
            8
        } else {
            1027
        };
        for record in elf.segment_bytes(&ph)?.as_chunks::<24>().0 {
            let word = |n: usize| u64::from_le_bytes(record[n..n + 8].try_into().unwrap());
            let (rva, info, addend) = (word(0), word(8), word(16));
            if info != relative || rva % 8 != 0 || rva >= GIB || addend >= GIB {
                return Err(ElfError::BadProgramHeader);
            }
            let va = PIE_LOAD_BIAS + rva;
            let seg = segs
                .iter_mut()
                .find(|s| !s.perms.contains(VmPerms::EXEC) && va >= s.start && va + 8 <= s.mem_end)
                .ok_or(ElfError::InvalidAddress)?;
            let off = (va - seg.va_start) as usize;
            seg.relocations.push(off as u32);
            let page = &mut seg.pages[off / PAGE_SIZE];
            let pos = off % PAGE_SIZE;
            page[pos..pos + 8].copy_from_slice(&(PIE_LOAD_BIAS + addend).to_le_bytes());
        }
    }
    for seg in segs {
        seg.relocations.sort_unstable();
        if seg.relocations.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(ElfError::BadProgramHeader);
        }
    }
    Ok(())
}

/// Apply only the relocations in a page-aligned slice of the template.
/// Borrow runs without relocations directly on the hot exec path.
pub fn relocated_run<'a>(
    data: &'a [u8],
    offset: u64,
    relocs: &[u32],
    slide: u64,
) -> alloc::borrow::Cow<'a, [u8]> {
    use alloc::borrow::Cow;
    let start = relocs.partition_point(|&off| (off as u64) < offset);
    let end = relocs.partition_point(|&off| (off as u64) < offset + data.len() as u64);
    let mut out = Cow::Borrowed(data);
    for &off in &relocs[start..end] {
        let i = (off as u64 - offset) as usize;
        let addr = u64::from_le_bytes(data[i..i + 8].try_into().unwrap());
        out.to_mut()[i..i + 8].copy_from_slice(&(addr + slide).to_le_bytes());
    }
    out
}

/// Init and supervised services accept only self-contained native PIEs.
pub fn native_image(bytes: &[u8], machine: u16, layout: Layout) -> Result<LoadedElfPlan, ElfError> {
    let mut plan = plan_elf64_load(bytes, None, machine)?;
    if plan.abi.confined() {
        return Err(ElfError::BadProgramHeader);
    }
    let slide = layout.aligned(plan.alignment).image - PIE_LOAD_BIAS;
    plan.entry_va += slide;
    plan.program_entry_va += slide;
    plan.phdr_va += slide;
    plan.brk_initial += slide + layout.brk_gap;
    for seg in &mut plan.segments {
        seg.va_start += slide;
        seg.start += slide;
        seg.file_end += slide;
        seg.mem_end += slide;
        for (i, page) in seg.pages.iter_mut().enumerate() {
            if let alloc::borrow::Cow::Owned(buf) =
                relocated_run(page, (i * PAGE_SIZE) as u64, &seg.relocations, slide)
            {
                *page = buf;
            }
        }
    }
    Ok(plan)
}

/// Build a W^X-validated position-independent executable template.
pub fn plan_elf64_load(
    elf_bytes: &[u8],
    interp_bytes: Option<&[u8]>,
    expected_machine: u16,
) -> Result<LoadedElfPlan, ElfError> {
    plan_elf64_exec(elf_bytes, interp_bytes, expected_machine, false)
}

// A supplied loader alone must not turn a static ET_EXEC into a dynamic
// main. Check its own interpreter and dynamic table before allocating pages.
fn check_dynamic_main(elf: &Elf64<'_>) -> Result<(), ElfError> {
    if elf.phdr_count() > MAX_ELF_PHDRS {
        return Err(ElfError::BadProgramHeader);
    }
    let (mut interp, mut dynamic) = (false, false);
    for i in 0..elf.phdr_count() {
        let ph = elf.phdr(i)?;
        match ph.p_type {
            PT_INTERP => {
                let path = elf.segment_bytes(&ph)?;
                if interp || path.len() < 2 || path[0] == 0 || path.last() != Some(&0) {
                    return Err(ElfError::BadProgramHeader);
                }
                interp = true;
            }
            PT_DYNAMIC => {
                let table = elf.segment_bytes(&ph)?;
                if dynamic || table.is_empty() || table.len() % 16 != 0 {
                    return Err(ElfError::BadProgramHeader);
                }
                dynamic = true;
            }
            _ => {}
        }
    }
    if !interp || !dynamic {
        return Err(ElfError::BadProgramHeader);
    }
    Ok(())
}

/// Only a main executable resolved inside a registered jail can use a
/// fixed Linux link address. The interpreter always has its own PIE bias.
pub fn plan_elf64_exec(
    elf_bytes: &[u8],
    interp_bytes: Option<&[u8]>,
    expected_machine: u16,
    in_named_jail: bool,
) -> Result<LoadedElfPlan, ElfError> {
    let elf = Elf64::parse(elf_bytes, expected_machine)?;
    let main_bias = match elf.header().e_type {
        ET_DYN => PIE_LOAD_BIAS,
        ET_EXEC if in_named_jail
            && matches!(elf_bytes[7], ELFOSABI_SYSV | ELFOSABI_LINUX)
            && interp_bytes.is_some() =>
        {
            check_dynamic_main(&elf)?;
            0
        }
        _ => return Err(ElfError::BadProgramHeader),
    };
    let mut occupied: Vec<(u64, u64)> = Vec::new();
    let mut total_allocated = 0u64;
    let (mut segments, phdr_va, max_end) =
        collect_load_segments(&elf, main_bias, &mut occupied, &mut total_allocated)?;
    let program_entry_va = main_bias
        .checked_add(elf.header().e_entry)
        .ok_or(ElfError::InvalidAddress)?;
    if !entry_in_executable_segment(program_entry_va, &segments) {
        return Err(ElfError::InvalidAddress);
    }
    prepare_relocations(&elf, &mut segments, interp_bytes.is_some())?;
    let mut entry_va = program_entry_va;
    let mut interp_base = 0u64;

    if let Some(ibytes) = interp_bytes {
        let interp = Elf64::parse(ibytes, expected_machine)?;
        if interp.header().e_type != ET_DYN
            || (main_bias == 0 && !matches!(ibytes[7], ELFOSABI_SYSV | ELFOSABI_LINUX))
            || (ibytes[7] == ELFOSABI_FREEBSD) != (elf_bytes[7] == ELFOSABI_FREEBSD)
        {
            return Err(ElfError::BadProgramHeader);
        }
        let ibias = INTERP_LOAD_BIAS;
        let (isegs, _, _) =
            collect_load_segments(&interp, ibias, &mut occupied, &mut total_allocated)?;
        let ientry = ibias
            .checked_add(interp.header().e_entry)
            .ok_or(ElfError::InvalidAddress)?;
        if !entry_in_executable_segment(ientry, &isegs) {
            return Err(ElfError::InvalidAddress);
        }
        segments.extend(isegs);
        entry_va = ientry;
        interp_base = ibias;
    }

    Ok(LoadedElfPlan {
        fixed_main: main_bias == 0,
        alignment: segments
            .iter()
            .map(|s| s.alignment)
            .max()
            .unwrap_or(PAGE_SIZE as u64),
        entry_va,
        program_entry_va,
        phdr_va,
        phent: elf.header().e_phentsize as u64,
        phnum: elf.header().e_phnum as u64,
        interp_base,
        brk_initial: align_up(max_end.max(0x0000_0000_0080_0000), PAGE_SIZE as u64),
        abi: if elf_bytes[7] == ELFOSABI_FREEBSD {
            ImageAbi::FreeBsd
        } else if is_foreign_linux_elf(elf_bytes, expected_machine) {
            ImageAbi::Linux
        } else {
            ImageAbi::Native
        },
        segments,
    })
}

/// Build a multi-page Linux / System V ABI initial user stack (`num_pages * 4 KiB`) with
/// `argc`, `argv`, `envp`, `auxv` (`AT_EXECFN`, `AT_CLKTCK`, `AT_RANDOM`, etc.), and
/// 16-byte SP alignment on x86-64 and AArch64.
///
/// Caps `argv` at 4096 entries and `envp` at 512 entries, stopping early if string data
/// would encroach on the pointer/auxv reservation.
pub fn build_initial_stack_pages(
    stack_top_va: u64,
    num_pages: usize,
    args: &[String],
    envs: &[String],
    plan: &LoadedElfPlan,
    random_seed: [u8; 16],
) -> (Vec<u8>, u64) {
    build_initial_stack_pages_with_creds(
        stack_top_va,
        num_pages,
        args,
        envs,
        plan,
        random_seed,
        ExecIdentity { creds: Credentials::root(), path: None, stack_pages: num_pages },
    )
}

pub struct ExecIdentity<'a> {
    pub creds: Credentials,
    pub path: Option<&'a str>,
    pub stack_pages: usize,
}

pub fn build_initial_stack_pages_with_creds(
    stack_top_va: u64,
    num_pages: usize,
    args: &[String],
    envs: &[String],
    plan: &LoadedElfPlan,
    random_seed: [u8; 16],
    identity: ExecIdentity<'_>,
) -> (Vec<u8>, u64) {
    let creds = identity.creds;
    let total_size = num_pages.max(1) * PAGE_SIZE;
    let mut buf = vec![0u8; total_size];
    let base_va = stack_top_va.saturating_sub(total_size as u64);
    let mut cursor = total_size;

    // 1. Place 16 bytes of AT_RANDOM entropy near top of stack.
    cursor -= 16;
    buf[cursor..cursor + 16].copy_from_slice(&random_seed);
    let at_random_va = base_va + cursor as u64;
    let freebsd = plan.abi == ImageAbi::FreeBsd;
    // FreeBSD libthr needs the supported page sizes as an aligned size_t array.
    if freebsd {
        // Leave the two unused superpage slots zero for libc.
        cursor -= 24;
        buf[cursor..cursor + 8].copy_from_slice(&(PAGE_SIZE as u64).to_le_bytes());
    }
    let page_sizes_va = base_va + cursor as u64;

    // Reserve space for `argc`, NULL terminators, up to 22 auxv pairs (including AT_NULL),
    // and 16-byte alignment slack, then grow the reservation dynamically by 8 bytes per pushed
    // `envp`/`argv` pointer so pointer writes can never overrun `buf`.
    const BASE_TABLE_RESERVE: usize = (1 + 1 + 1 + 44) * 8 + 32;
    let max_args = args.len().min(4096);
    let max_envs = envs.len().min(512);
    let mut reserve = BASE_TABLE_RESERVE;

    // FreeBSD AT_EXECPATH names the resolved path in this jail. argv[0]
    // may be an alias or absent, and the host path must stay private.
    let guest_path = if plan.abi == ImageAbi::FreeBsd {
        identity.path.and_then(|path| {
            let need = path.len().checked_add(1)?;
            if need > cursor.saturating_sub(reserve) { return None; }
            cursor -= need;
            buf[cursor..cursor + path.len()].copy_from_slice(path.as_bytes());
            Some(base_va + cursor as u64)
        })
    } else { None };

    // 2. Place NUL-terminated envp strings.
    let mut env_ptrs = Vec::new();
    for e in envs.iter().take(max_envs) {
        let b = e.as_bytes();
        let need = b.len().saturating_add(1);
        if cursor < need.saturating_add(reserve).saturating_add(8) {
            break;
        }
        cursor -= need;
        reserve += 8;
        buf[cursor..cursor + b.len()].copy_from_slice(b);
        buf[cursor + b.len()] = 0;
        env_ptrs.push(base_va + cursor as u64);
    }

    // 3. Place NUL-terminated argv strings.
    let mut arg_ptrs = Vec::new();
    for a in args.iter().take(max_args) {
        let b = a.as_bytes();
        let need = b.len().saturating_add(1);
        if cursor < need.saturating_add(reserve).saturating_add(8) {
            break;
        }
        cursor -= need;
        reserve += 8;
        buf[cursor..cursor + b.len()].copy_from_slice(b);
        buf[cursor + b.len()] = 0;
        arg_ptrs.push(base_va + cursor as u64);
    }
    let execfn_va = guest_path.or_else(|| arg_ptrs.first().copied()).unwrap_or(0);

    let hwcap: u64 = if cfg!(target_arch = "aarch64") {
        0x3 // HWCAP_FP | HWCAP_ASIMD (baseline ARMv8.4-A)
    } else {
        0
    };
    let mut auxv = [
        (AT_PHDR, plan.phdr_va),
        (AT_PHENT, plan.phent),
        (AT_PHNUM, plan.phnum),
        (AT_PAGESZ, PAGE_SIZE as u64),
        (AT_BASE, plan.interp_base),
        (AT_FLAGS, 0),
        (AT_ENTRY, plan.program_entry_va),
        (AT_UID, creds.uid as u64),
        (AT_EUID, creds.euid as u64),
        (AT_GID, creds.gid as u64),
        (AT_EGID, creds.egid as u64),
        (AT_HWCAP, hwcap),
        (AT_CLKTCK, 100),
        (AT_SECURE, 0),
        (AT_RANDOM, at_random_va),
        (AT_HWCAP2, 0),
        (AT_EXECFN, execfn_va),
        (0, 0),
        (0, 0),
        (0, 0),
        (0, 0),
    ];

    if freebsd {
        // FreeBSD 14 sys/sys/elf_common.h. The first eleven entries are common.
        // Linux AT_RANDOM would be interpreted as a hardware feature mask.
        auxv[11..].copy_from_slice(&[
            (15, execfn_va), (16, at_random_va), (17, 16), (18, crate::freebsd_abi::OSRELDATE as u64),
            (20, page_sizes_va), (21, 24), (23, 3), (25, hwcap),
            (35, stack_top_va), (36, (identity.stack_pages * PAGE_SIZE) as u64),
        ]);
    }

    let auxv = if freebsd { &auxv[..] } else { &auxv[..17] };
    let words = 1 + arg_ptrs.len() + 1 + env_ptrs.len() + 1 + (auxv.len() + 1) * 2;
    let total_bytes = words * 8;
    cursor = cursor.saturating_sub(total_bytes) & !0xF; // 16-byte ABI stack alignment.

    let mut off = cursor;
    let mut push_u64 = |val: u64| {
        buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        off += 8;
    };

    push_u64(arg_ptrs.len() as u64);
    for p in arg_ptrs {
        push_u64(p);
    }
    push_u64(0);
    for p in env_ptrs {
        push_u64(p);
    }
    push_u64(0);
    for &(k, v) in auxv {
        push_u64(k);
        push_u64(v);
    }
    push_u64(AT_NULL);
    push_u64(0);

    (buf, base_va + cursor as u64)
}

/// Single-page convenience wrapper (4 KiB top of stack).
pub fn build_initial_stack_page(
    stack_top_va: u64,
    args: &[String],
    envs: &[String],
    plan: &LoadedElfPlan,
    random_seed: [u8; 16],
) -> (Vec<u8>, u64) {
    build_initial_stack_pages(stack_top_va, 1, args, envs, plan, random_seed)
}
