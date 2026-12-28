//! PIE and jailed Linux ELF loading, relocation of cached pages, and layout boundaries.
use corgos_abi::elf64::{
    ElfError, EM_AARCH64, EM_X86_64, PF_R, PF_W, PF_X, PT_DYNAMIC, PT_INTERP, PT_LOAD, PT_PHDR,
};
use corgos_abi::vm::{
    is_user_mappable_va, VmPerms, PAGE_SIZE, STACK_STRIDE, USER_MMAP_LIMIT, USER_STACK_PAGES,
    USER_STACK_TOP,
};
use corgos_elf_posix::elf_loader::*;
use std::borrow::Cow;

const PAGE: u64 = PAGE_SIZE as u64;
const GIB: u64 = 1 << 30;
const TEXT: usize = 64;
const DATA: usize = TEXT + 56;
const RELA: usize = DATA + 56;
const RECORDS: usize = 2 * PAGE_SIZE;
const ENTRY: u64 = 0x200;
const DATA_RVA: u64 = 3 * PAGE;
const END: u64 = DATA_RVA + 3 * PAGE;

fn put(buf: &mut [u8], off: usize, value: u64) {
    buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

fn word(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

// Text includes the ELF headers. Data has one initialized page followed by
// two BSS pages. Each relocation is a (target RVA, addend) pair.
fn pie(machine: u16, relocations: &[(u64, u64)]) -> Vec<u8> {
    let rela_size = 24 * relocations.len();
    let mut buf = vec![0; RECORDS + rela_size];
    buf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    buf[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf[20] = 1;
    put(&mut buf, 24, ENTRY);
    put(&mut buf, 32, TEXT as u64);
    buf[52..58].copy_from_slice(&[64, 0, 56, 0, 3, 0]);
    for (ph, flags, offset, rva, size) in [
        (TEXT, PF_R | PF_X, 0, 0, PAGE),
        (DATA, PF_R | PF_W, PAGE, DATA_RVA, 3 * PAGE),
    ] {
        buf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[ph + 4..ph + 8].copy_from_slice(&flags.to_le_bytes());
        put(&mut buf, ph + 8, offset);
        put(&mut buf, ph + 16, rva);
        put(&mut buf, ph + 32, PAGE);
        put(&mut buf, ph + 40, size);
        put(&mut buf, ph + 48, PAGE);
    }
    buf[PAGE_SIZE..RECORDS].fill(0xa5);
    buf[RELA..RELA + 4].copy_from_slice(&0x6f43_4f52u32.to_le_bytes()); // PT_CORGOS_RELA
    put(&mut buf, RELA + 8, RECORDS as u64);
    put(&mut buf, RELA + 32, rela_size as u64);
    put(&mut buf, RELA + 40, rela_size as u64);
    put(&mut buf, RELA + 48, 8);
    let relative = if machine == EM_X86_64 { 8 } else { 1027 };
    for (i, &(target, addend)) in relocations.iter().enumerate() {
        let off = RECORDS + i * 24;
        put(&mut buf, off, target);
        put(&mut buf, off + 8, relative);
        put(&mut buf, off + 16, addend);
    }
    buf
}

#[test]
fn native_and_cached_launches_rebase_each_word_once() {
    for machine in [EM_X86_64, EM_AARCH64] {
        let bytes = pie(machine, &[(END - 8, ENTRY), (DATA_RVA, DATA_RVA + 8)]);
        let plan = plan_elf64_load(&bytes, None, machine).unwrap();
        assert!(!plan.abi.confined());
        assert_eq!(plan.alignment, PAGE);
        let data = &plan.segments[1];
        assert_eq!(data.file_offset, PAGE);
        assert_eq!(data.relocations, [0, (3 * PAGE - 8) as u32]);
        let cached = data.pages.concat();
        for draw in [0, u64::MAX] {
            let layout = Layout::random(|| draw);
            let image = native_image(&bytes, machine, layout).unwrap();
            assert_eq!(image.entry_va, layout.image + ENTRY);
            assert_eq!(image.program_entry_va, image.entry_va);
            assert_eq!(image.phdr_va, layout.image + TEXT as u64);
            assert_eq!(image.image_end(), layout.image + END);
            let slide = layout.slide(data.va_start);
            assert_eq!(image.brk_initial, plan.brk_initial + slide + layout.brk_gap);
            assert_eq!(
                image.segments[0].perms,
                VmPerms::READ | VmPerms::EXEC | VmPerms::USER
            );
            let mapped = &image.segments[1];
            assert_eq!(mapped.perms, VmPerms::READ | VmPerms::WRITE | VmPerms::USER);
            assert_eq!(mapped.va_start, layout.image + DATA_RVA);
            assert_eq!(word(&mapped.pages[0], 0), mapped.va_start + 8);
            assert!(mapped.pages[0][8..].iter().all(|&b| b == 0xa5));
            assert!(mapped.pages[1].iter().all(|&b| b == 0));
            assert_eq!(word(&mapped.pages[2], PAGE_SIZE - 8), image.entry_va);
            // An exec cache hit may write one contiguous run or skip all-zero pages.
            let run = relocated_run(&cached, 0, &data.relocations, slide);
            assert_eq!(run.as_ref(), mapped.pages.concat());
            let zero = relocated_run(&data.pages[1], PAGE, &data.relocations, slide);
            assert!(matches!(zero, Cow::Borrowed(_)));
            let last = relocated_run(&data.pages[2], 2 * PAGE, &data.relocations, slide);
            assert_eq!(last.as_ref(), mapped.pages[2]);
        }
        assert_eq!(word(&cached, 0), PIE_LOAD_BIAS + DATA_RVA + 8);
        assert_eq!(word(&cached, cached.len() - 8), PIE_LOAD_BIAS + ENTRY);
    }
}

fn rejected(bytes: &[u8], why: ElfError) {
    assert_eq!(plan_elf64_load(bytes, None, EM_X86_64).unwrap_err(), why);
}

const LINK: u64 = 0x400000;
const INTERP: usize = TEXT + 56;
const FIXED_TEXT: usize = INTERP + 56;
const FIXED_DATA: usize = FIXED_TEXT + 56;
const DYNAMIC: usize = FIXED_DATA + 56;

// A SYSV/Linux main with a mapped PHDR table, PT_INTERP and a DT_NULL
// terminator, plus a position-independent loader without the native marker.
fn linux_pair(machine: u16) -> (Vec<u8>, Vec<u8>) {
    let mut loader = pie(machine, &[]);
    loader[56] = 2;
    let mut main = loader.clone();
    main[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    main[56] = 5;
    put(&mut main, 24, LINK + ENTRY);
    main.copy_within(TEXT..RELA, FIXED_TEXT);
    put(&mut main, FIXED_TEXT + 16, LINK);
    put(&mut main, FIXED_DATA + 16, LINK + DATA_RVA);
    let path = b"/lib/ld.so\0";
    main[400..400 + path.len()].copy_from_slice(path);
    main[PAGE_SIZE..PAGE_SIZE + 16].fill(0);
    for (ph, kind, offset, va, len) in [
        (TEXT, PT_PHDR, 64, LINK + 64, 5 * 56),
        (INTERP, PT_INTERP, 400, LINK + 400, path.len() as u64),
        (DYNAMIC, PT_DYNAMIC, PAGE, LINK + DATA_RVA, 16),
    ] {
        main[ph..ph + 56].fill(0);
        main[ph..ph + 4].copy_from_slice(&kind.to_le_bytes());
        put(&mut main, ph + 8, offset);
        put(&mut main, ph + 16, va);
        put(&mut main, ph + 32, len);
        put(&mut main, ph + 40, len);
    }
    (main, loader)
}

#[test]
fn fixed_linux_main_keeps_link_addresses_and_randomizes_loader_and_stack() {
    for (machine, abi) in [(EM_X86_64, ELFOSABI_SYSV), (EM_AARCH64, ELFOSABI_LINUX)] {
        let (mut main, loader) = linux_pair(machine);
        main[7] = abi;
        let plan = plan_elf64_exec(&main, Some(&loader), machine, true).unwrap();
        assert_eq!(plan.abi, ImageAbi::Linux);
        assert!(plan.fixed_main);
        assert_eq!(plan.segments[0].va_start, LINK);
        assert_eq!(plan.segments[1].va_start, LINK + DATA_RVA);
        assert_eq!(plan.program_entry_va, LINK + ENTRY);
        assert_eq!(plan.phdr_va, LINK + 64);
        for draw in [0, u64::MAX] {
            let expected = Layout::random(|| draw);
            let layout = plan.layout(|| draw);
            assert_eq!(layout.image, 0);
            for addr in [
                LINK,
                LINK + DATA_RVA,
                plan.program_entry_va,
                plan.phdr_va,
                plan.brk_initial,
            ] {
                assert_eq!(layout.slide(addr), 0);
            }
            assert_eq!(layout.interp, expected.interp);
            assert_eq!(layout.stack, expected.stack);
            assert_eq!(layout.mmap, expected.mmap);
            assert_eq!(layout.brk_gap, expected.brk_gap);
            assert_eq!(
                plan.entry_va + layout.slide(plan.entry_va),
                expected.interp + ENTRY
            );
        }
        main[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        let pie = plan_elf64_exec(&main, Some(&loader), machine, true).unwrap();
        assert!(!pie.fixed_main);
        assert_ne!(pie.layout(|| 0).image, pie.layout(|| u64::MAX).image);
    }
}

#[test]
fn fixed_image_requires_jailed_dynamic_linux_main_and_pie_interpreter() {
    let (main, loader) = linux_pair(EM_X86_64);
    let bad = ElfError::BadProgramHeader;
    assert_eq!(
        plan_elf64_load(&main, Some(&loader), EM_X86_64).unwrap_err(),
        bad
    );
    assert_eq!(
        plan_elf64_exec(&main, None, EM_X86_64, true).unwrap_err(),
        bad
    );
    assert_eq!(
        plan_elf64_exec(&main, Some(&main), EM_X86_64, true).unwrap_err(),
        bad
    );
    let reject = |change: fn(&mut [u8]), why| {
        let mut altered = main.clone();
        change(&mut altered);
        assert_eq!(
            plan_elf64_exec(&altered, Some(&loader), EM_X86_64, true).unwrap_err(),
            why
        );
    };
    reject(|b| b[7] = ELFOSABI_FREEBSD, bad);
    reject(|b| b[7] = 255, bad);
    reject(|b| b[INTERP] = 0, bad);
    reject(|b| b[DYNAMIC] = 0, bad);
    reject(|b| put(b, DYNAMIC + 32, 15), bad);
    reject(|b| b[400] = 0, bad);
    reject(|b| b[TEXT] = PT_INTERP as u8, bad);
    reject(
        |b| b[TEXT..TEXT + 4].copy_from_slice(&0x6f43_4f52u32.to_le_bytes()),
        bad,
    );
    reject(|b| b[FIXED_TEXT + 4] |= PF_W as u8, ElfError::WxSegment);
    reject(
        |b| put(b, FIXED_DATA + 16, LINK),
        ElfError::OverlappingSegments,
    );
    reject(|b| put(b, FIXED_DATA + 16, 0), ElfError::InvalidAddress);
    reject(|b| put(b, FIXED_DATA + 16, GIB), ElfError::InvalidAddress);
    reject(|b| put(b, 24, LINK + DATA_RVA), ElfError::InvalidAddress);
}

#[test]
fn reject_fixed_images_and_invalid_permissions() {
    let mut bytes = pie(EM_X86_64, &[]);
    bytes[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    bytes[56..58].copy_from_slice(&2u16.to_le_bytes()); // legacy image has no RELA marker
    put(&mut bytes, 24, 0x400000 + ENTRY);
    put(&mut bytes, TEXT + 16, 0x400000);
    put(&mut bytes, DATA + 16, 0x400000 + DATA_RVA);
    rejected(&bytes, ElfError::BadProgramHeader);
    for (flags, why) in [
        (PF_X, ElfError::BadProgramHeader),
        (PF_R | PF_W, ElfError::InvalidAddress),
        (PF_R | PF_W | PF_X, ElfError::WxSegment),
    ] {
        let mut bytes = pie(EM_X86_64, &[]);
        bytes[TEXT + 4..TEXT + 8].copy_from_slice(&flags.to_le_bytes());
        rejected(&bytes, why);
    }
    let mut overlap = pie(EM_X86_64, &[]);
    put(&mut overlap, DATA + 16, 0);
    rejected(&overlap, ElfError::OverlappingSegments);
}

#[test]
fn native_loader_resolves_read_only_data_and_requires_native_marker() {
    let mut bytes = pie(EM_X86_64, &[(DATA_RVA, ENTRY)]);
    bytes[DATA + 4..DATA + 8].copy_from_slice(&PF_R.to_le_bytes());
    let layout = Layout::random(|| 0);
    let image = native_image(&bytes, EM_X86_64, layout).unwrap();
    let data = &image.segments[1];
    assert_eq!(word(&data.pages[0], 0), image.entry_va);
    assert_eq!(data.perms, VmPerms::READ | VmPerms::USER);
    bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
    assert!(
        plan_elf64_load(&bytes, None, EM_X86_64)
            .unwrap()
            .abi.confined()
    );
    assert_eq!(
        native_image(&bytes, EM_X86_64, layout).unwrap_err(),
        ElfError::BadProgramHeader
    );
}

#[test]
fn entry_and_relocations_obey_byte_bounds_before_page_rounding() {
    let mut bytes = pie(EM_X86_64, &[(DATA_RVA + PAGE, ENTRY)]);
    put(&mut bytes, TEXT + 32, ENTRY + 1);
    put(&mut bytes, DATA + 40, PAGE + 8);
    plan_elf64_load(&bytes, None, EM_X86_64).unwrap();
    put(&mut bytes, DATA + 40, PAGE + 7);
    rejected(&bytes, ElfError::InvalidAddress); // final byte falls in padding
    put(&mut bytes, DATA + 40, PAGE + 8);
    put(&mut bytes, TEXT + 32, ENTRY);
    rejected(&bytes, ElfError::InvalidAddress); // entry lands in BSS
    put(&mut bytes, TEXT + 40, ENTRY);
    rejected(&bytes, ElfError::InvalidAddress); // entry lands in page padding

    let mut bytes = pie(EM_X86_64, &[(DATA_RVA, ENTRY)]);
    put(&mut bytes, DATA + 8, PAGE + 8);
    put(&mut bytes, DATA + 16, DATA_RVA + 8);
    put(&mut bytes, DATA + 32, PAGE - 8);
    rejected(&bytes, ElfError::InvalidAddress); // word precedes the first data byte
    put(&mut bytes, RECORDS, DATA_RVA + 8);
    plan_elf64_load(&bytes, None, EM_X86_64).unwrap();
}

#[test]
fn reject_invalid_rela_records() {
    for (target, addend, why) in [
        (ENTRY, 0, ElfError::InvalidAddress),
        (END, 0, ElfError::InvalidAddress),
        (DATA_RVA + 1, 0, ElfError::BadProgramHeader),
        (DATA_RVA, GIB, ElfError::BadProgramHeader),
    ] {
        rejected(&pie(EM_X86_64, &[(target, addend)]), why);
    }
    let duplicate = pie(EM_X86_64, &[(DATA_RVA, ENTRY), (DATA_RVA, 0)]);
    rejected(&duplicate, ElfError::BadProgramHeader);
    let mut bytes = pie(EM_X86_64, &[(DATA_RVA, ENTRY)]);
    put(&mut bytes, RECORDS + 8, 1027); // AArch64 relocation in x86-64 ELF
    rejected(&bytes, ElfError::BadProgramHeader);
    put(&mut bytes, RECORDS + 8, 8);
    put(&mut bytes, RELA + 32, 23);
    rejected(&bytes, ElfError::BadProgramHeader);
}

#[test]
fn load_alignment_applies_after_randomization() {
    let mut bytes = pie(EM_X86_64, &[]);
    for align in [PAGE, 65536, 2 << 20] {
        put(&mut bytes, TEXT + 48, align);
        let plan = plan_elf64_load(&bytes, None, EM_X86_64).unwrap();
        assert_eq!(plan.alignment, align);
        let layout = Layout::random(|| u64::MAX);
        let image = native_image(&bytes, EM_X86_64, layout).unwrap();
        assert_eq!(image.entry_va - ENTRY, layout.aligned(align).image);
        assert_eq!(image.segments[0].va_start % align, 0);
    }
    for align in [PAGE + 1, 4 << 20] {
        put(&mut bytes, TEXT + 48, align);
        rejected(&bytes, ElfError::InvalidAddress);
    }
    put(&mut bytes, TEXT + 48, PAGE);
    put(&mut bytes, DATA + 16, DATA_RVA + 1);
    rejected(&bytes, ElfError::InvalidAddress);
}

fn regions(l: Layout) -> [u64; 7] {
    [
        l.image, l.interp, l.mmap, l.brk_gap, l.config, l.ramdisk, l.stack,
    ]
}

#[test]
fn separate_draws_for_disjoint_regions_and_guarded_stacks() {
    let low = Layout::random(|| 0);
    let high = Layout::random(|| u64::MAX);
    // Vary one input at a time. No two regions should share a draw.
    let mut changed = [false; 7];
    for i in 0..7 {
        let mut draws = [0; 7];
        draws[i] = u64::MAX;
        let mut draws = draws.into_iter();
        let current = Layout::random(|| draws.next().unwrap());
        let mut differences = 0;
        for (j, value) in regions(current).into_iter().enumerate() {
            if value != regions(low)[j] {
                differences += 1;
                changed[j] = true;
            }
        }
        assert_eq!(differences, 1);
    }
    assert!(changed.into_iter().all(|value| value));
    assert!(low.image > INTERP_LOAD_BIAS && low.brk_gap >= PAGE);
    assert!(high.image + GIB + high.brk_gap < low.interp);
    assert!(high.interp + GIB < low.config && low.config >= CONFIG_BASE);
    assert!(high.config < CONFIG_LIMIT && CONFIG_LIMIT < low.ramdisk);
    assert!(high.ramdisk + GIB < low.mmap && high.mmap < USER_MMAP_LIMIT);
    for l in [low, high, Layout::random(|| 0x1234_5678_9abc_def0)] {
        assert!(regions(l).into_iter().all(|va| va % PAGE == 0));
        assert_eq!((USER_STACK_TOP - l.stack) % STACK_STRIDE, 0);
        let bottom = l.stack - USER_STACK_PAGES as u64 * PAGE;
        assert!(bottom > USER_MMAP_LIMIT);
        assert!(is_user_mappable_va(bottom));
        assert!(is_user_mappable_va(l.stack - 1));
        assert!(!is_user_mappable_va(bottom - 1));
        assert!(!is_user_mappable_va(l.stack));
        use corgos_abi::vm::{SMALL_STACK_PAGES, STACK_BAND_SIZE};
        let short_top = l.stack - STACK_BAND_SIZE;
        let short_bottom = short_top - SMALL_STACK_PAGES as u64 * PAGE;
        assert!(short_bottom > USER_MMAP_LIMIT);
        assert!(is_user_mappable_va(short_bottom));
        assert!(is_user_mappable_va(short_top - 1));
        assert!(!is_user_mappable_va(short_bottom - 1));
        assert!(!is_user_mappable_va(short_top));
    }
}
