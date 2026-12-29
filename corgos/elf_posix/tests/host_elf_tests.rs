//! Host unit and integration tests for `corgos_elf_posix`:
//! - Synthetic PIE (`ET_DYN`) and dynamic (`PT_INTERP`) ELF64 loading
//! - W^X rejection of writable+executable ELF64 segments
//! - System V / Linux initial stack layout (`argc`, `argv`, `envp`, `auxv`, 16-byte SP alignment)
//! - Dual-arch Linux syscall decoding and `utsname`, `stat`, and `linux_dirent64` serialization

use corgos_abi::elf64::{ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_AARCH64, EM_X86_64, PF_R, PF_W, PF_X, PT_INTERP, PT_LOAD};
use corgos_abi::posix::{PosixDirent, PosixStat, S_IFREG};
use corgos_abi::vm::USER_STACK_TOP;
use corgos_elf_posix::elf_loader::*;
use corgos_elf_posix::linux_abi::*;

fn build_synthetic_elf64(
    e_type: u16,
    e_machine: u16,
    osabi: u8,
    entry: u64,
    interp: Option<&[u8]>,
    code: &[u8],
    seg_flags: u32,
) -> Vec<u8> {
    let phnum: u16 = if interp.is_some() { 2 } else { 1 };
    let mut buf = vec![0u8; 4096];
    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS64;
    buf[5] = ELFDATA2LSB;
    buf[6] = 1;
    buf[7] = osabi;
    buf[16..18].copy_from_slice(&e_type.to_le_bytes());
    buf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&entry.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&phnum.to_le_bytes());

    let code_off = 4096usize + (entry as usize % 4096);
    buf.resize(code_off + code.len(), 0);
    buf[code_off..code_off + code.len()].copy_from_slice(code);

    // PHDR 0: PT_LOAD
    let mut ph0 = 64usize;
    buf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    buf[ph0 + 4..ph0 + 8].copy_from_slice(&seg_flags.to_le_bytes());
    buf[ph0 + 8..ph0 + 16].copy_from_slice(&(code_off as u64).to_le_bytes());
    buf[ph0 + 16..ph0 + 24].copy_from_slice(&entry.to_le_bytes());
    buf[ph0 + 32..ph0 + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    buf[ph0 + 40..ph0 + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    buf[ph0 + 48..ph0 + 56].copy_from_slice(&4096u64.to_le_bytes());

    if let Some(ip) = interp {
        let ioff = 1024usize;
        buf[ioff..ioff + ip.len()].copy_from_slice(ip);
        ph0 += 56;
        buf[ph0..ph0 + 4].copy_from_slice(&PT_INTERP.to_le_bytes());
        buf[ph0 + 4..ph0 + 8].copy_from_slice(&PF_R.to_le_bytes());
        buf[ph0 + 8..ph0 + 16].copy_from_slice(&(ioff as u64).to_le_bytes());
        buf[ph0 + 32..ph0 + 40].copy_from_slice(&(ip.len() as u64).to_le_bytes());
        buf[ph0 + 40..ph0 + 48].copy_from_slice(&(ip.len() as u64).to_le_bytes());
    }
    buf
}

#[test]
fn test_pie_and_dynamic_pt_interp_loading_and_auxv_stack() {
    let main_elf = build_synthetic_elf64(
        ET_DYN,
        EM_X86_64,
        ELFOSABI_LINUX,
        0x1000,
        Some(b"/lib64/ld-linux-x86-64.so.2\0"),
        &[0x90, 0xC3],
        PF_R | PF_X,
    );
    let ld_elf = build_synthetic_elf64(
        ET_DYN,
        EM_X86_64,
        ELFOSABI_LINUX,
        0x2000,
        None,
        &[0xCC],
        PF_R | PF_X,
    );

    assert_eq!(
        extract_interp_path(&main_elf, EM_X86_64).unwrap().as_deref(),
        Some("/lib64/ld-linux-x86-64.so.2")
    );
    assert!(is_foreign_linux_elf(&main_elf, EM_X86_64));

    let plan = plan_elf64_load(&main_elf, Some(&ld_elf), EM_X86_64).unwrap();
    assert!(plan.abi.confined());
    assert_eq!(plan.program_entry_va, PIE_LOAD_BIAS + 0x1000);
    assert_eq!(plan.entry_va, INTERP_LOAD_BIAS + 0x2000);
    assert_eq!(plan.interp_base, INTERP_LOAD_BIAS);
    assert_eq!(plan.segments.len(), 2);

    // Build Linux initial stack and validate argc, argv, envp, auxv, and 16-byte SP alignment.
    let args = vec![String::from("/usr/bin/curl"), String::from("--version")];
    let envs = vec![String::from("PATH=/usr/bin:/bin")];
    let (page, sp) = build_initial_stack_page(USER_STACK_TOP, &args, &envs, &plan, [0xAA; 16]);
    assert_eq!(sp & 0xF, 0, "Initial SP must be 16-byte aligned");

    let base = USER_STACK_TOP - 4096;
    let off = (sp - base) as usize;
    let read_u64 = |o: usize| u64::from_le_bytes(page[o..o + 8].try_into().unwrap());
    assert_eq!(read_u64(off), 2); // argc
    let argv0_va = read_u64(off + 8);
    let argv0_off = (argv0_va - base) as usize;
    assert_eq!(&page[argv0_off..argv0_off + 13], b"/usr/bin/curl");
    assert_eq!(read_u64(off + 24), 0); // argv null terminator
    let env0_va = read_u64(off + 32);
    let env0_off = (env0_va - base) as usize;
    assert_eq!(&page[env0_off..env0_off + 18], b"PATH=/usr/bin:/bin");
    assert_eq!(read_u64(off + 40), 0); // envp null terminator

    // Walk auxv and verify AT_BASE + AT_ENTRY + AT_PAGESZ
    let mut found_base = false;
    let mut found_entry = false;
    let mut aoff = off + 48;
    loop {
        let k = read_u64(aoff);
        let v = read_u64(aoff + 8);
        if k == AT_NULL {
            break;
        }
        if k == AT_BASE {
            assert_eq!(v, INTERP_LOAD_BIAS);
            found_base = true;
        }
        if k == AT_ENTRY {
            assert_eq!(v, PIE_LOAD_BIAS + 0x1000);
            found_entry = true;
        }
        aoff += 16;
    }
    assert!(found_base && found_entry);
}

#[test]
fn test_interpreter_requires_pie_and_contributes_to_alignment() {
    use corgos_abi::elf64::ElfError;
    let main = build_synthetic_elf64(
        ET_DYN, EM_AARCH64, ELFOSABI_LINUX, 0x1000, Some(b"/lib/ld.so\0"), &[0; 4], PF_R | PF_X,
    );
    let mut interp = build_synthetic_elf64(
        ET_EXEC, EM_AARCH64, ELFOSABI_LINUX, 0x1000, None, &[0; 4], PF_R | PF_X,
    );
    assert_eq!(
        plan_elf64_load(&main, Some(&interp), EM_AARCH64).unwrap_err(),
        ElfError::BadProgramHeader
    );
    interp[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    interp[64 + 48..64 + 56].copy_from_slice(&65536u64.to_le_bytes());
    let plan = plan_elf64_load(&main, Some(&interp), EM_AARCH64).unwrap();
    assert_eq!(plan.alignment, 65536);
    let layout = Layout::random(|| u64::MAX).aligned(plan.alignment);
    assert_eq!(layout.image % 65536, 0);
    assert_eq!(layout.interp % 65536, 0);
    assert_eq!(plan.entry_va + layout.slide(plan.entry_va), layout.interp + 0x1000);
    assert_eq!(
        plan.program_entry_va + layout.slide(plan.program_entry_va),
        layout.image + 0x1000
    );
}

#[test]
fn test_wx_elf_segment_rejected() {
    let bad = build_synthetic_elf64(ET_DYN, EM_AARCH64, ELFOSABI_LINUX, 0x400000, None, &[0], PF_R | PF_W | PF_X);
    assert_eq!(
        plan_elf64_load(&bad, None, EM_AARCH64).unwrap_err(),
        corgos_abi::elf64::ElfError::WxSegment
    );
}

#[test]
fn test_linux_syscall_decoding_and_abi_serializers() {
    assert_eq!(decode_linux_syscall(LinuxArch::X86_64, 1), LinuxSyscall::Write);
    assert_eq!(decode_linux_syscall(LinuxArch::X86_64, 231), LinuxSyscall::ExitGroup);
    assert_eq!(decode_linux_syscall(LinuxArch::X86_64, 158), LinuxSyscall::ArchPrctl);
    assert_eq!(decode_linux_syscall(LinuxArch::Aarch64, 64), LinuxSyscall::Write);
    assert_eq!(decode_linux_syscall(LinuxArch::Aarch64, 94), LinuxSyscall::ExitGroup);
    assert_eq!(decode_linux_syscall(LinuxArch::Aarch64, 56), LinuxSyscall::OpenAt);

    let uts = build_linux_utsname(LinuxArch::X86_64);
    assert_eq!(&uts.sysname[..5], b"Linux");
    let build = corgos_abi::build_info::BUILD.as_bytes();
    assert_eq!(&uts.version[..build.len()], build);
    assert_eq!(uts.version[build.len()], 0);
    assert_eq!(&uts.machine[..6], b"x86_64");

    let st = PosixStat {
        st_ino: 42,
        st_mode: S_IFREG | 0o755,
        st_size: 12345,
        ..Default::default()
    };
    assert_eq!(serialize_linux_stat(LinuxArch::X86_64, &st).len(), 144);
    assert_eq!(serialize_linux_stat(LinuxArch::Aarch64, &st).len(), 128);

    let mut d = PosixDirent {
        d_ino: 9,
        d_type: 1,
        d_namlen: 3,
        ..Default::default()
    };
    d.d_name[..3].copy_from_slice(b"git");
    let raw = serialize_linux_dirent64(&[d], 256);
    assert_eq!(raw.len() % 8, 0);
    assert_eq!(&raw[19..22], b"git");
}

#[test]
fn freebsd_elf_uses_its_interpreter_and_auxiliary_vector() {
    for machine in [EM_X86_64, EM_AARCH64] {
        let main = build_synthetic_elf64(
            ET_DYN,
            machine,
            ELFOSABI_FREEBSD,
            0x1000,
            Some(b"/libexec/ld-elf.so.1\0"),
            &[0x90],
            PF_R | PF_X,
        );
        let mut loader = build_synthetic_elf64(
            ET_DYN,
            machine,
            ELFOSABI_FREEBSD,
            0x2000,
            None,
            &[0x90],
            PF_R | PF_X,
        );
        assert!(!is_foreign_linux_elf(&main, machine));
        let plan = plan_elf64_load(&main, Some(&loader), machine).unwrap();
        assert_eq!(plan.abi, ImageAbi::FreeBsd);
        assert!(plan.abi.confined());
        let (stack, sp) = build_initial_stack_pages_with_creds(
            USER_STACK_TOP,
            1,
            &["alias".into()],
            &[],
            &plan,
            [0x5a; 16],
            ExecIdentity {
                creds: corgos_abi::perm::Credentials::root(),
                path: Some("/bin/cat"),
                stack_pages: 64,
            },
        );
        let base = USER_STACK_TOP - stack.len() as u64;
        let word = |off: usize| u64::from_le_bytes(stack[off..off + 8].try_into().unwrap());
        let ptr = (sp - base) as usize;
        let entries: std::collections::BTreeMap<_, _> = (0..21)
            .map(|i| (word(ptr + 32 + 16 * i), word(ptr + 40 + 16 * i)))
            .collect();
        let path = (entries[&15] - base) as usize;
        assert_eq!(&stack[path..path + 9], b"/bin/cat\0");
        assert_ne!(entries[&15], word(ptr + 8));
        let seed = (entries[&16] - base) as usize;
        assert_eq!(entries[&17], 16);
        assert_eq!(&stack[seed..seed + 16], &[0x5a; 16]);
        assert_eq!(entries[&20] % 8, 0);
        assert_eq!(word((entries[&20] - base) as usize), 4096);
        assert_eq!(entries[&21], 24);
        assert_eq!(word((entries[&20] - base) as usize + 16), 0);
        assert_eq!(entries[&35], USER_STACK_TOP);
        assert_eq!(entries[&36], 64 * 4096);
        assert_eq!(entries[&23], 3);
        assert!(entries[&25] <= 3);
        loader[7] = ELFOSABI_LINUX;
        assert!(plan_elf64_load(&main, Some(&loader), machine).is_err());
    }
}

#[test]
fn freebsd_errno_and_metadata_use_native_field_sizes() {
    use corgos_abi::jail::carry_result;
    use corgos_elf_posix::freebsd_abi;
    assert_eq!(carry_result(0), (0, false));
    assert_eq!(carry_result(0x1234_5678_90ab), (0x1234_5678_90ab, false));
    assert_eq!(carry_result((-11i64) as u64), (35, true));
    assert_eq!(carry_result((-38i64) as u64), (78, true));
    assert_eq!(carry_result((-111i64) as u64), (61, true));
    let file = PosixStat {
        st_ino: 99,
        st_nlink: 2,
        st_mode: S_IFREG | 0o640,
        st_size: 1 << 39,
        st_mtime: 123,
        ..Default::default()
    };
    let out = freebsd_abi::stat(&file);
    assert_eq!(out.len(), 224);
    assert_eq!(&out[8..16], &99u64.to_le_bytes());
    assert_eq!(&out[16..24], &2u64.to_le_bytes());
    assert_eq!(&out[24..26], &(file.st_mode as u16).to_le_bytes());
    assert_eq!(&out[64..72], &123i64.to_le_bytes());
    assert_eq!(&out[112..120], &(1i64 << 39).to_le_bytes());
}

#[test]
fn guest_maps_reports_exec_offsets_and_the_reserved_stack() {
    use corgos_abi::vm::{SMALL_STACK_PAGES, STACK_BAND_SIZE, USER_STACK_PAGES};
    use corgos_elf_posix::coredump::CoreFileMapping;
    let image = CoreFileMapping {
        start: 0x40002000,
        end: 0x40004000,
        file_offset: 0x2000,
    };
    for (top, pages) in [
        (USER_STACK_TOP, USER_STACK_PAGES),
        (USER_STACK_TOP - STACK_BAND_SIZE, SMALL_STACK_PAGES),
    ] {
        let base = top - (pages * corgos_abi::vm::PAGE_SIZE) as u64;
        let maps = serialize_linux_maps("/bin/test\nline", &[image], &(base..top));
        assert_eq!(
            String::from_utf8(maps).unwrap(),
            format!("40002000-40004000 r-xp 00002000 00:00 0 /bin/test\\012line\n\
                     {base:x}-{top:x} rw-p 00000000 00:00 0 [stack]\n")
        );
    }
    assert!(serialize_linux_maps("", &[], &(0..0)).is_empty());
}

#[test]
fn guest_wait4_accepts_rusage_and_checks_both_copyouts() {
    use corgos_elf_posix::freebsd_abi::decode;
    for arch in [LinuxArch::X86_64, LinuxArch::Aarch64] {
        let mut args = [42, 0x100, 0, 0x200, 0, 0];
        assert_eq!(decode(arch, 7, &mut args), Ok(LinuxSyscall::Wait4));
        args[2] = 4;
        assert_eq!(decode(arch, 7, &mut args), Ok(LinuxSyscall::Unknown(7)));
    }
    let mut copied = Vec::new();
    assert!(copy_wait_result(0x100, 0x200, 0x700, 12_345_678_999, |a, bytes| {
        copied.push((a, bytes.to_vec()));
        true
    }));
    assert_eq!(copied.len(), 2);
    assert_eq!(copied[0], (0x100, vec![0, 7, 0, 0]));
    let (addr, ru) = &copied[1];
    assert_eq!((*addr, ru.len()), (0x200, 144));
    assert_eq!(ru[..8], 12_i64.to_le_bytes());
    assert_eq!(ru[8..16], 345_678_i64.to_le_bytes());
    assert!(ru[16..].iter().all(|&b| b == 0));
    assert!(copy_wait_result(0, 0, 0, 0, |_, _| panic!("null pointer")));
    assert!(!copy_wait_result(1, 2, 0, 0, |a, _| a != 1));
    assert!(!copy_wait_result(0, 2, 0, 0, |a, _| a != 2));
}

#[test]
fn freebsd_rfork_rejects_rfspawn_for_libc_vfork_fallback() {
    use corgos_abi::posix::EINVAL;
    use corgos_elf_posix::freebsd_abi::decode;
    const RFSPAWN: u64 = 1 << 31;
    for arch in [LinuxArch::X86_64, LinuxArch::Aarch64] {
        let mut a = [0; 6];
        for flags in [RFSPAWN, 0xffff_ffff_8000_0000, RFSPAWN | 0x14] {
            a[0] = flags;
            assert_eq!(decode(arch, 251, &mut a), Err(EINVAL));
        }
        a[0] = 0x14; // RFPROC | RFFDG is a separate, unsupported operation.
        assert_eq!(decode(arch, 251, &mut a), Ok(LinuxSyscall::Unknown(251)));
        assert_eq!(decode(arch, 66, &mut a), Ok(LinuxSyscall::Vfork));
    }
}

#[test]
fn freebsd_file_metadata_translates_flags_before_dispatch() {
    use corgos_abi::posix::{EFAULT, EINVAL, EOPNOTSUPP};
    use corgos_elf_posix::freebsd_abi::decode;
    for arch in [LinuxArch::X86_64, LinuxArch::Aarch64] {
        let mut a = [0x2000, 1, 0, 0, 0, 0];
        assert_eq!(decode(arch, 376, &mut a), Ok(LinuxSyscall::Access));
        a[1] = 8;
        assert_eq!(decode(arch, 376, &mut a), Err(EINVAL));
        let mut path = [AT_FDCWD as u64, 0x2000, 0o755, 0, 0, 0];
        assert_eq!(decode(arch, 490, &mut path), Ok(LinuxSyscall::FchmodAt));
        path[3] = 0x200;
        assert_eq!(decode(arch, 490, &mut path), Err(EOPNOTSUPP));
        path[2] = 0x3000;
        assert_eq!(decode(arch, 547, &mut path), Ok(LinuxSyscall::UtimensAt));
        assert_eq!(path[3], u64::from(AT_SYMLINK_NOFOLLOW));
        assert_eq!(decode(arch, 547, &mut path), Err(EINVAL));
        path[2] = 1;
        assert_eq!(decode(arch, 489, &mut path), Ok(LinuxSyscall::FaccessAt));
        path[1] = 0;
        path[3] = 0;
        assert_eq!(decode(arch, 547, &mut path), Err(EFAULT));
    }
}

#[test]
fn file_time_sentinels_are_specific_to_each_guest_abi() {
    use corgos_abi::posix::{EINVAL, UTIME_NOW_IPC, UTIME_OMIT_IPC};
    for (abi, other, now) in [
        (ImageAbi::FreeBsd, ImageAbi::Linux, -1_i64),
        (ImageAbi::Linux, ImageAbi::FreeBsd, 0x3fff_ffff),
    ] {
        let mut times = [0; 32];
        times[..8].copy_from_slice(&(-1_i64).to_le_bytes());
        times[8..16].copy_from_slice(&now.to_le_bytes());
        times[24..].copy_from_slice(&(now - 1).to_le_bytes());
        assert_eq!(decode_file_times(&times, abi), Ok((UTIME_NOW_IPC, UTIME_OMIT_IPC)));
        times[..8].copy_from_slice(&42_i64.to_le_bytes());
        assert_eq!(decode_file_times(&times, other), Err(EINVAL));
        times[8..16].copy_from_slice(&999_999_999_i64.to_le_bytes());
        assert_eq!(decode_file_times(&times, abi), Ok((42, UTIME_OMIT_IPC)));
        times[8..16].copy_from_slice(&1_000_000_000_i64.to_le_bytes());
        assert_eq!(decode_file_times(&times, abi), Err(EINVAL));
        times[8..16].fill(0);
        times[..8].copy_from_slice(&i64::from(UTIME_OMIT_IPC).to_le_bytes());
        assert_eq!(decode_file_times(&times, abi), Err(EINVAL));
    }
}

#[test]
fn freebsd_numbers_never_fall_through_to_linux() {
    use corgos_elf_posix::freebsd_abi::decode;
    for arch in [LinuxArch::X86_64, LinuxArch::Aarch64] {
        let mut a = [0; 6];
        assert_eq!(decode(arch, 1, &mut a), Ok(LinuxSyscall::ExitGroup));
        assert_eq!(decode(arch, 3, &mut a), Ok(LinuxSyscall::Read));
        assert_eq!(decode(arch, 9999, &mut a), Ok(LinuxSyscall::Unknown(9999)));
        assert_eq!(decode(arch, 2, &mut a), Ok(LinuxSyscall::Fork));
        assert_eq!(decode(arch, 7, &mut a), Ok(LinuxSyscall::Wait4));
        assert_eq!(decode(arch, 66, &mut a), Ok(LinuxSyscall::Vfork));
        let mut link = [123, 456, 0, 0, 0, 0];
        assert_eq!(decode(arch, 9, &mut link), Ok(LinuxSyscall::LinkAt));
        assert_eq!(link, [(-100i64) as u64, 123, (-100i64) as u64, 456, 0x400, 0]);
        assert_eq!(decode(arch, 495, &mut link), Ok(LinuxSyscall::LinkAt));
        link[4] |= 1;
        assert_eq!(decode(arch, 495, &mut link), Ok(LinuxSyscall::Unknown(495)));
        assert_eq!(decode(arch, 57, &mut a), Ok(LinuxSyscall::Symlink));
        assert_eq!(decode(arch, 495, &mut a), Ok(LinuxSyscall::LinkAt));
        assert_eq!(decode(arch, 502, &mut a), Ok(LinuxSyscall::SymlinkAt));
        a[1] = 0x100004;
        assert_eq!(decode(arch, 542, &mut a), Ok(LinuxSyscall::Pipe2));
        assert_eq!(a[1], 0o2004000);
        a[1] = 0x100;
        assert!(decode(arch, 542, &mut a).is_err());
        a[2] = 0x100601;
        assert_eq!(decode(arch, 499, &mut a), Ok(LinuxSyscall::OpenAt));
        assert_eq!(a[2], 0o2001101);
        a[2] = 0x100;
        assert!(decode(arch, 499, &mut a).is_err());
    }
}

#[test]
fn guest_directory_records_preserve_long_names_and_record_boundaries() {
    use corgos_abi::posix::PosixDirentLong;
    let name = "x".repeat(255);
    let entry = PosixDirentLong::encode(7, 1, &name).unwrap();
    for (abi, header) in [(ImageAbi::Linux, 19), (ImageAbi::FreeBsd, 24)] {
        let (wire, count) = directory_records(&[entry, entry], 280, 9, abi);
        assert_eq!((wire.len(), count), (280, 1));
        assert_eq!(&wire[8..16], &10_u64.to_le_bytes());
        assert_eq!(&wire[16..18], &280_u16.to_le_bytes());
        if abi == ImageAbi::FreeBsd {
            assert_eq!(&wire[20..22], &255_u16.to_le_bytes());
        }
        assert_eq!(&wire[header..header + name.len()], name.as_bytes());
        assert_eq!(wire[header + name.len()], 0);
        assert_eq!(directory_records(&[entry], 279, 9, abi).1, 0);
    }
}

#[test]
fn directory_records_resume_at_the_first_unread_entry() {
    let mut entry = PosixDirent {
        d_ino: 7,
        d_namlen: 4,
        d_type: 2,
        ..Default::default()
    };
    entry.d_name[..4].copy_from_slice(b"docs");
    for (abi, size, name) in [(ImageAbi::Linux, 24, 19), (ImageAbi::FreeBsd, 32, 24)] {
        let (out, n) = directory_records(&[entry, entry], size, 42, abi);
        assert_eq!(n, 1);
        assert_eq!(out.len(), size);
        assert_eq!(&out[8..16], &43u64.to_le_bytes());
        assert_eq!(&out[name..name + 5], b"docs\0");
        if abi == ImageAbi::FreeBsd {
            assert_eq!(&out[20..22], &4u16.to_le_bytes());
        }
        assert_eq!(directory_records(&[entry], size - 1, 43, abi).1, 0);
    }
}

#[test]
fn freebsd_mapping_constraints_are_explicit() {
    use corgos_elf_posix::freebsd_abi::decode;
    for arch in [LinuxArch::X86_64, LinuxArch::Aarch64] {
        let mut guard = [0, 8192, 0, 0x2000, u64::MAX, 0];
        assert_eq!(decode(arch, 477, &mut guard), Ok(LinuxSyscall::Mmap));
        assert_eq!(guard[3], 0x2000);
        guard[2] = 3;
        assert!(decode(arch, 477, &mut guard).is_err());
        let mut alloc = [0, 8192, 3, (21 << 24) | 0x1002, u64::MAX, 0];
        assert_eq!(decode(arch, 477, &mut alloc), Ok(LinuxSyscall::Mmap));
        assert_eq!(alloc[3], (21 << 24) | 0x22);
        for flags in [0x4010, 0x80000, 31 << 24] {
            alloc[3] = flags;
            assert!(decode(arch, 477, &mut alloc).is_err());
        }
        let mut udp = [0, 0, 0, 0x82, 0, 0];
        assert_eq!(decode(arch, 29, &mut udp), Ok(LinuxSyscall::RecvFrom));
        assert_eq!(udp[3], 0x42);
    }
}

#[test]
fn freebsd_sysctl_reports_guest_architecture_and_wire_width() {
    use corgos_elf_posix::{freebsd_abi::sysctl_value, linux_abi::LinuxArch::*};
    let get = |arch, mib| sysctl_value(arch, mib, "builder", 2).unwrap();
    assert_eq!(get(X86_64, (1, 1)), b"FreeBSD\0");
    assert_eq!(get(Aarch64, (1, 10)), b"builder\0");
    assert_eq!(get(Aarch64, (1, 24)), 1_404_000u32.to_le_bytes());
    assert_eq!(get(X86_64, (6, 1)), b"amd64\0");
    assert_eq!(get(Aarch64, (6, 1)), b"arm64\0");
    assert_eq!(get(Aarch64, (6, 11)), b"aarch64\0");
    assert_eq!(get(X86_64, (6, 3)), 2u32.to_le_bytes());
    assert!(sysctl_value(X86_64, (1, 999), "builder", 2).is_err());
}

#[test]
fn freebsd_signal_masks_preserve_job_control_and_coalesce_pending_signals() {
    use corgos_abi::posix::{SIGKILL, SIGSTOP, SIGTERM, SIGUSR1};
    use corgos_elf_posix::freebsd_abi::SignalMask;
    let mut state = SignalMask::default();
    state.mask = state.updated(1, u128::MAX).unwrap();
    assert!(!state.defer(SIGKILL));
    assert!(!state.defer(SIGSTOP));
    assert!(state.defer(SIGUSR1));
    assert!(state.defer(SIGUSR1));
    assert!(state.defer(SIGTERM));
    assert_eq!(state.take_ready(), None);
    state.mask = state.updated(2, 1 << 29).unwrap();
    assert_eq!(state.take_ready(), Some(SIGUSR1));
    assert_eq!(state.take_ready(), None);
    state.mask = state.updated(3, 0).unwrap();
    assert_eq!(state.take_ready(), Some(SIGTERM));
    assert!(state.updated(0, 0).is_err());
}
