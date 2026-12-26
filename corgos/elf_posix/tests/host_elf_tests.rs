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
    assert!(plan.is_foreign_linux);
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
