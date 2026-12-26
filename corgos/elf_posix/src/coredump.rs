//! Streaming `no_std + alloc` ELF64 `ET_CORE` generator for x86-64 and AArch64.
//!
//! Layout follows Linux/GDB core conventions (inspired by Microsoft's `elfcore`):
//! - 64-byte `Elf64_Ehdr` (`ET_CORE`, `EM_X86_64` or `EM_AARCH64`)
//! - `PT_NOTE` segment carrying `NT_PRPSINFO`, `NT_PRSTATUS` (with `elf_gregset_t`),
//!   `NT_SIGINFO` (carrying faulting address), optional `NT_ARM_TLS` (AArch64),
//!   optional `NT_FILE` (mapped executable/file regions), and a CorgOS load-layout note
//! - Page-aligned `PT_LOAD` segments streamed forward in 64 KiB chunks with zero
//!   backward seeks so core files can be written sequentially to VFS or pipes.
//!
//! Limitations: emits a single crashing/primary thread `NT_PRSTATUS` note and caps
//! total dumped payload to `max_bytes` (preserving stack and PC regions first; regions
//! outside the budget retain `p_memsz` with `p_filesz = 0`).

#![forbid(unsafe_code)]

use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::elf64::{EM_AARCH64, EM_X86_64, PT_LOAD, PT_NOTE};
use corgos_abi::perf::PerfImages;
use corgos_abi::vm::PAGE_SIZE;

pub const ET_CORE: u16 = 4;
pub const NT_PRSTATUS: u32 = 1;
pub const NT_PRPSINFO: u32 = 3;
pub const NT_SIGINFO: u32 = 0x5349_4749;
pub const NT_FILE: u32 = 0x4649_4C45;
pub const NT_ARM_TLS: u32 = 0x0401;
/// Owner CORGOS, fixed little-endian u64 words. See encode_rva_note.
pub const NT_CORGOS_RVA: u32 = 0x5256_4101;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

const ELF_HEADER_SIZE: usize = 64;
const ELF_PHDR_SIZE: usize = 56;
const ELF_NOTE_ALIGN: usize = 4;
const CHUNK_BYTES: usize = 65536;

/// Target architecture of the generated ELF64 core dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreArch {
    X86_64,
    Aarch64,
}

impl CoreArch {
    pub const fn e_machine(self) -> u16 {
        match self {
            Self::X86_64 => EM_X86_64,
            Self::Aarch64 => EM_AARCH64,
        }
    }

    /// Linux gregset index of orig_rax or x8 on a syscall trap.
    pub const fn syscall_reg(self) -> usize {
        match self {
            Self::X86_64 => 15,
            Self::Aarch64 => 8,
        }
    }

    pub const fn greg_count(self) -> usize {
        match self {
            Self::X86_64 => 27,
            Self::Aarch64 => 34,
        }
    }
}

/// Process, signal, and register metadata encoded into `PT_NOTE`.
pub struct CoreDumpMeta<'a> {
    pub arch: CoreArch,
    pub pid: u32,
    pub ppid: u32,
    pub tid: u32,
    pub signal: i32,
    pub fault_addr: u64,
    pub fault_pc: u64,
    pub fault_sp: u64,
    pub tls_base: u64,
    pub comm: &'a str,
    pub psargs: &'a str,
    pub exe_path: &'a str,
    pub images: PerfImages,
    pub files: &'a [CoreFileMapping],
    /// General-purpose registers in Linux `elf_gregset_t` order.
    pub gprs: &'a [u64],
}

/// Page-aligned executable PT_LOAD mapping of the main ELF file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreFileMapping {
    pub start: u64,
    pub end: u64,
    pub file_offset: u64,
}

/// Single contiguous mapped virtual memory region to record as a `PT_LOAD` segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoreVmRegion {
    pub start: u64,
    pub end: u64,
    pub flags: u32,
}

impl CoreVmRegion {
    pub const fn len(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }

    pub const fn is_empty(&self) -> bool {
        self.end <= self.start
    }

    pub const fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
    }
}

#[inline]
const fn round_up(value: usize, align: usize) -> usize {
    if align == 0 {
        return value;
    }
    let rem = value % align;
    if rem == 0 {
        value
    } else {
        value + (align - rem)
    }
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn append_note(out: &mut Vec<u8>, name: &[u8], ntype: u32, desc: &[u8]) {
    let namesz = name.len() + 1;
    push_u32(out, namesz as u32);
    push_u32(out, desc.len() as u32);
    push_u32(out, ntype);
    out.extend_from_slice(name);
    out.push(0);
    let pad_name = round_up(namesz, ELF_NOTE_ALIGN) - namesz;
    out.resize(out.len() + pad_name, 0);
    out.extend_from_slice(desc);
    let pad_desc = round_up(desc.len(), ELF_NOTE_ALIGN) - desc.len();
    out.resize(out.len() + pad_desc, 0);
}

fn encode_prpsinfo(meta: &CoreDumpMeta<'_>) -> [u8; 136] {
    let mut b = [0u8; 136];
    b[0] = 0; // pr_state (running)
    b[1] = b'R'; // pr_sname
    b[2] = 0; // pr_zomb
    b[3] = 0; // pr_nice
    // offset 4..8: pad0, 8..16: pr_flag, 16..20: uid, 20..24: gid
    b[24..28].copy_from_slice(&meta.pid.to_le_bytes());
    b[28..32].copy_from_slice(&meta.ppid.to_le_bytes());
    b[32..36].copy_from_slice(&meta.pid.to_le_bytes()); // pr_pgrp
    b[36..40].copy_from_slice(&meta.pid.to_le_bytes()); // pr_sid
    let comm_bytes = meta.comm.as_bytes();
    let cn = comm_bytes.len().min(15);
    b[40..40 + cn].copy_from_slice(&comm_bytes[..cn]);
    let arg_bytes = meta.psargs.as_bytes();
    let an = arg_bytes.len().min(79);
    b[56..56 + an].copy_from_slice(&arg_bytes[..an]);
    b
}

fn encode_prstatus(meta: &CoreDumpMeta<'_>) -> Vec<u8> {
    let greg_n = meta.arch.greg_count();
    let mut desc = Vec::with_capacity(112 + greg_n * 8 + 8);
    let sig = meta.signal.max(0) as u32;
    push_u32(&mut desc, sig); // si_signo
    push_u32(&mut desc, 0); // si_code
    push_u32(&mut desc, 0); // si_errno
    push_u16(&mut desc, sig as u16); // pr_cursig
    push_u16(&mut desc, 0); // pad0
    push_u64(&mut desc, 0); // pr_sigpend
    push_u64(&mut desc, 0); // pr_sighold
    let lwp = if meta.tid != 0 { meta.tid } else { meta.pid };
    push_u32(&mut desc, lwp); // pr_pid (LWP / thread ID)
    push_u32(&mut desc, meta.ppid); // pr_ppid
    push_u32(&mut desc, meta.pid); // pr_pgrp
    push_u32(&mut desc, meta.pid); // pr_sid
    // pr_utime, pr_stime, pr_cutime, pr_cstime (4 * 16 bytes)
    desc.resize(desc.len() + 64, 0);
    // elf_gregset_t
    for i in 0..greg_n {
        let v = meta.gprs.get(i).copied().unwrap_or(0);
        push_u64(&mut desc, v);
    }
    push_u32(&mut desc, 0); // pr_fpvalid
    push_u32(&mut desc, 0); // pad1
    desc
}

fn encode_siginfo(meta: &CoreDumpMeta<'_>) -> [u8; 128] {
    let mut b = [0u8; 128];
    let sig = meta.signal.max(0) as u32;
    b[0..4].copy_from_slice(&sig.to_le_bytes()); // si_signo
    b[4..8].copy_from_slice(&0u32.to_le_bytes()); // si_errno
    // Code 1 carries a fault address or, for SIGSYS, the trapped call.
    // Explicit signals without a hardware or syscall PC use SI_KERNEL.
    let si_code: u32 = if meta.fault_addr != 0 { 1 } else { 0x80 };
    b[8..12].copy_from_slice(&si_code.to_le_bytes());
    b[16..24].copy_from_slice(&meta.fault_addr.to_le_bytes());
    if sig == corgos_abi::posix::SIGSYS as u32 && meta.fault_addr != 0 {
        // Linux ELF64 _sigsys layout. The full 64-bit register remains in PRSTATUS.
        let nr = meta.gprs.get(meta.arch.syscall_reg()).copied().unwrap_or(0);
        let arch = 0xc000_0000 | u32::from(meta.arch.e_machine()); // little endian, 64-bit
        b[24..28].copy_from_slice(&(nr as u32).to_le_bytes());
        b[28..32].copy_from_slice(&arch.to_le_bytes());
    }
    b
}

fn encode_nt_file(meta: &CoreDumpMeta<'_>, regions: &[CoreVmRegion]) -> Option<Vec<u8>> {
    if meta.exe_path.is_empty() {
        return None;
    }
    // Never label an interpreter or a shared library with the main binary's
    // name. The VM can split a segment, so account for the offset into it.
    let mut desc = Vec::new();
    let mut count = 0u64;
    push_u64(&mut desc, 0);
    push_u64(&mut desc, PAGE_SIZE as u64);
    for r in regions.iter().filter(|r| r.flags & PF_X != 0) {
        for file in meta.files {
            let start = r.start.max(file.start);
            let end = r.end.min(file.end);
            if start < end {
                let offset = file.file_offset.checked_add(start - file.start)?;
                push_u64(&mut desc, start);
                push_u64(&mut desc, end);
                push_u64(&mut desc, offset / PAGE_SIZE as u64);
                count += 1;
            }
        }
    }
    if count == 0 {
        return None;
    }
    desc[..8].copy_from_slice(&count.to_le_bytes());
    for _ in 0..count {
        desc.extend_from_slice(meta.exe_path.as_bytes());
        desc.push(0);
    }
    Some(desc)
}

/// Version, object (0 unknown, 1 main, 2 interpreter), raw fault PC, ELF
/// relative PC, then (load bias, start, exclusive end) for each object.
/// The standard PRSTATUS register set always contains the original addresses.
fn encode_rva_note(images: PerfImages, pc: u64) -> Vec<u8> {
    let (object, rva) = if let Some(rva) = images.image.rva(pc) {
        (1, rva)
    } else if let Some(rva) = images.interp.rva(pc) {
        (2, rva)
    } else {
        (0, 0)
    };
    let mut out = Vec::with_capacity(80);
    for word in [1, object, pc, rva] {
        push_u64(&mut out, word);
    }
    for image in [images.image, images.interp] {
        for word in [image.bias, image.start, image.end] {
            push_u64(&mut out, word);
        }
    }
    out
}

fn build_notes_blob(meta: &CoreDumpMeta<'_>, regions: &[CoreVmRegion]) -> Vec<u8> {
    let mut notes = Vec::with_capacity(1024);
    let prpsinfo = encode_prpsinfo(meta);
    append_note(&mut notes, b"CORE", NT_PRPSINFO, &prpsinfo);

    let prstatus = encode_prstatus(meta);
    append_note(&mut notes, b"CORE", NT_PRSTATUS, &prstatus);

    let siginfo = encode_siginfo(meta);
    append_note(&mut notes, b"CORE", NT_SIGINFO, &siginfo);

    if meta.arch == CoreArch::Aarch64 && meta.tls_base != 0 {
        append_note(
            &mut notes,
            b"LINUX",
            NT_ARM_TLS,
            &meta.tls_base.to_le_bytes(),
        );
    }

    if let Some(nt_file) = encode_nt_file(meta, regions) {
        append_note(&mut notes, b"CORE", NT_FILE, &nt_file);
    }
    if meta.images.valid() {
        let rva = encode_rva_note(meta.images, meta.fault_pc);
        append_note(&mut notes, b"CORGOS", NT_CORGOS_RVA, &rva);
    }
    notes
}

fn encode_ehdr(arch: CoreArch, phnum: u16) -> [u8; ELF_HEADER_SIZE] {
    let mut h = [0u8; ELF_HEADER_SIZE];
    h[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    h[4] = 2; // ELFCLASS64
    h[5] = 1; // ELFDATA2LSB
    h[6] = 1; // EV_CURRENT
    h[7] = 0; // ELFOSABI_NONE
    h[16..18].copy_from_slice(&ET_CORE.to_le_bytes());
    h[18..20].copy_from_slice(&arch.e_machine().to_le_bytes());
    h[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    h[32..40].copy_from_slice(&(ELF_HEADER_SIZE as u64).to_le_bytes()); // e_phoff
    h[52..54].copy_from_slice(&(ELF_HEADER_SIZE as u16).to_le_bytes()); // e_ehsize
    h[54..56].copy_from_slice(&(ELF_PHDR_SIZE as u16).to_le_bytes()); // e_phentsize
    h[56..58].copy_from_slice(&phnum.to_le_bytes());
    h
}

#[allow(clippy::too_many_arguments)]
fn encode_phdr(
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
) -> [u8; ELF_PHDR_SIZE] {
    let mut p = [0u8; ELF_PHDR_SIZE];
    p[0..4].copy_from_slice(&p_type.to_le_bytes());
    p[4..8].copy_from_slice(&p_flags.to_le_bytes());
    p[8..16].copy_from_slice(&p_offset.to_le_bytes());
    p[16..24].copy_from_slice(&p_vaddr.to_le_bytes());
    p[24..32].copy_from_slice(&0u64.to_le_bytes()); // p_paddr
    p[32..40].copy_from_slice(&p_filesz.to_le_bytes());
    p[40..48].copy_from_slice(&p_memsz.to_le_bytes());
    p[48..56].copy_from_slice(&p_align.to_le_bytes());
    p
}

/// Select `p_filesz` for each `PT_LOAD` region up front so total file size stays within
/// `max_bytes`, prioritizing the stack (`fault_sp`) and faulting code (`fault_pc`) regions.
fn plan_dump_sizes(
    meta: &CoreDumpMeta<'_>,
    regions: &[CoreVmRegion],
    data_start: usize,
    max_bytes: usize,
) -> Vec<u64> {
    let mut filesz = vec![0u64; regions.len()];
    let mut remaining = max_bytes.saturating_sub(data_start) as u64;

    // Pass 1: prioritize regions containing `fault_sp` or `fault_pc`.
    for (idx, r) in regions.iter().enumerate() {
        if r.contains(meta.fault_sp) || r.contains(meta.fault_pc) {
            let take = r.len().min(remaining) & !(PAGE_SIZE as u64 - 1);
            filesz[idx] = take;
            remaining = remaining.saturating_sub(take);
        }
    }
    // Pass 2: fill remaining budget in VA order.
    for (idx, r) in regions.iter().enumerate() {
        if filesz[idx] != 0 {
            continue;
        }
        let take = r.len().min(remaining) & !(PAGE_SIZE as u64 - 1);
        filesz[idx] = take;
        remaining = remaining.saturating_sub(take);
    }
    filesz
}

/// Stream a complete ELF64 `ET_CORE` file via `write_chunk`, reading guest memory via `read_mem`.
///
/// `read_mem(va, dst)` fills `dst` from the target address space and returns how many bytes
/// were readable (any unread tail is zero-filled so core generation never fails mid-stream).
/// Returns total bytes emitted on success.
pub fn write_elf64_coredump<R, W, E>(
    meta: &CoreDumpMeta<'_>,
    regions: &[CoreVmRegion],
    max_bytes: usize,
    mut read_mem: R,
    mut write_chunk: W,
) -> Result<usize, E>
where
    R: FnMut(u64, &mut [u8]) -> usize,
    W: FnMut(&[u8]) -> Result<(), E>,
{
    let valid_regions: Vec<CoreVmRegion> = regions
        .iter()
        .copied()
        .filter(|r| !r.is_empty())
        .take(u16::MAX as usize - 2)
        .collect();
    let notes = build_notes_blob(meta, &valid_regions);
    let phnum = (1 + valid_regions.len()) as u16;
    let phdrs_end = ELF_HEADER_SIZE + (phnum as usize) * ELF_PHDR_SIZE;
    let notes_off = round_up(phdrs_end, 8);
    let data_start = round_up(notes_off + notes.len(), PAGE_SIZE);
    let dump_sizes = plan_dump_sizes(meta, &valid_regions, data_start, max_bytes);

    let mut header_buf = Vec::with_capacity(data_start);
    header_buf.extend_from_slice(&encode_ehdr(meta.arch, phnum));
    header_buf.extend_from_slice(&encode_phdr(
        PT_NOTE,
        0,
        notes_off as u64,
        0,
        notes.len() as u64,
        0,
        ELF_NOTE_ALIGN as u64,
    ));

    let mut cur_off = data_start as u64;
    for (r, &fsz) in valid_regions.iter().zip(dump_sizes.iter()) {
        header_buf.extend_from_slice(&encode_phdr(
            PT_LOAD,
            r.flags,
            cur_off,
            r.start,
            fsz,
            r.len(),
            PAGE_SIZE as u64,
        ));
        cur_off = cur_off.saturating_add(fsz);
    }
    header_buf.resize(notes_off, 0);
    header_buf.extend_from_slice(&notes);
    header_buf.resize(data_start, 0);

    let mut total_written = 0usize;
    for chunk in header_buf.chunks(CHUNK_BYTES) {
        write_chunk(chunk)?;
        total_written += chunk.len();
    }

    let mut io_buf = vec![0u8; CHUNK_BYTES];
    for (r, &fsz) in valid_regions.iter().zip(dump_sizes.iter()) {
        let mut done = 0u64;
        while done < fsz {
            let step = ((fsz - done) as usize).min(CHUNK_BYTES);
            let slice = &mut io_buf[..step];
            let got = read_mem(r.start.saturating_add(done), slice).min(step);
            if got < step {
                slice[got..].fill(0);
            }
            write_chunk(slice)?;
            total_written += step;
            done += step as u64;
        }
    }
    Ok(total_written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpreter_faults_and_unknown_pcs_have_distinct_rva_notes() {
        let mut images = PerfImages::main(0x400000, 0x401000, 0x403000);
        images.interp = corgos_abi::perf::PerfImage {
            bias: 0x800000,
            start: 0x802000,
            end: 0x804000,
        };
        for (pc, object, rva) in [(0x802321, 2, 0x2321), (0x804000, 0, 0)] {
            let note = encode_rva_note(images, pc);
            let words: Vec<_> = note.as_chunks::<8>().0.iter()
                .map(|word| u64::from_le_bytes(*word)).collect();
            assert_eq!(&words[..4], &[1, object, pc, rva]);
            assert_eq!(&words[7..], &[0x800000, 0x802000, 0x804000]);
        }
    }

    #[test]
    fn test_x86_64_coredump_structure_and_notes() {
        let mut gprs = [0u64; 27];
        gprs[16] = 0x0040_1234; // rip
        gprs[19] = 0x7FFF_F000_0F80; // rsp
        let meta = CoreDumpMeta {
            arch: CoreArch::X86_64,
            pid: 42,
            ppid: 1,
            tid: 42,
            signal: 11,
            fault_addr: 0xDEAD_BEEF,
            fault_pc: 0x0040_1234,
            fault_sp: 0x7FFF_F000_0F80,
            tls_base: 0x7000_0000,
            comm: "crash_test",
            psargs: "/bin/crash_test --boom",
            exe_path: "/bin/crash_test",
            images: PerfImages::main(0x0040_0000, 0x0040_0000, 0x0040_2000),
            files: &[CoreFileMapping {
                start: 0x0040_0000,
                end: 0x0040_2000,
                file_offset: 0x2000,
            }],
            gprs: &gprs,
        };
        let regions = [
            CoreVmRegion {
                start: 0x0040_1000,
                end: 0x0040_2000,
                flags: PF_R | PF_X,
            },
            CoreVmRegion {
                start: 0x7FFF_F000_0000,
                end: 0x7FFF_F000_1000,
                flags: PF_R | PF_W,
            },
        ];

        let mut core = Vec::new();
        let written = write_elf64_coredump(
            &meta,
            &regions,
            1024 * 1024,
            |va, dst| {
                if va == 0x0040_1000 {
                    dst.fill(0x90);
                    dst.len()
                } else if va == 0x7FFF_F000_0000 {
                    dst.fill(0xAB);
                    dst.len()
                } else {
                    0
                }
            },
            |chunk| -> Result<(), ()> {
                core.extend_from_slice(chunk);
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(written, core.len());
        assert_eq!(&core[0..4], &[0x7F, b'E', b'L', b'F']);
        assert_eq!(u16::from_le_bytes(core[16..18].try_into().unwrap()), ET_CORE);
        assert_eq!(
            u16::from_le_bytes(core[18..20].try_into().unwrap()),
            EM_X86_64
        );
        assert_eq!(u16::from_le_bytes(core[56..58].try_into().unwrap()), 3);

        // Verify PT_NOTE header and note types.
        let ph0_off = 64;
        assert_eq!(
            u32::from_le_bytes(core[ph0_off..ph0_off + 4].try_into().unwrap()),
            PT_NOTE
        );
        let note_off =
            u64::from_le_bytes(core[ph0_off + 8..ph0_off + 16].try_into().unwrap()) as usize;
        let note_sz =
            u64::from_le_bytes(core[ph0_off + 32..ph0_off + 40].try_into().unwrap()) as usize;
        let mut cursor = note_off;
        let mut seen_types = Vec::new();
        let mut prstatus_len = 0usize;
        while cursor < note_off + note_sz {
            let namesz = u32::from_le_bytes(core[cursor..cursor + 4].try_into().unwrap()) as usize;
            let descsz =
                u32::from_le_bytes(core[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
            let ntype = u32::from_le_bytes(core[cursor + 8..cursor + 12].try_into().unwrap());
            seen_types.push(ntype);
            if ntype == NT_PRSTATUS {
                prstatus_len = descsz;
            }
            let desc = cursor + 12 + round_up(namesz, 4);
            if ntype == NT_FILE {
                let words: Vec<_> = core[desc..desc + 40].as_chunks::<8>().0.iter()
                    .map(|word| u64::from_le_bytes(*word)).collect();
                assert_eq!(words, [1, 4096, 0x0040_1000, 0x0040_2000, 3]);
            }
            if ntype == NT_CORGOS_RVA {
                assert_eq!(&core[cursor + 12..cursor + 12 + namesz], b"CORGOS\0");
                let words: Vec<_> = core[desc..desc + descsz].as_chunks::<8>().0.iter()
                    .map(|word| u64::from_le_bytes(*word)).collect();
                assert_eq!(words, [1, 1, 0x0040_1234, 0x1234, 0x0040_0000, 0x0040_0000, 0x0040_2000, 0, 0, 0]);
            }
            cursor += 12 + round_up(namesz, 4) + round_up(descsz, 4);
        }
        assert_eq!(
            seen_types,
            alloc::vec![NT_PRPSINFO, NT_PRSTATUS, NT_SIGINFO, NT_FILE, NT_CORGOS_RVA]
        );
        assert_eq!(prstatus_len, 336);

        // Verify PT_LOAD payload bytes match guest memory.
        let ph1_off = 64 + 56;
        let load1_off =
            u64::from_le_bytes(core[ph1_off + 8..ph1_off + 16].try_into().unwrap()) as usize;
        assert_eq!(load1_off % PAGE_SIZE, 0);
        assert_eq!(core[load1_off], 0x90);
        assert_eq!(core[load1_off + PAGE_SIZE], 0xAB);
    }

    #[test]
    fn test_aarch64_coredump_budget_prioritizes_stack_and_pc() {
        let mut gprs = [0u64; 34];
        gprs[31] = 0x7000_0F00; // sp
        gprs[32] = 0x0040_0100; // pc
        let meta = CoreDumpMeta {
            arch: CoreArch::Aarch64,
            pid: 9,
            ppid: 1,
            tid: 10,
            signal: 4,
            fault_addr: 0x0040_0100,
            fault_pc: 0x0040_0100,
            fault_sp: 0x7000_0F00,
            tls_base: 0x5555_0000,
            comm: "arm_crash",
            psargs: "arm_crash",
            exe_path: "/bin/arm_crash",
            images: PerfImages::default(),
            files: &[],
            gprs: &gprs,
        };
        let regions = [
            CoreVmRegion {
                start: 0x0040_0000,
                end: 0x0040_1000,
                flags: PF_R | PF_X,
            },
            CoreVmRegion {
                start: 0x1000_0000,
                end: 0x1010_0000, // 1 MiB heap
                flags: PF_R | PF_W,
            },
            CoreVmRegion {
                start: 0x7000_0000,
                end: 0x7000_1000,
                flags: PF_R | PF_W,
            },
        ];

        // Tight budget: header page (4 KiB) + 8 KiB payload -> must dump PC & SP pages, omit 1 MiB heap.
        let mut core = Vec::new();
        let written = write_elf64_coredump(
            &meta,
            &regions,
            12 * 1024,
            |_, dst| {
                dst.fill(0x5A);
                dst.len()
            },
            |chunk| -> Result<(), ()> {
                core.extend_from_slice(chunk);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(written, 12 * 1024);
        assert_eq!(
            u16::from_le_bytes(core[18..20].try_into().unwrap()),
            EM_AARCH64
        );
        // Region 1 (1 MiB heap) must have p_filesz == 0 and p_memsz == 1 MiB.
        let heap_ph = 64 + 56 * 2;
        assert_eq!(
            u64::from_le_bytes(core[heap_ph + 32..heap_ph + 40].try_into().unwrap()),
            0
        );
        assert_eq!(
            u64::from_le_bytes(core[heap_ph + 40..heap_ph + 48].try_into().unwrap()),
            0x0010_0000
        );
        // Region 2 (stack) must be dumped completely (4 KiB).
        let stk_ph = 64 + 56 * 3;
        assert_eq!(
            u64::from_le_bytes(core[stk_ph + 32..stk_ph + 40].try_into().unwrap()),
            4096
        );
    }
}
