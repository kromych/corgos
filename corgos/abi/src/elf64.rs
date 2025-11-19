//! Bounds-checked `no_std` little-endian ELF64 header and program-header parser.
//!
//! Validates ELF64 metadata, W^X permissions, and file bounds for `PT_LOAD`
//! segments. Callers are responsible for segment overlap checks and relocations.

use crate::vm::VmPerms;

pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;

pub const PT_NULL: u32 = 0;
pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_NOTE: u32 = 4;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError {
    Truncated,
    BadMagic,
    UnsupportedClass,
    UnsupportedEndian,
    WrongMachine,
    BadProgramHeader,
    SegmentOutOfBounds,
    WxSegment,
    OverlappingSegments,
    InvalidAddress,
}

#[derive(Debug, Clone, Copy)]
pub struct Elf64Header {
    pub e_type: u16,
    pub e_machine: u16,
    pub e_version: u32,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_shoff: u64,
    pub e_flags: u32,
    pub e_ehsize: u16,
    pub e_phentsize: u16,
    pub e_phnum: u16,
}

#[derive(Debug, Clone, Copy)]
pub struct Elf64Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

impl Elf64Phdr {
    pub fn vm_perms(&self, user: bool) -> Result<VmPerms, ElfError> {
        if (self.p_flags & PF_W) != 0 && (self.p_flags & PF_X) != 0 {
            return Err(ElfError::WxSegment);
        }
        let mut perms = VmPerms::empty();
        if (self.p_flags & PF_R) != 0 {
            perms |= VmPerms::READ;
        }
        if (self.p_flags & PF_W) != 0 {
            perms |= VmPerms::WRITE;
        }
        if (self.p_flags & PF_X) != 0 {
            perms |= VmPerms::EXEC;
        }
        if user {
            perms |= VmPerms::USER;
        }
        Ok(perms)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Elf64<'a> {
    data: &'a [u8],
    header: Elf64Header,
}

fn read_u16(data: &[u8], off: usize) -> Result<u16, ElfError> {
    let end = off.checked_add(2).ok_or(ElfError::Truncated)?;
    let b = data.get(off..end).ok_or(ElfError::Truncated)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], off: usize) -> Result<u32, ElfError> {
    let end = off.checked_add(4).ok_or(ElfError::Truncated)?;
    let b = data.get(off..end).ok_or(ElfError::Truncated)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(data: &[u8], off: usize) -> Result<u64, ElfError> {
    let end = off.checked_add(8).ok_or(ElfError::Truncated)?;
    let b = data.get(off..end).ok_or(ElfError::Truncated)?;
    Ok(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

impl<'a> Elf64<'a> {
    pub fn parse(data: &'a [u8], expected_machine: u16) -> Result<Self, ElfError> {
        if data.len() < 64 {
            return Err(ElfError::Truncated);
        }
        if data[0..4] != ELF_MAGIC {
            return Err(ElfError::BadMagic);
        }
        if data[4] != ELFCLASS64 {
            return Err(ElfError::UnsupportedClass);
        }
        if data[5] != ELFDATA2LSB {
            return Err(ElfError::UnsupportedEndian);
        }
        let header = Elf64Header {
            e_type: read_u16(data, 16)?,
            e_machine: read_u16(data, 18)?,
            e_version: read_u32(data, 20)?,
            e_entry: read_u64(data, 24)?,
            e_phoff: read_u64(data, 32)?,
            e_shoff: read_u64(data, 40)?,
            e_flags: read_u32(data, 48)?,
            e_ehsize: read_u16(data, 52)?,
            e_phentsize: read_u16(data, 54)?,
            e_phnum: read_u16(data, 56)?,
        };
        if header.e_machine != expected_machine {
            return Err(ElfError::WrongMachine);
        }
        if header.e_phnum > 0 && header.e_phentsize < 56 {
            return Err(ElfError::BadProgramHeader);
        }
        let ph_bytes = (header.e_phnum as usize)
            .checked_mul(header.e_phentsize as usize)
            .ok_or(ElfError::BadProgramHeader)?;
        let ph_end = (header.e_phoff as usize)
            .checked_add(ph_bytes)
            .ok_or(ElfError::BadProgramHeader)?;
        if ph_end > data.len() {
            return Err(ElfError::Truncated);
        }
        Ok(Self { data, header })
    }

    pub fn header(&self) -> &Elf64Header {
        &self.header
    }

    pub fn phdr_count(&self) -> usize {
        self.header.e_phnum as usize
    }

    pub fn phdr(&self, index: usize) -> Result<Elf64Phdr, ElfError> {
        if index >= self.header.e_phnum as usize {
            return Err(ElfError::BadProgramHeader);
        }
        let base = (self.header.e_phoff as usize)
            .checked_add(index * (self.header.e_phentsize as usize))
            .ok_or(ElfError::BadProgramHeader)?;
        let ph = Elf64Phdr {
            p_type: read_u32(self.data, base)?,
            p_flags: read_u32(self.data, base + 4)?,
            p_offset: read_u64(self.data, base + 8)?,
            p_vaddr: read_u64(self.data, base + 16)?,
            p_paddr: read_u64(self.data, base + 24)?,
            p_filesz: read_u64(self.data, base + 32)?,
            p_memsz: read_u64(self.data, base + 40)?,
            p_align: read_u64(self.data, base + 48)?,
        };
        if ph.p_type == PT_LOAD {
            if ph.p_filesz > ph.p_memsz {
                return Err(ElfError::SegmentOutOfBounds);
            }
            let seg_end = (ph.p_offset as usize)
                .checked_add(ph.p_filesz as usize)
                .ok_or(ElfError::SegmentOutOfBounds)?;
            if seg_end > self.data.len() {
                return Err(ElfError::SegmentOutOfBounds);
            }
        }
        Ok(ph)
    }

    pub fn segment_bytes(&self, ph: &Elf64Phdr) -> Result<&'a [u8], ElfError> {
        let start = ph.p_offset as usize;
        let end = start
            .checked_add(ph.p_filesz as usize)
            .ok_or(ElfError::SegmentOutOfBounds)?;
        self.data.get(start..end).ok_or(ElfError::SegmentOutOfBounds)
    }
}
