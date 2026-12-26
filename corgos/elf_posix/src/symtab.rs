//! Safe (`#![forbid(unsafe_code)]`) ELF64 and `nm` symbol table resolver for `/bin/perf`.
//!
//! Parses `.symtab` / `.dynsym` and `.strtab` / `.dynstr` from little-endian ELF64
//! images as well as `nm -n` text maps (`/etc/kernel.syms`), resolving instruction
//! addresses to `(symbol_name, offset)` via binary search. Symbol names are truncated
//! to 56 bytes, and symbols with `st_size == 0` match offsets up to 64 KiB.

#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;

const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_DYNSYM: u32 = 11;
const STT_FUNC: u8 = 2;
const STT_NOTYPE: u8 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolEntry {
    pub addr: u64,
    pub size: u64,
    pub name: String,
}

#[derive(Debug, Default, Clone)]
pub struct SymbolTable {
    entries: Vec<SymbolEntry>,
}

fn rd_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn rd_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

impl SymbolTable {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Parse sorted `hex_addr [type] name` text lines (as emitted by `nm -n -C --defined-only`).
    /// Preserves spaces inside demangled Rust trait-impl names (e.g. `<T as Trait>::fn`).
    pub fn from_nm_text(text: &str) -> Self {
        let mut entries = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((addr_s, rest)) = trimmed.split_once(char::is_whitespace) else {
                continue;
            };
            let Ok(addr) = u64::from_str_radix(addr_s.trim_start_matches("0x"), 16) else {
                continue;
            };
            let rest = rest.trim_start();
            if rest.is_empty() {
                continue;
            }
            // Support both `<addr> <name>` and `<addr> <1-char-type> <name>` formats.
            let name = if let Some((tok2, after)) = rest.split_once(char::is_whitespace) {
                if tok2.len() == 1 && tok2.as_bytes()[0].is_ascii_alphabetic() {
                    after.trim_start()
                } else {
                    rest
                }
            } else {
                rest
            };
            // The first instruction in a kernel map can have RVA zero.
            if name.is_empty() {
                continue;
            }
            entries.push(SymbolEntry {
                addr,
                size: 0,
                name: String::from(name),
            });
        }
        Self::finalize(entries)
    }

    /// Parse function symbols directly from an ELF64 image's `.symtab` (falling back to `.dynsym`).
    pub fn from_elf64(elf: &[u8]) -> Self {
        if elf.len() < 64 || &elf[0..4] != b"\x7fELF" || elf[4] != 2 || elf[5] != 1 {
            return Self::new();
        }
        let Some(shoff) = rd_u64(elf, 40) else {
            return Self::new();
        };
        let Some(shentsize) = rd_u16(elf, 58) else {
            return Self::new();
        };
        let Some(shnum) = rd_u16(elf, 60) else {
            return Self::new();
        };
        if shoff == 0 || shentsize < 64 || shnum == 0 {
            return Self::new();
        }
        let sh_base = shoff as usize;
        let sh_stride = shentsize as usize;
        let sh_cnt = (shnum as usize).min(4096);

        let mut symtab_sec: Option<(usize, usize, usize, usize)> = None;
        let mut dynsym_sec: Option<(usize, usize, usize, usize)> = None;

        for idx in 0..sh_cnt {
            let Some(off) = sh_base.checked_add(idx.saturating_mul(sh_stride))
            else {
                break;
            };
            if off.saturating_add(64) > elf.len() {
                break;
            }
            let sh_type = rd_u32(elf, off + 4).unwrap_or(0);
            if sh_type != SHT_SYMTAB && sh_type != SHT_DYNSYM {
                continue;
            }
            let s_off = rd_u64(elf, off + 24).unwrap_or(0) as usize;
            let s_size = rd_u64(elf, off + 32).unwrap_or(0) as usize;
            let s_link = rd_u32(elf, off + 40).unwrap_or(0) as usize;
            let s_entsize = rd_u64(elf, off + 56).unwrap_or(24) as usize;
            if s_entsize < 24 || s_link >= sh_cnt {
                continue;
            }
            let spec = (s_off, s_size, s_link, s_entsize);
            if sh_type == SHT_SYMTAB {
                symtab_sec = Some(spec);
            } else if dynsym_sec.is_none() {
                dynsym_sec = Some(spec);
            }
        }

        let Some((sym_off, sym_size, str_idx, entsize)) = symtab_sec.or(dynsym_sec) else {
            return Self::new();
        };
        let str_hdr = sh_base.saturating_add(str_idx.saturating_mul(sh_stride));
        if str_hdr.saturating_add(64) > elf.len()
            || rd_u32(elf, str_hdr + 4).unwrap_or(0) != SHT_STRTAB
        {
            return Self::new();
        }
        let str_off = rd_u64(elf, str_hdr + 24).unwrap_or(0) as usize;
        let str_size = rd_u64(elf, str_hdr + 32).unwrap_or(0) as usize;
        let Some(strtab) = elf.get(str_off..str_off.saturating_add(str_size)) else {
            return Self::new();
        };

        let mut entries = Vec::new();
        let sym_end = sym_off.saturating_add(sym_size).min(elf.len());
        let mut pos = sym_off;
        while pos.saturating_add(24) <= sym_end {
            let st_name = rd_u32(elf, pos).unwrap_or(0) as usize;
            let st_info = elf[pos + 4];
            let st_shndx = rd_u16(elf, pos + 6).unwrap_or(0);
            let st_value = rd_u64(elf, pos + 8).unwrap_or(0);
            let st_size = rd_u64(elf, pos + 16).unwrap_or(0);
            let st_type = st_info & 0xF;
            if st_shndx != 0 && st_value != 0 && (st_type == STT_FUNC || st_type == STT_NOTYPE) {
                if let Some(tail) = strtab.get(st_name..) {
                    let end = tail.iter().position(|&c| c == 0).unwrap_or(tail.len());
                    if end > 0 {
                        if let Ok(raw_name) = core::str::from_utf8(&tail[..end]) {
                            if !raw_name.starts_with("$x")
                                && !raw_name.starts_with("$d")
                                && !raw_name.starts_with(".L")
                            {
                                entries.push(SymbolEntry {
                                    addr: st_value,
                                    size: st_size,
                                    name: shorten_symbol(raw_name),
                                });
                            }
                        }
                    }
                }
            }
            pos = pos.saturating_add(entsize);
        }
        Self::finalize(entries)
    }

    fn finalize(mut entries: Vec<SymbolEntry>) -> Self {
        entries.sort_by_key(|e| (e.addr, core::cmp::Reverse(e.size)));
        entries.dedup_by_key(|e| e.addr);
        Self { entries }
    }

    /// Resolve `addr` to `(symbol_name, offset_within_symbol)` in O(log N).
    pub fn lookup(&self, addr: u64) -> Option<(&str, u64)> {
        if self.entries.is_empty() {
            return None;
        }
        let idx = match self.entries.binary_search_by_key(&addr, |e| e.addr) {
            Ok(i) => i,
            Err(0) => return None,
            Err(i) => i - 1,
        };
        let ent = &self.entries[idx];
        let off = addr.saturating_sub(ent.addr);
        let max_span = if ent.size > 0 {
            ent.size
        } else {
            64 * 1024
        };
        if off <= max_span {
            Some((ent.name.as_str(), off))
        } else {
            None
        }
    }
}

/// Compact long Rust (legacy `_ZN` and v0 `_R`) or C++ mangled names for terminal display.
fn shorten_symbol(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("_ZN") {
        // Basic Rust/Itanium legacy mangling extraction: `_ZN<len><seg>...17h<hash>E`
        let mut out = String::new();
        let bytes = rest.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            let mut len = 0usize;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                len = len.saturating_mul(10).saturating_add((bytes[i] - b'0') as usize);
                i += 1;
            }
            if len == 0 || i + len > bytes.len() {
                break;
            }
            let seg = core::str::from_utf8(&bytes[i..i + len]).unwrap_or("");
            i += len;
            // Drop trailing Rust 17-byte `17h<16hex>` hash suffix.
            if seg.len() == 17 && seg.starts_with('h') && i < bytes.len() && bytes[i] == b'E' {
                break;
            }
            if !out.is_empty() {
                out.push_str("::");
            }
            out.push_str(seg);
        }
        if !out.is_empty() {
            return truncate_sym(out, 56);
        }
    } else if let Some(rest) = raw.strip_prefix("_R") {
        if let Some(demangled) = demangle_rust_v0(rest) {
            return truncate_sym(demangled, 56);
        }
    }
    truncate_sym(String::from(raw), 56)
}

/// Extract readable `::`-separated path identifiers from a Rust v0 mangled symbol (RFC 2603).
/// Skips disambiguators (`s<base62>_`), backrefs (`B<base62>_`), and trailing crate hashes.
fn demangle_rust_v0(body: &str) -> Option<String> {
    let b = body.as_bytes();
    let mut i = 0usize;
    let mut segs: Vec<&str> = Vec::new();
    while i < b.len() && segs.len() < 12 {
        match b[i] {
            // Disambiguator `s<base62>_` or backref `B<base62>_`
            b's' | b'B' => {
                i += 1;
                while i < b.len() && b[i] != b'_' {
                    i += 1;
                }
                if i < b.len() {
                    i += 1;
                }
            }
            // Punycode identifier `u<len>_<bytes>` or ASCII identifier `<len>[_]<bytes>`
            b'0'..=b'9' => {
                let mut len = 0usize;
                while i < b.len() && b[i].is_ascii_digit() {
                    len = len.saturating_mul(10).saturating_add((b[i] - b'0') as usize);
                    i += 1;
                }
                if i < b.len() && b[i] == b'_' {
                    i += 1;
                }
                if len == 0 || i + len > b.len() {
                    break;
                }
                if let Ok(seg) = core::str::from_utf8(&b[i..i + len]) {
                    if !seg.is_empty() && seg.bytes().all(|c| c.is_ascii_graphic()) {
                        segs.push(seg);
                    }
                }
                i += len;
            }
            // Stop at instantiation crate hash suffix if we already extracted the symbol path.
            b'C' if !segs.is_empty() => break,
            _ => i += 1,
        }
    }
    if segs.is_empty() {
        return None;
    }
    let mut out = String::new();
    for (idx, s) in segs.iter().enumerate() {
        if idx > 0 {
            out.push_str("::");
        }
        out.push_str(s);
    }
    Some(out)
}

fn truncate_sym(mut s: String, max_len: usize) -> String {
    if s.len() > max_len {
        s.truncate(max_len);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nm_text_symbol_lookup() {
        let nm = "\
ffffffff80000000 T kernel_start
ffffffff8000a900 T kernel_start::sched::commit_block
ffffffff8000b6f0 t <core::result::Result<&str, Utf8Error> as core::fmt::Debug>::fmt
ffffffff8001c000 kernel_start::syscall::dispatch
";
        let tbl = SymbolTable::from_nm_text(nm);
        assert_eq!(tbl.len(), 4);
        assert_eq!(
            tbl.lookup(0xffffffff8000a924),
            Some(("kernel_start::sched::commit_block", 0x24))
        );
        assert_eq!(
            tbl.lookup(0xffffffff8000b700),
            Some(("<core::result::Result<&str, Utf8Error> as core::fmt::Debug>::fmt", 0x10))
        );
        assert_eq!(
            tbl.lookup(0xffffffff8001c000),
            Some(("kernel_start::syscall::dispatch", 0))
        );
        assert_eq!(tbl.lookup(0x400000), None);
    }

    #[test]
    fn test_elf64_symtab_parser_and_demangle() {
        // Construct a minimal valid little-endian ELF64 with `.strtab` (sec 1) and `.symtab` (sec 2).
        let strtab = b"\0_ZN6corgos4work17h0123456789abcdefE\0my_c_func\0";
        let mut elf = alloc::vec![0u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB

        let str_off = elf.len();
        elf.extend_from_slice(strtab);
        while !elf.len().is_multiple_of(8) {
            elf.push(0);
        }

        let sym_off = elf.len();
        let push_sym = |buf: &mut Vec<u8>, name_off: u32, addr: u64, size: u64| {
            buf.extend_from_slice(&name_off.to_le_bytes()); // st_name
            buf.push((1 << 4) | STT_FUNC); // `st_info = STB_GLOBAL | STT_FUNC`
            buf.push(0); // st_other
            buf.extend_from_slice(&1u16.to_le_bytes()); // st_shndx
            buf.extend_from_slice(&addr.to_le_bytes()); // st_value
            buf.extend_from_slice(&size.to_le_bytes()); // st_size
        };
        let c_off = strtab
            .windows(9)
            .position(|w| w == b"my_c_func")
            .unwrap() as u32;
        push_sym(&mut elf, 0, 0, 0); // STN_UNDEF
        push_sym(&mut elf, 1, 0x401000, 0x120);
        push_sym(&mut elf, c_off, 0x401200, 0x80);
        let sym_size = elf.len() - sym_off;

        let sh_off = elf.len();
        // Section 0: null section header (64 B).
        elf.extend_from_slice(&[0u8; 64]);
        // Section 1: SHT_STRTAB
        let mut sh1 = [0u8; 64];
        sh1[4..8].copy_from_slice(&SHT_STRTAB.to_le_bytes());
        sh1[24..32].copy_from_slice(&(str_off as u64).to_le_bytes());
        sh1[32..40].copy_from_slice(&(strtab.len() as u64).to_le_bytes());
        elf.extend_from_slice(&sh1);
        // Section 2: SHT_SYMTAB linked to sec 1
        let mut sh2 = [0u8; 64];
        sh2[4..8].copy_from_slice(&SHT_SYMTAB.to_le_bytes());
        sh2[24..32].copy_from_slice(&(sym_off as u64).to_le_bytes());
        sh2[32..40].copy_from_slice(&(sym_size as u64).to_le_bytes());
        sh2[40..44].copy_from_slice(&1u32.to_le_bytes()); // sh_link = 1
        sh2[56..64].copy_from_slice(&24u64.to_le_bytes()); // sh_entsize
        elf.extend_from_slice(&sh2);

        elf[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&3u16.to_le_bytes());

        let tbl = SymbolTable::from_elf64(&elf);
        assert_eq!(tbl.len(), 2);
        assert_eq!(tbl.lookup(0x401040), Some(("corgos::work", 0x40)));
        assert_eq!(tbl.lookup(0x401210), Some(("my_c_func", 0x10)));
        assert_eq!(tbl.lookup(0x401300), None); // past my_c_func size
    }

    #[test]
    fn test_rust_v0_symbol_demangling() {
        assert_eq!(
            shorten_symbol("_RNvNtCsilkz5udL1Sr_17compiler_builtins3mem6memcpy"),
            "compiler_builtins::mem::memcpy"
        );
        assert_eq!(
            shorten_symbol("_RNvMs1_NtCsdsmiNEoNz9k_10corgos_net3sshNtB5_16SshServerSession7feed_rx"),
            "corgos_net::ssh::SshServerSession::feed_rx"
        );
    }
}
