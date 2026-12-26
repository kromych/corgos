//! Bound symbol lookup work in the VFS snapshot path. The kernel only captures
//! raw addresses and the layout that was current at the time of the sample.

use crate::symtab::SymbolTable;
use alloc::{collections::VecDeque, format, string::String};
use core::fmt::{self, Write};
use corgos_abi::build_info::GIT_REV;
use corgos_abi::perf::{
    PerfStackSnapshot, PERF_FLAG_IDLE, PERF_FLAG_KERNEL, PERF_FLAG_OFFLINE, PERF_FLAG_USER,
};
use corgos_abi::vm::KERNEL_UPPER_MIN;

#[cfg(target_arch = "aarch64")]
const MACHINE: u16 = corgos_abi::elf64::EM_AARCH64;
#[cfg(not(target_arch = "aarch64"))]
const MACHINE: u16 = corgos_abi::elf64::EM_X86_64;

const MAX_MAP_BYTES: usize = 192 * 1024;
const MAX_MAPS: usize = 8;
const MAX_READS: usize = 4;

struct Cached {
    name: String,
    span: u64,
    table: SymbolTable,
}

#[derive(Default)]
pub struct StackSymbols {
    maps: VecDeque<Cached>,
}

fn user_name(comm: &[u8; 16]) -> Option<&str> {
    // Refuse truncated or ambiguous basenames and never use a path from a process.
    let len = comm.iter().position(|&b| b == 0)?;
    let bytes = &comm[..len];
    if bytes.is_empty()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    core::str::from_utf8(bytes).ok()
}

fn parse_map(data: &[u8], name: &str, span: u64) -> Option<SymbolTable> {
    let (header, lines) = core::str::from_utf8(data).ok()?.split_once('\n')?;
    if header != format!("# corgos {GIT_REV} {MACHINE} {name} {span}")
        || lines.lines().count() > 2048
        || lines
            .split('\n')
            .any(|l| l.len() > 96 || !l.bytes().all(|b| (32..=126).contains(&b)))
    {
        return None;
    }
    Some(SymbolTable::from_nm_text(lines))
}

impl StackSymbols {
    /// Cache both hits and misses. Limit cold reads across all CPUs, independently
    /// of frame depth. A missing or mismatched map leaves the numeric trace intact.
    fn table(
        &mut self,
        name: &str,
        span: u64,
        reads: &mut usize,
        buf: &mut [u8],
        load: &mut impl FnMut(&str, &mut [u8]) -> Option<usize>,
    ) -> Option<&SymbolTable> {
        if let Some(idx) = self
            .maps
            .iter()
            .position(|m| m.name == name && m.span == span)
        {
            let map = self.maps.remove(idx)?;
            self.maps.push_front(map);
        } else {
            *reads = reads.checked_sub(1)?;
            let path = if span == 0 {
                String::from("/etc/kernel.syms")
            } else {
                format!("/etc/syms/{name}.syms")
            };
            let buf = buf.get_mut(..MAX_MAP_BYTES)?;
            let table = load(&path, buf)
                .and_then(|n| buf.get(..n))
                .and_then(|data| parse_map(data, name, span))
                .unwrap_or_default();
            if self.maps.len() == MAX_MAPS {
                self.maps.pop_back();
            }
            self.maps.push_front(Cached {
                name: String::from(name),
                span,
                table,
            });
        }
        Some(&self.maps.front()?.table)
    }

    pub fn write(
        &mut self,
        out: &mut impl Write,
        samples: &[Option<PerfStackSnapshot>],
        buf: &mut [u8],
        mut load: impl FnMut(&str, &mut [u8]) -> Option<usize>,
    ) -> fmt::Result {
        let mut reads = MAX_READS;
        for (cpu, snapshot) in samples.iter().enumerate() {
            let Some(PerfStackSnapshot { sample, images }) = snapshot else {
                writeln!(out, "cpu={cpu} state=unavailable")?;
                continue;
            };
            let user = sample.flags & PERF_FLAG_USER != 0;
            let image =
                if sample.flags & (PERF_FLAG_IDLE | PERF_FLAG_OFFLINE) != 0 || sample.depth == 0 {
                    None
                } else if user && images.valid() {
                    user_name(&sample.comm).map(|name| (name, images.image.end - images.image.bias))
                } else if !user && sample.flags & PERF_FLAG_KERNEL != 0 {
                    Some(("kernel", 0))
                } else {
                    None
                };
            let symbols = image.and_then(|(name, span)| {
                self.table(name, span, &mut reads, buf, &mut load)
                    .map(|t| (name, t))
            });
            sample.write_trace(out, |out, idx, pc| {
                let addr = if user {
                    if let Some(rva) = images.image.rva(pc) {
                        write!(out, " rva={rva:#x}")?;
                        rva
                    } else if let Some(rva) = images.interp.rva(pc) {
                        return write!(out, " interp_rva={rva:#x}");
                    } else {
                        return Ok(());
                    }
                } else if pc >= KERNEL_UPPER_MIN {
                    pc
                } else {
                    return Ok(());
                };
                if let Some((name, table)) = symbols {
                    // A return PC can be exactly the start of the next function.
                    // Select the caller using its last byte, but report the actual PC.
                    let back = u64::from(idx != 0 && addr != 0);
                    if let Some((symbol, off)) = table.lookup(addr - back) {
                        write!(out, " {name}!{symbol}+{:#x}", off + back)?;
                    }
                }
                Ok(())
            })?;
            writeln!(out)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use corgos_abi::perf::{PerfImage, PerfImages, PerfStackSample};

    fn user(bias: u64) -> PerfStackSnapshot {
        let mut sample = PerfStackSample {
            flags: PERF_FLAG_USER,
            depth: 4,
            ..Default::default()
        };
        sample.comm[..4].copy_from_slice(b"vfsd");
        sample.frames[..4].copy_from_slice(&[bias + 0x2020, bias + 0x2020, 0x800a, 0xff]);
        let mut images = PerfImages::main(bias, bias + 0x1000, bias + 0x3000);
        images.interp = PerfImage {
            bias: 0x8000,
            start: 0x8000,
            end: 0x9000,
        };
        PerfStackSnapshot { sample, images }
    }

    #[test]
    fn uses_sampled_bias_and_distinguishes_return_addresses() {
        let mut buf = vec![0; MAX_MAP_BYTES];
        let mut text = String::new();
        let mut reads = 0;
        let samples = [Some(user(0x10000)), Some(user(0x20000)), None];
        StackSymbols::default()
            .write(&mut text, &samples, &mut buf, |path, buf| {
                assert_eq!(path, "/etc/syms/vfsd.syms");
                reads += 1;
                let map =
                    format!("# corgos {GIT_REV} {MACHINE} vfsd 12288\n2000 caller\n2020 callee\n");
                buf[..map.len()].copy_from_slice(map.as_bytes());
                Some(map.len())
            })
            .unwrap();
        assert_eq!(reads, 1);
        assert!(text.contains("#00 0x0000000000012020 rva=0x2020 vfsd!callee+0x0"));
        assert!(text.contains("#01 0x0000000000022020 rva=0x2020 vfsd!caller+0x20"));
        assert_eq!(text.matches("interp_rva=0xa").count(), 2);
        assert!(text.contains("#03 0x00000000000000ff\n"));
        assert!(text.contains("cpu=2 state=unavailable"));
    }

    #[test]
    fn missing_stale_or_unprintable_symbols_leave_raw_frames() {
        let header = format!("# corgos {GIT_REV} {MACHINE} vfsd 12288");
        for text in [
            String::from("2000 unversioned\n"),
            format!("# corgos stale {MACHINE} vfsd 12288\n2000 stale\n"),
            format!("{header}\n2000 bad\x1b[2J\n"),
            format!("{header}\n2000 {}\n", "x".repeat(97)),
        ] {
            assert!(parse_map(text.as_bytes(), "vfsd", 12288).is_none());
        }
        let good = format!("{header}\n2000 ok\n");
        assert!(parse_map(good.as_bytes(), "init", 12288).is_none());
        assert!(parse_map(good.as_bytes(), "vfsd", 8192).is_none());
        let mut buf = vec![0; MAX_MAP_BYTES];
        let mut out = String::new();
        let mut invalid = user(0x20000);
        invalid.sample.comm[..4].copy_from_slice(b"../x");
        let mut missing = user(0x20000);
        missing.images = PerfImages::default();
        StackSymbols::default()
            .write(
                &mut out,
                &[Some(invalid), Some(missing)],
                &mut buf,
                |_, _| panic!("attempted symbol lookup without an unambiguous image"),
            )
            .unwrap();
        assert_eq!(out.matches("#00 0x0000000000022020").count(), 2);
        assert!(!out.contains('!'));
    }

    #[test]
    fn kernel_uses_absolute_pcs_and_cache_work_is_bounded() {
        let mut buf = vec![0; MAX_MAP_BYTES];
        let mut cache = StackSymbols::default();
        let mut out = String::new();
        let mut kernel = user(0x10000);
        kernel.sample.flags = PERF_FLAG_KERNEL;
        kernel.sample.depth = 1;
        kernel.sample.frames[0] = KERNEL_UPPER_MIN + 0x10;
        cache
            .write(&mut out, &[Some(kernel)], &mut buf, |path, buf| {
                assert_eq!(path, "/etc/kernel.syms");
                let text = format!(
                    "# corgos {GIT_REV} {MACHINE} kernel 0\n{KERNEL_UPPER_MIN:x} syscall\n"
                );
                buf[..text.len()].copy_from_slice(text.as_bytes());
                Some(text.len())
            })
            .unwrap();
        assert!(out.contains(" kernel!syscall+0x10"));
        let mut samples = [Some(user(0x10000)); 16];
        for pass in 0..4 {
            for (idx, s) in samples.iter_mut().enumerate() {
                s.as_mut().unwrap().sample.comm[0] = b'A' + idx as u8 + pass * 4;
            }
            let mut reads = 0;
            cache
                .write(&mut out, &samples, &mut buf, |_, _| {
                    reads += 1;
                    None
                })
                .unwrap();
            assert_eq!(reads, MAX_READS);
            assert!(cache.maps.len() <= MAX_MAPS);
        }
    }
}
