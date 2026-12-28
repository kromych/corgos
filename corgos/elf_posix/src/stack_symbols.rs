//! Bound symbol lookup work in the VFS snapshot path. The kernel only captures
//! user addresses and their ELF layout, or tagged kernel text RVAs.

use crate::symtab::SymbolTable;
use alloc::{collections::VecDeque, format, string::String};
use core::fmt::{self, Write};
use corgos_abi::build_info::GIT_REV;
use corgos_abi::perf::{
    KernelId, PerfStackSnapshot, PERF_FLAG_IDLE, PERF_FLAG_KERNEL, PERF_FLAG_OFFLINE, PERF_FLAG_USER,
};
use corgos_abi::posix::{PosixStat, BLK_PROC_MAX_BYTES, S_IFMT, S_IFREG};

#[cfg(target_arch = "aarch64")]
const MACHINE: u16 = corgos_abi::elf64::EM_AARCH64;
#[cfg(not(target_arch = "aarch64"))]
const MACHINE: u16 = corgos_abi::elf64::EM_X86_64;

// Match the VFS scratch buffer and the image builder's map limits.
const MAX_MAP_BYTES: usize = BLK_PROC_MAX_BYTES;
const MAX_MAP_ROWS: usize = 4096;
const MAX_MAPS: usize = 8;
// Keep the original aggregate budget even for large programs like corgit.
const MAX_CACHED_ROWS: usize = 16 * 1024;
const MAX_READS: usize = 4;

/// Share the same permissions and size bound between the VFS and perf.
pub fn private_map_size(st: &PosixStat) -> Option<usize> {
    let size = usize::try_from(st.st_size).ok()?;
    (st.st_uid == 0
        && st.st_mode & S_IFMT == S_IFREG
        && st.st_nlink == 1
        && matches!(st.st_mode & 0o7777, 0o400 | 0o600)
        && (1..=MAX_MAP_BYTES).contains(&size))
    .then_some(size)
}

struct Cached {
    name: String,
    span: u64,
    table: SymbolTable,
}

/// Bounded LRU for snapshot and periodic profile readers. A loader returning
/// None has deferred the read. Cache a confirmed miss as an empty table.
#[derive(Default)]
pub struct SymbolMaps {
    maps: VecDeque<Cached>,
}

impl SymbolMaps {
    pub fn get_or_load(
        &mut self,
        name: &str,
        span: u64,
        load: impl FnOnce() -> Option<SymbolTable>,
    ) -> Option<&SymbolTable> {
        if let Some(idx) = self.maps.iter().position(|m| m.name == name && m.span == span) {
            let map = self.maps.remove(idx)?;
            self.maps.push_front(map);
        } else {
            let mut table = load()?;
            if table.len() > MAX_CACHED_ROWS {
                table = SymbolTable::default();
            }
            let mut rows = self.maps.iter().map(|m| m.table.len()).sum::<usize>() + table.len();
            while self.maps.len() >= MAX_MAPS || rows > MAX_CACHED_ROWS {
                rows -= self.maps.pop_back()?.table.len();
            }
            self.maps.push_front(Cached { name: String::from(name), span, table });
        }
        Some(&self.maps.front()?.table)
    }
}

#[derive(Default)]
pub struct StackSymbols {
    kernel_id: KernelId,
    cache: SymbolMaps,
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
    parse_checked_map(data, &format!("# corgos {GIT_REV} {MACHINE} {name} {span}"))
}

/// Periodic samples contain RVAs and a command name but no image extent.
/// Still validate the revision, machine, name and complete map contents.
pub fn parse_profile_map(data: &[u8], name: &str) -> Option<SymbolTable> {
    let header = data.split(|b| *b == b'\n').next()?;
    let (_, extent) = core::str::from_utf8(header).ok()?.rsplit_once(' ')?;
    let span = extent.parse::<u64>().ok()?;
    if span == 0 || !span.is_multiple_of(4096) {
        return None;
    }
    parse_map(data, name, span)
}

/// Both perf and /proc/stacks require the exact linked kernel and CPU target.
pub fn parse_kernel_map(data: &[u8], kernel_id: KernelId) -> Option<SymbolTable> {
    if kernel_id.machine()? != MACHINE {
        return None;
    }
    parse_checked_map(data, &format!("# corgos {GIT_REV} {MACHINE} kernel 0 {kernel_id}"))
}

fn parse_checked_map(data: &[u8], expected: &str) -> Option<SymbolTable> {
    if data.len() > MAX_MAP_BYTES {
        return None;
    }
    let (header, lines) = core::str::from_utf8(data).ok()?.split_once('\n')?;
    if header != expected || lines.is_empty() || !lines.ends_with('\n') {
        return None;
    }
    // Reject the whole map on a bad row. Skipping a corrupt symbol could
    // incorrectly attribute its callers to the preceding function.
    for (i, row) in lines.lines().enumerate() {
        let (offset, name) = row.split_once(' ')?;
        if i >= MAX_MAP_ROWS || name.is_empty() || name.len() > 64
            || !name.bytes().all(|b| (32..=126).contains(&b))
            || !offset.bytes().all(|b| b.is_ascii_hexdigit())
            || u32::from_str_radix(offset, 16).is_err()
        {
            return None;
        }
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
        self.cache.get_or_load(name, span, || {
            *reads = reads.checked_sub(1)?;
            let path = if span == 0 {
                String::from("/etc/kernel.syms")
            } else {
                format!("/etc/syms/{name}.syms")
            };
            let buf = buf.get_mut(..MAX_MAP_BYTES)?;
            let table = load(&path, buf)
                .and_then(|n| buf.get(..n))
                .and_then(|data| if span == 0 {
                    parse_kernel_map(data, self.kernel_id)
                } else {
                    parse_map(data, name, span)
                })
                .unwrap_or_default();
            Some(table)
        })
    }

    pub fn write(
        &mut self,
        out: &mut impl Write,
        samples: &[Option<PerfStackSnapshot>],
        kernel_id: KernelId,
        buf: &mut [u8],
        mut load: impl FnMut(&str, &mut [u8]) -> Option<usize>,
    ) -> fmt::Result {
        if kernel_id != self.kernel_id {
            self.cache.maps.retain(|m| m.span != 0);
            self.kernel_id = kernel_id;
        }
        writeln!(out, "kernel_id={kernel_id}")?;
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
                } else {
                    pc
                };
                if let Some((name, table)) = symbols {
                    // A return PC can be exactly the start of the next function.
                    // Select the caller using its last byte, but report the actual PC.
                    let back = u64::from(idx != 0 && addr != 0);
                    if let Some((symbol, off)) = table.lookup(addr - back) {
                        return write!(out, " {name}!{symbol}+{:#x}", off + back);
                    }
                }
                if !user {
                    out.write_str(" [unresolved]")?;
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
            .write(&mut text, &samples, KernelId::default(), &mut buf, |path, buf| {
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
    fn large_user_maps_resolve_late_functions_and_respect_cache_budget() {
        let mut map = format!("# corgos {GIT_REV} {MACHINE} corgit 12288\n");
        for i in 0..MAX_MAP_ROWS {
            writeln!(map, "{:x} corgos_git::network::fetch::incoming::receive_{i}", 0x1000 + i).unwrap();
        }
        assert!(map.len() > 192 * 1024 && map.len() <= MAX_MAP_BYTES);
        let bytes = map.as_bytes();
        let table = parse_profile_map(bytes, "corgit").unwrap();
        assert_eq!(table.len(), MAX_MAP_ROWS);
        assert!(parse_profile_map(bytes, "other").is_none());
        let mut snapshot = user(0x10000);
        snapshot.sample.comm = [0; 16];
        snapshot.sample.comm[..6].copy_from_slice(b"corgit");
        let mut out = String::new();
        StackSymbols::default()
            .write(
                &mut out, &[Some(snapshot)], KernelId::default(), &mut vec![0; MAX_MAP_BYTES],
                |path, buf| {
                    assert_eq!(path, "/etc/syms/corgit.syms");
                    buf[..bytes.len()].copy_from_slice(bytes);
                    Some(bytes.len())
                },
            )
            .unwrap();
        assert!(out.contains("corgit!corgos_git::network::fetch::incoming::receive_4095+0x21"));

        let mut cache = SymbolMaps::default();
        for n in 0..MAX_MAPS {
            cache.get_or_load("app", n as u64, || Some(table.clone())).unwrap();
            let rows: usize = cache.maps.iter().map(|m| m.table.len()).sum();
            assert!(rows <= MAX_CACHED_ROWS);
        }
        assert_eq!(cache.maps.len(), MAX_CACHED_ROWS / MAX_MAP_ROWS);
        map.push_str("2000 extra\n");
        assert!(parse_profile_map(map.as_bytes(), "corgit").is_none());
    }

    #[test]
    fn map_reads_require_private_regular_files_and_bounded_lengths() {
        let mut st = PosixStat { st_mode: S_IFREG | 0o600, st_nlink: 1, st_size: 32, ..Default::default() };
        assert_eq!(private_map_size(&st), Some(32));
        st.st_mode |= 0o004;
        assert_eq!(private_map_size(&st), None);
        st.st_mode = S_IFREG | 0o400;
        st.st_size = MAX_MAP_BYTES as i64 + 1;
        assert_eq!(private_map_size(&st), None);
        st.st_size = 32;
        st.st_uid = 1;
        assert_eq!(private_map_size(&st), None);
    }

    #[test]
    fn missing_stale_or_unprintable_symbols_leave_raw_frames() {
        let header = format!("# corgos {GIT_REV} {MACHINE} vfsd 12288");
        for text in [
            String::from("2000 unversioned\n"),
            format!("# corgos stale {MACHINE} vfsd 12288\n2000 stale\n"),
            format!("{header}\n2000 bad\x1b[2J\n"),
            format!("{header}\n2000 {}\n", "x".repeat(97)),
            format!("{header}\n2000 good\n2010 truncated"),
            format!("{header}\n2000 good\nffffffff80000000 stale\n"),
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
                KernelId::default(),
                &mut buf,
                |_, _| panic!("attempted symbol lookup without an unambiguous image"),
            )
            .unwrap();
        assert_eq!(out.matches("#00 0x0000000000022020").count(), 2);
        assert!(!out.contains('!'));
    }

    #[test]
    fn kernel_uses_matching_rvas_and_cache_work_is_bounded() {
        use corgos_abi::perf::kernel_frame;
        let mut buf = vec![0; MAX_MAP_BYTES];
        let mut cache = StackSymbols::default();
        let mut out = String::new();
        let id = KernelId {
            target: if cfg!(target_arch = "aarch64") { *b"av84" } else { *b"x-v2" },
            build_id: [0xab; 20],
        };
        let mut kernel = user(0x10000);
        kernel.sample.flags = PERF_FLAG_KERNEL;
        kernel.sample.depth = 3;
        kernel.sample.frames[..3].copy_from_slice(&[
            kernel_frame(Some(0x10)), kernel_frame(Some(0x10)), kernel_frame(None),
        ]);
        let text = format!(
            "# corgos {GIT_REV} {MACHINE} kernel 0 {id}\n0 entry\n10 syscall\n"
        );
        cache
            .write(&mut out, &[Some(kernel)], id, &mut buf, |path, buf| {
                assert_eq!(path, "/etc/kernel.syms");
                buf[..text.len()].copy_from_slice(text.as_bytes());
                Some(text.len())
            })
            .unwrap();
        assert!(out.contains("#00 kernel_rva=0x10 kernel!syscall+0x0"));
        assert!(out.contains("#01 kernel_rva=0x10 kernel!entry+0x10"));
        assert!(out.contains("#02 out-of-image"));
        for mismatch in [
            KernelId { target: *b"x-v3", ..id },
            KernelId { build_id: [0xcd; 20], ..id },
            KernelId::default(),
        ] {
            out.clear();
            cache.write(&mut out, &[Some(kernel)], mismatch, &mut buf, |_, buf| {
                buf[..text.len()].copy_from_slice(text.as_bytes());
                Some(text.len())
            }).unwrap();
            assert!(out.contains("kernel_rva=0x10 [unresolved]"));
            assert!(!out.contains("kernel!"));
        }
        let mut samples = [Some(user(0x10000)); 16];
        for pass in 0..4 {
            for (idx, s) in samples.iter_mut().enumerate() {
                s.as_mut().unwrap().sample.comm[0] = b'A' + idx as u8 + pass * 4;
            }
            let mut reads = 0;
            cache
                .write(&mut out, &samples, id, &mut buf, |_, _| {
                    reads += 1;
                    None
                })
                .unwrap();
            assert_eq!(reads, MAX_READS);
            assert!(cache.cache.maps.len() <= MAX_MAPS);
        }
    }
}
