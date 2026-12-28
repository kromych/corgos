//! Hardware PMU telemetry and sampling stack-backtrace profiler (`/bin/perf`).
//!
//! Reads per-CPU PMU counters from `/proc/perf` and drains kernel stack-sample
//! rings via `CAP_PERF_READER`:
//! - `perf` / `perf stat`                        : hardware PMU and per-CPU telemetry table
//! - `perf stacks [secs] [--hz N] [--top K]`     : sample stack backtraces and print hot functions/stacks
//! - `perf top [secs] [--hz N] [--interval MS]`  : periodic console view of hot functions and backtraces
//! - `perf record [secs] [--hz N] [--out FILE]`  : record profile and optionally export folded stacks
//! - `perf start [--hz N]` / `stop` / `report`   : manual background sampling control
//!
//! Known limitations:
//! - Symbol resolution reads `/etc/kernel.syms`, `/etc/syms/<comm>.syms`, or up
//!   to 4 MiB of an ELF64 binary; larger unstripped binaries are truncated.
//! - Stack unwinding relies on frame pointers.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::cap::CAP_PERF_READER;
use corgos_abi::perf::{
    kernel_rva, KernelId, PerfStackSample, PERF_DEFAULT_PROFILE_HZ, PERF_FLAG_IDLE, PERF_FLAG_USER,
    PERF_MAX_STACK_DEPTH, PERF_PC_INTERP, PERF_PC_KERNEL, PERF_PC_OTHER, PERF_RING_CAP,
};
use corgos_abi::posix::{O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY};
use corgos_elf_posix::stack_symbols::{parse_kernel_map, parse_profile_map, private_map_size, SymbolMaps};
use corgos_elf_posix::symtab::SymbolTable;
use libcorgo::sys;
use libposix::{self as posix, pprintln};

fn read_map(path: &str) -> Option<Vec<u8>> {
    let len = private_map_size(&posix::lstat(path).ok()?)?;
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return None;
    }
    let mut buf = vec![0; len];
    let mut used = 0;
    while used < len {
        let n = posix::read(fd, &mut buf[used..]);
        if n <= 0 {
            break;
        }
        used += n as usize;
    }
    posix::close(fd);
    (used == len).then_some(buf)
}

struct SymbolCache {
    kernel_id: KernelId,
    kernel: SymbolTable,
    user: SymbolMaps,
}

impl SymbolCache {
    fn new() -> Self {
        let kernel_id = sys::perf_kernel_id(CAP_PERF_READER).unwrap_or_default();
        let kernel = read_map("/etc/kernel.syms")
            .and_then(|s| parse_kernel_map(&s, kernel_id))
            .unwrap_or_default();
        Self {
            kernel_id,
            kernel,
            user: SymbolMaps::default(),
        }
    }

    fn load_user_elf(comm: &str) -> SymbolTable {
        if matches!(comm, "" | "idle" | "kernel")
            || !comm.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return SymbolTable::default();
        }
        // 1. Fast path: compact pre-extracted text symbol map for initrd servers (`/etc/syms/<comm>.syms`).
        let sym_path = format!("/etc/syms/{comm}.syms");
        if let Some(map) = read_map(&sym_path) {
            return parse_profile_map(&map, comm).unwrap_or_default();
        }
        // 2. Fallback: parse `.symtab` / `.dynsym` directly from the ELF64 binary on disk.
        let candidates = [
            format!("/bin/{comm}"),
            format!("/linux/bin/{comm}"),
            format!("/linux/usr/bin/{comm}"),
        ];
        for path in &candidates {
            let fd = posix::open(path, O_RDONLY, 0);
            if fd < 0 {
                continue;
            }
            // Cap ELF symbol scan to 4 MiB so large binaries don't exhaust memory in tight VMs.
            let mut raw = Vec::new();
            let mut buf = vec![0u8; 16384];
            while raw.len() < 4 * 1024 * 1024 {
                let n = posix::read(fd, &mut buf);
                if n <= 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n as usize]);
            }
            posix::close(fd);
            let tbl = SymbolTable::from_elf64(&raw);
            if !tbl.is_empty() {
                return tbl;
            }
        }
        SymbolTable::default()
    }

    fn resolve(&mut self, comm: &str, addr: u64, caller: bool) -> String {
        if addr & PERF_PC_KERNEL != 0 {
            let Some(rva) = kernel_rva(addr) else {
                return String::from("[k] out-of-image");
            };
            let back = u64::from(caller && rva != 0);
            if let Some((sym, off)) = self.kernel.lookup(rva - back) {
                let off = off + back;
                if off == 0 {
                    format!("[k] {sym}")
                } else {
                    format!("[k] {sym}+{off:#x}")
                }
            } else {
                format!("[k] kernel_rva={rva:#x} [unresolved]")
            }
        } else if addr & PERF_PC_INTERP != 0 {
            format!("[interp]+{:#x}", addr & !PERF_PC_INTERP)
        } else if addr & PERF_PC_OTHER != 0 {
            format!("{comm}![other] {:#x}", addr & !PERF_PC_OTHER)
        } else {
            if let Some(tbl) = self.user.get_or_load(comm, 0, || Some(Self::load_user_elf(comm))) {
                let back = u64::from(caller && addr != 0);
                if let Some((sym, offset)) = tbl.lookup(addr - back) {
                    let off = offset + back;
                    return if off == 0 {
                        format!("{comm}!{sym}")
                    } else {
                        format!("{comm}!{sym}+{off:#x}")
                    };
                }
            }
            format!("{comm}!{addr:#x}")
        }
    }
}

fn comm_str(raw: &[u8; 16]) -> &str {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = core::str::from_utf8(&raw[..end]).unwrap_or("unknown");
    if s.is_empty() {
        "kernel"
    } else if matches!(s, "." | "..") || s.bytes().any(|b| !b.is_ascii_graphic() || matches!(b, b'/' | b';')) {
        "unknown"
    } else {
        s
    }
}

#[derive(Default)]
struct ProfileAgg {
    include_idle: bool,
    total_samples: u64,
    busy_samples: u64,
    idle_samples: u64,
    user_samples: u64,
    kernel_samples: u64,
    dropped: u64,
    by_cpu: BTreeMap<u32, (u64, u64)>,         // cpu -> (busy, total)
    by_comm: BTreeMap<String, (u64, u64, u64)>, // comm -> (total, user, kernel)
    self_pc: BTreeMap<(String, u64), u64>,      // (comm, leaf_pc) -> self hits
    incl_pc: BTreeMap<(String, u64), u64>,      // (comm, pc) -> inclusive hits
    stacks: BTreeMap<(String, Vec<u64>), u64>,  // (comm, frames) -> stack hits
}

impl ProfileAgg {
    fn with_idle(include_idle: bool) -> Self {
        Self {
            include_idle,
            ..Self::default()
        }
    }

    fn ingest(&mut self, s: &PerfStackSample) {
        self.total_samples += 1;
        let is_idle = (s.flags & PERF_FLAG_IDLE) != 0;
        let is_user = (s.flags & PERF_FLAG_USER) != 0;
        let cpu_ent = self.by_cpu.entry(s.cpu_id).or_insert((0, 0));
        cpu_ent.1 += 1;
        if is_idle {
            self.idle_samples += 1;
            if !self.include_idle {
                return;
            }
        } else {
            cpu_ent.0 += 1;
            self.busy_samples += 1;
            if is_user {
                self.user_samples += 1;
            } else {
                self.kernel_samples += 1;
            }
        }

        let cname = String::from(comm_str(&s.comm));
        let ce = self.by_comm.entry(cname.clone()).or_insert((0, 0, 0));
        ce.0 += 1;
        if is_user {
            ce.1 += 1;
        } else {
            ce.2 += 1;
        }

        let depth = (s.depth as usize).min(PERF_MAX_STACK_DEPTH);
        if depth == 0 {
            return;
        }
        let frames: Vec<u64> = s.frames[..depth].to_vec();
        *self.self_pc.entry((cname.clone(), frames[0])).or_insert(0) += 1;
        let mut seen = BTreeSet::new();
        for &pc in &frames {
            if seen.insert(pc) {
                *self.incl_pc.entry((cname.clone(), pc)).or_insert(0) += 1;
            }
        }
        *self.stacks.entry((cname, frames)).or_insert(0) += 1;
    }

    fn pct(num: u64, den: u64) -> (u64, u64) {
        let tenths = num.saturating_mul(1000).checked_div(den).unwrap_or(0);
        (tenths / 10, tenths % 10)
    }

    fn render_report(&self, syms: &mut SymbolCache, top_k: usize, hz: u32, elapsed_ms: u64) {
        let denom = if self.include_idle {
            self.total_samples
        } else {
            self.busy_samples
        };
        let (bp, bt) = Self::pct(self.busy_samples, self.total_samples);
        let (up, ut) = Self::pct(self.user_samples, self.busy_samples);
        let (kp, kt) = Self::pct(self.kernel_samples, self.busy_samples);
        pprintln!(
            "=== CorgOS Profiler Report ({} ms @ {} Hz, samples={}, busy={} ({}.{}%), user={}.{}%, kernel={}.{}%, dropped={}) ===",
            elapsed_ms, hz, self.total_samples, self.busy_samples, bp, bt, up, ut, kp, kt, self.dropped
        );
        pprintln!("kernel_id={}", syms.kernel_id);

        // 1. Per-process breakdown
        if !self.by_comm.is_empty() {
            pprintln!("\n[Hot Processes]");
            let mut procs: Vec<(&String, &(u64, u64, u64))> = self.by_comm.iter().collect();
            procs.sort_by_key(|a| core::cmp::Reverse(a.1 .0));
            for (name, &(tot, usr, krn)) in procs.into_iter().take(top_k.min(10)) {
                let (p, t) = Self::pct(tot, denom);
                pprintln!(
                    "  {:>3}.{}%  ({:>4} samples: {:>4} user, {:>4} kernel)  {}",
                    p, t, tot, usr, krn, name
                );
            }
        }

        // 2. Top hot functions (Self / Inclusive)
        if !self.self_pc.is_empty() {
            pprintln!("\n[Top Hot Functions (Self / Inclusive)]");
            let mut fns: Vec<(&(String, u64), &u64)> = self.self_pc.iter().collect();
            fns.sort_by_key(|a| core::cmp::Reverse(*a.1));
            for ((comm, pc), &hits) in fns.into_iter().take(top_k) {
                let incl = self.incl_pc.get(&(comm.clone(), *pc)).copied().unwrap_or(hits);
                let (sp, st) = Self::pct(hits, denom);
                let (ip, it) = Self::pct(incl, denom);
                let label = syms.resolve(comm, *pc, false);
                pprintln!(
                    "  self {:>3}.{}%  incl {:>3}.{}%  ({:>4})  {}",
                    sp, st, ip, it, hits, label
                );
            }
        }

        // 3. Top Stack Backtraces
        if !self.stacks.is_empty() {
            pprintln!("\n[Top Stack Backtraces (leaf -> callers)]");
            let mut stks: Vec<(&(String, Vec<u64>), &u64)> = self.stacks.iter().collect();
            stks.sort_by_key(|a| core::cmp::Reverse(*a.1));
            for (rank, ((comm, frames), &hits)) in stks.into_iter().take(top_k).enumerate() {
                let (p, t) = Self::pct(hits, denom);
                pprintln!(
                    "  #{:<2} {:>3}.{}% ({} samples, depth={}) [{}]",
                    rank + 1, p, t, hits, frames.len(), comm
                );
                for (fi, &pc) in frames.iter().enumerate() {
                    let sym = syms.resolve(comm, pc, fi != 0);
                    if pc & PERF_PC_KERNEL == 0 {
                        pprintln!("       #{:<2} {:#018x}  {}", fi, pc, sym);
                    } else if let Some(rva) = kernel_rva(pc).filter(|_| !syms.kernel.is_empty()) {
                        pprintln!("       #{:<2} kernel_rva={:#x}  {}", fi, rva, sym);
                    } else {
                        pprintln!("       #{:<2} {}", fi, sym);
                    }
                }
            }
        } else {
            pprintln!("(no non-idle stack samples captured in window)");
        }
    }

    fn write_folded_stacks(&self, syms: &mut SymbolCache, path: &str) -> Result<usize, i32> {
        let fd = posix::open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o600);
        if fd < 0 {
            return Err(fd);
        }
        let result = self.stacks.iter().try_for_each(|((comm, frames), &hits)| {
            let mut row = String::from(comm);
            if frames.first().is_some_and(|pc| pc & PERF_PC_KERNEL != 0) {
                row.push_str(&format!(";kernel_id={}", syms.kernel_id));
            }
            for (index, &pc) in frames.iter().enumerate().rev() {
                row.push(';');
                row.push_str(&syms.resolve(comm, pc, index != 0));
            }
            row.push_str(&format!(" {hits}\n"));
            corgos_apps::blocking_io::write_all(fd, row.as_bytes())
        });
        corgos_apps::blocking_io::finish_output(fd, result)?;
        Ok(self.stacks.len())
    }

    fn export(&self, syms: &mut SymbolCache, path: Option<&str>) -> i32 {
        let Some(path) = path else { return 0 };
        match self.write_folded_stacks(syms, path) {
            Ok(n) => {
                pprintln!("[perf] Wrote {n} folded stack traces to {path}");
                0
            }
            Err(e) => {
                pprintln!("[perf] Failed to write {path}: errno={e}");
                1
            }
        }
    }
}

fn drain_all_cpus(
    cpu_count: u32,
    cursors: &mut [u64],
    scratch: &mut [PerfStackSample],
    agg: &mut ProfileAgg,
) {
    for cpu in 0..cpu_count {
        if let Ok((n, next_seq, dropped)) =
            sys::perf_profile_read_rva(CAP_PERF_READER, cpu, cursors[cpu as usize], scratch)
        {
            cursors[cpu as usize] = next_seq;
            agg.dropped = agg.dropped.saturating_add(dropped);
            for s in scratch.iter().take(n) {
                agg.ingest(s);
            }
        }
    }
}

struct ProfOpts {
    secs: u64,
    hz: u32,
    top_k: usize,
    interval_ms: u64,
    out_path: Option<String>,
    include_idle: bool,
}

fn parse_prof_opts(args: &[String], def_secs: u64) -> ProfOpts {
    let mut opts = ProfOpts {
        secs: def_secs,
        hz: PERF_DEFAULT_PROFILE_HZ,
        top_k: 10,
        interval_ms: 1000,
        out_path: None,
        include_idle: false,
    };
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        let next = args.get(i + 1).map(|s| s.as_str()).unwrap_or("");
        match a {
            "--hz" | "-F" if !next.is_empty() => {
                opts.hz = next.parse::<u32>().unwrap_or(PERF_DEFAULT_PROFILE_HZ).clamp(10, 1000);
                i += 2;
            }
            "--top" | "-n" if !next.is_empty() => {
                opts.top_k = next.parse::<usize>().unwrap_or(10).clamp(1, 50);
                i += 2;
            }
            "--interval" if !next.is_empty() => {
                opts.interval_ms = next.parse::<u64>().unwrap_or(1000).clamp(200, 10000);
                i += 2;
            }
            "--out" | "-o" if !next.is_empty() => {
                opts.out_path = Some(String::from(next));
                i += 2;
            }
            "--include-idle" => {
                opts.include_idle = true;
                i += 1;
            }
            _ => {
                if let Ok(v) = a.parse::<u64>() {
                    opts.secs = v;
                }
                i += 1;
            }
        }
    }
    opts
}

fn cmd_stat() -> i32 {
    match posix::read_file_to_string("/proc/perf") {
        Ok(s) => {
            posix::write(1, s.as_bytes());
            0
        }
        Err(e) => {
            pprintln!("perf: failed to read /proc/perf (err={e})");
            1
        }
    }
}

fn cmd_record_or_stacks(args: &[String]) -> i32 {
    let opts = parse_prof_opts(args, 3);
    let dur_ms = opts.secs.clamp(1, 300) * 1000;
    let cpu_count = sys::sysinfo().map_or(1, |i| i.cpu_count).max(1);

    let _ = sys::perf_profile_reset(CAP_PERF_READER);
    if let Err(e) = sys::perf_profile_start(CAP_PERF_READER, opts.hz) {
        pprintln!("perf: failed to start kernel profiler: {e:?}");
        return 1;
    }

    let mut cursors = vec![1u64; cpu_count as usize];
    let mut scratch = vec![PerfStackSample::default(); PERF_RING_CAP];
    let mut agg = ProfileAgg::with_idle(opts.include_idle);
    let t0 = sys::clock_ns();
    let deadline = t0.saturating_add(dur_ms * 1_000_000);
    while sys::clock_ns() < deadline {
        posix::nanosleep(40_000_000); // Sleep 40 ms between per-CPU ring drains.
        drain_all_cpus(cpu_count, &mut cursors, &mut scratch, &mut agg);
    }
    let _ = sys::perf_profile_stop(CAP_PERF_READER);
    drain_all_cpus(cpu_count, &mut cursors, &mut scratch, &mut agg);
    let elapsed_ms = sys::clock_ns().saturating_sub(t0) / 1_000_000;

    let mut syms = SymbolCache::new();
    agg.render_report(&mut syms, opts.top_k, opts.hz, elapsed_ms);
    agg.export(&mut syms, opts.out_path.as_deref())
}

fn cmd_top(args: &[String]) -> i32 {
    let opts = parse_prof_opts(args, 5);
    let cpu_count = sys::sysinfo().map_or(1, |i| i.cpu_count).max(1);
    let _ = sys::perf_profile_reset(CAP_PERF_READER);
    if let Err(e) = sys::perf_profile_start(CAP_PERF_READER, opts.hz) {
        pprintln!("perf: failed to start kernel profiler: {e:?}");
        return 1;
    }

    let mut syms = SymbolCache::new();
    let mut cursors = vec![1u64; cpu_count as usize];
    let mut scratch = vec![PerfStackSample::default(); PERF_RING_CAP];
    let start_ns = sys::clock_ns();
    let end_ns = if opts.secs == 0 {
        u64::MAX
    } else {
        start_ns.saturating_add(opts.secs * 1_000_000_000)
    };

    while sys::clock_ns() < end_ns {
        let mut window = ProfileAgg::with_idle(opts.include_idle);
        let w0 = sys::clock_ns();
        let w_end = w0.saturating_add(opts.interval_ms * 1_000_000).min(end_ns);
        while sys::clock_ns() < w_end {
            posix::nanosleep(40_000_000);
            drain_all_cpus(cpu_count, &mut cursors, &mut scratch, &mut window);
        }
        let elapsed = sys::clock_ns().saturating_sub(w0) / 1_000_000;
        pprintln!("\n--- [perf top @ t={}ms] ---", sys::clock_ns().saturating_sub(start_ns) / 1_000_000);
        window.render_report(&mut syms, opts.top_k.min(6), opts.hz, elapsed);
    }
    let _ = sys::perf_profile_stop(CAP_PERF_READER);
    0
}

fn cmd_report(args: &[String]) -> i32 {
    let opts = parse_prof_opts(args, 1);
    let hdr = match sys::perf_profile_status(CAP_PERF_READER) {
        Ok(h) => h,
        Err(e) => {
            pprintln!("perf: profile status failed: {e:?}");
            return 1;
        }
    };
    let cpu_count = hdr.cpu_count.max(1);
    let mut cursors = vec![1u64; cpu_count as usize];
    let mut scratch = vec![PerfStackSample::default(); PERF_RING_CAP];
    let mut agg = ProfileAgg::with_idle(opts.include_idle);
    drain_all_cpus(cpu_count, &mut cursors, &mut scratch, &mut agg);
    let mut syms = SymbolCache::new();
    agg.render_report(&mut syms, opts.top_k, hdr.sample_hz, 0);
    agg.export(&mut syms, opts.out_path.as_deref())
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("stat");
    let code = match sub {
        "stat" => cmd_stat(),
        "stacks" | "record" | "profile" => cmd_record_or_stacks(&args[2..]),
        "top" => cmd_top(&args[2..]),
        "start" => {
            let opts = parse_prof_opts(&args[2..], 0);
            let _ = sys::perf_profile_reset(CAP_PERF_READER);
            match sys::perf_profile_start(CAP_PERF_READER, opts.hz) {
                Ok(()) => {
                    pprintln!("[perf] Kernel stack-backtrace profiler started at {} Hz", opts.hz);
                    0
                }
                Err(e) => {
                    pprintln!("[perf] start failed: {e:?}");
                    1
                }
            }
        }
        "stop" => match sys::perf_profile_stop(CAP_PERF_READER) {
            Ok(()) => {
                pprintln!("[perf] Kernel stack-backtrace profiler stopped");
                0
            }
            Err(e) => {
                pprintln!("[perf] stop failed: {e:?}");
                1
            }
        },
        "report" => cmd_report(&args[2..]),
        _ => {
            pprintln!("CorgOS Profiler (/bin/perf):");
            pprintln!("  perf [stat]                                             - Hardware PMU & per-CPU telemetry");
            pprintln!("  perf stacks [secs] [--hz N] [--top K] [--include-idle]  - Capture & display stack backtrace stats");
            pprintln!("  perf top [secs] [--hz N] [--interval MS] [--include-idle] - Live console stack profiler (0 = continuous)");
            pprintln!("  perf record [secs] [--hz N] [--out FILE]                - Record & export FlameGraph folded stacks");
            pprintln!("  perf start [--hz N] | stop | report [--include-idle]    - Background sampling & snapshot report");
            0
        }
    };
    posix::exit(code);
}
