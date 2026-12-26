//! Linux jail provisioner, rlimit controller, and firewall CLI (`/bin/jail`).
//!
//! Provisions named chroot jails from local or HTTP/HTTPS tarballs
//! (`.tar`, `.gz`, `.bz2`, `.xz`, `.zst`), configures memory, CPU, disk,
//! process-count, and network bandwidth limits plus CIDR/port packet filters,
//! executes commands inside a jail, and prints current usage counters.
//!
//! Known limitations:
//! - Remote and local rootfs archives are buffered in memory before extraction.
//! - Each jail's firewall policy holds at most 32 filter rules.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use corgos_abi::jail::{
    parse_ipv4_cidr, parse_port_range, JailFilterPolicy, JailFilterRule, JailInfo, JailRlimits,
    DEFAULT_CPU_PERIOD_NS, FILTER_ACTION_ALLOW, FILTER_ACTION_DENY, FILTER_DIR_ANY,
    FILTER_DIR_EGRESS, FILTER_DIR_INGRESS, FILTER_PROTO_ANY, FILTER_PROTO_ICMP, FILTER_PROTO_TCP,
    FILTER_PROTO_UDP,
};
use corgos_abi::posix::*;
use corgos_net::http::{http_get_stream_with_options, HttpConnector, HttpError, HttpStream};
use corgos_net::pki::{is_ca_bundle_mode_safe, TlsVerifyMode, TrustStore};
use corgos_pkg::archive::extract_tar_stream;
use corgos_pkg::decompress::{detect_compression, AutoDecompressor};
use corgos_pkg::{FsSink, PkgError};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

struct PosixTcpStream {
    fd: i32,
}

impl Drop for PosixTcpStream {
    fn drop(&mut self) {
        if self.fd >= 0 {
            posix::close(self.fd);
        }
    }
}

impl HttpStream for PosixTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, HttpError> {
        let n = posix::read(self.fd, buf);
        if n < 0 { Err(HttpError::IoError) } else { Ok(n as usize) }
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError> {
        let mut off = 0;
        while off < buf.len() {
            let n = posix::write(self.fd, &buf[off..]);
            if n <= 0 {
                return Err(HttpError::IoError);
            }
            off += n as usize;
        }
        Ok(())
    }
}

struct PosixConnector;
impl HttpConnector for PosixConnector {
    type Stream = PosixTcpStream;
    fn connect(&mut self, host: &str, port: u16) -> Result<Self::Stream, HttpError> {
        let ip = posix::dns_resolve(host).map_err(|_| HttpError::ConnectFailed)?;
        let fd = posix::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if fd < 0 {
            return Err(HttpError::ConnectFailed);
        }
        if posix::connect(fd, ip, port) != 0 {
            posix::close(fd);
            return Err(HttpError::ConnectFailed);
        }
        Ok(PosixTcpStream { fd })
    }
}

struct QuotaFsSink {
    known_dirs: BTreeSet<String>,
    written_bytes: u64,
    max_disk_bytes: u64,
}

impl QuotaFsSink {
    fn new(max_disk_bytes: u64) -> Self {
        Self {
            known_dirs: BTreeSet::new(),
            written_bytes: 0,
            max_disk_bytes,
        }
    }
}

impl FsSink for QuotaFsSink {
    type FileHandle = i32;

    fn mkdir_p(&mut self, host_path: &str, mode: u32) -> Result<(), PkgError> {
        if self.known_dirs.contains(host_path) {
            return Ok(());
        }
        let mut cur = String::new();
        for comp in host_path.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(comp);
            if !self.known_dirs.contains(&cur) {
                let rc = posix::mkdir(&cur, if mode == 0 { 0o755 } else { mode });
                if rc == 0 || rc == -EEXIST || posix::stat(&cur).is_ok() {
                    self.known_dirs.insert(cur.clone());
                } else {
                    return Err(PkgError::IoError(format!("mkdir {cur} failed: {rc}")));
                }
            }
        }
        Ok(())
    }

    fn create_file(&mut self, host_path: &str, mode: u32) -> Result<i32, PkgError> {
        let _ = posix::unlink(host_path);
        let fd = posix::open(
            host_path,
            O_WRONLY | O_CREAT | O_TRUNC,
            if mode == 0 { 0o644 } else { mode },
        );
        if fd < 0 {
            Err(PkgError::IoError(format!("open {host_path} failed: {fd}")))
        } else {
            Ok(fd)
        }
    }

    fn write_file(&mut self, handle: &mut i32, data: &[u8]) -> Result<(), PkgError> {
        let next = self.written_bytes.saturating_add(data.len() as u64);
        if self.max_disk_bytes > 0 && next > self.max_disk_bytes {
            return Err(PkgError::IoError(String::from("jail disk quota exceeded during rootfs extract")));
        }
        let mut off = 0;
        while off < data.len() {
            let n = posix::write(*handle, &data[off..]);
            if n <= 0 {
                return Err(PkgError::IoError(format!("write failed: {n}")));
            }
            off += n as usize;
        }
        self.written_bytes = next;
        Ok(())
    }

    fn finish_file(&mut self, handle: i32) -> Result<(), PkgError> {
        posix::close(handle);
        Ok(())
    }

    fn create_symlink(&mut self, host_path: &str, target: &str) -> Result<(), PkgError> {
        let _ = posix::unlink(host_path);
        let rc = posix::symlink(target, host_path);
        if rc == 0 || rc == -EEXIST {
            Ok(())
        } else {
            Err(PkgError::IoError(format!("symlink {host_path} -> {target}: {rc}")))
        }
    }

    fn create_hard_link(&mut self, existing: &str, new: &str) -> Result<(), PkgError> {
        let _ = posix::unlink(new);
        let rc = posix::link(existing, new);
        if rc == 0 || rc == -EEXIST {
            Ok(())
        } else {
            Err(PkgError::IoError(format!("link {existing} -> {new}: {rc}")))
        }
    }
}

fn parse_size(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let upper = t.to_ascii_uppercase();
    let (num_s, mult) = if let Some(n) = upper.strip_suffix("GB").or_else(|| upper.strip_suffix('G')) {
        (n, 1024u64 * 1024 * 1024)
    } else if let Some(n) = upper.strip_suffix("MB").or_else(|| upper.strip_suffix('M')) {
        (n, 1024u64 * 1024)
    } else if let Some(n) = upper.strip_suffix("KB").or_else(|| upper.strip_suffix('K')) {
        (n, 1024u64)
    } else if let Some(n) = upper.strip_suffix('B') {
        (n, 1u64)
    } else {
        (upper.as_str(), 1u64)
    };
    num_s.parse::<u64>().ok()?.checked_mul(mult)
}

fn parse_action(s: &str) -> Option<u8> {
    if s.eq_ignore_ascii_case("allow") || s.eq_ignore_ascii_case("pass") {
        Some(FILTER_ACTION_ALLOW)
    } else if s.eq_ignore_ascii_case("deny")
        || s.eq_ignore_ascii_case("drop")
        || s.eq_ignore_ascii_case("block")
    {
        Some(FILTER_ACTION_DENY)
    } else {
        None
    }
}

fn parse_direction(s: &str) -> Option<u8> {
    if s.eq_ignore_ascii_case("out") || s.eq_ignore_ascii_case("egress") {
        Some(FILTER_DIR_EGRESS)
    } else if s.eq_ignore_ascii_case("in") || s.eq_ignore_ascii_case("ingress") {
        Some(FILTER_DIR_INGRESS)
    } else if s.eq_ignore_ascii_case("any") || s.eq_ignore_ascii_case("both") {
        Some(FILTER_DIR_ANY)
    } else {
        None
    }
}

fn parse_proto(s: &str) -> Option<u8> {
    if s.eq_ignore_ascii_case("tcp") {
        Some(FILTER_PROTO_TCP)
    } else if s.eq_ignore_ascii_case("udp") {
        Some(FILTER_PROTO_UDP)
    } else if s.eq_ignore_ascii_case("icmp") {
        Some(FILTER_PROTO_ICMP)
    } else if s.eq_ignore_ascii_case("any") || s == "*" {
        Some(FILTER_PROTO_ANY)
    } else {
        None
    }
}

fn parse_filter_rule_tokens(toks: &[&str]) -> Option<JailFilterRule> {
    if toks.len() < 4 {
        return None;
    }
    let action = parse_action(toks[0])?;
    let dir = parse_direction(toks[1])?;
    let proto = parse_proto(toks[2])?;
    let (ip_be, plen) = parse_ipv4_cidr(toks[3])?;
    let (pmin, pmax) = if toks.len() >= 5 {
        parse_port_range(toks[4])?
    } else {
        (0, 0)
    };
    Some(JailFilterRule::new(action, dir, proto, ip_be, plen, pmin, pmax))
}

fn parse_rlimit_flags(
    args: &[String],
    base: JailRlimits,
) -> (JailRlimits, Option<JailFilterPolicy>, Option<String>, usize) {
    let mut lim = base;
    let mut fw_opt: Option<JailFilterPolicy> = None;
    let mut root_override = None;
    let mut strip = 0usize;
    let mut i = 0usize;
    while i < args.len() {
        let k = args[i].as_str();
        let next = args.get(i + 1).map(|s| s.as_str()).unwrap_or("");
        match k {
            "--root" if !next.is_empty() => {
                root_override = Some(String::from(next));
                i += 2;
            }
            "--strip" if !next.is_empty() => {
                strip = next.parse::<usize>().unwrap_or(0);
                i += 2;
            }
            "--mem" if !next.is_empty() => {
                lim.max_mem_bytes = parse_size(next).unwrap_or(0);
                i += 2;
            }
            "--cpu-ms" if !next.is_empty() => {
                lim.max_cpu_ns = next.parse::<u64>().unwrap_or(0).saturating_mul(1_000_000);
                i += 2;
            }
            "--cpu-s" if !next.is_empty() => {
                lim.max_cpu_ns = next.parse::<u64>().unwrap_or(0).saturating_mul(1_000_000_000);
                i += 2;
            }
            "--cpu-quota" if !next.is_empty() => {
                let pct = next.trim_end_matches('%').parse::<u64>().unwrap_or(0).min(100);
                lim.cpu_period_ns = DEFAULT_CPU_PERIOD_NS;
                lim.cpu_quota_ns = (DEFAULT_CPU_PERIOD_NS * pct) / 100;
                i += 2;
            }
            "--disk" if !next.is_empty() => {
                lim.max_disk_bytes = parse_size(next).unwrap_or(0);
                i += 2;
            }
            "--net-bps" if !next.is_empty() => {
                lim.max_net_bps = parse_size(next).unwrap_or(0);
                i += 2;
            }
            "--net-burst" if !next.is_empty() => {
                lim.max_net_burst_bytes = parse_size(next).unwrap_or(0);
                i += 2;
            }
            "--procs" if !next.is_empty() => {
                lim.max_procs = next.parse::<u32>().unwrap_or(0);
                i += 2;
            }
            "--net-none" => {
                let fw = fw_opt.get_or_insert_with(JailFilterPolicy::allow_all);
                fw.default_egress = FILTER_ACTION_DENY;
                fw.default_ingress = FILTER_ACTION_DENY;
                i += 1;
            }
            "--fw-default" if !next.is_empty() => {
                if let Some(act) = parse_action(next) {
                    let fw = fw_opt.get_or_insert_with(JailFilterPolicy::allow_all);
                    fw.default_egress = act;
                    fw.default_ingress = act;
                }
                i += 2;
            }
            "--fw-egress" if !next.is_empty() => {
                if let Some(act) = parse_action(next) {
                    let fw = fw_opt.get_or_insert_with(JailFilterPolicy::allow_all);
                    fw.default_egress = act;
                }
                i += 2;
            }
            "--fw-ingress" if !next.is_empty() => {
                if let Some(act) = parse_action(next) {
                    let fw = fw_opt.get_or_insert_with(JailFilterPolicy::allow_all);
                    fw.default_ingress = act;
                }
                i += 2;
            }
            "--fw-rule" if !next.is_empty() => {
                let toks: Vec<&str> = next.split_whitespace().collect();
                if let Some(rule) = parse_filter_rule_tokens(&toks) {
                    let fw = fw_opt.get_or_insert_with(JailFilterPolicy::allow_all);
                    let _ = fw.add_rule(rule);
                }
                i += 2;
            }
            _ => i += 1,
        }
    }
    (lim, fw_opt, root_override, strip)
}

fn cstr_buf(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

fn print_jail_info(info: &JailInfo) {
    let name = cstr_buf(&info.name);
    let root = cstr_buf(&info.root_path);
    let l = &info.limits;
    let u = &info.usage;
    pprintln!("jail '{}' (id={}, root={}):", name, u.jail_id, root);
    pprintln!(
        "  mem:  {} / {} bytes (denied={})",
        u.mem_bytes,
        l.max_mem_bytes,
        u.mem_denied_count
    );
    pprintln!(
        "  cpu:  {}ms / {}ms (quota={}ms/{}ms, throttled={})",
        u.cpu_ns / 1_000_000,
        l.max_cpu_ns / 1_000_000,
        l.cpu_quota_ns / 1_000_000,
        l.effective_cpu_period_ns() / 1_000_000,
        u.cpu_throttled_count
    );
    pprintln!(
        "  disk: {} / {} bytes (denied={})",
        u.disk_bytes,
        l.max_disk_bytes,
        u.disk_denied_count
    );
    pprintln!(
        "  net:  tx={}B rx={}B rate={}B/s burst={}B (throttled={}ms, filtered={})",
        u.net_tx_bytes,
        u.net_rx_bytes,
        l.max_net_bps,
        l.effective_net_burst(),
        u.net_throttled_ns / 1_000_000,
        u.net_filtered_count
    );
    pprintln!("  procs: {} / {}", u.proc_count, l.max_procs);
}

fn action_str(a: u8) -> &'static str {
    if a == FILTER_ACTION_ALLOW { "allow" } else { "deny" }
}

fn dir_str(d: u8) -> &'static str {
    match d {
        FILTER_DIR_EGRESS => "out",
        FILTER_DIR_INGRESS => "in",
        _ => "any",
    }
}

fn proto_str(p: u8) -> &'static str {
    match p {
        FILTER_PROTO_TCP => "tcp",
        FILTER_PROTO_UDP => "udp",
        FILTER_PROTO_ICMP => "icmp",
        _ => "any",
    }
}

fn print_filter_policy(name: &str, fw: &JailFilterPolicy) {
    pprintln!(
        "jail '{}' firewall: egress={} (allow={}, deny={}), ingress={} (allow={}, deny={}), rules={}",
        name,
        action_str(fw.default_egress),
        fw.egress_allowed,
        fw.egress_denied,
        action_str(fw.default_ingress),
        fw.ingress_allowed,
        fw.ingress_denied,
        fw.rule_count
    );
    for (idx, r) in fw.active_rules().iter().enumerate() {
        let ip = r.ip_be.to_be_bytes();
        let port_s = if r.port_min == 0 && r.port_max == 0 {
            String::from("any")
        } else if r.port_min == r.port_max {
            format!("{}", r.port_min)
        } else {
            format!("{}-{}", r.port_min, r.port_max)
        };
        pprintln!(
            "  [{}] {:5} {:3} {:4} {}.{}.{}.{}/{} port={} (hits={})",
            idx,
            action_str(r.action),
            dir_str(r.direction),
            proto_str(r.proto),
            ip[0],
            ip[1],
            ip[2],
            ip[3],
            r.prefix_len,
            port_s,
            r.hits
        );
    }
}

fn load_system_trust_store() -> TrustStore {
    let mut store = TrustStore::with_mozilla_roots();
    for path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/local-roots.pem",
        "/etc/pki/tls/certs/ca-bundle.crt",
    ] {
        if let Ok(st) = posix::lstat(path) {
            if is_ca_bundle_mode_safe(st.st_mode, st.st_uid) {
                if let Ok(pem) = posix::read_file_to_string(path) {
                    let _ = store.add_pem_bundle(&pem);
                }
            }
        }
    }
    for path in [
        "/etc/ssl/crl.pem",
        "/etc/ssl/crls.pem",
        "/etc/pki/tls/crl.pem",
    ] {
        if let Ok(st) = posix::lstat(path) {
            if is_ca_bundle_mode_safe(st.st_mode, st.st_uid) {
                if let Ok(pem) = posix::read_file_to_string(path) {
                    let _ = store.add_crl_pem_bundle(&pem);
                }
            }
        }
    }
    store
}

fn read_archive_source(src: &str, verify_mode: TlsVerifyMode) -> Result<Vec<u8>, String> {
    if src.starts_with("http://") || src.starts_with("https://") {
        if verify_mode == TlsVerifyMode::InsecureNoVerify {
            pprintln!("[jail] warning: TLS certificate verification disabled (-k/--insecure)");
        }
        let mut conn = PosixConnector;
        let mut out = Vec::new();
        let unix_secs = sys::clock_realtime_ns() / 1_000_000_000;
        let store = load_system_trust_store();
        http_get_stream_with_options(
            &mut conn,
            src,
            unix_secs,
            Some(&store),
            verify_mode,
            0,
            &[],
            |_, _, _| Ok(()),
            |chunk| {
                out.extend_from_slice(chunk);
                Ok(())
            },
        )
        .map_err(|e| match e {
            HttpError::TlsError(msg) => format!(
                "TLS verification failed for {src}: {msg} (pass -k / --insecure to bypass)"
            ),
            other => format!("download {src} failed: {other:?}"),
        })?;
        Ok(out)
    } else {
        let fd = posix::open(src, O_RDONLY, 0);
        if fd < 0 {
            return Err(format!("cannot open archive '{src}': errno={fd}"));
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        loop {
            let n = posix::read(fd, &mut buf);
            if n <= 0 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
        posix::close(fd);
        Ok(out)
    }
}

fn cmd_create(args: &[String]) -> i32 {
    if args.len() < 2 {
        pprintln!("usage: jail create <name> <root.tar.{{gz|bz2|xz|zst|tar}}|url> [--root DIR] [--mem SZ] [--cpu-ms MS] [--cpu-quota PCT] [--disk SZ] [--net-bps RATE] [-k|--insecure]");
        return 1;
    }
    let name = &args[0];
    let archive_src = &args[1];
    let verify_mode = if args[2..].iter().any(|a| a == "-k" || a == "--insecure") {
        TlsVerifyMode::InsecureNoVerify
    } else {
        TlsVerifyMode::Strict
    };
    let (limits, fw_opt, root_opt, strip) = parse_rlimit_flags(&args[2..], JailRlimits::UNLIMITED);
    let root_path = root_opt.unwrap_or_else(|| format!("/jails/{name}"));

    let archive = match read_archive_source(archive_src, verify_mode) {
        Ok(b) => b,
        Err(e) => {
            pprintln!("[jail] {e}");
            return 1;
        }
    };
    let kind = detect_compression(&archive);
    pprintln!(
        "[jail] Creating jail '{name}' at {root_path} from {archive_src} ({} bytes, format={kind:?})...",
        archive.len()
    );

    let mut sink = QuotaFsSink::new(limits.max_disk_bytes);
    for sub in ["", "/bin", "/etc", "/dev", "/proc", "/tmp"] {
        let dir = format!("{root_path}{sub}");
        if let Err(e) = sink.mkdir_p(&dir, 0o755) {
            pprintln!("[jail] mkdir {dir} failed: {e:?}");
            return 1;
        }
    }
    let mut decomp = match AutoDecompressor::new(&archive) {
        Ok(d) => d,
        Err(e) => {
            pprintln!("[jail] decompressor init failed: {e:?}");
            return 1;
        }
    };
    let extracted = match extract_tar_stream(&mut decomp, &root_path, strip, &mut sink) {
        Ok(n) => n,
        Err(e) => {
            pprintln!("[jail] tar extraction failed: {e:?}");
            return 1;
        }
    };

    match posix::jail_create(name, &root_path, &limits) {
        Ok(id) => {
            if let Some(ref fw) = fw_opt {
                if let Err(e) = posix::jail_set_filter(name, fw) {
                    pprintln!("[jail] warning: set_filter failed: errno={e}");
                }
            }
            pprintln!(
                "[jail] Created jail '{name}' (id={id}, root={root_path}, files={extracted}, disk={}B)",
                sink.written_bytes
            );
            if let Ok(info) = posix::jail_stat(name) {
                print_jail_info(&info);
            }
            if let Some(ref fw) = fw_opt {
                print_filter_policy(name, fw);
            }
            0
        }
        Err(e) => {
            pprintln!("[jail] register failed: errno={e}");
            1
        }
    }
}

fn cmd_limits(args: &[String]) -> i32 {
    if args.is_empty() {
        pprintln!("usage: jail limits <name> [--mem SZ] [--cpu-ms MS] [--cpu-quota PCT] [--disk SZ] [--net-bps RATE] [--procs N]");
        return 1;
    }
    let name = &args[0];
    let cur = posix::jail_stat(name)
        .map(|i| i.limits)
        .unwrap_or(JailRlimits::UNLIMITED);
    let (limits, _, _, _) = parse_rlimit_flags(&args[1..], cur);
    match posix::jail_set_limits(name, &limits) {
        Ok(_) => {
            if let Ok(info) = posix::jail_stat(name) {
                print_jail_info(&info);
            }
            0
        }
        Err(e) => {
            pprintln!("[jail] set_limits '{name}' failed: errno={e}");
            1
        }
    }
}

fn cmd_exec(args: &[String]) -> i32 {
    if args.len() < 2 {
        pprintln!("usage: jail exec <name> <virt_cmd> [args...]");
        return 1;
    }
    let name = &args[0];
    let cmd = &args[1];
    let pid = posix::fork();
    if pid < 0 {
        pprintln!("[jail] fork failed: {pid}");
        return 1;
    }
    if pid == 0 {
        let refs: Vec<&str> = args[1..].iter().map(|s| s.as_str()).collect();
        let rc = posix::jail_exec(name, cmd, &refs);
        pprintln!("[jail] exec '{cmd}' in jail '{name}' failed: errno={rc}");
        posix::exit(127);
    }
    match posix::waitpid(pid, 0) {
        Ok((_, status)) => (status >> 8) & 0xFF,
        Err(_) => 1,
    }
}

fn cmd_fw(args: &[String]) -> i32 {
    if args.is_empty() {
        pprintln!("usage: jail fw <show|policy|add|del|flush> <jail> ...");
        return 1;
    }
    let op = args[0].as_str();
    match op {
        "show" | "list" => {
            let name = args.get(1).map(|s| s.as_str()).unwrap_or("linux");
            match posix::jail_get_filter(name) {
                Ok(fw) => {
                    print_filter_policy(name, &fw);
                    0
                }
                Err(e) => {
                    pprintln!("[jail] fw show '{name}' failed: errno={e}");
                    1
                }
            }
        }
        "policy" => {
            if args.len() < 4 {
                pprintln!("usage: jail fw policy <jail> <in|out|both> <allow|deny>");
                return 1;
            }
            let name = &args[1];
            let Some(dir) = parse_direction(&args[2]) else {
                pprintln!("[jail] invalid direction '{}'", args[2]);
                return 1;
            };
            let Some(act) = parse_action(&args[3]) else {
                pprintln!("[jail] invalid action '{}'", args[3]);
                return 1;
            };
            let mut fw = match posix::jail_get_filter(name) {
                Ok(f) => f,
                Err(e) => {
                    pprintln!("[jail] jail '{name}' not found: errno={e}");
                    return 1;
                }
            };
            if dir == FILTER_DIR_ANY || dir == FILTER_DIR_EGRESS {
                fw.default_egress = act;
            }
            if dir == FILTER_DIR_ANY || dir == FILTER_DIR_INGRESS {
                fw.default_ingress = act;
            }
            match posix::jail_set_filter(name, &fw) {
                Ok(_) => {
                    print_filter_policy(name, &fw);
                    0
                }
                Err(e) => {
                    pprintln!("[jail] fw policy failed: errno={e}");
                    1
                }
            }
        }
        "add" => {
            if args.len() < 6 {
                pprintln!("usage: jail fw add <jail> <allow|deny> <in|out|any> <tcp|udp|icmp|any> <cidr|any> [port|lo-hi|any]");
                return 1;
            }
            let name = &args[1];
            let toks: Vec<&str> = args[2..].iter().map(|s| s.as_str()).collect();
            let Some(rule) = parse_filter_rule_tokens(&toks) else {
                pprintln!("[jail] invalid filter rule syntax");
                return 1;
            };
            let mut fw = match posix::jail_get_filter(name) {
                Ok(f) => f,
                Err(e) => {
                    pprintln!("[jail] jail '{name}' not found: errno={e}");
                    return 1;
                }
            };
            if !fw.add_rule(rule) {
                pprintln!("[jail] filter rule table full (max 32)");
                return 1;
            }
            match posix::jail_set_filter(name, &fw) {
                Ok(_) => {
                    print_filter_policy(name, &fw);
                    0
                }
                Err(e) => {
                    pprintln!("[jail] fw add failed: errno={e}");
                    1
                }
            }
        }
        "del" | "rm" => {
            if args.len() < 3 {
                pprintln!("usage: jail fw del <jail> <index>");
                return 1;
            }
            let name = &args[1];
            let Ok(idx) = args[2].parse::<usize>() else {
                pprintln!("[jail] invalid rule index '{}'", args[2]);
                return 1;
            };
            let mut fw = match posix::jail_get_filter(name) {
                Ok(f) => f,
                Err(e) => {
                    pprintln!("[jail] jail '{name}' not found: errno={e}");
                    return 1;
                }
            };
            if !fw.remove_rule(idx) {
                pprintln!("[jail] rule index {idx} out of range");
                return 1;
            }
            match posix::jail_set_filter(name, &fw) {
                Ok(_) => {
                    print_filter_policy(name, &fw);
                    0
                }
                Err(e) => {
                    pprintln!("[jail] fw del failed: errno={e}");
                    1
                }
            }
        }
        "flush" => {
            if args.len() < 2 {
                pprintln!("usage: jail fw flush <jail>");
                return 1;
            }
            let name = &args[1];
            let mut fw = match posix::jail_get_filter(name) {
                Ok(f) => f,
                Err(e) => {
                    pprintln!("[jail] jail '{name}' not found: errno={e}");
                    return 1;
                }
            };
            fw.clear_rules();
            match posix::jail_set_filter(name, &fw) {
                Ok(_) => {
                    print_filter_policy(name, &fw);
                    0
                }
                Err(e) => {
                    pprintln!("[jail] fw flush failed: errno={e}");
                    1
                }
            }
        }
        _ => {
            pprintln!("usage: jail fw <show|policy|add|del|flush> <jail> ...");
            1
        }
    }
}

fn cmd_kill(args: &[String]) -> i32 {
    if args.is_empty() {
        pprintln!("usage: jail kill <name|id> [-s SIG | -SIG]");
        return 1;
    }
    let mut target: Option<&str> = None;
    let mut sig = SIGTERM;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-s" || a == "--signal" {
            let Some(spec) = args.get(i + 1) else {
                pprintln!("[jail] kill: missing signal argument");
                return 1;
            };
            let Some(parsed) = parse_signal(spec) else {
                pprintln!("[jail] kill: invalid signal '{spec}'");
                return 1;
            };
            sig = parsed;
            i += 2;
        } else if let Some(spec) = a.strip_prefix('-') {
            let Some(parsed) = parse_signal(spec) else {
                pprintln!("[jail] kill: invalid signal '{a}'");
                return 1;
            };
            sig = parsed;
            i += 1;
        } else if target.is_none() {
            target = Some(a);
            i += 1;
        } else {
            pprintln!("[jail] kill: unexpected argument '{a}'");
            return 1;
        }
    }
    let Some(name_or_id) = target else {
        pprintln!("usage: jail kill <name|id> [-s SIG | -SIG]");
        return 1;
    };
    let rc = posix::jail_kill(name_or_id, sig);
    if rc < 0 {
        pprintln!("[jail] kill '{name_or_id}' failed: errno={rc}");
        1
    } else {
        let label = signal_name(sig).unwrap_or("SIG");
        pprintln!("[jail] Signaled {rc} process(es) in jail '{name_or_id}' ({label}/{sig})");
        0
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    let args = posix::read_args(arg0);
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("list");
    let code = match sub {
        "create" => cmd_create(&args[2..]),
        "limits" => cmd_limits(&args[2..]),
        "fw" => cmd_fw(&args[2..]),
        "exec" => cmd_exec(&args[2..]),
        "kill" => cmd_kill(&args[2..]),
        "stat" => {
            let name = args.get(2).map(|s| s.as_str()).unwrap_or("linux");
            match posix::jail_stat(name) {
                Ok(info) => {
                    print_jail_info(&info);
                    0
                }
                Err(e) => {
                    pprintln!("[jail] stat '{name}' failed: errno={e}");
                    1
                }
            }
        }
        "list" => match posix::jail_list() {
            Ok(list) => {
                for info in &list {
                    print_jail_info(info);
                }
                0
            }
            Err(e) => {
                pprintln!("[jail] list failed: errno={e}");
                1
            }
        },
        _ => {
            pprintln!("CorgOS Jail Manager (/bin/jail):");
            pprintln!("  jail create <name> <root.tar.{{gz|bz2|xz|zst|tar}}|url> [--root DIR] [--mem SZ] [--cpu-ms MS] [--cpu-quota PCT] [--disk SZ] [--net-bps RATE] [--fw-default allow|deny] [--fw-rule \"...\"] [--net-none]");
            pprintln!("  jail limits <name> [--mem SZ] [--cpu-ms MS] [--cpu-quota PCT] [--disk SZ] [--net-bps RATE] [--procs N]");
            pprintln!("  jail fw     <show|policy|add|del|flush> <name> ...");
            pprintln!("  jail exec   <name> <cmd> [args...]");
            pprintln!("  jail kill   <name|id> [-s SIG | -9 | -15]");
            pprintln!("  jail stat   <name>");
            pprintln!("  jail list");
            0
        }
    };
    posix::exit(code);
}
