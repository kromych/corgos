//! Package manager and HTTP/HTTPS tarball fetcher (`/bin/pkgget`).
//!
//! Uses `corgos_net` (`smoltcp` TCP/UDP/DNS and `rustls` TLS 1.3) and
//! `corgos_pkg` (`no_std` gzip/xz/zstd decompression and archive extraction) to:
//! 1. Fetch Debian Bookworm `.deb` indices and transitive dependency closures
//!    for the Linux toolchain profile or explicit package lists.
//! 2. Verify SHA-256 digests and extract `.deb` or `.rpm` archives into a jail root.
//! 3. Download and extract HTTP/HTTPS archives (`--fetch`, `--untar`).
//!
//! Known limitations:
//! - Downloads each `.deb`/`.rpm` archive into RAM before extraction and does
//!   not run upstream `dpkg`/`rpm` maintainer scripts beyond minimal symlink and
//!   `/etc` post-install setup.
//! - Uses Debian Bookworm `main` by default; RPM mode handles single package
//!   URLs rather than repository dependency resolution.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::boot::is_x86_64_arch;
use corgos_abi::posix::*;
use corgos_net::http::{
    http_get_stream_with_options, HttpConnector, HttpError, HttpStream,
};
use corgos_apps::load_system_trust_store;
use corgos_net::pki::{TlsVerifyMode, TrustStore};
use corgos_net::tls;
use corgos_pkg::archive::{extract_deb_to_jail, extract_rpm_to_jail, extract_tar_stream};
use corgos_pkg::debian::{DebIndex, DEBIAN_BOOKWORM_MIRROR, TOOLCHAIN_SEED_PACKAGES};
use corgos_pkg::decompress::{verify_sha256_hex, AutoDecompressor, Sha256Hasher};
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
        if n < 0 {
            pprintln!("[pkgget] tcp read err={n}");
            Err(HttpError::IoError)
        } else {
            Ok(n as usize)
        }
    }

    fn write_all(&mut self, buf: &[u8]) -> Result<(), HttpError> {
        let mut off = 0usize;
        while off < buf.len() {
            let n = posix::write(self.fd, &buf[off..]);
            if n <= 0 {
                pprintln!("[pkgget] tcp write err={n} at off={off}/{}", buf.len());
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

struct PosixFsSink {
    known_dirs: BTreeSet<String>,
}

impl PosixFsSink {
    fn new() -> Self {
        Self {
            known_dirs: BTreeSet::new(),
        }
    }
}

impl FsSink for PosixFsSink {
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

    fn create_file(&mut self, host_path: &str, mode: u32) -> Result<Self::FileHandle, PkgError> {
        let _ = posix::unlink(host_path);
        let fd = posix::open(host_path, O_CREAT | O_RDWR | O_TRUNC, mode);
        if fd < 0 {
            return Err(PkgError::IoError(format!("open {host_path} failed: {fd}")));
        }
        Ok(fd)
    }

    fn write_file(&mut self, handle: &mut Self::FileHandle, data: &[u8]) -> Result<(), PkgError> {
        let w = posix::write(*handle, data);
        if w < 0 || (w as usize) != data.len() {
            return Err(PkgError::IoError(format!("write failed: {w}")));
        }
        Ok(())
    }

    fn finish_file(&mut self, handle: Self::FileHandle) -> Result<(), PkgError> {
        posix::close(handle);
        Ok(())
    }

    fn create_symlink(&mut self, host_path: &str, target: &str) -> Result<(), PkgError> {
        let _ = posix::unlink(host_path);
        let rc = posix::symlink(target, host_path);
        if rc != 0 && rc != -EEXIST {
            return Err(PkgError::IoError(format!(
                "symlink {host_path} -> {target} failed: {rc}"
            )));
        }
        Ok(())
    }

    fn create_hard_link(&mut self, existing: &str, new: &str) -> Result<(), PkgError> {
        if existing == new {
            return Ok(());
        }
        if let (Ok(s1), Ok(s2)) = (posix::stat(existing), posix::stat(new)) {
            if s1.st_ino != 0 && s1.st_ino == s2.st_ino {
                return Ok(());
            }
        }
        let _ = posix::unlink(new);
        let rc = posix::link(existing, new);
        if rc != 0 && rc != -EEXIST {
            return Err(PkgError::IoError(format!("link {existing} -> {new} failed: {rc}")));
        }
        Ok(())
    }
}

fn current_unix_secs() -> u64 {
    sys::clock_realtime_ns() / 1_000_000_000
}

struct TlsClientOpts {
    verify_mode: TlsVerifyMode,
    store: TrustStore,
}

/// Read every explicit bundle before starting a download or changing the destination.
/// All downloads and retries in this invocation use the same validated trust store.
fn tls_options(args: &[String]) -> Result<TlsClientOpts, String> {
    let mut verify_mode = TlsVerifyMode::Strict;
    let mut store = match args[1].as_str() {
        "--fetch" | "--deb-profile" | "--deb-pkgs" | "--rpm-url" => load_system_trust_store(),
        _ => TrustStore::default(),
    };
    for (i, arg) in args.iter().enumerate().skip(1) {
        match arg.as_str() {
            "-k" | "--insecure" => verify_mode = TlsVerifyMode::InsecureNoVerify,
            "--ca" | "--crl" => {
                let path = args.get(i + 1)
                    .filter(|p| !p.trim().is_empty() && !p.starts_with('-'))
                    .ok_or_else(|| format!("{arg} requires a PEM file path"))?;
                let bytes = posix::read_file_bytes(path)
                    .map_err(|e| format!("cannot read {arg} file {path} (error {e})"))?;
                let pem = core::str::from_utf8(&bytes)
                    .map_err(|_| format!("{arg} file {path} is not UTF-8 PEM text"))?;
                let added = if arg == "--ca" {
                    store.add_pem_bundle(pem)
                } else {
                    store.add_crl_pem_bundle(pem)
                };
                // The general bundle loader skips malformed blocks. Explicit bundles
                // must supply at least one entry and cannot silently lose any blocks.
                if added == 0 || added != pem.matches("-----BEGIN ").count()
                    || added != pem.matches("-----END ").count()
                {
                    return Err(format!("empty or invalid {arg} PEM bundle {path}"));
                }
            }
            _ => {}
        }
    }
    Ok(TlsClientOpts { verify_mode, store })
}

fn download_to_vec(url: &str, tls_opts: &TlsClientOpts) -> Result<Vec<u8>, HttpError> {
    let mut last_err = HttpError::IoError;
    for attempt in 1..=5u32 {
        let mut conn = PosixConnector;
        let mut buf = Vec::new();
        match http_get_stream_with_options(
            &mut conn,
            url,
            current_unix_secs(),
            Some(&tls_opts.store),
            tls_opts.verify_mode,
            0,
            &[],
            |_, _, _| Ok(()),
            |chunk| {
                buf.extend_from_slice(chunk);
                Ok(())
            },
        ) {
            Ok(_) => return Ok(buf),
            Err(HttpError::TlsError(msg)) => {
                pprintln!(
                    "[pkgget] TLS verification failed for {url}: {msg} (pass -k / --insecure to bypass)"
                );
                return Err(HttpError::TlsError(msg));
            }
            Err(e) => {
                pprintln!(
                    "[pkgget] download attempt {attempt}/5 failed ({e:?}, got={} B) for {url}",
                    buf.len()
                );
                last_err = e;
                posix::nanosleep(200_000_000);
            }
        }
    }
    Err(last_err)
}

fn sha256_file_from_disk(path: &str) -> Result<(u64, String, u64), i32> {
    let tag = path.rsplit('/').next().unwrap_or(path);
    let fd = posix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return Err(fd);
    }
    let t0 = sys::clock_ns();
    let mut hasher = Sha256Hasher::new();
    let mut buf = alloc::vec![0u8; 262_144];
    let mut total = 0u64;
    let mut next_log = 256u64 * 1024 * 1024;
    loop {
        let n = posix::read(fd, &mut buf);
        if n < 0 {
            posix::close(fd);
            return Err(n as i32);
        }
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n as usize]);
        total += n as u64;
        if total >= next_log {
            let elapsed_ms = (sys::clock_ns().saturating_sub(t0) / 1_000_000).max(1);
            let kib_s = (total / 1024).saturating_mul(1000) / elapsed_ms;
            pprintln!(
                "[pkgget:{tag}] Hashing: {} MiB read ({}.{:02} MiB/s)",
                total >> 20,
                kib_s / 1024,
                ((kib_s % 1024) * 100) / 1024
            );
            next_log = total.saturating_add(256 * 1024 * 1024);
        }
    }
    posix::close(fd);
    let elapsed_ms = (sys::clock_ns().saturating_sub(t0) / 1_000_000).max(1);
    Ok((total, hasher.finish_hex(), elapsed_ms))
}

fn flush_write_buf(fd: i32, wbuf: &mut Vec<u8>) -> Result<(), HttpError> {
    if wbuf.is_empty() {
        return Ok(());
    }
    let w = posix::write(fd, wbuf);
    if w < 0 || (w as usize) != wbuf.len() {
        pprintln!("[pkgget] disk write failed: rc={w} len={}", wbuf.len());
        return Err(HttpError::CallbackFailed);
    }
    wbuf.clear();
    Ok(())
}

fn download_to_file(url: &str, dst_path: &str, tls_opts: &TlsClientOpts) -> Result<u64, HttpError> {
    const WRITE_CHUNK: usize = 262_144;
    let tag = dst_path.rsplit('/').next().unwrap_or(dst_path);
    let mut last_err = HttpError::IoError;
    let mut resume_from = 0u64;
    let mut total_expected: Option<u64> = None;
    let start_ns = sys::clock_ns();
    let mut last_log_ns = start_ns;
    let mut next_log_bytes = 32u64 * 1024 * 1024;
    let mut wbuf: Vec<u8> = Vec::with_capacity(WRITE_CHUNK);

    let _ = posix::unlink(dst_path);

    for attempt in 1..=10u32 {
        let fd = if resume_from == 0 {
            let _ = posix::unlink(dst_path);
            posix::open(dst_path, O_CREAT | O_RDWR | O_TRUNC, 0o644)
        } else {
            let f = posix::open(dst_path, O_RDWR, 0o644);
            if f >= 0 {
                let pos = posix::lseek(f, resume_from as i64, SEEK_SET);
                if pos != resume_from as i64 {
                    posix::close(f);
                    resume_from = 0;
                    let _ = posix::unlink(dst_path);
                    posix::open(dst_path, O_CREAT | O_RDWR | O_TRUNC, 0o644)
                } else {
                    f
                }
            } else {
                resume_from = 0;
                posix::open(dst_path, O_CREAT | O_RDWR | O_TRUNC, 0o644)
            }
        };
        if fd < 0 {
            pprintln!("[pkgget] cannot open {dst_path}: {fd}");
            return Err(HttpError::CallbackFailed);
        }

        struct AttemptState {
            active_fd: i32,
            cur_bytes: u64,
            total_expected: Option<u64>,
            last_log_ns: u64,
            next_log_bytes: u64,
            wbuf: Vec<u8>,
        }
        let state = core::cell::RefCell::new(AttemptState {
            active_fd: fd,
            cur_bytes: resume_from,
            total_expected,
            last_log_ns,
            next_log_bytes,
            wbuf: core::mem::take(&mut wbuf),
        });
        state.borrow_mut().wbuf.clear();

        let mut conn = PosixConnector;
        let res = http_get_stream_with_options(
            &mut conn,
            url,
            current_unix_secs(),
            Some(&tls_opts.store),
            tls_opts.verify_mode,
            resume_from,
            &[],
            |status, full_len, resumed| {
                let mut st = state.borrow_mut();
                st.total_expected = full_len;
                if resume_from > 0 && !resumed {
                    // Server ignored Range and replied 200 OK: rewind file to 0.
                    pprintln!("[pkgget:{tag}] Server replied HTTP {status} (no Range); restarting from 0");
                    posix::close(st.active_fd);
                    let _ = posix::unlink(dst_path);
                    st.active_fd = posix::open(dst_path, O_CREAT | O_RDWR | O_TRUNC, 0o644);
                    if st.active_fd < 0 {
                        return Err(HttpError::CallbackFailed);
                    }
                    st.cur_bytes = 0;
                    st.next_log_bytes = 32 * 1024 * 1024;
                } else if resumed {
                    pprintln!(
                        "[pkgget:{tag}] Resumed HTTP 206 at {} MiB / {} MiB",
                        resume_from >> 20,
                        full_len.unwrap_or(0) >> 20
                    );
                } else if let Some(fl) = full_len {
                    pprintln!(
                        "[pkgget:{tag}] HTTP {status}: total={} bytes ({} MiB)",
                        fl,
                        fl >> 20
                    );
                }
                Ok(())
            },
            |chunk| {
                let mut st = state.borrow_mut();
                let active_fd = st.active_fd;
                let mut off = 0usize;
                while off < chunk.len() {
                    let space = WRITE_CHUNK - st.wbuf.len();
                    let take = space.min(chunk.len() - off);
                    st.wbuf.extend_from_slice(&chunk[off..off + take]);
                    off += take;
                    if st.wbuf.len() == WRITE_CHUNK {
                        flush_write_buf(active_fd, &mut st.wbuf)?;
                    }
                }
                st.cur_bytes += chunk.len() as u64;
                let now = sys::clock_ns();
                if st.cur_bytes >= st.next_log_bytes || now.saturating_sub(st.last_log_ns) >= 5_000_000_000 {
                    let elapsed_ms = (now.saturating_sub(start_ns) / 1_000_000).max(1);
                    let kib_s = (st.cur_bytes / 1024).saturating_mul(1000) / elapsed_ms;
                    if let Some(tot) = st.total_expected.filter(|&t| t > 0) {
                        let pct = (st.cur_bytes.saturating_mul(100)) / tot;
                        pprintln!(
                            "[pkgget:{tag}] {} / {} MiB ({pct}%) @ {}.{:02} MiB/s",
                            st.cur_bytes >> 20,
                            tot >> 20,
                            kib_s / 1024,
                            ((kib_s % 1024) * 100) / 1024
                        );
                    } else {
                        pprintln!(
                            "[pkgget:{tag}] {} MiB @ {}.{:02} MiB/s",
                            st.cur_bytes >> 20,
                            kib_s / 1024,
                            ((kib_s % 1024) * 100) / 1024
                        );
                    }
                    st.last_log_ns = now;
                    st.next_log_bytes = st.cur_bytes.saturating_add(32 * 1024 * 1024);
                }
                Ok(())
            },
        );
        let mut st = state.into_inner();
        let flush_ok = if res.is_ok() {
            flush_write_buf(st.active_fd, &mut st.wbuf)
        } else {
            // Flush buffered bytes so `Range` resume starts at the exact persisted offset.
            let _ = flush_write_buf(st.active_fd, &mut st.wbuf);
            Ok(())
        };
        posix::close(st.active_fd);
        let cur_bytes = st.cur_bytes;
        total_expected = st.total_expected;
        last_log_ns = st.last_log_ns;
        next_log_bytes = st.next_log_bytes;
        wbuf = st.wbuf;

        match (res, flush_ok) {
            (Ok(m), Ok(())) if (200..300).contains(&m.status) => {
                let elapsed_ms = (sys::clock_ns().saturating_sub(start_ns) / 1_000_000).max(1);
                let kib_s = (cur_bytes / 1024).saturating_mul(1000) / elapsed_ms;
                pprintln!(
                    "[pkgget:{tag}] Download complete: {} bytes ({} MiB) in {}.{:01}s ({}.{:02} MiB/s)",
                    cur_bytes,
                    cur_bytes >> 20,
                    elapsed_ms / 1000,
                    (elapsed_ms % 1000) / 100,
                    kib_s / 1024,
                    ((kib_s % 1024) * 100) / 1024
                );
                return Ok(cur_bytes);
            }
            (Ok(m), _) => {
                pprintln!(
                    "[pkgget] fetch attempt {attempt}/10 HTTP {} for {url}",
                    m.status
                );
                last_err = HttpError::HttpStatus(m.status);
                posix::nanosleep(500_000_000);
            }
            (Err(HttpError::CallbackFailed), _) => {
                // Disk write error (e.g. ENOSPC): do not retry endlessly.
                return Err(HttpError::CallbackFailed);
            }
            (Err(HttpError::TlsError(msg)), _) => {
                pprintln!(
                    "[pkgget] TLS verification failed for {url}: {msg} (pass -k / --insecure to bypass)"
                );
                return Err(HttpError::TlsError(msg));
            }
            (Err(e), _) => {
                resume_from = cur_bytes;
                pprintln!(
                    "[pkgget] fetch attempt {attempt}/10 interrupted ({e:?}, persisted={resume_from} B) for {url}"
                );
                last_err = e;
                posix::nanosleep(1_000_000_000);
            }
        }
    }
    Err(last_err)
}

fn write_small_file(sink: &mut PosixFsSink, path: &str, content: &str, mode: u32) {
    if let Some(pos) = path.rfind('/') {
        if pos > 0 {
            let _ = sink.mkdir_p(&path[..pos], 0o755);
        }
    }
    if let Ok(mut fh) = sink.create_file(path, mode) {
        let _ = sink.write_file(&mut fh, content.as_bytes());
        let _ = sink.finish_file(fh);
    }
}

/// Prepare Debian Bookworm usrmerge layout (`{jail}/{bin,sbin,lib,lib64} -> usr/...`)
/// before extracting `.deb` packages so `/bin/sh`, `/usr/bin/sed`, `/lib/ld-linux-*`, and
/// `/usr/lib/*` unify identically to Debian 12 while preserving pre-installed `/linux/bin/*` files.
fn ensure_usrmerge_layout(sink: &mut PosixFsSink, jail_root: &str) {
    let _ = sink.mkdir_p(&format!("{jail_root}/usr/bin"), 0o755);
    let _ = sink.mkdir_p(&format!("{jail_root}/usr/sbin"), 0o755);
    let _ = sink.mkdir_p(&format!("{jail_root}/usr/lib"), 0o755);
    let _ = sink.mkdir_p(&format!("{jail_root}/usr/lib64"), 0o755);

    for name in ["bin", "sbin", "lib", "lib64"] {
        let link_path = format!("{jail_root}/{name}");
        let target_rel = format!("usr/{name}");
        if posix::readlink(&link_path).is_ok() {
            continue; // Already a symlink
        }
        if let Ok(ents) = posix::getdents(&link_path) {
            for ent in ents {
                let nlen = (ent.d_namlen as usize).min(63);
                let ename = core::str::from_utf8(&ent.d_name[..nlen]).unwrap_or("");
                if ename.is_empty() || ename == "." || ename == ".." {
                    continue;
                }
                let src = format!("{link_path}/{ename}");
                let dst = format!("{jail_root}/usr/{name}/{ename}");
                let _ = posix::rename(&src, &dst);
            }
            let _ = posix::rmdir(&link_path);
        }
        let _ = posix::symlink(&target_rel, &link_path);
    }
}

fn ensure_jail_postinstall(sink: &mut PosixFsSink, jail_root: &str) {
    // Essential Debian `update-alternatives` & `/etc` setup normally run by dpkg postinst.
    let _ = sink.mkdir_p(&format!("{jail_root}/etc"), 0o755);
    let _ = sink.mkdir_p(&format!("{jail_root}/tmp"), 0o777);
    let _ = sink.mkdir_p(&format!("{jail_root}/root"), 0o755);
    let _ = sink.mkdir_p(&format!("{jail_root}/src"), 0o755);
    let _ = sink.mkdir_p(&format!("{jail_root}/usr/local/bin"), 0o755);
    let _ = sink.mkdir_p(&format!("{jail_root}/usr/local/lib"), 0o755);
    let _ = sink.mkdir_p(&format!("{jail_root}/usr/local/include"), 0o755);

    write_small_file(sink, &format!("{jail_root}/etc/resolv.conf"), "nameserver 10.0.2.3\n", 0o644);
    write_small_file(sink, &format!("{jail_root}/etc/passwd"), "root:x:0:0:root:/root:/bin/bash\n", 0o644);
    write_small_file(sink, &format!("{jail_root}/etc/group"), "root:x:0:\n", 0o644);

    // `/bin/sh` -> `dash` (fallback `bash`)
    let sh_path = format!("{jail_root}/bin/sh");
    if posix::stat(&format!("{jail_root}/bin/dash")).is_ok() {
        let _ = sink.create_symlink(&sh_path, "dash");
    } else if posix::stat(&format!("{jail_root}/usr/bin/dash")).is_ok() {
        let _ = sink.create_symlink(&sh_path, "/usr/bin/dash");
    } else if posix::stat(&format!("{jail_root}/bin/bash")).is_ok() {
        let _ = sink.create_symlink(&sh_path, "bash");
    }
    if posix::stat(&format!("{jail_root}/usr/bin/sh")).is_err() {
        let _ = sink.create_symlink(&format!("{jail_root}/usr/bin/sh"), "/bin/sh");
    }
    if posix::stat(&format!("{jail_root}/usr/bin/cc")).is_err()
        && posix::stat(&format!("{jail_root}/usr/bin/gcc")).is_ok()
    {
        let _ = sink.create_symlink(&format!("{jail_root}/usr/bin/cc"), "gcc");
    }
    if posix::stat(&format!("{jail_root}/usr/bin/c++")).is_err()
        && posix::stat(&format!("{jail_root}/usr/bin/g++")).is_ok()
    {
        let _ = sink.create_symlink(&format!("{jail_root}/usr/bin/c++"), "g++");
    }
    if posix::stat(&format!("{jail_root}/usr/bin/awk")).is_err()
        && posix::stat(&format!("{jail_root}/usr/bin/gawk")).is_ok()
    {
        let _ = sink.create_symlink(&format!("{jail_root}/usr/bin/awk"), "gawk");
    }
    if posix::stat(&format!("{jail_root}/bin/env")).is_err()
        && posix::stat(&format!("{jail_root}/usr/bin/env")).is_ok()
    {
        let _ = sink.create_symlink(&format!("{jail_root}/bin/env"), "/usr/bin/env");
    }

    // Build `/etc/ssl/certs/ca-certificates.crt` from installed Debian Mozilla CAs if present.
    let mozilla_dir = format!("{jail_root}/usr/share/ca-certificates/mozilla");
    if let Ok(ents) = posix::getdents(&mozilla_dir) {
        let _ = sink.mkdir_p(&format!("{jail_root}/etc/ssl/certs"), 0o755);
        let bundle = format!("{jail_root}/etc/ssl/certs/ca-certificates.crt");
        if let Ok(mut fh) = sink.create_file(&bundle, 0o644) {
            let mut cert_cnt = 0usize;
            for ent in ents {
                let nlen = (ent.d_namlen as usize).min(63);
                let name = core::str::from_utf8(&ent.d_name[..nlen]).unwrap_or("");
                if name.ends_with(".crt") {
                    let p = format!("{mozilla_dir}/{name}");
                    if let Ok(txt) = posix::read_file_to_string(&p) {
                        let _ = sink.write_file(&mut fh, txt.as_bytes());
                        let _ = sink.write_file(&mut fh, b"\n");
                        cert_cnt += 1;
                    }
                }
            }
            let _ = sink.finish_file(fh);
            if cert_cnt > 0 {
                pprintln!("[pkgget] Generated {bundle} ({cert_cnt} root CAs)");
                // Mirror trusted PEM root bundle to CorgOS `/etc/ssl/certs/ca-certificates.crt`.
                if let Ok(all_pem) = posix::read_file_to_string(&bundle) {
                    write_small_file(sink, "/etc/ssl/certs/ca-certificates.crt", &all_pem, 0o644);
                }
            }
        }
    }
}

fn install_deb_packages(
    mirror: &str,
    jail_root: &str,
    seeds: &[&str],
    tls_opts: &TlsClientOpts,
) -> i32 {
    let info = sys::sysinfo().expect("sysinfo");
    let deb_arch = if is_x86_64_arch(info.arch) {
        "amd64"
    } else {
        "arm64"
    };
    let idx_url = format!("{mirror}/dists/bookworm/main/binary-{deb_arch}/Packages.gz");
    let mut sink = PosixFsSink::new();
    ensure_usrmerge_layout(&mut sink, jail_root);
    let stamp_dir = format!("{jail_root}/var/lib/corgos-pkg");
    let _ = sink.mkdir_p(&stamp_dir, 0o755);

    let cache_idx = format!("{stamp_dir}/Packages-{deb_arch}.gz");
    let gz_bytes = if posix::stat(&cache_idx).is_ok() {
        pprintln!("[pkgget] Using cached Debian Bookworm ({deb_arch}) index: {cache_idx}");
        let fd = posix::open(&cache_idx, O_RDONLY, 0);
        let mut b = Vec::new();
        if fd >= 0 {
            let mut chunk = alloc::vec![0u8; 65536];
            loop {
                let n = posix::read(fd, &mut chunk);
                if n <= 0 {
                    break;
                }
                b.extend_from_slice(&chunk[..n as usize]);
            }
            posix::close(fd);
        }
        b
    } else {
        pprintln!("[pkgget] Downloading Debian Bookworm ({deb_arch}) index: {idx_url}");
        let b = match download_to_vec(&idx_url, tls_opts) {
            Ok(b) => b,
            Err(e) => {
                pprintln!("[pkgget] ERROR downloading index: {e:?}");
                return 1;
            }
        };
        if let Ok(mut fh) = sink.create_file(&cache_idx, 0o644) {
            let _ = sink.write_file(&mut fh, &b);
            let _ = sink.finish_file(fh);
        }
        b
    };
    pprintln!("[pkgget] Index ready ({} KiB); streaming gunzip + parse...", gz_bytes.len() / 1024);
    let mut decomp = match AutoDecompressor::new(&gz_bytes) {
        Ok(d) => d,
        Err(e) => {
            pprintln!("[pkgget] ERROR opening Packages.gz: {e:?}");
            return 1;
        }
    };
    let mut idx = DebIndex::new();
    let total_parsed = match idx.parse_from_source(&mut decomp) {
        Ok(n) => n,
        Err(e) => {
            pprintln!("[pkgget] ERROR parsing Packages.gz: {e:?}");
            return 1;
        }
    };
    drop(decomp);
    drop(gz_bytes);

    let plan = idx.resolve_closure(seeds);
    let total_mib: u64 = plan.iter().map(|p| p.size).sum::<u64>() / (1024 * 1024);
    pprintln!(
        "[pkgget] Parsed {total_parsed} Debian packages; resolved {} transitive .debs (~{total_mib} MiB) for {:?}",
        plan.len(),
        seeds
    );

    let mut installed_files = 0usize;
    let mut newly_installed = 0usize;
    for (i, pkg) in plan.iter().enumerate() {
        let stamp = format!("{stamp_dir}/{}.done", pkg.name);
        if posix::stat(&stamp).is_ok() {
            continue;
        }
        let url = format!("{mirror}/{}", pkg.filename);
        pprintln!(
            "[pkgget] [{}/{}] Fetching {} ({} KiB)...",
            i + 1,
            plan.len(),
            pkg.name,
            pkg.size.div_ceil(1024)
        );
        let deb = match download_to_vec(&url, tls_opts) {
            Ok(b) => b,
            Err(e) => {
                pprintln!("[pkgget] ERROR fetching {}: {e:?}", pkg.name);
                return 2;
            }
        };
        if !pkg.sha256.is_empty() && !verify_sha256_hex(&deb, &pkg.sha256) {
            pprintln!(
                "[pkgget] ERROR SHA-256 mismatch for {} (got_len={} expected_size={} head={:02x?})!",
                pkg.name,
                deb.len(),
                pkg.size,
                &deb[..deb.len().min(16)]
            );
            return 3;
        }
        match extract_deb_to_jail(&deb, jail_root, &mut sink) {
            Ok(n) => {
                installed_files += n;
                newly_installed += 1;
                write_small_file(&mut sink, &stamp, &pkg.version, 0o644);
                if newly_installed.is_multiple_of(15) {
                    let _ = posix::sync();
                }
            }
            Err(e) => {
                pprintln!("[pkgget] ERROR extracting {}: {e:?}", pkg.name);
                return 4;
            }
        }
    }

    ensure_jail_postinstall(&mut sink, jail_root);
    pprintln!(
        "[pkgget] SUCCESS: installed {} packages ({installed_files} files/links) into {jail_root}!",
        plan.len()
    );
    0
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start(arg0: u64) -> ! {
    tls::mix_entropy(&sys::clock_ns().to_le_bytes());
    let args = posix::read_args(arg0);
    if args.len() < 2 {
        pprintln!(
            "Usage:\n  pkgget --deb-profile toolchain [--mirror URL] [--jail /linux] [-k|--insecure] [--ca PEM] [--crl PEM]\n  \
             pkgget --deb-pkgs <pkg1> [pkg2 ...]\n  \
             pkgget --rpm-url <url> [--jail /linux] [-k|--insecure]\n  \
             pkgget --fetch <url> -o <dest_path> [--sha256 <hex>] [-k|--insecure] [--ca PEM] [--crl PEM]\n  \
             pkgget --sha256-file <path> [--expect <hex>]\n  \
             pkgget --untar <archive> -C <dir> [--strip N]"
        );
        posix::exit(1);
    }

    let mut jail_root = String::from("/linux");
    let mut mirror = String::from(DEBIAN_BOOKWORM_MIRROR);
    let tls_opts = tls_options(&args).unwrap_or_else(|error| {
        pprintln!("[pkgget] {error}");
        posix::exit(1);
    });
    let mut i = 1usize;
    while i < args.len() {
        if args[i] == "--jail" && i + 1 < args.len() {
            jail_root = args[i + 1].clone();
            i += 2;
        } else if args[i] == "--mirror" && i + 1 < args.len() {
            mirror = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }
    if tls_opts.verify_mode == TlsVerifyMode::InsecureNoVerify {
        pprintln!("[pkgget] warning: TLS certificate verification disabled (-k/--insecure)");
    }

    let rc = match args[1].as_str() {
        "--deb-profile" => {
            install_deb_packages(&mirror, &jail_root, TOOLCHAIN_SEED_PACKAGES, &tls_opts)
        }
        "--deb-pkgs" => {
            let mut pkgs = Vec::new();
            let mut j = 2usize;
            while j < args.len() {
                if matches!(args[j].as_str(), "--jail" | "--mirror" | "--ca" | "--crl") {
                    j += 2;
                } else if args[j] == "-k" || args[j] == "--insecure" {
                    j += 1;
                } else {
                    pkgs.push(args[j].as_str());
                    j += 1;
                }
            }
            install_deb_packages(&mirror, &jail_root, &pkgs, &tls_opts)
        }
        "--rpm-url" if args.len() >= 3 => {
            pprintln!("[pkgget] Downloading RPM: {}", args[2]);
            match download_to_vec(&args[2], &tls_opts) {
                Ok(rpm_bytes) => {
                    let mut sink = PosixFsSink::new();
                    match extract_rpm_to_jail(&rpm_bytes, &jail_root, &mut sink) {
                        Ok(n) => {
                            pprintln!("[pkgget] Extracted {n} entries from RPM into {jail_root}");
                            0
                        }
                        Err(e) => {
                            pprintln!("[pkgget] RPM extract failed: {e:?}");
                            4
                        }
                    }
                }
                Err(e) => {
                    pprintln!("[pkgget] RPM download failed: {e:?}");
                    2
                }
            }
        }
        "--fetch" if args.len() >= 5 && args[3] == "-o" => {
            let expected_sha = args
                .windows(2)
                .find(|w| w[0] == "--sha256")
                .map(|w| w[1].as_str());
            pprintln!("[pkgget] Fetching {} -> {}", args[2], args[4]);
            match download_to_file(&args[2], &args[4], &tls_opts) {
                Ok(bytes) => {
                    let _ = posix::sync();
                    pprintln!("[pkgget] Saved {bytes} bytes to {}", args[4]);
                    if let Some(exp) = expected_sha {
                        pprintln!("[pkgget] Verifying on-disk SHA-256 of {}...", args[4]);
                        match sha256_file_from_disk(&args[4]) {
                            Ok((disk_bytes, hex, ms)) => {
                                let ok = disk_bytes == bytes && hex.eq_ignore_ascii_case(exp.trim());
                                pprintln!(
                                    "[pkgget] Disk readback: {disk_bytes} bytes in {}.{:01}s sha256={hex} match={ok}",
                                    ms / 1000,
                                    (ms % 1000) / 100
                                );
                                if ok {
                                    0
                                } else {
                                    pprintln!("[pkgget] ERROR SHA-256 mismatch (expected={exp})");
                                    3
                                }
                            }
                            Err(e) => {
                                pprintln!("[pkgget] ERROR reading back {}: {e}", args[4]);
                                3
                            }
                        }
                    } else {
                        0
                    }
                }
                Err(e) => {
                    pprintln!("[pkgget] Fetch failed: {e:?}");
                    2
                }
            }
        }
        "--sha256-file" if args.len() >= 3 => {
            let expected = args
                .windows(2)
                .find(|w| w[0] == "--expect")
                .map(|w| w[1].as_str());
            match sha256_file_from_disk(&args[2]) {
                Ok((bytes, hex, ms)) => {
                    pprintln!(
                        "{hex}  {} ({bytes} bytes, {}.{:01}s)",
                        args[2],
                        ms / 1000,
                        (ms % 1000) / 100
                    );
                    if let Some(exp) = expected {
                        if hex.eq_ignore_ascii_case(exp.trim()) {
                            0
                        } else {
                            pprintln!("[pkgget] ERROR SHA-256 mismatch (expected={exp})");
                            3
                        }
                    } else {
                        0
                    }
                }
                Err(e) => {
                    pprintln!("[pkgget] ERROR reading {}: {e}", args[2]);
                    1
                }
            }
        }
        "--untar" if args.len() >= 5 && args[3] == "-C" => {
            let strip = args
                .windows(2)
                .find(|w| w[0] == "--strip")
                .and_then(|w| w[1].parse::<usize>().ok())
                .unwrap_or(0);
            let fd = posix::open(&args[2], O_RDONLY, 0);
            if fd < 0 {
                pprintln!("[pkgget] Cannot open {}: {fd}", args[2]);
                posix::exit(1);
            }
            let mut raw = Vec::new();
            let mut buf = alloc::vec![0u8; 65536];
            loop {
                let n = posix::read(fd, &mut buf);
                if n <= 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n as usize]);
            }
            posix::close(fd);
            let mut decomp = match AutoDecompressor::new(&raw) {
                Ok(d) => d,
                Err(e) => {
                    pprintln!("[pkgget] Decompress error: {e:?}");
                    posix::exit(3);
                }
            };
            let mut sink = PosixFsSink::new();
            match extract_tar_stream(&mut decomp, &args[4], strip, &mut sink) {
                Ok(n) => {
                    pprintln!("[pkgget] Extracted {n} files into {}", args[4]);
                    0
                }
                Err(e) => {
                    pprintln!("[pkgget] Tar extract error: {e:?}");
                    4
                }
            }
        }
        _ => {
            pprintln!("[pkgget] Unknown mode: {}", args[1]);
            1
        }
    };
    let _ = posix::sync();
    posix::exit(rc);
}
