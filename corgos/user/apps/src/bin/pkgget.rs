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

use corgos_apps::archive_sink::{archive_root, ArchiveSink, PendingFile};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use corgos_abi::boot::is_x86_64_arch;
use corgos_abi::posix::*;
use corgos_net::http::{
    http_get_stream_with_options, HttpError,
};
use corgos_apps::{load_system_trust_store, net_client::Connector};
use corgos_net::pki::{TlsVerifyMode, TrustStore};
use corgos_net::tls;
use corgos_pkg::archive::{extract_deb_to_jail, extract_rpm_to_jail, extract_tar_stream};
use corgos_pkg::debian::{DebIndex, DEBIAN_BOOKWORM_MIRROR, TOOLCHAIN_SEED_PACKAGES};
use corgos_pkg::decompress::{verify_sha256_hex, AutoDecompressor, Sha256Hasher};
use corgos_pkg::{FsSink, PkgError};
use libcorgo::sys;
use libposix::{self as posix, pprintln};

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
        let mut conn = Connector;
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
    if let Err(w) = corgos_apps::blocking_io::write_all(fd, wbuf) {
        pprintln!("[pkgget] disk write failed: rc={w} len={}", wbuf.len());
        return Err(HttpError::CallbackFailed);
    }
    wbuf.clear();
    Ok(())
}

fn download_to_file(url: &str, dst_path: &str, file: &PendingFile, tls_opts: &TlsClientOpts) -> Result<u64, HttpError> {
    const WRITE_CHUNK: usize = 262_144;
    let tag = dst_path.rsplit('/').next().unwrap_or(dst_path);
    let mut last_err = HttpError::IoError;
    let mut resume_from = 0u64;
    let mut total_expected: Option<u64> = None;
    let start_ns = sys::clock_ns();
    let mut last_log_ns = start_ns;
    let mut next_log_bytes = 32u64 * 1024 * 1024;
    let mut wbuf: Vec<u8> = Vec::with_capacity(WRITE_CHUNK);

    // Keep the same staging file across retries. Its position always
    // equals the successfully written prefix at the next Range request.
    let fd = file.fd();
    for attempt in 1..=10u32 {
        struct AttemptState {
            cur_bytes: u64,
            total_expected: Option<u64>,
            last_log_ns: u64,
            next_log_bytes: u64,
            wbuf: Vec<u8>,
        }
        let state = core::cell::RefCell::new(AttemptState {
            cur_bytes: resume_from,
            total_expected,
            last_log_ns,
            next_log_bytes,
            wbuf: core::mem::take(&mut wbuf),
        });
        state.borrow_mut().wbuf.clear();

        let mut conn = Connector;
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
                    if posix::truncate(file.temp_path(), 0) < 0 || posix::lseek(fd, 0, SEEK_SET) != 0 {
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
                let mut off = 0usize;
                while off < chunk.len() {
                    let space = WRITE_CHUNK - st.wbuf.len();
                    let take = space.min(chunk.len() - off);
                    st.wbuf.extend_from_slice(&chunk[off..off + take]);
                    off += take;
                    if st.wbuf.len() == WRITE_CHUNK {
                        flush_write_buf(fd, &mut st.wbuf)?;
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
        // Even an interrupted network transfer can have buffered data.
        // Never retry a failed disk write or seek past unpersisted bytes.
        if matches!(res, Err(HttpError::CallbackFailed)) {
            return Err(HttpError::CallbackFailed);
        }
        flush_write_buf(fd, &mut st.wbuf)?;
        let cur_bytes = st.cur_bytes;
        total_expected = st.total_expected;
        last_log_ns = st.last_log_ns;
        next_log_bytes = st.next_log_bytes;
        wbuf = st.wbuf;

        match res {
            Ok(m) if (200..300).contains(&m.status) => {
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
            Ok(m) => {
                pprintln!(
                    "[pkgget] fetch attempt {attempt}/10 HTTP {} for {url}",
                    m.status
                );
                last_err = HttpError::HttpStatus(m.status);
                posix::nanosleep(500_000_000);
            }
            Err(HttpError::TlsError(msg)) => {
                pprintln!(
                    "[pkgget] TLS verification failed for {url}: {msg} (pass -k / --insecure to bypass)"
                );
                return Err(HttpError::TlsError(msg));
            }
            Err(e) => {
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

/// Snapshot names before usrmerge starts moving entries. A directory
/// cursor would otherwise skip names as earlier pages shrink.
fn directory_names(path: &str) -> Result<Option<Vec<String>>, PkgError> {
    let mut names = Vec::new();
    match corgos_apps::blocking_io::for_each_name(path, |name| {
        names.push(String::from(name));
        Ok(true)
    }) {
        Ok(()) => Ok(Some(names)),
        Err(e) if e == -ENOENT && names.is_empty() => Ok(None),
        Err(e) => Err(PkgError::IoError(format!("list {path} failed ({e})"))),
    }
}

/// Prepare Debian Bookworm usrmerge layout (`{jail}/{bin,sbin,lib,lib64} -> usr/...`)
/// before extracting `.deb` packages so `/bin/sh`, `/usr/bin/sed`, `/lib/ld-linux-*`, and
/// `/usr/lib/*` unify identically to Debian 12 while preserving pre-installed `/linux/bin/*` files.
fn ensure_usrmerge_layout(sink: &mut ArchiveSink, jail_root: &str) -> Result<(), PkgError> {
    for name in ["bin", "sbin", "lib", "lib64"] {
        let link_path = format!("{jail_root}/{name}");
        let target_rel = format!("usr/{name}");
        sink.mkdir_p(&format!("{jail_root}/{target_rel}"), 0o755)?;
        if let Ok(target) = posix::readlink(&link_path) {
            if target != target_rel {
                return Err(PkgError::IoError(format!("unexpected link {link_path}")));
            }
            continue;
        }
        if let Some(names) = directory_names(&link_path)? {
            for ename in names {
                let src = format!("{link_path}/{ename}");
                let dst = format!("{jail_root}/usr/{name}/{ename}");
                if posix::lstat(&dst).is_ok() || posix::rename(&src, &dst) < 0 {
                    return Err(PkgError::IoError(format!("cannot move {src} to {dst}")));
                }
            }
            if posix::rmdir(&link_path) < 0 {
                return Err(PkgError::IoError(format!("cannot remove {link_path}")));
            }
        }
        if posix::symlink(&target_rel, &link_path) < 0 {
            return Err(PkgError::IoError(format!("cannot create {link_path}")));
        }
    }
    Ok(())
}

fn ensure_jail_postinstall(sink: &mut ArchiveSink, jail_root: &str) -> Result<(), PkgError> {
    for dir in ["etc", "root", "src", "usr/local/bin", "usr/local/lib", "usr/local/include"] {
        sink.mkdir_p(&format!("{jail_root}/{dir}"), 0o755)?;
    }
    sink.mkdir_p(&format!("{jail_root}/tmp"), 0o777)?;
    for (name, content) in [
        ("resolv.conf", "nameserver 10.0.2.3\n"),
        ("passwd", "root:x:0:0:root:/root:/bin/bash\n"),
        ("group", "root:x:0:\n"),
    ] {
        let path = format!("{jail_root}/etc/{name}");
        match posix::lstat(&path) {
            Ok(_) => {}
            Err(e) if e == -ENOENT => sink.put(&path, content.as_bytes(), 0o644)?,
            Err(e) => return Err(PkgError::IoError(format!("stat {path} failed ({e})"))),
        }
    }

    // `/bin/sh` -> `dash` (fallback `bash`)
    let sh_path = format!("{jail_root}/bin/sh");
    if posix::stat(&format!("{jail_root}/bin/dash")).is_ok() {
        sink.create_symlink(&sh_path, "dash")?;
    } else if posix::stat(&format!("{jail_root}/usr/bin/dash")).is_ok() {
        sink.create_symlink(&sh_path, "/usr/bin/dash")?;
    } else if posix::stat(&format!("{jail_root}/bin/bash")).is_ok() {
        sink.create_symlink(&sh_path, "bash")?;
    }
    // bin already points to usr/bin. An absolute /bin/sh fallback here
    // would point back to itself when no shell is installed.
    for (name, target) in [("cc", "gcc"), ("c++", "g++"), ("awk", "gawk")] {
        let path = format!("{jail_root}/usr/bin/{name}");
        if posix::lstat(&path).is_err()
            && posix::stat(&format!("{jail_root}/usr/bin/{target}")).is_ok()
        {
            sink.create_symlink(&path, target)?;
        }
    }

    // Build `/etc/ssl/certs/ca-certificates.crt` from installed Debian Mozilla CAs if present.
    let mozilla_dir = format!("{jail_root}/usr/share/ca-certificates/mozilla");
    if let Some(names) = directory_names(&mozilla_dir)? {
        sink.mkdir_p(&format!("{jail_root}/etc/ssl/certs"), 0o755)?;
        let bundle = format!("{jail_root}/etc/ssl/certs/ca-certificates.crt");
        {
            let mut fh = sink.create_file(&bundle, 0o644)?;
            let mut cert_cnt = 0usize;
            for name in names.iter().filter(|name| name.ends_with(".crt")) {
                let p = format!("{mozilla_dir}/{name}");
                let txt = posix::read_file_to_string(&p)
                    .map_err(|e| PkgError::IoError(format!("read {p} failed ({e})")))?;
                sink.write_file(&mut fh, txt.as_bytes())?;
                sink.write_file(&mut fh, b"\n")?;
                cert_cnt += 1;
            }
            if cert_cnt > 0 {
                sink.finish_file(fh)?;
                pprintln!("[pkgget] Generated {bundle} ({cert_cnt} root CAs)");
                // Mirror trusted PEM root bundle to CorgOS `/etc/ssl/certs/ca-certificates.crt`.
                let all_pem = posix::read_file_bytes(&bundle)
                    .map_err(|e| PkgError::IoError(format!("read {bundle} failed ({e})")))?;
                sink.mkdir_p("/etc/ssl/certs", 0o755)?;
                sink.put("/etc/ssl/certs/ca-certificates.crt", &all_pem, 0o644)?;
            }
        }
    }
    Ok(())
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
    let mut sink = ArchiveSink::new(0);
    let stamp_dir = format!("{jail_root}/var/lib/corgos-pkg");
    if let Err(e) = ensure_usrmerge_layout(&mut sink, jail_root).and_then(|_| sink.mkdir_p(&stamp_dir, 0o755)) {
        pprintln!("[pkgget] Cannot prepare package layout: {e:?}");
        return 4;
    }

    let cache_idx = format!("{stamp_dir}/Packages-{deb_arch}.gz");
    let gz_bytes = if posix::stat(&cache_idx).is_ok() {
        pprintln!("[pkgget] Using cached Debian Bookworm ({deb_arch}) index: {cache_idx}");
        match posix::read_file_bytes(&cache_idx) {
            Ok(b) => b,
            Err(e) => {
                pprintln!("[pkgget] Cannot read cached index: {e}");
                return 1;
            }
        }
    } else {
        pprintln!("[pkgget] Downloading Debian Bookworm ({deb_arch}) index: {idx_url}");
        let b = match download_to_vec(&idx_url, tls_opts) {
            Ok(b) => b,
            Err(e) => {
                pprintln!("[pkgget] ERROR downloading index: {e:?}");
                return 1;
            }
        };
        if let Err(e) = sink.put(&cache_idx, &b, 0o644) {
            pprintln!("[pkgget] Index cache write failed: {e:?}");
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
        if posix::read_file_to_string(&stamp).is_ok_and(|v| v == pkg.version) {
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
                if let Err(e) = sink.put(&stamp, pkg.version.as_bytes(), 0o644) {
                    pprintln!("[pkgget] Cannot mark {} installed: {e:?}", pkg.name);
                    return 4;
                }
                if newly_installed.is_multiple_of(15) && posix::sync() < 0 {
                    pprintln!("[pkgget] Package sync failed");
                    return 4;
                }
            }
            Err(e) => {
                pprintln!("[pkgget] ERROR extracting {}: {e:?}", pkg.name);
                return 4;
            }
        }
    }

    if let Err(e) = ensure_jail_postinstall(&mut sink, jail_root) {
        pprintln!("[pkgget] Post-install failed: {e:?}");
        return 4;
    }
    if posix::sync() < 0 {
        pprintln!("[pkgget] Package sync failed");
        return 4;
    }
    pprintln!("[pkgget] SUCCESS: installed {newly_installed} packages ({installed_files} files/links) into {jail_root}!");
    0
}

fn fetch(url: &str, path: &str, expected: Option<&str>, tls: &TlsClientOpts) -> i32 {
    let mut sink = ArchiveSink::new(0);
    let file = match sink.create_file(path, 0o644) {
        Ok(file) => file,
        Err(e) => {
            pprintln!("[pkgget] Cannot prepare {path}: {e:?}");
            return 2;
        }
    };
    let bytes = match download_to_file(url, path, &file, tls) {
        Ok(n) => n,
        Err(e) => {
            pprintln!("[pkgget] Fetch failed: {e:?}");
            return 2;
        }
    };
    if posix::fsync(file.fd()) < 0 {
        pprintln!("[pkgget] Cannot flush {path}");
        return 2;
    }
    if let Some(exp) = expected {
        let (disk_bytes, hex, ms) = match sha256_file_from_disk(file.temp_path()) {
            Ok(info) => info,
            Err(e) => {
                pprintln!("[pkgget] ERROR reading back {path}: {e}");
                return 3;
            }
        };
        let ok = disk_bytes == bytes && hex.eq_ignore_ascii_case(exp.trim());
        pprintln!("[pkgget] Disk readback: {disk_bytes} bytes in {}.{:01}s sha256={hex} match={ok}",
            ms / 1000, (ms % 1000) / 100);
        if !ok {
            pprintln!("[pkgget] ERROR SHA-256 mismatch (expected={exp})");
            return 3;
        }
    }
    if let Err(e) = sink.finish_file(file) {
        pprintln!("[pkgget] Cannot publish {path}: {e:?}");
        return 2;
    }
    pprintln!("[pkgget] Saved {bytes} bytes to {path}");
    0
}

/// Missing or repeated values must not silently disable a requested
/// check, select the default jail, or change the extraction layout.
fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let mut value = None;
    for (i, arg) in args.iter().enumerate() {
        if arg != name {
            continue;
        }
        let next = args.get(i + 1).map(String::as_str).unwrap_or_default();
        if value.is_some() || next.trim().is_empty() || next.starts_with('-') {
            pprintln!("[pkgget] {name} requires one value");
            posix::exit(1);
        }
        value = Some(next);
    }
    value
}

fn digest_option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let digest = option(args, name)?.trim();
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        pprintln!("[pkgget] {name} requires 64 hexadecimal digits");
        posix::exit(1);
    }
    Some(digest)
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

    let jail_root = archive_root(option(&args[2..], "--jail").unwrap_or("/linux"));
    let mirror = option(&args[2..], "--mirror").unwrap_or(DEBIAN_BOOKWORM_MIRROR);
    let tls_opts = tls_options(&args).unwrap_or_else(|error| {
        pprintln!("[pkgget] {error}");
        posix::exit(1);
    });
    if tls_opts.verify_mode == TlsVerifyMode::InsecureNoVerify {
        pprintln!("[pkgget] warning: TLS certificate verification disabled (-k/--insecure)");
    }

    let rc = match args[1].as_str() {
        "--deb-profile" => {
            install_deb_packages(mirror, &jail_root, TOOLCHAIN_SEED_PACKAGES, &tls_opts)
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
            install_deb_packages(mirror, &jail_root, &pkgs, &tls_opts)
        }
        "--rpm-url" if args.len() >= 3 => {
            pprintln!("[pkgget] Downloading RPM: {}", args[2]);
            match download_to_vec(&args[2], &tls_opts) {
                Ok(rpm_bytes) => {
                    let mut sink = ArchiveSink::new(0);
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
            let expected_sha = digest_option(&args[5..], "--sha256");
            pprintln!("[pkgget] Fetching {} -> {}", args[2], args[4]);
            fetch(&args[2], &args[4], expected_sha, &tls_opts)
        }
        "--sha256-file" if args.len() >= 3 => {
            let expected = digest_option(&args[3..], "--expect");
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
            let strip = option(&args[5..], "--strip").unwrap_or("0").parse().unwrap_or_else(|_| {
                pprintln!("[pkgget] --strip requires a nonnegative integer");
                posix::exit(1);
            });
            let raw = match posix::read_file_bytes(&args[2]) {
                Ok(data) => data,
                Err(e) => {
                    pprintln!("[pkgget] Cannot read {}: {e}", args[2]);
                    posix::exit(1);
                }
            };
            let mut decomp = match AutoDecompressor::new(&raw) {
                Ok(d) => d,
                Err(e) => {
                    pprintln!("[pkgget] Decompress error: {e:?}");
                    posix::exit(3);
                }
            };
            let mut sink = ArchiveSink::new(0);
            match extract_tar_stream(&mut decomp, &archive_root(&args[4]), strip, &mut sink) {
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
    if posix::sync() < 0 && rc == 0 {
        pprintln!("[pkgget] Final filesystem sync failed");
        posix::exit(2);
    }
    posix::exit(rc);
}
