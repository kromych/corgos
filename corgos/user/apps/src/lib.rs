//! Shared userspace helpers for CorgOS applications.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod archive_sink;
pub mod blocking_io;
pub mod mail;
pub mod net_client;
pub mod pager;
pub mod sniff;
pub mod terminal;
pub mod text_file;

use corgos_net::pki::{is_ca_bundle_mode_safe, TrustStore};

/// System binaries must be regular files. Replace a compatibility command
/// with its canonical program, retaining the caller's arguments and PID.
pub fn exec_alias(arg0: u64, program: &str) -> ! {
    let args = libposix::read_args(arg0);
    let mut argv = alloc::vec![program];
    argv.extend(args.iter().skip(1).map(|arg| arg.as_str()));
    let rc = libposix::execve(&alloc::format!("/bin/{program}"), &argv);
    libposix::pprintln!("cannot start {program} (error {rc})");
    libposix::exit(126)
}

/// Resolve a display name and home by effective UID, including after sudo.
pub fn account_home(uid: u32) -> (alloc::string::String, alloc::string::String) {
    use corgos_elf_posix::auth::{find_user_by_uid, parse_passwd};
    if let Ok(text) = libposix::read_file_to_string("/etc/passwd") {
        if let Some(user) = find_user_by_uid(&parse_passwd(&text), uid) {
            return (user.name.clone(), user.home.clone());
        }
    }
    if uid == 0 {
        ("root".into(), "/root".into())
    } else {
        (alloc::format!("{uid}"), "/".into())
    }
}

/// Read only the current user's theme and accept known names only.
pub fn desktop_theme(home: &str) -> Option<corgos_gfx::desktop::ThemeId> {
    let path = corgos_gfx::desktop::join_path(home, ".desktop.theme");
    corgos_gfx::desktop::ThemeId::from_name(&libposix::read_private_text(&path).ok()?)
}

// The desktop does this every second. Keep reads bounded even if a
// configuration path resolves to a large file or a device.
fn zone_file(path: &str, limit: usize) -> Option<alloc::vec::Vec<u8>> {
    use corgos_abi::posix::{O_RDONLY, S_IFMT, S_IFREG};

    let stat = libposix::stat(path).ok()?;
    let len = usize::try_from(stat.st_size).ok()?;
    if stat.st_mode & S_IFMT != S_IFREG || !(1..=limit).contains(&len) {
        return None;
    }
    let fd = libposix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return None;
    }
    let mut bytes = alloc::vec![0; len];
    let complete = blocking_io::read_exact(fd, &mut bytes).is_ok();
    (libposix::close(fd) == 0 && complete).then_some(bytes)
}

/// Both callers validate their zone against the built-in table first.
pub fn set_system_timezone(name: &str) -> Result<(), alloc::string::String> {
    let path = "/etc/timezone";
    let line = alloc::format!("{}\n", name.trim());
    text_file::save(path, line.as_bytes(), text_file::metadata(path)?, None, 0o644)
}

/// Resolve the system zone at this instant, including daylight saving time.
/// Re-read the configuration so running applications pick up geoip and date changes.
pub fn system_timezone(unix_sec: i64) -> (alloc::string::String, i32, &'static str) {
    use alloc::string::String;
    use corgos_abi::tz::{parse_tzif_offset, resolve_timezone};

    if let Some(bytes) = zone_file("/etc/timezone", 256) {
        let name = core::str::from_utf8(&bytes).unwrap_or_default().trim();
        if let Some(res) = resolve_timezone(name, unix_sec) {
            return (String::from(name), res.offset_secs, res.abbr);
        }
    }
    if let Some(bytes) = zone_file("/etc/localtime", 256 * 1024) {
        if let Some((off, is_dst)) = parse_tzif_offset(&bytes, unix_sec) {
            return (
                String::from("/etc/localtime"),
                off,
                if is_dst { "DST" } else { "STD" },
            );
        }
    }
    (String::from("UTC"), 0, "UTC")
}

/// Start with Mozilla roots and supplement them with optional, root-owned system files.
pub fn load_system_trust_store() -> TrustStore {
    let mut store = TrustStore::with_mozilla_roots();
    for (path, is_crl) in [
        ("/etc/ssl/certs/ca-certificates.crt", false),
        ("/etc/ssl/local-roots.pem", false),
        ("/etc/pki/tls/certs/ca-bundle.crt", false),
        ("/etc/ssl/crl.pem", true),
        ("/etc/ssl/crls.pem", true),
        ("/etc/pki/tls/crl.pem", true),
    ] {
        let Ok(st) = libposix::lstat(path) else { continue };
        if !is_ca_bundle_mode_safe(st.st_mode, st.st_uid) {
            continue;
        }
        if let Ok(pem) = libposix::read_file_to_string(path) {
            if is_crl {
                store.add_crl_pem_bundle(&pem);
            } else {
                store.add_pem_bundle(&pem);
            }
        }
    }
    store
}

/// Shared bounded file reader for the Files window and /bin/view.
pub fn load_picture(path: &str) -> Result<corgos_gfx::picture::Picture, &'static str> {
    use corgos_abi::posix::{O_RDONLY, S_IFMT, S_IFREG};
    use corgos_gfx::picture::{Picture, FILE_LIMIT};
    let st = libposix::stat(path).map_err(|_| "cannot stat file")?;
    if st.st_mode & S_IFMT != S_IFREG || !(1..=FILE_LIMIT as i64).contains(&st.st_size) {
        return Err("expected a regular image file up to 16 MiB");
    }
    let mut bytes = alloc::vec::Vec::new();
    bytes
        .try_reserve_exact(st.st_size as usize)
        .map_err(|_| "not enough memory for image")?;
    bytes.resize(st.st_size as usize, 0);
    let fd = libposix::open(path, O_RDONLY, 0);
    if fd < 0 {
        return Err("cannot open file");
    }
    let read = blocking_io::read_exact(fd, &mut bytes);
    // Reject a file that grew between stat and read, including an oversized
    // replacement with a valid image prefix.
    let complete = read.is_ok() && libposix::read(fd, &mut [0]) == 0;
    if libposix::close(fd) != 0 || !complete {
        return Err("incomplete image read");
    }
    Picture::decode(&bytes)
}
