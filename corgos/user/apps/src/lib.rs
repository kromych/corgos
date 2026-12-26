//! Shared userspace helpers for CorgOS applications.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod net_client;
pub mod pager;

use corgos_net::pki::{is_ca_bundle_mode_safe, TrustStore};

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
    let mut off = 0;
    while off < bytes.len() {
        let n = libposix::read(fd, &mut bytes[off..]);
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
    // Reject a file that grew between stat and read, including an oversized
    // replacement with a valid image prefix.
    let complete = off == bytes.len() && libposix::read(fd, &mut [0]) == 0;
    if libposix::close(fd) != 0 || !complete {
        return Err("incomplete image read");
    }
    Picture::decode(&bytes)
}
