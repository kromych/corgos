//! Shared userspace helpers for CorgOS applications.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod net_client;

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
