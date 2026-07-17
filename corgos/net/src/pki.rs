//! `no_std + alloc` X.509 root CA trust store and PEM/DER certificate loader.
//!
//! Pre-populated with Mozilla's NSS root CA bundle (`webpki-roots 1.0`) and extensible with
//! custom PEM or DER root certificates (e.g. from `/etc/ssl/certs/ca-certificates.crt` or
//! `/etc/ssl/local-roots.pem`).
//!
//! Limitation: `parse_pem_certificates` extracts `CERTIFICATE` blocks only and ignores
//! certificate revocation metadata and non-certificate PEM sections.

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use rustls::pki_types::{CertificateDer, TrustAnchor};
use rustls::RootCertStore;

/// Number of Mozilla NSS root trust anchors compiled into CorgOS.
pub const MOZILLA_ROOT_COUNT: usize = webpki_roots::TLS_SERVER_ROOTS.len();

/// System trust store holding Mozilla NSS roots plus optional custom PEM/DER root CAs.
#[derive(Clone)]
pub struct TrustStore {
    mozilla_enabled: bool,
    extra_anchors: Vec<TrustAnchor<'static>>,
}

impl Default for TrustStore {
    fn default() -> Self {
        Self::with_mozilla_roots()
    }
}

impl TrustStore {
    /// Create a trust store pre-loaded with Mozilla NSS root CAs (`webpki-roots`).
    pub fn with_mozilla_roots() -> Self {
        Self {
            mozilla_enabled: true,
            extra_anchors: Vec::new(),
        }
    }

    /// Create an empty trust store (for isolated private-PKI testing).
    pub fn empty() -> Self {
        Self {
            mozilla_enabled: false,
            extra_anchors: Vec::new(),
        }
    }

    /// Parse a single X.509 DER certificate and add it as a trusted root anchor.
    pub fn add_der_cert(&mut self, der: &[u8]) -> Result<(), &'static str> {
        let cert = CertificateDer::from(der);
        let anchor = webpki::anchor_from_trusted_cert(&cert)
            .map_err(|_| "invalid X.509 DER root certificate")?
            .to_owned();
        self.extra_anchors.push(anchor);
        Ok(())
    }

    /// Parse every `-----BEGIN CERTIFICATE-----` block in a PEM bundle and add all valid roots.
    /// Returns the number of newly added custom root trust anchors.
    pub fn add_pem_bundle(&mut self, pem: &str) -> usize {
        let mut added = 0usize;
        for cert in parse_pem_certificates(pem) {
            if let Ok(anchor) = webpki::anchor_from_trusted_cert(&cert) {
                self.extra_anchors.push(anchor.to_owned());
                added += 1;
            }
        }
        added
    }

    /// Total trusted root CAs active in this store.
    pub fn root_count(&self) -> usize {
        let base = if self.mozilla_enabled {
            MOZILLA_ROOT_COUNT
        } else {
            0
        };
        base + self.extra_anchors.len()
    }

    /// Number of additional custom (non-Mozilla) root CAs loaded.
    pub fn custom_root_count(&self) -> usize {
        self.extra_anchors.len()
    }

    /// Materialize a `rustls::RootCertStore` for TLS 1.3 X.509 chain verification.
    pub fn to_rustls_root_store(&self) -> RootCertStore {
        let mut store = RootCertStore::empty();
        if self.mozilla_enabled {
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }
        if !self.extra_anchors.is_empty() {
            store.extend(self.extra_anchors.iter().cloned());
        }
        store
    }
}

/// Decode all `-----BEGIN CERTIFICATE-----` blocks from a PEM string into DER certificates.
pub fn parse_pem_certificates(pem: &str) -> Vec<CertificateDer<'static>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start + BEGIN.len()..];
        let Some(end) = after_begin.find(END) else {
            break;
        };
        let b64_body = &after_begin[..end];
        if let Some(der) = decode_base64(b64_body) {
            if !der.is_empty() {
                certs.push(CertificateDer::from(der));
            }
        }
        rest = &after_begin[end + END.len()..];
    }
    certs
}

/// RFC 4648 standard Base64 decoder (`no_std`) ignoring ASCII whitespace.
pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut vals = [0u8; 4];
    let mut n = 0usize;
    let mut pad = 0usize;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            vals[n] = 0;
            n += 1;
            pad += 1;
        } else {
            if pad > 0 {
                return None;
            }
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            vals[n] = v;
            n += 1;
        }
        if n == 4 {
            out.push((vals[0] << 2) | (vals[1] >> 4));
            if pad < 2 {
                out.push((vals[1] << 4) | (vals[2] >> 2));
            }
            if pad == 0 {
                out.push((vals[2] << 6) | vals[3]);
            }
            n = 0;
            pad = 0;
        }
    }
    if n != 0 {
        return None;
    }
    Some(out)
}
