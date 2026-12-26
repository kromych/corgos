//! `no_std + alloc` X.509 root CA trust store, CRL loader, and PEM/DER utilities.
//!
//! Pre-populated with Mozilla's NSS root CA bundle (`webpki-roots 1.0`) and extensible with
//! custom PEM or DER root certificates (e.g. from `/etc/ssl/certs/ca-certificates.crt` or
//! `/etc/ssl/local-roots.pem`) and X.509 Certificate Revocation Lists (`/etc/ssl/crl.pem`).

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, TrustAnchor};
use rustls::RootCertStore;

/// Number of Mozilla NSS root trust anchors compiled into CorgOS.
pub const MOZILLA_ROOT_COUNT: usize = webpki_roots::TLS_SERVER_ROOTS.len();

/// TLS server certificate verification policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsVerifyMode {
    /// Enforce X.509 trust chain, SAN hostname match, validity timestamps (`NotBefore`/`NotAfter`),
    /// and CRL revocation checks against the active [`TrustStore`].
    #[default]
    Strict,
    /// Skip X.509 certificate verification. Requires an explicit user override (`-k` / `--insecure`).
    InsecureNoVerify,
}

/// System trust store holding Mozilla NSS roots, optional custom PEM/DER root CAs, and X.509 CRLs.
#[derive(Clone)]
pub struct TrustStore {
    mozilla_enabled: bool,
    extra_anchors: Vec<TrustAnchor<'static>>,
    crls: Vec<CertificateRevocationListDer<'static>>,
    strict_revocation: bool,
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
            crls: Vec::new(),
            strict_revocation: false,
        }
    }

    /// Create an empty trust store (for isolated private-PKI testing).
    pub fn empty() -> Self {
        Self {
            mozilla_enabled: false,
            extra_anchors: Vec::new(),
            crls: Vec::new(),
            strict_revocation: false,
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

    /// Parse a single DER-encoded X.509 CRL and register it for certificate revocation checks.
    pub fn add_crl_der(&mut self, der: &[u8]) -> Result<(), &'static str> {
        webpki::BorrowedCertRevocationList::from_der(der)
            .map_err(|_| "invalid X.509 DER CRL")?;
        self.crls
            .push(CertificateRevocationListDer::from(der.to_vec()));
        Ok(())
    }

    /// Parse every `-----BEGIN X509 CRL-----` block in a PEM bundle and register all valid CRLs.
    /// Returns the number of newly added CRLs.
    pub fn add_crl_pem_bundle(&mut self, pem: &str) -> usize {
        let mut added = 0usize;
        for crl in parse_pem_crls(pem) {
            if webpki::BorrowedCertRevocationList::from_der(crl.as_ref()).is_ok() {
                self.crls.push(crl);
                added += 1;
            }
        }
        added
    }

    /// Registered DER X.509 Certificate Revocation Lists.
    pub fn crls(&self) -> &[CertificateRevocationListDer<'static>] {
        &self.crls
    }

    /// Number of registered CRLs.
    pub fn crl_count(&self) -> usize {
        self.crls.len()
    }

    /// Configure whether certificates from issuers without a loaded CRL are rejected
    /// (`true`) or permitted as unknown status while still enforcing all loaded CRLs (`false`).
    pub fn set_strict_revocation(&mut self, strict: bool) {
        self.strict_revocation = strict;
    }

    /// Return whether strict fail-closed revocation checking is enabled.
    pub fn strict_revocation(&self) -> bool {
        self.strict_revocation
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

/// Decode all `-----BEGIN X509 CRL-----` blocks from a PEM string into DER CRLs.
pub fn parse_pem_crls(pem: &str) -> Vec<CertificateRevocationListDer<'static>> {
    const BEGIN: &str = "-----BEGIN X509 CRL-----";
    const END: &str = "-----END X509 CRL-----";
    let mut crls = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start + BEGIN.len()..];
        let Some(end) = after_begin.find(END) else {
            break;
        };
        let b64_body = &after_begin[..end];
        if let Some(der) = decode_base64(b64_body) {
            if !der.is_empty() {
                crls.push(CertificateRevocationListDer::from(der));
            }
        }
        rest = &after_begin[end + END.len()..];
    }
    crls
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

/// RFC 4648 standard Base64 encoder (`no_std`).
pub fn encode_base64(input: &[u8]) -> alloc::string::String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = alloc::string::String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Verify that a private key file's stat metadata enforces strict owner-only permissions
/// (`S_IFREG`, owned by `caller_euid` or root, and zero group/other permission bits `0o077`).
pub const fn is_private_key_mode_safe(st_mode: u32, st_uid: u32, caller_euid: u32) -> bool {
    const S_IFMT: u32 = 0o170000;
    const S_IFREG: u32 = 0o100000;
    (st_mode & S_IFMT) == S_IFREG
        && (st_uid == caller_euid || st_uid == 0)
        && (st_mode & 0o077) == 0
}

/// Verify that a system CA trust bundle's stat metadata is root-owned, a regular file
/// (never a symlink), and not group- or world-writable (`0o022`).
pub const fn is_ca_bundle_mode_safe(st_mode: u32, st_uid: u32) -> bool {
    const S_IFMT: u32 = 0o170000;
    const S_IFREG: u32 = 0o100000;
    (st_mode & S_IFMT) == S_IFREG && st_uid == 0 && (st_mode & 0o022) == 0
}

/// Format an uncompressed 65-byte SEC1 P-256 public key as an OpenSSH `ecdsa-sha2-nistp256` line.
pub fn format_openssh_p256_pubkey(sec1_uncompressed: &[u8], comment: &str) -> alloc::string::String {
    let mut blob = Vec::with_capacity(4 + 19 + 4 + 8 + 4 + sec1_uncompressed.len());
    for part in [
        b"ecdsa-sha2-nistp256".as_slice(),
        b"nistp256".as_slice(),
        sec1_uncompressed,
    ] {
        blob.extend_from_slice(&(part.len() as u32).to_be_bytes());
        blob.extend_from_slice(part);
    }
    let b64 = encode_base64(&blob);
    alloc::format!("ecdsa-sha2-nistp256 {b64} {comment}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pki_base64_and_mode_checks() {
        let enc = encode_base64(b"corgos-pki");
        assert_eq!(decode_base64(&enc).as_deref(), Some(b"corgos-pki".as_slice()));
        assert!(is_private_key_mode_safe(0o100600, 0, 0));
        assert!(is_private_key_mode_safe(0o100400, 1000, 1000));
        assert!(!is_private_key_mode_safe(0o100644, 1000, 1000));
        assert!(!is_private_key_mode_safe(0o100640, 0, 0));
        assert!(!is_private_key_mode_safe(0o120600, 0, 0)); // symlink rejected
        assert!(is_ca_bundle_mode_safe(0o100644, 0));
        assert!(!is_ca_bundle_mode_safe(0o100664, 0));
        assert!(!is_ca_bundle_mode_safe(0o100644, 1000));
        assert!(!is_ca_bundle_mode_safe(0o120644, 0));
    }
}
