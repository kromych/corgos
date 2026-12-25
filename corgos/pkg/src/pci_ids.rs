//! Streaming `no_std + alloc` PCI IDs (`pci.ids` / `pci.ids.gz`) lookup engine.
//!
//! Resolves PCI vendor, device, subsystem, base class, subclass, and programming interface
//! names directly from an uncompressed or RFC 1952 gzip-compressed `pci.ids` file in a
//! single streaming pass, allocating strings only for the queried devices present on the host.
//!
//! Uses [`crate::decompress::GzipStreamReader`] directly rather than `AutoDecompressor` so
//! binaries like `/bin/lspci` avoid linking bzip2/xz/zstd codecs.

#![forbid(unsafe_code)]

use crate::decompress::{detect_compression, CompressionKind, GzipStreamReader};
use crate::{ByteSource, PkgError};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

const READ_CHUNK_BYTES: usize = 16 * 1024;
const MAX_LINE_BYTES: usize = 2048;

/// Hardware identifiers for one PCI/PCIe function to resolve against `pci.ids`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PciLookupQuery {
    pub vendor_id: u16,
    pub device_id: u16,
    pub subsys_vendor_id: u16,
    pub subsys_device_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
}

/// Human-readable names resolved from `pci.ids` for a [`PciLookupQuery`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PciResolved {
    pub vendor: Option<String>,
    pub device: Option<String>,
    pub subsys_vendor: Option<String>,
    pub subsys_name: Option<String>,
    pub class_name: Option<String>,
    pub subclass_name: Option<String>,
    pub prog_if_name: Option<String>,
}

impl PciResolved {
    /// Return the most specific PCI class description (subclass -> base class -> static fallback).
    pub fn display_class(&self, class_code: u8, subclass: u8, prog_if: u8) -> &str {
        if let Some(ref sc) = self.subclass_name {
            sc.as_str()
        } else if let Some(ref c) = self.class_name {
            c.as_str()
        } else {
            fallback_class_name(class_code, subclass, prog_if)
        }
    }
}

/// Built-in class description used when `/usr/share/hwdata/pci.ids(.gz)` is unavailable.
pub fn fallback_class_name(class_code: u8, subclass: u8, prog_if: u8) -> &'static str {
    match (class_code, subclass, prog_if) {
        (0x01, 0x00, _) => "SCSI storage controller",
        (0x01, 0x06, 0x01) => "SATA controller",
        (0x01, 0x08, 0x02) => "Non-Volatile memory controller",
        (0x01, _, _) => "Mass storage controller",
        (0x02, 0x00, _) => "Ethernet controller",
        (0x02, 0x80, _) => "Network controller",
        (0x02, _, _) => "Network controller",
        (0x03, 0x00, _) => "VGA compatible controller",
        (0x03, _, _) => "Display controller",
        (0x04, 0x03, _) => "Audio device",
        (0x04, _, _) => "Multimedia controller",
        (0x05, _, _) => "Memory controller",
        (0x06, 0x00, _) => "Host bridge",
        (0x06, 0x01, _) => "ISA bridge",
        (0x06, 0x04, _) => "PCI bridge",
        (0x06, _, _) => "Bridge",
        (0x07, _, _) => "Communication controller",
        (0x0C, 0x03, _) => "USB controller",
        (0x0C, 0x05, _) => "SMBus",
        (0x0C, _, _) => "Serial bus controller",
        (0x11, _, _) => "Signal processing controller",
        _ => "PCIe device",
    }
}

struct SliceSource<'a>(&'a [u8]);

impl ByteSource for SliceSource<'_> {
    fn read(&mut self, dst: &mut [u8]) -> Result<usize, PkgError> {
        let n = dst.len().min(self.0.len());
        dst[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

#[derive(Default)]
struct ScanState {
    in_classes: bool,
    cur_vendor: u16,
    vendor_wanted: bool,
    cur_device: u16,
    dev_wanted: bool,
    cur_class: u8,
    class_wanted: bool,
    cur_subclass: Option<u8>,
    subclass_wanted: bool,
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn parse_hex_u8(b: &[u8]) -> Option<u8> {
    if b.len() < 2 {
        return None;
    }
    Some((hex_nibble(b[0])? << 4) | hex_nibble(b[1])?)
}

#[inline]
fn parse_hex_u16(b: &[u8]) -> Option<u16> {
    if b.len() < 4 {
        return None;
    }
    let hi = parse_hex_u8(&b[0..2])? as u16;
    let lo = parse_hex_u8(&b[2..4])? as u16;
    Some((hi << 8) | lo)
}

fn trim_name(bytes: &[u8]) -> Option<&str> {
    let s = core::str::from_utf8(bytes).ok()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn process_line(
    st: &mut ScanState,
    raw_line: &[u8],
    queries: &[PciLookupQuery],
    out: &mut [PciResolved],
) {
    let line = match raw_line.last() {
        Some(b'\r') => &raw_line[..raw_line.len() - 1],
        _ => raw_line,
    };
    if line.is_empty() || line[0] == b'#' {
        return;
    }

    if line.len() >= 6 && line[0] == b'C' && line[1] == b' ' {
        st.in_classes = true;
        st.cur_subclass = None;
        st.subclass_wanted = false;
        let Some(cc) = parse_hex_u8(&line[2..4]) else {
            st.class_wanted = false;
            return;
        };
        st.cur_class = cc;
        st.class_wanted = queries.iter().any(|q| q.class_code == cc);
        if st.class_wanted {
            if let Some(name) = trim_name(&line[4..]) {
                for (q, r) in queries.iter().zip(out.iter_mut()) {
                    if q.class_code == cc {
                        r.class_name = Some(String::from(name));
                    }
                }
            }
        }
        return;
    }

    if st.in_classes {
        if !st.class_wanted {
            return;
        }
        if line.len() >= 6 && line[0] == b'\t' && line[1] == b'\t' {
            if !st.subclass_wanted {
                return;
            }
            let Some(sc) = st.cur_subclass else {
                return;
            };
            let Some(pi) = parse_hex_u8(&line[2..4]) else {
                return;
            };
            if let Some(name) = trim_name(&line[4..]) {
                for (q, r) in queries.iter().zip(out.iter_mut()) {
                    if q.class_code == st.cur_class && q.subclass == sc && q.prog_if == pi {
                        r.prog_if_name = Some(String::from(name));
                    }
                }
            }
        } else if line.len() >= 5 && line[0] == b'\t' {
            let Some(sc) = parse_hex_u8(&line[1..3]) else {
                st.cur_subclass = None;
                st.subclass_wanted = false;
                return;
            };
            st.cur_subclass = Some(sc);
            st.subclass_wanted = queries
                .iter()
                .any(|q| q.class_code == st.cur_class && q.subclass == sc);
            if st.subclass_wanted {
                if let Some(name) = trim_name(&line[3..]) {
                    for (q, r) in queries.iter().zip(out.iter_mut()) {
                        if q.class_code == st.cur_class && q.subclass == sc {
                            r.subclass_name = Some(String::from(name));
                        }
                    }
                }
            }
        }
        return;
    }

    // Vendor / Device / Subsystem section.
    if line[0] == b'\t' {
        if !st.vendor_wanted {
            return;
        }
        if line.len() >= 13 && line[1] == b'\t' {
            if !st.dev_wanted {
                return;
            }
            let Some(svid) = parse_hex_u16(&line[2..6]) else {
                return;
            };
            if line[6] != b' ' {
                return;
            }
            let Some(sdid) = parse_hex_u16(&line[7..11]) else {
                return;
            };
            if let Some(name) = trim_name(&line[11..]) {
                for (q, r) in queries.iter().zip(out.iter_mut()) {
                    if q.vendor_id == st.cur_vendor
                        && q.device_id == st.cur_device
                        && q.subsys_vendor_id == svid
                        && q.subsys_device_id == sdid
                    {
                        r.subsys_name = Some(String::from(name));
                    }
                }
            }
        } else if line.len() >= 7 {
            let Some(did) = parse_hex_u16(&line[1..5]) else {
                st.dev_wanted = false;
                return;
            };
            st.cur_device = did;
            st.dev_wanted = queries
                .iter()
                .any(|q| q.vendor_id == st.cur_vendor && q.device_id == did);
            if st.dev_wanted {
                if let Some(name) = trim_name(&line[5..]) {
                    for (q, r) in queries.iter().zip(out.iter_mut()) {
                        if q.vendor_id == st.cur_vendor && q.device_id == did {
                            r.device = Some(String::from(name));
                        }
                    }
                }
            }
        }
        return;
    }

    if line.len() >= 6 {
        let Some(vid) = parse_hex_u16(&line[0..4]) else {
            st.vendor_wanted = false;
            st.dev_wanted = false;
            return;
        };
        st.cur_vendor = vid;
        st.dev_wanted = false;
        let match_vendor = queries.iter().any(|q| q.vendor_id == vid);
        let match_subsys = queries
            .iter()
            .any(|q| q.subsys_vendor_id != 0 && q.subsys_vendor_id == vid);
        st.vendor_wanted = match_vendor;
        if match_vendor || match_subsys {
            if let Some(name) = trim_name(&line[4..]) {
                for (q, r) in queries.iter().zip(out.iter_mut()) {
                    if q.vendor_id == vid {
                        r.vendor = Some(String::from(name));
                    }
                    if q.subsys_vendor_id != 0 && q.subsys_vendor_id == vid {
                        r.subsys_vendor = Some(String::from(name));
                    }
                }
            }
        }
    }
}

/// Stream any [`ByteSource`] yielding `pci.ids` text and resolve every entry in `queries`.
pub fn resolve_pci_ids_stream<S: ByteSource>(
    src: &mut S,
    queries: &[PciLookupQuery],
) -> Result<Vec<PciResolved>, PkgError> {
    let mut out = vec![PciResolved::default(); queries.len()];
    if queries.is_empty() {
        return Ok(out);
    }
    let mut state = ScanState::default();
    let mut chunk = vec![0u8; READ_CHUNK_BYTES];
    let mut line_buf: Vec<u8> = Vec::with_capacity(256);

    loop {
        let n = src.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let mut start = 0usize;
        for (i, &b) in chunk[..n].iter().enumerate() {
            if b == b'\n' {
                if line_buf.is_empty() {
                    process_line(&mut state, &chunk[start..i], queries, &mut out);
                } else {
                    let take = (i - start).min(MAX_LINE_BYTES.saturating_sub(line_buf.len()));
                    line_buf.extend_from_slice(&chunk[start..start + take]);
                    process_line(&mut state, &line_buf, queries, &mut out);
                    line_buf.clear();
                }
                start = i + 1;
            }
        }
        if start < n {
            let rem = n - start;
            let take = rem.min(MAX_LINE_BYTES.saturating_sub(line_buf.len()));
            line_buf.extend_from_slice(&chunk[start..start + take]);
        }
    }
    if !line_buf.is_empty() {
        process_line(&mut state, &line_buf, queries, &mut out);
    }
    Ok(out)
}

/// Resolve `queries` from raw plain-text `pci.ids` bytes or gzip-compressed `pci.ids.gz` bytes.
pub fn resolve_pci_ids_bytes(
    raw: &[u8],
    queries: &[PciLookupQuery],
) -> Result<Vec<PciResolved>, PkgError> {
    if queries.is_empty() {
        return Ok(Vec::new());
    }
    match detect_compression(raw) {
        CompressionKind::Gzip => {
            let mut gz = GzipStreamReader::new(raw)?;
            resolve_pci_ids_stream(&mut gz, queries)
        }
        _ => {
            let mut plain = SliceSource(raw);
            resolve_pci_ids_stream(&mut plain, queries)
        }
    }
}
