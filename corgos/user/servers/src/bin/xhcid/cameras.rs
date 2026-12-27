//! Passive inventory from the configuration read already used by enumeration.

use alloc::{format, string::String, vec, vec::Vec};
use corgos_abi::posix::BLK_PROC_MAX_BYTES;
use corgos_usb::descriptors::{parse_config_descriptor, ParsedConfig, USB_DESC_CONFIG};
use corgos_usb::xhci_hcd::DMA_PAGE_SIZE;

/// Keep only bytes actually returned. The device can change its advertised
/// length between requests or return a short packet even for the header.
pub(super) fn read_config(
    mut read: impl FnMut(&mut [u8]) -> Result<usize, i32>,
) -> Option<(ParsedConfig, Vec<u8>)> {
    let mut header = [0; 9];
    if read(&mut header).ok()? != header.len() || header[..2] != [9, USB_DESC_CONFIG] {
        return None;
    }
    let total = usize::from(u16::from_le_bytes([header[2], header[3]]));
    if total < header.len() {
        return None;
    }
    let mut raw = vec![0; total.min(DMA_PAGE_SIZE)];
    let got = read(&mut raw).ok()?;
    if got > raw.len() || !raw[..got].starts_with(&header) {
        return None;
    }
    raw.truncate(got);
    Some((parse_config_descriptor(&raw)?, raw))
}

/// Keep the versioned header and each complete camera together in a single
/// VFS transfer. Unplug removes the report with its owning USB device record.
pub(super) fn snapshot<'a>(reports: impl Iterator<Item = &'a str>) -> String {
    const HEADER_SPACE: usize = 64;
    let mut out = String::new();
    let mut count = 0;
    let mut omitted = 0;
    for report in reports {
        count += 1;
        if report.len() <= BLK_PROC_MAX_BYTES - HEADER_SPACE - out.len() {
            out.push_str(report);
        } else {
            omitted += 1;
        }
    }
    out.insert_str(0, &format!("cameras v1 count={count} omitted={omitted}\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_reads_use_the_dma_page_and_discard_short_tails() {
        // A long descriptor with just one complete interface returned.
        let mut requests = Vec::new();
        let (cfg, raw) = read_config(|dst| {
            requests.push(dst.len());
            dst[..9].copy_from_slice(&[9, 2, 0xff, 0xff, 1, 1, 0, 0x80, 50]);
            if dst.len() == 9 {
                return Ok(9);
            }
            dst[9..18].copy_from_slice(&[9, 4, 1, 0, 0, 14, 2, 0, 0]);
            dst[18..].fill(0xff);
            Ok(18)
        })
        .unwrap();
        assert_eq!(requests, [9, 4096]);
        assert_eq!(raw.len(), 18);
        assert_eq!(cfg.interfaces.len(), 1);
    }

    #[test]
    fn invalid_or_changing_config_headers_are_rejected() {
        let header = [9, 2, 32, 0, 1, 1, 0, 0x80, 50];
        for bad_len in [0, 8, 10] {
            assert!(read_config(|dst| {
                dst[..9].copy_from_slice(&header);
                Ok(bad_len)
            })
            .is_none());
        }
        assert!(read_config(|dst| {
            dst[..9].copy_from_slice(&header);
            if dst.len() > 9 {
                dst[5] = 2;
            }
            Ok(dst.len())
        })
        .is_none());
    }

    #[test]
    fn snapshot_omits_whole_reports_and_forgets_detached_devices() {
        let first = "camera 1:2 1234:5678\n";
        let too_big = "x".repeat(BLK_PROC_MAX_BYTES);
        let mut attached = vec![first, &too_big];
        assert_eq!(
            snapshot(attached.iter().copied()),
            format!("cameras v1 count=2 omitted=1\n{first}")
        );
        attached.clear();
        assert_eq!(
            snapshot(attached.into_iter()),
            "cameras v1 count=0 omitted=0\n"
        );
    }
}
