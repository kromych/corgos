//! File validation independent of VFS, DMA and the selected Wi-Fi adapter.

use alloc::vec::Vec;
use corgos_wifi::{parse_wifi_conf_for, WifiCard, WifiConfig};

pub(super) const CONFIG_LIMIT: usize = 4096;

pub(super) fn config(bytes: &[u8], card: WifiCard) -> Option<WifiConfig> {
    if bytes.len() > CONFIG_LIMIT {
        return None;
    }
    parse_wifi_conf_for(core::str::from_utf8(bytes).ok()?, card)
}

/// A short reply need not be EOF. Require an explicit zero-length reply,
/// including after the last byte of a file exactly at the size limit.
pub(super) fn read_file(
    limit: usize,
    chunk: usize,
    mut read: impl FnMut(usize, &mut [u8]) -> Option<usize>,
) -> Option<Vec<u8>> {
    let capacity = limit.checked_add(1)?;
    let mut out = Vec::new();
    out.try_reserve_exact(capacity).ok()?;
    let mut offset = 0;
    loop {
        // Keep the unused suffix initialized across short replies. Even a
        // one-byte-at-a-time reader only zeroes each output byte once.
        let ask = chunk.min(capacity - offset);
        out.resize(offset + ask, 0);
        let n = read(offset, &mut out[offset..])?;
        if n > ask || offset + n > limit {
            return None;
        }
        if n == 0 {
            out.truncate(offset);
            return (!out.is_empty()).then_some(out);
        }
        offset += n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_reads_must_end_at_eof_with_no_trailing_or_failed_reply() {
        let read = |bytes: &[u8]| {
            read_file(4, 3, |off, dst| {
                let n = dst.len().min(2).min(bytes.len() - off);
                dst[..n].copy_from_slice(&bytes[off..off + n]);
                Some(n)
            })
        };
        assert_eq!(read(b"abcd").as_deref(), Some(&b"abcd"[..]));
        assert_eq!(read(b"a").as_deref(), Some(&b"a"[..]));
        assert!(read(b"abcde").is_none());
        assert!(read(b"").is_none());
        assert!(read_file(4, 3, |off, _| (off == 0).then_some(3)).is_none());
        assert!(read_file(4, 3, |_, _| Some(4)).is_none());
        assert!(read_file(4, 3, |_, _| Some(usize::MAX)).is_none());
    }

    #[test]
    fn accept_only_complete_utf8_station_configs() {
        let config = |bytes: &[u8]| super::config(bytes, WifiCard::Intel7265);
        assert!(config(b"").is_none());
        assert!(config(b"# no network\nssid=\n").is_none());
        assert!(config(b"ssid=example\n# \xff").is_none());
        assert!(config(b"ssid=123456789012345678901234567890123\n").is_none());
        let mut bytes = b"ssid=example\n#".to_vec();
        bytes.resize(CONFIG_LIMIT, b'x');
        assert_eq!(config(&bytes).unwrap().ssid, "example");
        bytes.push(b'\n');
        assert!(config(&bytes).is_none());
    }
}
