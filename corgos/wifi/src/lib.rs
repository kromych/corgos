//! `no_std + alloc` Wi-Fi protocol stack, WPA2-PSK cryptography, and Intel 7265D
//! (`iwlmvm`) TLV firmware / host command library for CorgOS.
//!
//! Designed to be extensively unit-tested on the host (`cargo test -p corgos_wifi`)
//! without hardware access, and linked into the demand-loaded userspace `iwlwifid`
//! driver server.
//!
//! Limitations: supports WPA2-Personal (PSK) with AES-CCMP (RSN cipher `00-0F-AC:4`)
//! in STA infrastructure mode; WPA3-SAE, 802.1X Enterprise, and TKIP are not supported.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;

pub mod ath10k;
pub mod crypto;
pub mod ieee80211;
pub mod iwl7265_fw;

/// Parsed credentials from `/etc/wifi.conf` (stored strictly on the local target disk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WifiConfig {
    pub ssid: String,
    pub psk: String,
}

/// Parse simple `key=value` lines (`ssid=...`, `psk=...`), ignoring `#` comments and blank lines.
pub fn parse_wifi_conf(text: &str) -> Option<WifiConfig> {
    let mut ssid = None;
    let mut psk = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            match key {
                "ssid" => ssid = Some(String::from(val)),
                "psk" => psk = Some(String::from(val)),
                _ => {}
            }
        }
    }
    let ssid = ssid?;
    let psk = psk.unwrap_or_default();
    if ssid.is_empty() || ssid.len() > 32 {
        return None;
    }
    Some(WifiConfig { ssid, psk })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_wifi_conf() {
        let cfg = parse_wifi_conf("# local wifi\nssid=TestNet\npsk=passphrase123\n")
            .expect("valid wifi.conf");
        assert_eq!(cfg.ssid, "TestNet");
        assert_eq!(cfg.psk, "passphrase123");
        assert!(parse_wifi_conf("psk=only\n").is_none());
    }
}
