//! `no_std + alloc` Wi-Fi protocol stack, WPA2-PSK cryptography, Intel 7265D
//! host commands and 7265D/8265 TLV firmware parsing for CorgOS.
//!
//! Designed to be unit-tested on the host (`cargo test -p corgos_wifi`)
//! without hardware access, and linked into the userspace `iwlwifid`
//! driver server.
//!
//! Limitations: supports WPA2-Personal (PSK) with AES-CCMP (RSN cipher `00-0F-AC:4`)
//! in STA infrastructure mode; WPA3-SAE, 802.1X Enterprise, and TKIP are not supported.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod ath10k;
pub mod crypto;
pub mod ieee80211;
pub mod iwl7265_fw;
pub mod iwl8265_fw;

mod config;
pub use config::{parse_wifi_conf, parse_wifi_conf_for, WifiCard, WifiConfig};
