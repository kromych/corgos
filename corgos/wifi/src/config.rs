//! Select a single station profile before copying credentials out of wifi.conf.

use alloc::string::String;
use core::fmt;

/// The PCI model is stable even when the order of USB or PCI NICs changes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WifiCard {
    Intel7265,
    Intel8265,
    Qca6174,
}

#[derive(Clone, PartialEq, Eq)]
pub struct WifiConfig {
    pub ssid: String,
    pub psk: String,
}

impl fmt::Debug for WifiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WifiConfig { .. }")
    }
}

#[derive(Clone, Copy, Default)]
struct Profile<'a> {
    present: bool,
    ssid: Option<&'a str>,
    psk: Option<&'a str>,
}

impl WifiCard {
    const fn slot(self) -> usize {
        match self {
            Self::Intel7265 => 1,
            Self::Intel8265 => 2,
            Self::Qca6174 => 3,
        }
    }
}

/// Read only the unqualified default. A card's section is never a default.
pub fn parse_wifi_conf(text: &str) -> Option<WifiConfig> {
    select(text, 0)
}

pub fn parse_wifi_conf_for(text: &str, card: WifiCard) -> Option<WifiConfig> {
    select(text, card.slot())
}

fn select(text: &str, requested: usize) -> Option<WifiConfig> {
    if text.len() > 4096 || text.contains('\0') {
        return None;
    }
    let mut profiles = [Profile::default(); 4];
    let mut current = 0;
    let mut sectioned = false;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            current = match line {
                "[default]" => 0,
                "[iwl7265]" => WifiCard::Intel7265.slot(),
                "[iwl8265]" => WifiCard::Intel8265.slot(),
                "[qca6174]" => WifiCard::Qca6174.slot(),
                _ => return None,
            };
            if profiles[current].present {
                return None;
            }
            profiles[current].present = true;
            sectioned = true;
            continue;
        }
        let (key, value) = line.split_once('=')?;
        let value = value.trim();
        let value = match value.strip_prefix('"') {
            Some(inner) => inner.strip_suffix('"')?,
            None => value,
        };
        let profile = &mut profiles[current];
        profile.present = true;
        let field = match key.trim() {
            "ssid" if (1..=32).contains(&value.len()) => &mut profile.ssid,
            "psk" => &mut profile.psk,
            _ => return None,
        };
        if field.replace(value).is_some() {
            return None;
        }
    }
    // A half-written profile must never borrow a key from another section
    // or make a protected network look like an open one.
    if sectioned
        && profiles.iter().filter(|p| p.present).any(|p| {
            p.ssid.is_none()
                || !p.psk.is_some_and(|s| {
                    (8..=63).contains(&s.len()) && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
                })
        })
    {
        return None;
    }
    let profile = if profiles[requested].present {
        profiles[requested]
    } else {
        profiles[0]
    };
    Some(WifiConfig {
        ssid: String::from(profile.ssid?),
        psk: String::from(profile.psk.unwrap_or_default()),
    })
}

#[cfg(test)]
mod tests {
    use super::WifiCard::*;
    use super::*;

    #[test]
    fn legacy_flat_config_and_quoted_values() {
        let text = "# local wifi\r\nssid = \" cafe #1 \"\r\npsk=pass=phrase#123\n";
        for card in [Intel7265, Intel8265, Qca6174] {
            let cfg = parse_wifi_conf_for(text, card).unwrap();
            assert_eq!(cfg.ssid, " cafe #1 ");
            assert_eq!(cfg.psk, "pass=phrase#123");
            assert_eq!(cfg, parse_wifi_conf(text).unwrap());
            assert_eq!(format!("{cfg:?}"), "WifiConfig { .. }");
        }
        assert!(parse_wifi_conf("psk=only\n").is_none());
        assert_eq!(parse_wifi_conf("ssid=example").unwrap().psk, "");
    }

    #[test]
    fn matching_sections_replace_the_whole_profile_in_any_order() {
        let text = "[qca6174]\nssid=XPS\npsk=dell-key\n[default]\nssid=guest\npsk=guest-key\n[iwl8265]\npsk=thinkpad-key\nssid=X1";
        for (card, ssid, psk) in [
            (Intel7265, "guest", "guest-key"),
            (Intel8265, "X1", "thinkpad-key"),
            (Qca6174, "XPS", "dell-key"),
        ] {
            let cfg = parse_wifi_conf_for(text, card).unwrap();
            assert_eq!((cfg.ssid.as_str(), cfg.psk.as_str()), (ssid, psk));
        }
        let text = "ssid=shared\npsk=shared-key\n[iwl7265]\nssid=GPD\npsk=micro-key";
        assert_eq!(parse_wifi_conf_for(text, Intel7265).unwrap().ssid, "GPD");
        assert_eq!(parse_wifi_conf_for(text, Qca6174).unwrap().ssid, "shared");
    }

    #[test]
    fn unmatched_incomplete_or_ambiguous_profiles_are_never_used() {
        let only = "[iwl8265]\nssid=Example\npsk=valid-pass";
        assert!(parse_wifi_conf_for(only, Intel7265).is_none());
        assert!(parse_wifi_conf(only).is_none());
        for bad in [
            "[iwl7265]",
            "[iwl7265]\nssid=foo",
            "[iwl7265]\npsk=valid-key",
            "[iwl7265]\nssid=foo\npsk=short",
            "[iwl7265]\nssid=foo\npsk=",
            "[iwl7265]\nssid=foo\npsk=\"unfinished",
            "[iwl7265]\nssid=foo\npsk=abc\0defgh",
            "[iwl7265]\nssid=foo\npsk=valid-key\npsk=other-key",
            "ssid=second",
            "[iwl7265",
            "[iwl7265] extra",
            "[unknown]",
            "[default]",
            "password=wrong",
        ] {
            let text = format!("ssid=global\npsk=global-key\n{bad}");
            assert!(parse_wifi_conf_for(&text, Intel7265).is_none());
        }
        assert!(parse_wifi_conf_for(&format!("{only}\n{only}"), Intel8265).is_none());
    }
}
