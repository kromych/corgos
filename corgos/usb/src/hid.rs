//! USB HID Boot Protocol keyboard and mouse classifier and report decoder
//! (`#![forbid(unsafe_code)]`).
//!
//! Supports composite USB HID devices such as the GPD MicroPC built-in keyboard +
//! touchpad (`6080:8061` `AMR-4630`), standard USB mice, and USB keyboards.

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use corgos_abi::input::{
    InputEvent, KEY_BS, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER, KEY_ESC, KEY_F1, KEY_F2, KEY_F3,
    KEY_F4, KEY_HOME, KEY_LEFT, KEY_MOD_ALT, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_MOD_SUPER, KEY_PGDN,
    KEY_PGUP, KEY_RIGHT, KEY_TAB, KEY_UP,
};

use crate::descriptors::{ParsedConfig, UsbSetupPacket};

pub const USB_CLASS_HID: u8 = 0x03;
pub const USB_HID_SUBCLASS_BOOT: u8 = 0x01;
pub const USB_HID_PROTO_KEYBOARD: u8 = 0x01;
pub const USB_HID_PROTO_MOUSE: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidKind {
    Keyboard,
    Mouse,
    /// Report-ID-prefixed relative mouse (`[0x01, buttons, dx, dy, wheel]`,
    /// e.g. GPD MicroPC composite touchpad interface `6080:8061` iface 1).
    ReportIdMouse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbHidMatch {
    pub kind: HidKind,
    pub is_boot_subclass: bool,
    pub iface_num: u8,
    pub ep_in_addr: u8,
    pub ep_in_dci: u8,
    pub ep_in_mps: u16,
    pub ep_in_interval: u8,
}

/// Inspect all interfaces of `cfg` and return every USB HID Keyboard or Mouse
/// Interrupt IN interface (handles composite keyboard+mouse devices on one slot,
/// including non-boot Report-ID mouse interfaces such as GPD MicroPC `6080:8061`).
pub fn classify_usb_hid(cfg: &ParsedConfig) -> Vec<UsbHidMatch> {
    let has_hid_kbd = cfg
        .interfaces
        .iter()
        .any(|i| i.class == USB_CLASS_HID && i.protocol == USB_HID_PROTO_KEYBOARD);
    let mut matches = Vec::new();
    for iface in &cfg.interfaces {
        if iface.class != USB_CLASS_HID {
            continue;
        }
        let kind = match iface.protocol {
            USB_HID_PROTO_KEYBOARD => HidKind::Keyboard,
            USB_HID_PROTO_MOUSE => HidKind::Mouse,
            0 if has_hid_kbd && iface.number > 0 => HidKind::ReportIdMouse,
            _ => continue,
        };
        let intr_ep = iface
            .endpoints
            .iter()
            .find(|ep| ep.is_in && ep.transfer_type == 3);
        let Some(ep) = intr_ep else {
            continue;
        };
        if ep.ep_num == 0 {
            continue;
        }
        matches.push(UsbHidMatch {
            kind,
            is_boot_subclass: iface.subclass == USB_HID_SUBCLASS_BOOT,
            iface_num: iface.number,
            ep_in_addr: ep.addr,
            ep_in_dci: ep.ep_num * 2 + 1,
            ep_in_mps: ep.max_packet_size.clamp(4, 64),
            ep_in_interval: ep.interval.max(1),
        });
    }
    matches
}

/// HID class `SET_PROTOCOL` (`0` = Boot Protocol, `1` = Report Protocol).
pub const fn hid_set_protocol(iface_num: u8, boot: bool) -> UsbSetupPacket {
    UsbSetupPacket {
        bm_request_type: 0x21,
        b_request: 0x0B,
        w_value: if boot { 0 } else { 1 },
        w_index: iface_num as u16,
        w_length: 0,
    }
}

/// HID class `SET_IDLE` (`duration = 0` reports only on state change).
pub const fn hid_set_idle(iface_num: u8, duration: u8) -> UsbSetupPacket {
    UsbSetupPacket {
        bm_request_type: 0x21,
        b_request: 0x0A,
        w_value: (duration as u16) << 8,
        w_index: iface_num as u16,
        w_length: 0,
    }
}

/// Map USB HID Usage Page 0x07 keycode + shift state to `(key_code, ascii)`.
fn hid_usage_to_key(usage: u8, shift: bool) -> Option<(u16, u8)> {
    match usage {
        0x04..=0x1D => {
            let base = b'a' + (usage - 0x04);
            let ch = if shift { base - 32 } else { base };
            Some((ch as u16, ch))
        }
        0x1E..=0x27 => {
            const NUM_LO: &[u8; 10] = b"1234567890";
            const NUM_HI: &[u8; 10] = b"!@#$%^&*()";
            let idx = (usage - 0x1E) as usize;
            let ch = if shift { NUM_HI[idx] } else { NUM_LO[idx] };
            Some((ch as u16, ch))
        }
        0x28 | 0x58 => Some((KEY_ENTER, b'\n')),
        0x29 => Some((KEY_ESC, 0x1B)),
        0x2A => Some((KEY_BS, 0x08)),
        0x2B => Some((KEY_TAB, b'\t')),
        0x2C => Some((b' ' as u16, b' ')),
        0x2D => Some(if shift { (b'_' as u16, b'_') } else { (b'-' as u16, b'-') }),
        0x2E => Some(if shift { (b'+' as u16, b'+') } else { (b'=' as u16, b'=') }),
        0x2F => Some(if shift { (b'{' as u16, b'{') } else { (b'[' as u16, b'[') }),
        0x30 => Some(if shift { (b'}' as u16, b'}') } else { (b']' as u16, b']') }),
        0x31 | 0x32 => Some(if shift { (b'|' as u16, b'|') } else { (b'\\' as u16, b'\\') }),
        0x33 => Some(if shift { (b':' as u16, b':') } else { (b';' as u16, b';') }),
        0x34 => Some(if shift { (b'"' as u16, b'"') } else { (b'\'' as u16, b'\'') }),
        0x35 => Some(if shift { (b'~' as u16, b'~') } else { (b'`' as u16, b'`') }),
        0x36 => Some(if shift { (b'<' as u16, b'<') } else { (b',' as u16, b',') }),
        0x37 => Some(if shift { (b'>' as u16, b'>') } else { (b'.' as u16, b'.') }),
        0x38 | 0x54 => Some(if shift { (b'?' as u16, b'?') } else { (b'/' as u16, b'/') }),
        0x3A => Some((KEY_F1, 0)),
        0x3B => Some((KEY_F2, 0)),
        0x3C => Some((KEY_F3, 0)),
        0x3D => Some((KEY_F4, 0)),
        0x4A => Some((KEY_HOME, 0)),
        0x4B => Some((KEY_PGUP, 0)),
        0x4C => Some((KEY_DELETE, 0)),
        0x4D => Some((KEY_END, 0)),
        0x4E => Some((KEY_PGDN, 0)),
        0x4F => Some((KEY_RIGHT, 0)),
        0x50 => Some((KEY_LEFT, 0)),
        0x51 => Some((KEY_DOWN, 0)),
        0x52 => Some((KEY_UP, 0)),
        _ => None,
    }
}

fn hid_mods_to_abi(mod_byte: u8) -> u8 {
    let mut m = 0u8;
    if (mod_byte & 0x22) != 0 {
        m |= KEY_MOD_SHIFT;
    }
    if (mod_byte & 0x11) != 0 {
        m |= KEY_MOD_CTRL;
    }
    if (mod_byte & 0x44) != 0 {
        m |= KEY_MOD_ALT;
    }
    if (mod_byte & 0x88) != 0 {
        m |= KEY_MOD_SUPER;
    }
    m
}

/// Stateful USB HID 8-byte boot keyboard report diffing engine.
#[derive(Debug, Clone, Default)]
pub struct HidKbdState {
    prev_keys: [u8; 6],
    prev_mods: u8,
}

impl HidKbdState {
    pub const fn new() -> Self {
        Self {
            prev_keys: [0; 6],
            prev_mods: 0,
        }
    }

    pub fn feed_report(&mut self, report: &[u8], out: &mut Vec<InputEvent>) {
        if report.len() < 8 {
            return;
        }
        // Ignore phantom/rollover overflow reports (all 0x01).
        if report[2..8].iter().all(|&k| k == 0x01) {
            return;
        }
        let mods_raw = report[0];
        let mods = hid_mods_to_abi(mods_raw);
        let shift = (mods & KEY_MOD_SHIFT) != 0;
        let cur = [
            report[2], report[3], report[4], report[5], report[6], report[7],
        ];

        for &old in &self.prev_keys {
            if old >= 4 && !cur.contains(&old) {
                if let Some((code, ascii)) = hid_usage_to_key(old, (self.prev_mods & 0x22) != 0) {
                    out.push(InputEvent::key(code, ascii, mods, false));
                }
            }
        }
        for &k in &cur {
            if k >= 4 && !self.prev_keys.contains(&k) {
                if let Some((code, ascii)) = hid_usage_to_key(k, shift) {
                    out.push(InputEvent::key(code, ascii, mods, true));
                }
            }
        }
        self.prev_keys = cur;
        self.prev_mods = mods_raw;
    }
}

/// Decode a 3-byte or 4-byte USB HID Boot Mouse report into `InputEvent`s.
pub fn decode_hid_mouse_report(report: &[u8], out: &mut Vec<InputEvent>) {
    if report.len() < 3 {
        return;
    }
    let buttons = report[0] & 0x07;
    let dx = (report[1] as i8) as i16;
    let dy = (report[2] as i8) as i16;
    out.push(InputEvent::mouse_move(dx, dy, buttons));
    if report.len() >= 4 {
        let wheel = (report[3] as i8) as i16;
        if wheel != 0 {
            out.push(InputEvent::mouse_scroll(wheel, buttons));
        }
    }
}

/// Decode a Report-ID-prefixed HID mouse report (`[0x01, buttons, dx, dy, wheel]`).
pub fn decode_hid_report_id_mouse(report: &[u8], out: &mut Vec<InputEvent>) {
    if report.len() >= 4 && report[0] == 1 {
        decode_hid_mouse_report(&report[1..], out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptors::{ParsedEndpoint, ParsedInterface};
    use alloc::vec;
    use corgos_abi::input::{INPUT_KEY, INPUT_MOUSE_MOVE, INPUT_MOUSE_SCROLL, MOUSE_BTN_LEFT};

    #[test]
    fn test_classify_composite_gpd_hid_device() {
        let cfg = ParsedConfig {
            config_value: 1,
            total_length: 59,
            interfaces: vec![
                ParsedInterface {
                    number: 0,
                    alt_setting: 0,
                    class: USB_CLASS_HID,
                    subclass: USB_HID_SUBCLASS_BOOT,
                    protocol: USB_HID_PROTO_KEYBOARD,
                    cdc_ethernet: None,
                    endpoints: vec![ParsedEndpoint {
                        addr: 0x81,
                        ep_num: 1,
                        is_in: true,
                        transfer_type: 3,
                        max_packet_size: 8,
                        interval: 10,
                        max_burst: 0,
                    }],
                },
                ParsedInterface {
                    number: 1,
                    alt_setting: 0,
                    class: USB_CLASS_HID,
                    subclass: 0,
                    protocol: 0,
                    cdc_ethernet: None,
                    endpoints: vec![ParsedEndpoint {
                        addr: 0x82,
                        ep_num: 2,
                        is_in: true,
                        transfer_type: 3,
                        max_packet_size: 8,
                        interval: 10,
                        max_burst: 0,
                    }],
                },
            ],
        };
        let found = classify_usb_hid(&cfg);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].kind, HidKind::Keyboard);
        assert!(found[0].is_boot_subclass);
        assert_eq!(found[0].ep_in_dci, 3);
        assert_eq!(found[1].kind, HidKind::ReportIdMouse);
        assert!(!found[1].is_boot_subclass);
        assert_eq!(found[1].ep_in_dci, 5);

        let mut rid_evs = Vec::new();
        decode_hid_report_id_mouse(&[0x01, MOUSE_BTN_LEFT, 4, (-3i8) as u8, 1], &mut rid_evs);
        assert_eq!(rid_evs.len(), 2);
        assert_eq!((rid_evs[0].dx, rid_evs[0].dy, rid_evs[0].flags), (4, -3, MOUSE_BTN_LEFT));
        assert_eq!(rid_evs[1].dy, 1);
    }

    #[test]
    fn test_hid_kbd_and_mouse_report_decoding() {
        let mut kbd = HidKbdState::new();
        let mut evs = Vec::new();
        // Press Ctrl+C (mod 0x01, key 'c' = 0x06).
        kbd.feed_report(&[0x01, 0, 0x06, 0, 0, 0, 0, 0], &mut evs);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].kind, INPUT_KEY);
        assert!(evs[0].is_pressed());
        assert!(evs[0].ctrl());
        assert_eq!(evs[0].ascii(), b'c');

        // Release 'c', press Up arrow (0x52).
        evs.clear();
        kbd.feed_report(&[0x00, 0, 0x52, 0, 0, 0, 0, 0], &mut evs);
        assert_eq!(evs.len(), 2);
        assert!(!evs[0].is_pressed());
        assert_eq!(evs[1].code, KEY_UP);
        assert!(evs[1].is_pressed());

        // Mouse report with left button, dx=-5, dy=+7, wheel=-1.
        evs.clear();
        decode_hid_mouse_report(&[MOUSE_BTN_LEFT, (-5i8) as u8, 7, (-1i8) as u8], &mut evs);
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].kind, INPUT_MOUSE_MOVE);
        assert_eq!((evs[0].dx, evs[0].dy, evs[0].flags), (-5, 7, MOUSE_BTN_LEFT));
        assert_eq!(evs[1].kind, INPUT_MOUSE_SCROLL);
        assert_eq!(evs[1].dy, -1);
    }
}
