//! USB HID Boot Protocol keyboard and mouse classifier and report decoder
//! (`#![forbid(unsafe_code)]`).
//!
//! Supports composite USB HID devices such as the GPD MicroPC built-in keyboard +
//! touchpad (`6080:8061` `AMR-4630`), standard USB mice, and USB keyboards.

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use corgos_abi::input::{
    InputEvent, KEY_BS, KEY_CAPSLOCK, KEY_DELETE, KEY_DOWN, KEY_END, KEY_ENTER, KEY_ESC, KEY_F1,
    KEY_F10, KEY_F11, KEY_F12, KEY_F2, KEY_F3, KEY_F4, KEY_F5, KEY_F6, KEY_F7, KEY_F8, KEY_F9,
    KEY_HOME, KEY_INSERT, KEY_KP_0, KEY_KP_1, KEY_KP_2, KEY_KP_3, KEY_KP_4, KEY_KP_5, KEY_KP_6,
    KEY_KP_7, KEY_KP_8, KEY_KP_9, KEY_KP_ADD, KEY_KP_DECIMAL, KEY_KP_DIVIDE, KEY_KP_ENTER,
    KEY_KP_MULTIPLY, KEY_KP_SUBTRACT, KEY_LALT, KEY_LCTRL, KEY_LEFT, KEY_LSHIFT, KEY_LSUPER,
    KEY_MENU, KEY_MOD_ALT, KEY_MOD_CTRL, KEY_MOD_SHIFT, KEY_MOD_SUPER, KEY_NUMLOCK, KEY_PAUSE,
    KEY_PGDN, KEY_PGUP, KEY_PRINTSCREEN, KEY_RALT, KEY_RCTRL, KEY_RIGHT, KEY_RSHIFT, KEY_RSUPER,
    KEY_SCROLLLOCK, KEY_TAB, KEY_UP,
};

use crate::descriptors::{ParsedConfig, UsbSetupPacket, USB_DESC_HID_REPORT, USB_REQ_GET_DESCRIPTOR};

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
    pub report_desc_len: u16,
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
            report_desc_len: iface.hid_report_desc_len,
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

/// Standard interface-directed `GET_DESCRIPTOR(HID_REPORT = 0x22)`.
///
/// Composite USB 1.1 HID microcontrollers (such as the GPD MicroPC `6080:8061`
/// keyboard/touchpad controller) gate Interrupt IN report generation until the
/// host retrieves their report descriptor, matching Linux `usbhid_parse`.
pub const fn hid_get_report_descriptor(iface_num: u8, len: u16) -> UsbSetupPacket {
    UsbSetupPacket {
        bm_request_type: 0x81, // Device-to-Host | Standard | Interface
        b_request: USB_REQ_GET_DESCRIPTOR,
        w_value: (USB_DESC_HID_REPORT as u16) << 8,
        w_index: iface_num as u16,
        w_length: len,
    }
}

/// HID class `SET_REPORT` (`report_type`: `2` = Output, `3` = Feature).
///
/// Sending a 1-byte Output report `[0x00]` on keyboard interface 0 initializes
/// LED state and activates keyboard scanning on USB 1.1 composite controllers.
pub const fn hid_set_report(
    iface_num: u8,
    report_type: u8,
    report_id: u8,
    len: u16,
) -> UsbSetupPacket {
    UsbSetupPacket {
        bm_request_type: 0x21, // Host-to-Device | Class | Interface
        b_request: 0x09,       // SET_REPORT
        w_value: ((report_type as u16) << 8) | (report_id as u16),
        w_index: iface_num as u16,
        w_length: len,
    }
}

/// Map USB HID Usage Page 0x07 keycode + shift/caps state to `(key_code, ascii)`.
fn hid_usage_to_key(usage: u8, shift: bool, caps: bool) -> Option<(u16, u8)> {
    match usage {
        0x04..=0x1D => {
            let base = b'a' + (usage - 0x04);
            let ch = if shift ^ caps { base - 32 } else { base };
            Some((ch as u16, ch))
        }
        0x1E..=0x27 => {
            const NUM_LO: &[u8; 10] = b"1234567890";
            const NUM_HI: &[u8; 10] = b"!@#$%^&*()";
            let idx = (usage - 0x1E) as usize;
            let ch = if shift { NUM_HI[idx] } else { NUM_LO[idx] };
            Some((ch as u16, ch))
        }
        0x28 => Some((KEY_ENTER, b'\n')),
        0x29 => Some((KEY_ESC, 0x1B)),
        0x2A => Some((KEY_BS, 0x08)),
        0x2B => Some((KEY_TAB, b'\t')),
        0x2C => Some((b' ' as u16, b' ')),
        0x2D => Some(if shift { (b'_' as u16, b'_') } else { (b'-' as u16, b'-') }),
        0x2E => Some(if shift { (b'+' as u16, b'+') } else { (b'=' as u16, b'=') }),
        0x2F => Some(if shift { (b'{' as u16, b'{') } else { (b'[' as u16, b'[') }),
        0x30 => Some(if shift { (b'}' as u16, b'}') } else { (b']' as u16, b']') }),
        0x31 | 0x32 | 0x64 => Some(if shift { (b'|' as u16, b'|') } else { (b'\\' as u16, b'\\') }),
        0x33 => Some(if shift { (b':' as u16, b':') } else { (b';' as u16, b';') }),
        0x34 => Some(if shift { (b'"' as u16, b'"') } else { (b'\'' as u16, b'\'') }),
        0x35 => Some(if shift { (b'~' as u16, b'~') } else { (b'`' as u16, b'`') }),
        0x36 => Some(if shift { (b'<' as u16, b'<') } else { (b',' as u16, b',') }),
        0x37 => Some(if shift { (b'>' as u16, b'>') } else { (b'.' as u16, b'.') }),
        0x38 => Some(if shift { (b'?' as u16, b'?') } else { (b'/' as u16, b'/') }),
        0x39 => Some((KEY_CAPSLOCK, 0)),
        0x3A => Some((KEY_F1, 0)),
        0x3B => Some((KEY_F2, 0)),
        0x3C => Some((KEY_F3, 0)),
        0x3D => Some((KEY_F4, 0)),
        0x3E => Some((KEY_F5, 0)),
        0x3F => Some((KEY_F6, 0)),
        0x40 => Some((KEY_F7, 0)),
        0x41 => Some((KEY_F8, 0)),
        0x42 => Some((KEY_F9, 0)),
        0x43 => Some((KEY_F10, 0)),
        0x44 => Some((KEY_F11, 0)),
        0x45 => Some((KEY_F12, 0)),
        0x46 => Some((KEY_PRINTSCREEN, 0)),
        0x47 => Some((KEY_SCROLLLOCK, 0)),
        0x48 => Some((KEY_PAUSE, 0)),
        0x49 => Some((KEY_INSERT, 0)),
        0x4A => Some((KEY_HOME, 0)),
        0x4B => Some((KEY_PGUP, 0)),
        0x4C => Some((KEY_DELETE, 0)),
        0x4D => Some((KEY_END, 0)),
        0x4E => Some((KEY_PGDN, 0)),
        0x4F => Some((KEY_RIGHT, 0)),
        0x50 => Some((KEY_LEFT, 0)),
        0x51 => Some((KEY_DOWN, 0)),
        0x52 => Some((KEY_UP, 0)),
        0x53 => Some((KEY_NUMLOCK, 0)),
        0x54 => Some((KEY_KP_DIVIDE, b'/')),
        0x55 => Some((KEY_KP_MULTIPLY, b'*')),
        0x56 => Some((KEY_KP_SUBTRACT, b'-')),
        0x57 => Some((KEY_KP_ADD, b'+')),
        0x58 => Some((KEY_KP_ENTER, b'\n')),
        0x59 => Some((KEY_KP_1, b'1')),
        0x5A => Some((KEY_KP_2, b'2')),
        0x5B => Some((KEY_KP_3, b'3')),
        0x5C => Some((KEY_KP_4, b'4')),
        0x5D => Some((KEY_KP_5, b'5')),
        0x5E => Some((KEY_KP_6, b'6')),
        0x5F => Some((KEY_KP_7, b'7')),
        0x60 => Some((KEY_KP_8, b'8')),
        0x61 => Some((KEY_KP_9, b'9')),
        0x62 => Some((KEY_KP_0, b'0')),
        0x63 => Some((KEY_KP_DECIMAL, b'.')),
        0x65 => Some((KEY_MENU, 0)),
        0xE0 => Some((KEY_LCTRL, 0)),
        0xE1 => Some((KEY_LSHIFT, 0)),
        0xE2 => Some((KEY_LALT, 0)),
        0xE3 => Some((KEY_LSUPER, 0)),
        0xE4 => Some((KEY_RCTRL, 0)),
        0xE5 => Some((KEY_RSHIFT, 0)),
        0xE6 => Some((KEY_RALT, 0)),
        0xE7 => Some((KEY_RSUPER, 0)),
        _ => None,
    }
}

/// Mapping from USB HID boot modifier byte bits `0..=7` to standalone `KEY_*` codes.
const HID_MOD_BITS: [(u8, u16); 8] = [
    (1 << 0, KEY_LCTRL),
    (1 << 1, KEY_LSHIFT),
    (1 << 2, KEY_LALT),
    (1 << 3, KEY_LSUPER),
    (1 << 4, KEY_RCTRL),
    (1 << 5, KEY_RSHIFT),
    (1 << 6, KEY_RALT),
    (1 << 7, KEY_RSUPER),
];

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

#[derive(Clone, Copy, Debug)]
struct HeldKey {
    usage: u8,
    code: u16,
    ascii: u8,
}

/// Stateful USB HID 8-byte boot keyboard report diffing engine.
#[derive(Debug, Clone, Default)]
pub struct HidKbdState {
    held: [Option<HeldKey>; 6],
    prev_mods: u8,
    caps_lock: bool,
}

impl HidKbdState {
    pub const fn new() -> Self {
        Self {
            held: [None; 6],
            prev_mods: 0,
            caps_lock: false,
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

        // 1. Emit standalone modifier key releases and presses so games (e.g. Doom Ctrl/Shift/Alt)
        // receive modifier state transitions even when no non-modifier key is pressed.
        let mod_diff = mods_raw ^ self.prev_mods;
        if mod_diff != 0 {
            for &(bit, code) in &HID_MOD_BITS {
                if (mod_diff & bit) != 0 && (mods_raw & bit) == 0 {
                    out.push(InputEvent::key(code, 0, mods, false));
                }
            }
            for &(bit, code) in &HID_MOD_BITS {
                if (mod_diff & bit) != 0 && (mods_raw & bit) != 0 {
                    out.push(InputEvent::key(code, 0, mods, true));
                }
            }
        }

        // Match releases to the original code even after Shift, Caps Lock
        // or the ordering of the report's six usages has changed.
        for key in self.held.iter().flatten() {
            if !cur.contains(&key.usage) {
                out.push(InputEvent::key(key.code, key.ascii, mods, false));
            }
        }
        let mut held = [None; 6];
        for (index, &usage) in cur.iter().enumerate() {
            if usage < 4 || cur[..index].contains(&usage) {
                continue;
            }
            if let Some(&key) = self.held.iter().flatten().find(|k| k.usage == usage) {
                held[index] = Some(key);
                continue;
            }
            if usage == 0x39 {
                self.caps_lock = !self.caps_lock;
            }
            if let Some((code, ascii)) = hid_usage_to_key(usage, shift, self.caps_lock) {
                out.push(InputEvent::key(code, ascii, mods, true));
                held[index] = Some(HeldKey { usage, code, ascii });
            }
        }
        self.held = held;
        self.prev_mods = mods_raw;
    }
}

/// Bit-level descriptor for one relative axis or button field in a HID Input report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidBitField {
    /// Bit offset from the start of the report payload (after the optional Report ID byte).
    pub bit_offset: u16,
    /// Width of the field in bits (`1..=16`).
    pub bit_size: u8,
    /// Whether values are two's-complement signed (`logical_min < 0`).
    pub signed: bool,
}

/// Decoded relative pointer/mouse report layout parsed from a USB HID Report Descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidMouseLayout {
    /// Required leading Report ID byte (`None` when the descriptor uses no Report IDs).
    pub report_id: Option<u8>,
    pub buttons_offset: u16,
    pub buttons_count: u8,
    pub x: HidBitField,
    pub y: HidBitField,
    pub wheel: Option<HidBitField>,
    pub min_report_bytes: usize,
}

#[derive(Clone, Copy, Default)]
struct HidGlobalState {
    usage_page: u16,
    logical_min: i32,
    report_size: u16,
    report_count: u16,
    report_id: Option<u8>,
}

fn hid_item_u32(data: &[u8]) -> u32 {
    let mut v = 0u32;
    for (i, &b) in data.iter().take(4).enumerate() {
        v |= (b as u32) << (i * 8);
    }
    v
}

fn hid_item_i32(data: &[u8]) -> i32 {
    match data.len() {
        0 => 0,
        1 => (data[0] as i8) as i32,
        2 => i16::from_le_bytes([data[0], data[1]]) as i32,
        _ => i32::from_le_bytes([
            data[0],
            data[1],
            *data.get(2).unwrap_or(&0),
            *data.get(3).unwrap_or(&0),
        ]),
    }
}

fn extract_bits_u32(payload: &[u8], bit_offset: u16, bit_size: u8) -> u32 {
    let size = bit_size.clamp(1, 16) as u32;
    let start = bit_offset as usize;
    let mut val = 0u32;
    for bit in 0..size {
        let abs = start + (bit as usize);
        let byte_idx = abs / 8;
        if byte_idx >= payload.len() {
            break;
        }
        if ((payload[byte_idx] >> (abs % 8)) & 1) != 0 {
            val |= 1u32 << bit;
        }
    }
    val
}

fn extract_bits_i16(payload: &[u8], field: HidBitField) -> i16 {
    let size = field.bit_size.clamp(1, 16);
    let raw = extract_bits_u32(payload, field.bit_offset, size);
    if field.signed && size < 32 {
        let sign_bit = 1u32 << (size - 1);
        let signed = if (raw & sign_bit) != 0 {
            (raw | !((1u32 << size) - 1)) as i32
        } else {
            raw as i32
        };
        signed.clamp(i16::MIN as i32, i16::MAX as i32) as i16
    } else {
        (raw as i32).clamp(i16::MIN as i32, i16::MAX as i32) as i16
    }
}

impl HidMouseLayout {
    /// Standard 3-byte USB HID Boot Mouse layout (`[buttons, dx: i8, dy: i8]`, no wheel).
    pub const fn boot_mouse_3b() -> Self {
        Self {
            report_id: None,
            buttons_offset: 0,
            buttons_count: 3,
            x: HidBitField {
                bit_offset: 8,
                bit_size: 8,
                signed: true,
            },
            y: HidBitField {
                bit_offset: 16,
                bit_size: 8,
                signed: true,
            },
            wheel: None,
            min_report_bytes: 3,
        }
    }

    /// Standard 4-byte mouse layout (`[buttons, dx: i8, dy: i8, wheel: i8]`).
    pub const fn boot_mouse_4b() -> Self {
        Self {
            report_id: None,
            buttons_offset: 0,
            buttons_count: 3,
            x: HidBitField {
                bit_offset: 8,
                bit_size: 8,
                signed: true,
            },
            y: HidBitField {
                bit_offset: 16,
                bit_size: 8,
                signed: true,
            },
            wheel: Some(HidBitField {
                bit_offset: 24,
                bit_size: 8,
                signed: true,
            }),
            min_report_bytes: 3,
        }
    }

    /// Parse a USB HID 1.11 Report Descriptor (`GET_DESCRIPTOR(0x22)`) and extract the exact
    /// relative mouse report layout (Report ID, buttons, 8/12/16-bit signed X/Y, and Wheel).
    pub fn parse_report_desc(rdesc: &[u8]) -> Option<Self> {
        let mut g = HidGlobalState::default();
        let mut g_stack: Vec<HidGlobalState> = Vec::new();
        let mut local_usages: Vec<u32> = Vec::new();
        let mut usage_min: Option<u32> = None;
        let mut usage_max: Option<u32> = None;

        // Track bit offsets independently per Report ID (`0` represents no Report ID).
        let mut bit_offsets: Vec<(u8, u16)> = Vec::new();
        let mut mouse_rid: Option<u8> = None;
        let mut in_mouse_app = false;
        let mut coll_depth = 0u16;
        let mut mouse_coll_depth = 0u16;

        let mut buttons: Option<(u8, u16, u8)> = None;
        let mut x_field: Option<(u8, HidBitField)> = None;
        let mut y_field: Option<(u8, HidBitField)> = None;
        let mut wheel_field: Option<(u8, HidBitField)> = None;

        let mut i = 0usize;
        while i < rdesc.len() {
            let hdr = rdesc[i];
            if hdr == 0xFE {
                // Long item: [0xFE, bDataSize, bLongItemTag, data...]
                if i + 3 > rdesc.len() {
                    break;
                }
                let dlen = rdesc[i + 1] as usize;
                i = i.saturating_add(3 + dlen);
                continue;
            }
            let size = match hdr & 0x03 {
                0 => 0usize,
                1 => 1,
                2 => 2,
                _ => 4,
            };
            let item_type = (hdr >> 2) & 0x03;
            let tag = (hdr >> 4) & 0x0F;
            if i + 1 + size > rdesc.len() {
                break;
            }
            let data = &rdesc[i + 1..i + 1 + size];
            i += 1 + size;

            match item_type {
                1 => {
                    // Global items
                    match tag {
                        0x0 => g.usage_page = hid_item_u32(data) as u16,
                        0x1 => g.logical_min = hid_item_i32(data),
                        0x7 => g.report_size = (hid_item_u32(data) as u16).min(64),
                        0x8 => {
                            let rid = hid_item_u32(data) as u8;
                            if rid != 0 {
                                g.report_id = Some(rid);
                            }
                        }
                        0x9 => g.report_count = (hid_item_u32(data) as u16).min(256),
                        0xA => {
                            if g_stack.len() < 8 {
                                g_stack.push(g);
                            }
                        }
                        0xB => {
                            if let Some(prev) = g_stack.pop() {
                                g = prev;
                            }
                        }
                        _ => {}
                    }
                }
                2 => {
                    // Local items
                    let full_usage = |raw: u32, page: u16| -> u32 {
                        if data.len() == 4 {
                            raw
                        } else {
                            ((page as u32) << 16) | (raw & 0xFFFF)
                        }
                    };
                    match tag {
                        0x0 => {
                            if local_usages.len() < 64 {
                                local_usages.push(full_usage(hid_item_u32(data), g.usage_page));
                            }
                        }
                        0x1 => usage_min = Some(full_usage(hid_item_u32(data), g.usage_page)),
                        0x2 => usage_max = Some(full_usage(hid_item_u32(data), g.usage_page)),
                        _ => {}
                    }
                }
                0 => {
                    // Main items
                    match tag {
                        0xA => {
                            // Collection
                            let coll_type = hid_item_u32(data);
                            coll_depth = coll_depth.saturating_add(1);
                            if coll_type == 1 && !in_mouse_app {
                                // Application Collection: check for Generic Desktop Mouse (0x0001_0002)
                                // or Pointer (0x0001_0001).
                                let is_mouse = local_usages
                                    .iter()
                                    .any(|&u| u == 0x0001_0002 || u == 0x0001_0001);
                                if is_mouse {
                                    in_mouse_app = true;
                                    mouse_coll_depth = coll_depth;
                                }
                            }
                        }
                        0xC => {
                            // End Collection
                            if in_mouse_app && coll_depth == mouse_coll_depth {
                                in_mouse_app = false;
                            }
                            coll_depth = coll_depth.saturating_sub(1);
                        }
                        0x8 => {
                            // Input item
                            let flags = hid_item_u32(data);
                            let is_const = (flags & 0x01) != 0;
                            let is_var = (flags & 0x02) != 0;
                            let is_rel = (flags & 0x04) != 0;
                            let rid_key = g.report_id.unwrap_or(0);
                            let cur_off = match bit_offsets.iter_mut().find(|(k, _)| *k == rid_key) {
                                Some((_, off)) => off,
                                None => {
                                    bit_offsets.push((rid_key, 0));
                                    &mut bit_offsets.last_mut()?.1
                                }
                            };
                            let start_bit = *cur_off;
                            let total_bits = g.report_size.saturating_mul(g.report_count);
                            *cur_off = cur_off.saturating_add(total_bits);

                            if in_mouse_app && !is_const && is_var && g.report_size > 0 && g.report_count > 0 {
                                // Resolve usage list for each field index `idx in 0..report_count`.
                                let mut usages: Vec<u32> = Vec::new();
                                if !local_usages.is_empty() {
                                    usages.extend_from_slice(&local_usages);
                                } else if let (Some(umin), Some(umax)) = (usage_min, usage_max) {
                                    if umax >= umin {
                                        let span = (umax - umin).min(31);
                                        for d in 0..=span {
                                            usages.push(umin + d);
                                        }
                                    }
                                }

                                // Check Button page (`0x09`) fields.
                                if buttons.is_none()
                                    && g.report_size == 1
                                    && (g.usage_page == 0x09
                                        || usages.first().is_some_and(|u| (u >> 16) == 0x09))
                                {
                                    buttons = Some((
                                        rid_key,
                                        start_bit,
                                        (g.report_count as u8).clamp(1, 8),
                                    ));
                                    if mouse_rid.is_none() && rid_key != 0 {
                                        mouse_rid = Some(rid_key);
                                    }
                                }

                                // Check Relative X (0x01:0x30), Y (0x01:0x31), Wheel (0x01:0x38).
                                if is_rel && g.report_size <= 16 {
                                    let signed = g.logical_min < 0;
                                    for idx in 0..(g.report_count as usize) {
                                        let u = if idx < usages.len() {
                                            usages[idx]
                                        } else if let Some(&last) = usages.last() {
                                            last
                                        } else {
                                            0
                                        };
                                        let bit_pos = start_bit
                                            .saturating_add((idx as u16).saturating_mul(g.report_size));
                                        let fld = HidBitField {
                                            bit_offset: bit_pos,
                                            bit_size: g.report_size as u8,
                                            signed,
                                        };
                                        match u {
                                            0x0001_0030 if x_field.is_none() => {
                                                x_field = Some((rid_key, fld));
                                                if mouse_rid.is_none() && rid_key != 0 {
                                                    mouse_rid = Some(rid_key);
                                                }
                                            }
                                            0x0001_0031 if y_field.is_none() => {
                                                y_field = Some((rid_key, fld));
                                            }
                                            0x0001_0038 if wheel_field.is_none() => {
                                                wheel_field = Some((rid_key, fld));
                                            }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                    // Main items clear all Local state per HID 1.11 §6.2.2.8.
                    local_usages.clear();
                    usage_min = None;
                    usage_max = None;
                }
                _ => {}
            }
        }

        let (x_rid, x) = x_field?;
        let (y_rid, y) = y_field?;
        if x_rid != y_rid {
            return None;
        }
        let target_rid = x_rid;
        let (buttons_offset, buttons_count) = match buttons {
            Some((rid, off, cnt)) if rid == target_rid => (off, cnt),
            _ => (0, 0),
        };
        let wheel = wheel_field.and_then(|(rid, fld)| if rid == target_rid { Some(fld) } else { None });
        let max_bit = (x.bit_offset as usize + x.bit_size as usize)
            .max(y.bit_offset as usize + y.bit_size as usize)
            .max(buttons_offset as usize + buttons_count as usize);
        let id_bytes = if target_rid != 0 { 1 } else { 0 };
        let min_report_bytes = id_bytes + max_bit.div_ceil(8);
        Some(Self {
            report_id: if target_rid != 0 { Some(target_rid) } else { None },
            buttons_offset,
            buttons_count,
            x,
            y,
            wheel,
            min_report_bytes,
        })
    }

    /// Decode one raw Interrupt IN HID mouse report using this exact bitfield layout.
    pub fn decode(&self, report: &[u8], out: &mut Vec<InputEvent>) {
        if report.len() < self.min_report_bytes {
            return;
        }
        let payload = if let Some(expected_rid) = self.report_id {
            if report[0] != expected_rid {
                return;
            }
            &report[1..]
        } else {
            report
        };
        let buttons = if self.buttons_count > 0 {
            (extract_bits_u32(payload, self.buttons_offset, self.buttons_count.min(3)) & 0x07) as u8
        } else {
            0
        };
        let dx = extract_bits_i16(payload, self.x);
        let dy = extract_bits_i16(payload, self.y);
        out.push(InputEvent::mouse_move(dx, dy, buttons));
        if let Some(wf) = self.wheel {
            let needed = ((wf.bit_offset as usize) + (wf.bit_size as usize)).div_ceil(8);
            if payload.len() >= needed {
                let wheel = extract_bits_i16(payload, wf);
                if wheel != 0 {
                    out.push(InputEvent::mouse_scroll(wheel, buttons));
                }
            }
        }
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
                    hid_report_desc_len: 65,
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
                    hid_report_desc_len: 299,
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
    fn releases_keep_press_codes_across_modifiers_locks_and_slot_changes() {
        let mut kbd = HidKbdState::new();
        let mut events = Vec::new();
        // Press Shift+A and release Shift while A remains held.
        kbd.feed_report(&[2, 0, 4, 0, 0, 0, 0, 0], &mut events);
        kbd.feed_report(&[0, 0, 0, 4, 0, 0, 0, 0], &mut events);
        assert_eq!(events.len(), 3);
        assert_eq!(events[1].code, b'A' as u16);
        events.clear();
        kbd.feed_report(&[0; 8], &mut events);
        assert_eq!(events, [InputEvent::key(b'A' as u16, b'A', 0, false)]);

        // Toggle Caps Lock while b is held, then release only b.
        events.clear();
        kbd.feed_report(&[0, 0, 5, 0, 0, 0, 0, 0], &mut events);
        kbd.feed_report(&[0, 0, 0x39, 5, 0, 0, 0, 0], &mut events);
        assert_eq!(events.len(), 2);
        events.clear();
        kbd.feed_report(&[0, 0, 0x39, 0, 0, 0, 0, 0], &mut events);
        assert_eq!(events, [InputEvent::key(b'b' as u16, b'b', 0, false)]);
    }

    #[test]
    fn test_hid_kbd_and_mouse_report_decoding() {
        let mut kbd = HidKbdState::new();
        let mut evs = Vec::new();
        // Press Ctrl+C (mod 0x01, key 'c' = 0x06) -> emits KEY_LCTRL press + 'c' press.
        kbd.feed_report(&[0x01, 0, 0x06, 0, 0, 0, 0, 0], &mut evs);
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].code, KEY_LCTRL);
        assert!(evs[0].is_pressed() && evs[0].ctrl() && evs[0].is_modifier());
        assert_eq!(evs[1].kind, INPUT_KEY);
        assert!(evs[1].is_pressed() && evs[1].ctrl() && evs[1].ascii() == b'c');

        // Release Ctrl and 'c', press Up arrow (0x52) -> LCTRL release, 'c' release, Up press.
        evs.clear();
        kbd.feed_report(&[0x00, 0, 0x52, 0, 0, 0, 0, 0], &mut evs);
        assert_eq!(evs.len(), 3);
        assert_eq!(evs[0].code, KEY_LCTRL);
        assert!(!evs[0].is_pressed());
        assert!(!evs[1].is_pressed());
        assert_eq!(evs[2].code, KEY_UP);
        assert!(evs[2].is_pressed());

        // Standalone Right Ctrl + F11 + F12 + Pause + Numpad '+' decode.
        evs.clear();
        kbd.feed_report(&[0x10, 0, 0x44, 0x45, 0x48, 0x57, 0, 0], &mut evs);
        assert!(evs.iter().any(|e| e.code == KEY_RCTRL && e.is_pressed()));
        assert!(evs.iter().any(|e| e.code == KEY_F11 && e.is_pressed()));
        assert!(evs.iter().any(|e| e.code == KEY_F12 && e.is_pressed()));
        assert!(evs.iter().any(|e| e.code == KEY_PAUSE && e.is_pressed()));
        assert!(evs.iter().any(|e| e.code == KEY_KP_ADD && e.ascii() == b'+' && e.is_pressed()));

        // Mouse report with left button, dx=-5, dy=+7, wheel=-1.
        evs.clear();
        decode_hid_mouse_report(&[MOUSE_BTN_LEFT, (-5i8) as u8, 7, (-1i8) as u8], &mut evs);
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].kind, INPUT_MOUSE_MOVE);
        assert_eq!((evs[0].dx, evs[0].dy, evs[0].flags), (-5, 7, MOUSE_BTN_LEFT));
        assert_eq!(evs[1].kind, INPUT_MOUSE_SCROLL);
        assert_eq!(evs[1].dy, -1);
    }

    #[test]
    fn test_hid_mouse_report_desc_16bit_xy_no_spurious_scroll() {
        // Gaming/high-DPI USB mouse descriptor: Report ID 1, 16-bit buttons, 16-bit signed X/Y, 8-bit wheel.
        // Without a report descriptor parser, byte 3 (x_hi or y_lo) was misdecoded as a scroll wheel.
        let rdesc: &[u8] = &[
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x02, // Usage (Mouse)
            0xA1, 0x01, // Collection (Application)
            0x85, 0x01, //   Report ID (1)
            0x09, 0x01, //   Usage (Pointer)
            0xA1, 0x00, //   Collection (Physical)
            0x05, 0x09, //     Usage Page (Button)
            0x19, 0x01, //     Usage Minimum (1)
            0x29, 0x10, //     Usage Maximum (16)
            0x15, 0x00, //     Logical Minimum (0)
            0x25, 0x01, //     Logical Maximum (1)
            0x75, 0x01, //     Report Size (1)
            0x95, 0x10, //     Report Count (16)
            0x81, 0x02, //     Input (Data,Var,Abs)
            0x05, 0x01, //     Usage Page (Generic Desktop)
            0x09, 0x30, //     Usage (X)
            0x09, 0x31, //     Usage (Y)
            0x16, 0x01, 0x80, // Logical Minimum (-32767)
            0x26, 0xFF, 0x7F, // Logical Maximum (32767)
            0x75, 0x10, //     Report Size (16)
            0x95, 0x02, //     Report Count (2)
            0x81, 0x06, //     Input (Data,Var,Rel)
            0x09, 0x38, //     Usage (Wheel)
            0x15, 0x81, //     Logical Minimum (-127)
            0x25, 0x7F, //     Logical Maximum (127)
            0x75, 0x08, //     Report Size (8)
            0x95, 0x01, //     Report Count (1)
            0x81, 0x06, //     Input (Data,Var,Rel)
            0xC0,       //   End Collection
            0xC0,       // End Collection
        ];
        let layout = HidMouseLayout::parse_report_desc(rdesc).expect("parse 16-bit mouse rdesc");
        assert_eq!(layout.report_id, Some(1));
        assert_eq!(layout.buttons_offset, 0);
        assert_eq!(layout.x.bit_offset, 16);
        assert_eq!(layout.x.bit_size, 16);
        assert_eq!(layout.y.bit_offset, 32);
        assert_eq!(layout.y.bit_size, 16);
        assert_eq!(layout.wheel.map(|w| (w.bit_offset, w.bit_size)), Some((48, 8)));

        // Move dx=-300, dy=+45, wheel=0 (non-zero high bytes on dx and dy).
        let mut evs = Vec::new();
        let dx_b = (-300i16).to_le_bytes();
        let dy_b = 45i16.to_le_bytes();
        layout.decode(&[0x01, MOUSE_BTN_LEFT, 0x00, dx_b[0], dx_b[1], dy_b[0], dy_b[1], 0x00], &mut evs);
        assert_eq!(evs.len(), 1, "moving mouse must not emit spurious scroll events");
        assert_eq!(evs[0].kind, INPUT_MOUSE_MOVE);
        assert_eq!((evs[0].dx, evs[0].dy, evs[0].flags), (-300, 45, MOUSE_BTN_LEFT));

        // Actual wheel scroll (+1).
        evs.clear();
        layout.decode(&[0x01, 0x00, 0x00, 0, 0, 0, 0, 1], &mut evs);
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[1].kind, INPUT_MOUSE_SCROLL);
        assert_eq!(evs[1].dy, 1);

        // Wrong Report ID (e.g. consumer control report ID 2 on same interface) is ignored.
        evs.clear();
        layout.decode(&[0x02, 0xE9, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], &mut evs);
        assert!(evs.is_empty());
    }

    #[test]
    fn test_hid_mouse_report_desc_12bit_packed_xy() {
        // Common wireless/Logitech 12-bit packed X/Y descriptor: [btns:8, x:12, y:12, wheel:8].
        let rdesc: &[u8] = &[
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00,
            0x05, 0x09, 0x19, 0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01,
            0x75, 0x01, 0x95, 0x05, 0x81, 0x02,
            0x75, 0x03, 0x95, 0x01, 0x81, 0x03, // 3-bit padding
            0x05, 0x01, 0x09, 0x30, 0x09, 0x31,
            0x16, 0x01, 0xF8, 0x26, 0xFF, 0x07, // -2047..2047
            0x75, 0x0C, 0x95, 0x02, 0x81, 0x06, // 12-bit X, 12-bit Y
            0x09, 0x38, 0x15, 0x81, 0x25, 0x7F,
            0x75, 0x08, 0x95, 0x01, 0x81, 0x06, // 8-bit wheel
            0xC0, 0xC0,
        ];
        let layout = HidMouseLayout::parse_report_desc(rdesc).expect("parse 12-bit mouse rdesc");
        assert_eq!(layout.report_id, None);
        assert_eq!((layout.x.bit_offset, layout.x.bit_size), (8, 12));
        assert_eq!((layout.y.bit_offset, layout.y.bit_size), (20, 12));
        assert_eq!(layout.wheel.map(|w| (w.bit_offset, w.bit_size)), Some((32, 8)));

        // Encode dx = -12 (0xFF4), dy = +34 (0x022), wheel = 0:
        // byte 1 = 0xF4, byte 2 = (0x2 << 4) | 0xF = 0x2F, byte 3 = 0x02, byte 4 = 0x00.
        let mut evs = Vec::new();
        layout.decode(&[0x00, 0xF4, 0x2F, 0x02, 0x00], &mut evs);
        assert_eq!(evs.len(), 1, "12-bit Y high byte must not trigger scroll");
        assert_eq!((evs[0].dx, evs[0].dy), (-12, 34));
    }
}
