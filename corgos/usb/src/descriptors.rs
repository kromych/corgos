//! Standard USB 2.0 / 3.2 descriptor structures, safe byte parsers, and setup packets (`no_std`).
//!
//! Parses device, configuration, interface, endpoint, CDC Ethernet functional, and UTF-16LE
//! string descriptors without unsafe casts, and constructs control-transfer setup packets
//! for enumeration, Mass Storage BOT, CDC-ECM/NCM, and vendor-specific USB NICs.
//!
//! Limitations: string decoding truncates non-ASCII UTF-16 code units to `?` and ignores
//! composite Interface Association Descriptors (IAD).

#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;

pub const USB_DESC_DEVICE: u8 = 1;
pub const USB_DESC_CONFIG: u8 = 2;
pub const USB_DESC_STRING: u8 = 3;
pub const USB_DESC_INTERFACE: u8 = 4;
pub const USB_DESC_ENDPOINT: u8 = 5;
pub const USB_DESC_HID: u8 = 0x21;
pub const USB_DESC_HID_REPORT: u8 = 0x22;
pub const USB_DESC_CS_INTERFACE: u8 = 0x24;
pub const USB_DESC_SS_EP_COMPANION: u8 = 48;

pub const USB_CLASS_CDC: u8 = 0x02;
pub const USB_CLASS_HID: u8 = 0x03;
pub const USB_CLASS_MASS_STORAGE: u8 = 0x08;
pub const USB_CLASS_HUB: u8 = 0x09;
pub const USB_CLASS_CDC_DATA: u8 = 0x0A;
pub const USB_CLASS_DIAGNOSTIC: u8 = 0xDC;
pub const USB_CLASS_VENDOR: u8 = 0xFF;

pub const USB_CDC_SUBCLASS_ECM: u8 = 0x06;
pub const USB_CDC_SUBCLASS_NCM: u8 = 0x0D;
pub const USB_CDC_FUNC_ETHERNET: u8 = 0x0F;

pub const USB_MSC_SUBCLASS_SCSI: u8 = 0x06;
pub const USB_MSC_PROTO_BOT: u8 = 0x50;

pub const USB_EP_TYPE_MASK: u8 = 0x03;
pub const USB_EP_TYPE_CONTROL: u8 = 0;
pub const USB_EP_TYPE_ISOCH: u8 = 1;
pub const USB_EP_TYPE_BULK: u8 = 2;
pub const USB_EP_TYPE_INTERRUPT: u8 = 3;

pub const USB_REQ_GET_STATUS: u8 = 0x00;
pub const USB_REQ_CLEAR_FEATURE: u8 = 0x01;
pub const USB_REQ_GET_DESCRIPTOR: u8 = 0x06;
pub const USB_REQ_SET_CONFIGURATION: u8 = 0x09;
pub const USB_REQ_SET_INTERFACE: u8 = 0x0B;

pub const CDC_REQ_SET_ETHERNET_PACKET_FILTER: u8 = 0x43;
pub const MSC_REQ_BULK_ONLY_RESET: u8 = 0xFF;
pub const MSC_REQ_GET_MAX_LUN: u8 = 0xFE;

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsbSetupPacket {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub w_length: u16,
}

impl UsbSetupPacket {
    /// Encode the 8-byte setup packet as a little-endian `u64` for xHCI Setup Stage TRB `param`.
    pub const fn to_u64_le(&self) -> u64 {
        let b0 = self.bm_request_type as u64;
        let b1 = (self.b_request as u64) << 8;
        let b2 = (self.w_value as u64) << 16;
        let b4 = (self.w_index as u64) << 32;
        let b6 = (self.w_length as u64) << 48;
        b0 | b1 | b2 | b4 | b6
    }

    pub const fn is_dir_in(&self) -> bool {
        (self.bm_request_type & 0x80) != 0
    }

    pub const fn get_device_desc(len: u16) -> Self {
        Self {
            bm_request_type: 0x80,
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: (USB_DESC_DEVICE as u16) << 8,
            w_index: 0,
            w_length: len,
        }
    }

    pub const fn get_config_desc(config_index: u8, len: u16) -> Self {
        Self {
            bm_request_type: 0x80,
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: ((USB_DESC_CONFIG as u16) << 8) | (config_index as u16),
            w_index: 0,
            w_length: len,
        }
    }

    pub const fn get_string_desc(str_index: u8, lang_id: u16, len: u16) -> Self {
        Self {
            bm_request_type: 0x80,
            b_request: USB_REQ_GET_DESCRIPTOR,
            w_value: ((USB_DESC_STRING as u16) << 8) | (str_index as u16),
            w_index: lang_id,
            w_length: len,
        }
    }

    pub const fn set_configuration(config_value: u8) -> Self {
        Self {
            bm_request_type: 0x00,
            b_request: USB_REQ_SET_CONFIGURATION,
            w_value: config_value as u16,
            w_index: 0,
            w_length: 0,
        }
    }

    pub const fn set_interface(iface_num: u8, alt_setting: u8) -> Self {
        Self {
            bm_request_type: 0x01,
            b_request: USB_REQ_SET_INTERFACE,
            w_value: alt_setting as u16,
            w_index: iface_num as u16,
            w_length: 0,
        }
    }

    pub const fn clear_endpoint_halt(ep_addr: u8) -> Self {
        Self {
            bm_request_type: 0x02,
            b_request: USB_REQ_CLEAR_FEATURE,
            w_value: 0, // ENDPOINT_HALT
            w_index: ep_addr as u16,
            w_length: 0,
        }
    }

    pub const fn cdc_set_packet_filter(ctrl_iface: u8, filter: u16) -> Self {
        Self {
            bm_request_type: 0x21, // Host-to-device | Class | Interface
            b_request: CDC_REQ_SET_ETHERNET_PACKET_FILTER,
            w_value: filter,
            w_index: ctrl_iface as u16,
            w_length: 0,
        }
    }

    pub const fn msc_bulk_only_reset(iface_num: u8) -> Self {
        Self {
            bm_request_type: 0x21,
            b_request: MSC_REQ_BULK_ONLY_RESET,
            w_value: 0,
            w_index: iface_num as u16,
            w_length: 0,
        }
    }

    pub const fn msc_get_max_lun(iface_num: u8) -> Self {
        Self {
            bm_request_type: 0xA1,
            b_request: MSC_REQ_GET_MAX_LUN,
            w_value: 0,
            w_index: iface_num as u16,
            w_length: 1,
        }
    }

    pub const fn vendor_read(b_request: u8, w_value: u16, w_index: u16, w_length: u16) -> Self {
        Self {
            bm_request_type: 0xC0,
            b_request,
            w_value,
            w_index,
            w_length,
        }
    }

    pub const fn vendor_write(b_request: u8, w_value: u16, w_index: u16, w_length: u16) -> Self {
        Self {
            bm_request_type: 0x40,
            b_request,
            w_value,
            w_index,
            w_length,
        }
    }
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsbDeviceDescriptor {
    pub b_length: u8,
    pub b_descriptor_type: u8,
    pub bcd_usb: u16,
    pub b_device_class: u8,
    pub b_device_sub_class: u8,
    pub b_device_protocol: u8,
    pub b_max_packet_size0: u8,
    pub id_vendor: u16,
    pub id_product: u16,
    pub bcd_device: u16,
    pub i_manufacturer: u8,
    pub i_product: u8,
    pub i_serial_number: u8,
    pub b_num_configurations: u8,
}

impl UsbDeviceDescriptor {
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < 18 || raw[0] < 18 || raw[1] != USB_DESC_DEVICE {
            return None;
        }
        Some(Self {
            b_length: raw[0],
            b_descriptor_type: raw[1],
            bcd_usb: u16::from_le_bytes([raw[2], raw[3]]),
            b_device_class: raw[4],
            b_device_sub_class: raw[5],
            b_device_protocol: raw[6],
            b_max_packet_size0: raw[7],
            id_vendor: u16::from_le_bytes([raw[8], raw[9]]),
            id_product: u16::from_le_bytes([raw[10], raw[11]]),
            bcd_device: u16::from_le_bytes([raw[12], raw[13]]),
            i_manufacturer: raw[14],
            i_product: raw[15],
            i_serial_number: raw[16],
            b_num_configurations: raw[17],
        })
    }
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsbEndpointDescriptor {
    pub b_length: u8,
    pub b_descriptor_type: u8,
    pub b_endpoint_address: u8,
    pub bm_attributes: u8,
    pub w_max_packet_size: u16,
    pub b_interval: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub addr: u8,
    pub ep_num: u8,
    pub is_in: bool,
    pub transfer_type: u8,
    pub max_packet_size: u16,
    pub interval: u8,
    pub max_burst: u8,
}

impl ParsedEndpoint {
    /// xHCI Device Context Index (`DCI`): `ep_num * 2 + (1 if IN else 0)`.
    pub const fn xhci_dci(&self) -> u8 {
        self.ep_num * 2 + if self.is_in { 1 } else { 0 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CdcEthernetDesc {
    pub mac_str_index: u8,
    pub max_segment_size: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedInterface {
    pub number: u8,
    pub alt_setting: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub endpoints: Vec<ParsedEndpoint>,
    pub cdc_ethernet: Option<CdcEthernetDesc>,
    pub hid_report_desc_len: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedConfig {
    pub config_value: u8,
    pub total_length: u16,
    pub interfaces: Vec<ParsedInterface>,
}

/// Bounds-checked parser for a USB Configuration Descriptor bundle (header + interfaces + endpoints + CDC functional descriptors).
pub fn parse_config_descriptor(raw: &[u8]) -> Option<ParsedConfig> {
    if raw.len() < 9 || raw[0] < 9 || raw[1] != USB_DESC_CONFIG {
        return None;
    }
    let total_length = u16::from_le_bytes([raw[2], raw[3]]);
    let config_value = raw[5];
    let limit = (total_length as usize).min(raw.len());

    let mut interfaces: Vec<ParsedInterface> = Vec::new();
    let mut off = raw[0] as usize;
    while off + 2 <= limit {
        let len = raw[off] as usize;
        let dtype = raw[off + 1];
        if len < 2 || off + len > limit {
            break;
        }
        let body = &raw[off..off + len];
        match dtype {
            USB_DESC_INTERFACE if len >= 9 => {
                interfaces.push(ParsedInterface {
                    number: body[2],
                    alt_setting: body[3],
                    class: body[5],
                    subclass: body[6],
                    protocol: body[7],
                    endpoints: Vec::new(),
                    cdc_ethernet: None,
                    hid_report_desc_len: 0,
                });
            }
            USB_DESC_ENDPOINT if len >= 7 => {
                if let Some(iface) = interfaces.last_mut() {
                    let addr = body[2];
                    let attrs = body[3];
                    let mps = u16::from_le_bytes([body[4], body[5]]) & 0x07FF;
                    iface.endpoints.push(ParsedEndpoint {
                        addr,
                        ep_num: addr & 0x0F,
                        is_in: (addr & 0x80) != 0,
                        transfer_type: attrs & USB_EP_TYPE_MASK,
                        max_packet_size: mps,
                        interval: body[6],
                        max_burst: 0,
                    });
                }
            }
            USB_DESC_SS_EP_COMPANION if len >= 6 => {
                if let Some(ep) = interfaces.last_mut().and_then(|i| i.endpoints.last_mut()) {
                    ep.max_burst = body[2];
                }
            }
            USB_DESC_HID if len >= 9 => {
                if let Some(iface) = interfaces.last_mut() {
                    let num_desc = body[5] as usize;
                    for d in 0..num_desc {
                        let base = 6 + d * 3;
                        if base + 3 > len {
                            break;
                        }
                        if body[base] == USB_DESC_HID_REPORT {
                            iface.hid_report_desc_len =
                                u16::from_le_bytes([body[base + 1], body[base + 2]]);
                            break;
                        }
                    }
                }
            }
            USB_DESC_CS_INTERFACE if len >= 13 && body[2] == USB_CDC_FUNC_ETHERNET => {
                if let Some(iface) = interfaces.last_mut() {
                    iface.cdc_ethernet = Some(CdcEthernetDesc {
                        mac_str_index: body[3],
                        max_segment_size: u16::from_le_bytes([body[8], body[9]]),
                    });
                }
            }
            _ => {}
        }
        off += len;
    }

    Some(ParsedConfig {
        config_value,
        total_length,
        interfaces,
    })
}

/// Encode an ASCII string into a USB UTF-16LE String Descriptor (type `0x03`).
/// Returns the total descriptor byte length (`2 + 2 * chars_written`).
/// Limitation: non-ASCII UTF-8 bytes are zero-extended byte-by-byte rather than decoded.
pub fn encode_usb_string_desc(s: &str, out: &mut [u8]) -> usize {
    if out.len() < 4 {
        return 0;
    }
    let max_chars = (out.len() - 2) / 2;
    let mut count = 0usize;
    for b in s.bytes().take(max_chars) {
        out[2 + count * 2] = b;
        out[2 + count * 2 + 1] = 0;
        count += 1;
    }
    let total = 2 + count * 2;
    out[0] = total as u8;
    out[1] = USB_DESC_STRING;
    total
}

/// Decode a USB UTF-16LE String Descriptor (`type == 0x03`) into an ASCII `String`.
pub fn decode_usb_string_desc(raw: &[u8]) -> String {
    if raw.len() < 2 || raw[1] != USB_DESC_STRING {
        return String::new();
    }
    let limit = (raw[0] as usize).min(raw.len());
    let mut out = String::new();
    let mut off = 2usize;
    while off + 2 <= limit {
        let ch = u16::from_le_bytes([raw[off], raw[off + 1]]);
        if ch == 0 {
            break;
        }
        if (0x20..=0x7E).contains(&ch) {
            out.push(ch as u8 as char);
        } else {
            out.push('?');
        }
        off += 2;
    }
    out
}

/// Parse a 12-hex-digit CDC Ethernet MAC string (e.g. `"525400123457"`) into 6 raw octets.
pub fn parse_mac_hex_string(s: &str) -> Option<[u8; 6]> {
    let hex: Vec<u8> = s
        .bytes()
        .filter(|b| b.is_ascii_hexdigit())
        .collect();
    if hex.len() != 12 {
        return None;
    }
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut mac = [0u8; 6];
    for i in 0..6 {
        let hi = nibble(hex[i * 2])?;
        let lo = nibble(hex[i * 2 + 1])?;
        mac[i] = (hi << 4) | lo;
    }
    Some(mac)
}

/// Encode USB String Descriptor 0 (English US language ID 0x0409).
pub fn encode_usb_langid_desc(out: &mut [u8]) -> usize {
    if out.len() < 4 {
        return 0;
    }
    out[0] = 4;
    out[1] = USB_DESC_STRING;
    out[2] = 0x09;
    out[3] = 0x04;
    4
}

pub fn usb_speed_name(speed_id: u8) -> &'static str {
    match speed_id {
        1 => "12M",
        2 => "1.5M",
        3 => "480M",
        4 => "5000M",
        5 => "10000M",
        _ => "unknown",
    }
}

pub fn usb_class_name(class: u8, subclass: u8, proto: u8) -> &'static str {
    match (class, subclass, proto) {
        (0x01, _, _) => "Audio",
        (USB_CLASS_MASS_STORAGE, USB_MSC_SUBCLASS_SCSI, USB_MSC_PROTO_BOT) => "MassStorage-SCSI",
        (USB_CLASS_MASS_STORAGE, _, _) => "MassStorage",
        (USB_CLASS_CDC, USB_CDC_SUBCLASS_ECM, _) => "CDC-ECM-NIC",
        (USB_CLASS_CDC, USB_CDC_SUBCLASS_NCM, _) => "CDC-NCM-NIC",
        (USB_CLASS_CDC, _, _) => "CDC",
        (USB_CLASS_HID, _, _) => "HID",
        (USB_CLASS_HUB, _, _) => "Hub",
        (0x0E, _, _) => "Video",
        (0xE0, 0x01, 0x01) => "Bluetooth",
        (0xE0, _, _) => "Wireless",
        (USB_CLASS_VENDOR, _, _) => "Vendor",
        _ => "Device",
    }
}
