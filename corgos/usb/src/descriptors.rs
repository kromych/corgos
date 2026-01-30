//! Standard USB 2.0 / 3.2 descriptor structures & setup packets (`no_std`).

pub const USB_DESC_DEVICE: u8 = 1;
pub const USB_DESC_CONFIG: u8 = 2;
pub const USB_DESC_STRING: u8 = 3;
pub const USB_DESC_INTERFACE: u8 = 4;
pub const USB_DESC_ENDPOINT: u8 = 5;
pub const USB_DESC_SS_EP_COMPANION: u8 = 48;

pub const USB_CLASS_HID: u8 = 0x03;
pub const USB_CLASS_MASS_STORAGE: u8 = 0x08;
pub const USB_CLASS_HUB: u8 = 0x09;
pub const USB_CLASS_CDC_DATA: u8 = 0x0A;
pub const USB_CLASS_DIAGNOSTIC: u8 = 0xDC;

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsbSetupPacket {
    pub bm_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub w_length: u16,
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
