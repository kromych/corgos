//! USB Bluetooth legacy HCI transport. Inventory is passive. Use only the
//! active configuration and alternate zero, leaving SCO and bulk serialization off.

use crate::descriptors::{
    parse_config_descriptor, ParsedEndpoint, UsbDeviceDescriptor, UsbSetupPacket, USB_DESC_CONFIG,
    USB_DESC_ENDPOINT, USB_DESC_INTERFACE, USB_EP_TYPE_BULK, USB_EP_TYPE_INTERRUPT,
    USB_EP_TYPE_ISOCH,
};
use crate::xhci_hcd::{XhciEpConfig, EP_TYPE_BULK_IN, EP_TYPE_BULK_OUT, EP_TYPE_INTR_IN};
use corgos_abi::bt_usb::{MAX_ACL, MAX_COMMAND};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ports {
    pub event: XhciEpConfig,
    pub acl_in: XhciEpConfig,
    pub acl_out: XhciEpConfig,
    interface: Option<u8>,
}

impl Ports {
    /// Device-recipient vendor requests are only safe for a dedicated radio.
    pub fn whole_device(self) -> bool {
        self.interface.is_none()
    }

    pub fn endpoints(self) -> [XhciEpConfig; 3] {
        [self.event, self.acl_in, self.acl_out]
    }

    pub fn mask(self) -> u32 {
        self.endpoints()
            .iter()
            .fold(0, |mask, ep| mask | (1 << ep.dci))
    }

    /// A single-function device uses a class request addressed to the device.
    /// A composite issues class requests only to the controller interface.
    pub fn command(self, data: &[u8]) -> Option<UsbSetupPacket> {
        if data.len() < 3 || data.len() > MAX_COMMAND || usize::from(data[2]) + 3 != data.len() {
            return None;
        }
        // Vendor commands (including firmware download) are outside this transport.
        let opcode = u16::from_le_bytes([data[0], data[1]]);
        if matches!(opcode >> 10, 0 | 0x3f) {
            return None;
        }
        Some(UsbSetupPacket {
            bm_request_type: if self.interface.is_some() { 0x21 } else { 0x20 },
            w_index: self.interface.unwrap_or_default().into(),
            w_length: data.len() as u16,
            ..UsbSetupPacket::default()
        })
    }
}

pub fn valid_acl(data: &[u8]) -> bool {
    (4..=MAX_ACL).contains(&data.len())
        && usize::from(u16::from_le_bytes([data[2], data[3]])) + 4 == data.len()
}

// The general descriptor parser salvages partial inventories. A driver that
// will submit transfers needs every endpoint and the complete configuration.
fn complete(raw: &[u8]) -> Option<()> {
    if !(9..=4096).contains(&raw.len())
        || raw[..2] != [9, USB_DESC_CONFIG]
        || usize::from(u16::from_le_bytes([raw[2], raw[3]])) != raw.len()
        || raw[4] == 0
        || raw[5] == 0
    {
        return None;
    }
    let mut rest = &raw[9..];
    let mut left = 0u8;
    while !rest.is_empty() {
        let n = usize::from(rest[0]);
        if n < 2 || n > rest.len() {
            return None;
        }
        let (d, tail) = rest.split_at(n);
        match d[1] {
            USB_DESC_CONFIG => return None,
            USB_DESC_INTERFACE => {
                if left != 0 || n != 9 {
                    return None;
                }
                left = d[4];
            }
            USB_DESC_ENDPOINT => {
                left = left.checked_sub(1)?;
                if n < 7
                    || d[2] & 0x70 != 0
                    || d[2] & 15 == 0
                    || (d[3] & 3 != USB_EP_TYPE_ISOCH && (d[3] & !3 != 0 || d[5] & 0xf8 != 0))
                {
                    return None;
                }
            }
            _ => {}
        }
        rest = tail;
    }
    (left == 0).then_some(())
}

fn ep_config(ep: &ParsedEndpoint, ep_type: u32) -> XhciEpConfig {
    XhciEpConfig {
        dci: ep.xhci_dci(),
        ep_type,
        max_packet_size: ep.max_packet_size,
        interval: ep.interval,
        max_burst: 0,
    }
}

/// USB 2 full/high speed, one interrupt IN and one bulk pair. The control
/// endpoint is EP0 on the device descriptor, never an interface endpoint.
pub fn classify(dev: &UsbDeviceDescriptor, raw: &[u8], speed: u8) -> Option<Ports> {
    match (speed, dev.b_max_packet_size0) {
        (1, 8 | 16 | 32 | 64) | (3, 64) => {}
        _ => return None,
    }
    complete(raw)?;
    let cfg = parse_config_descriptor(raw)?;
    let mut seen = [false; 256];
    let mut candidate = None;
    for iface in &cfg.interfaces {
        if iface.alt_setting != 0 {
            continue;
        }
        if core::mem::replace(&mut seen[iface.number as usize], true) {
            return None;
        }
        if (iface.class, iface.subclass, iface.protocol) == (0xe0, 1, 1)
            && iface.endpoints.len() == 3
        {
            if candidate.is_some() {
                return None;
            }
            candidate = Some(iface);
        }
    }
    let iface = candidate?;
    if seen.iter().filter(|&&v| v).count() != usize::from(raw[4])
        || cfg.interfaces.iter().any(|i| !seen[i.number as usize])
    {
        return None;
    }
    let mut event = None;
    let mut acl_in = None;
    let mut acl_out = None;
    for ep in &iface.endpoints {
        if ep.max_burst != 0
            || cfg.interfaces.iter().any(|other| {
                other.number != iface.number && other.endpoints.iter().any(|e| e.addr == ep.addr)
            })
        {
            return None;
        }
        match (ep.transfer_type, ep.is_in) {
            (USB_EP_TYPE_INTERRUPT, true) => {
                if ep.interval == 0
                    || (speed == 3 && ep.interval > 16)
                    || !(1..=if speed == 1 { 64 } else { 1024 }).contains(&ep.max_packet_size)
                {
                    return None;
                }
                event = Some(ep_config(ep, EP_TYPE_INTR_IN));
            }
            (USB_EP_TYPE_BULK, input) => {
                if !matches!(
                    (speed, ep.max_packet_size),
                    (1, 8 | 16 | 32 | 64) | (3, 512)
                ) {
                    return None;
                }
                if input {
                    acl_in = Some(ep_config(ep, EP_TYPE_BULK_IN));
                } else {
                    acl_out = Some(ep_config(ep, EP_TYPE_BULK_OUT));
                }
            }
            _ => return None,
        }
    }
    let interface = match (
        dev.b_device_class,
        dev.b_device_sub_class,
        dev.b_device_protocol,
    ) {
        (0xe0, 1, 1) if iface.number == 0 && cfg.interfaces.iter().all(|i| i.class == 0xe0) => None,
        (0xe0, 1, 1) | (0, 0, 0) | (0xef, 2, 1) => Some(iface.number),
        _ => return None,
    };
    let ports = Ports {
        event: event?,
        acl_in: acl_in?,
        acl_out: acl_out?,
        interface,
    };
    (ports.mask().count_ones() == 3).then_some(ports)
}
