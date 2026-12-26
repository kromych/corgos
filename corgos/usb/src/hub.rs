//! USB 2.0 and USB 3.2 SuperSpeed Hub Class protocol helpers (`no_std`).
//!
//! Provides Hub Descriptor (`0x29` / `0x2A`) parsing, Hub Class control request
//! builders (`GET_HUB_DESCRIPTOR`, `SET_HUB_DEPTH`, `GET_PORT_STATUS`,
//! `SET_FEATURE`, `CLEAR_FEATURE`), port status decoding, and hub interface
//! classification (Single-TT and Multi-TT).

#![forbid(unsafe_code)]

use crate::descriptors::{
    ParsedConfig, UsbDeviceDescriptor, UsbSetupPacket, USB_CLASS_HUB, USB_EP_TYPE_INTERRUPT,
};

pub const USB_DESC_HUB: u8 = 0x29;
pub const USB_DESC_SS_HUB: u8 = 0x2A;

pub const HUB_REQ_GET_STATUS: u8 = 0x00;
pub const HUB_REQ_CLEAR_FEATURE: u8 = 0x01;
pub const HUB_REQ_SET_FEATURE: u8 = 0x03;
pub const HUB_REQ_GET_DESCRIPTOR: u8 = 0x06;
pub const HUB_REQ_SET_HUB_DEPTH: u8 = 0x0C;

/// Standard USB 2.0 / 3.2 Hub Port Feature Selectors (USB 2.0 Table 11-17, USB 3.2 Table 10-16).
pub const HUB_PORT_FEAT_RESET: u16 = 4;
pub const HUB_PORT_FEAT_POWER: u16 = 8;
pub const HUB_PORT_FEAT_C_CONNECTION: u16 = 16;
pub const HUB_PORT_FEAT_C_ENABLE: u16 = 17;
pub const HUB_PORT_FEAT_C_SUSPEND: u16 = 18;
pub const HUB_PORT_FEAT_C_OVER_CURRENT: u16 = 19;
pub const HUB_PORT_FEAT_C_RESET: u16 = 20;
pub const HUB_PORT_FEAT_C_LINK_STATE: u16 = 25;
pub const HUB_PORT_FEAT_C_CONFIG_ERROR: u16 = 26;
pub const HUB_PORT_FEAT_BH_RESET: u16 = 28;
pub const HUB_PORT_FEAT_C_BH_RESET: u16 = 29;

/// `wPortStatus` bitmasks (common to USB 2.0 and USB 3.2 except bits 8..10).
pub const PORT_STAT_CONNECTION: u16 = 1 << 0;
pub const PORT_STAT_ENABLE: u16 = 1 << 1;
pub const PORT_STAT_OVER_CURRENT: u16 = 1 << 3;
pub const PORT_STAT_RESET: u16 = 1 << 4;
pub const PORT_STAT_LOW_SPEED: u16 = 1 << 9; // USB 2.0 hubs only
pub const PORT_STAT_HIGH_SPEED: u16 = 1 << 10; // USB 2.0 hubs only

/// `wPortChange` bitmasks.
pub const PORT_CHANGE_CONNECTION: u16 = 1 << 0;
pub const PORT_CHANGE_ENABLE: u16 = 1 << 1;
pub const PORT_CHANGE_SUSPEND: u16 = 1 << 2;
pub const PORT_CHANGE_OVER_CURRENT: u16 = 1 << 3;
pub const PORT_CHANGE_RESET: u16 = 1 << 4;
pub const PORT_CHANGE_BH_RESET: u16 = 1 << 5; // USB 3.2 hubs only
pub const PORT_CHANGE_LINK_STATE: u16 = 1 << 6; // USB 3.2 hubs only
pub const PORT_CHANGE_CONFIG_ERROR: u16 = 1 << 7; // USB 3.2 hubs only

/// Maximum external hub depth supported by USB 2.0/3.2 and xHCI 20-bit Route Strings.
pub const MAX_USB_HUB_DEPTH: u8 = 5;

/// Parsed USB 2.0 (`0x29`) or USB 3.2 SuperSpeed (`0x2A`) Hub Descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbHubDescriptor {
    pub num_ports: u8,
    pub characteristics: u16,
    /// Power-on to power-good delay in milliseconds (`bPwrOn2PwrGood * 2`).
    pub power_on_ms: u32,
    /// Transaction Translator Think Time (0..=3, USB 2.0 High-Speed hubs only).
    pub ttt: u8,
    pub is_superspeed: bool,
}

impl UsbHubDescriptor {
    /// Parse raw Hub Descriptor bytes returned by `GET_DESCRIPTOR(0x29)` or `GET_DESCRIPTOR(0x2A)`.
    pub fn parse(raw: &[u8], is_ss: bool) -> Option<Self> {
        let (min_len, expected_type) = if is_ss {
            (12usize, USB_DESC_SS_HUB)
        } else {
            (7usize, USB_DESC_HUB)
        };
        if raw.len() < min_len || (raw[0] as usize) < min_len || raw[1] != expected_type {
            return None;
        }
        let num_ports = raw[2].min(15);
        if num_ports == 0 {
            return None;
        }
        let characteristics = u16::from_le_bytes([raw[3], raw[4]]);
        let power_on_ms = (raw[5] as u32).saturating_mul(2);
        let ttt = if is_ss {
            0
        } else {
            ((characteristics >> 5) & 0x3) as u8
        };
        Some(Self {
            num_ports,
            characteristics,
            power_on_ms,
            ttt,
            is_superspeed: is_ss,
        })
    }
}

/// Decoded 4-byte response from Hub Class `GET_PORT_STATUS`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HubPortStatus {
    pub status: u16,
    pub change: u16,
}

impl HubPortStatus {
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < 4 {
            return None;
        }
        Some(Self {
            status: u16::from_le_bytes([raw[0], raw[1]]),
            change: u16::from_le_bytes([raw[2], raw[3]]),
        })
    }

    #[inline]
    pub const fn connected(&self) -> bool {
        (self.status & PORT_STAT_CONNECTION) != 0
    }

    #[inline]
    pub const fn enabled(&self) -> bool {
        (self.status & PORT_STAT_ENABLE) != 0
    }

    #[inline]
    pub const fn in_reset(&self) -> bool {
        (self.status & PORT_STAT_RESET) != 0
    }

    #[inline]
    pub const fn reset_changed(&self) -> bool {
        (self.change & PORT_CHANGE_RESET) != 0
    }

    /// USB 3.2 SuperSpeed Port Link State (`PLS`, `wPortStatus` bits `8:5`).
    #[inline]
    pub const fn ss_link_state(&self) -> u8 {
        ((self.status >> 5) & 0x0F) as u8
    }

    /// True if a connected SuperSpeed hub port is in `U3` (3), `SS.Inactive` (6), or
    /// `Compliance` (10) and needs a Warm Port Reset (`HUB_PORT_FEAT_BH_RESET`) to recover to `U0`.
    /// Requires `PORT_STAT_CONNECTION = 1` so an unplugged port transitioning through `SS.Inactive`
    /// disconnects instead of triggering warm resets on an empty port.
    #[inline]
    pub const fn ss_needs_warm_reset(&self) -> bool {
        self.connected() && matches!(self.ss_link_state(), 3 | 6 | 10)
    }

    /// True if a SuperSpeed hub port is actively training (`Polling=7`, `Recovery=8`, `HotReset=9`).
    #[inline]
    pub const fn ss_link_training(&self) -> bool {
        matches!(self.ss_link_state(), 7..=9)
    }

    /// Translate downstream port status bits into an xHCI Port Speed ID (`1..=5`).
    ///
    /// SuperSpeed hubs (`parent_speed >= 4`) do not reuse USB 2.0 `LOW_SPEED`/`HIGH_SPEED`
    /// bits; downstream devices operate at SuperSpeed (`4`) or SuperSpeedPlus (`5`).
    pub const fn child_speed_id(&self, parent_speed: u8) -> u8 {
        if parent_speed >= 4 {
            parent_speed
        } else if (self.status & PORT_STAT_LOW_SPEED) != 0 {
            2 // Low-Speed (1.5M)
        } else if (self.status & PORT_STAT_HIGH_SPEED) != 0 {
            3 // High-Speed (480M)
        } else {
            1 // Full-Speed (12M)
        }
    }
}

/// Matched USB Hub interface and status-change Interrupt IN endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbHubMatch {
    pub iface_num: u8,
    pub alt_setting: u8,
    pub is_mtt: bool,
    pub intr_ep_dci: Option<u8>,
    pub intr_ep_mps: u16,
    pub intr_ep_burst: u8,
    pub intr_ep_interval: u8,
}

/// Classify a USB device as a USB 2.0/3.2 Hub and select its best interface (preferring Multi-TT).
pub fn classify_usb_hub(dev: &UsbDeviceDescriptor, cfg: &ParsedConfig) -> Option<UsbHubMatch> {
    let mut best: Option<UsbHubMatch> = None;
    for iface in &cfg.interfaces {
        if iface.class != USB_CLASS_HUB {
            continue;
        }
        let intr_ep = iface
            .endpoints
            .iter()
            .find(|e| e.transfer_type == USB_EP_TYPE_INTERRUPT && e.is_in);
        let is_mtt = iface.protocol == 2;
        let cand = UsbHubMatch {
            iface_num: iface.number,
            alt_setting: iface.alt_setting,
            is_mtt,
            intr_ep_dci: intr_ep.map(|e| e.xhci_dci()),
            intr_ep_mps: intr_ep.map_or(1, |e| e.max_packet_size.max(1)),
            intr_ep_burst: intr_ep.map_or(0, |e| e.max_burst),
            intr_ep_interval: intr_ep.map_or(12, |e| e.interval),
        };
        if best.is_none() || (cand.is_mtt && !best.unwrap().is_mtt) {
            best = Some(cand);
        }
    }
    if best.is_some() {
        return best;
    }
    if dev.b_device_class == USB_CLASS_HUB {
        return Some(UsbHubMatch {
            iface_num: 0,
            alt_setting: 0,
            is_mtt: dev.b_device_protocol == 2,
            intr_ep_dci: None,
            intr_ep_mps: 1,
            intr_ep_burst: 0,
            intr_ep_interval: 12,
        });
    }
    None
}

/// Build `GET_DESCRIPTOR` for a USB 2.0 (`0x29`) or SuperSpeed (`0x2A`) Hub Descriptor.
pub const fn hub_get_descriptor(is_ss: bool, len: u16) -> UsbSetupPacket {
    let desc_type = if is_ss { USB_DESC_SS_HUB } else { USB_DESC_HUB };
    UsbSetupPacket {
        bm_request_type: 0xA0, // Device-to-host | Class | Device
        b_request: HUB_REQ_GET_DESCRIPTOR,
        w_value: (desc_type as u16) << 8,
        w_index: 0,
        w_length: len,
    }
}

/// Build `SET_HUB_DEPTH` (USB 3.2 §10.16.2.9; required on SuperSpeed hubs before port access).
pub const fn hub_set_depth(depth: u16) -> UsbSetupPacket {
    UsbSetupPacket {
        bm_request_type: 0x20, // Host-to-device | Class | Device
        b_request: HUB_REQ_SET_HUB_DEPTH,
        w_value: depth,
        w_index: 0,
        w_length: 0,
    }
}

/// Build `GET_PORT_STATUS` for 1-based downstream port `port`.
pub const fn hub_get_port_status(port: u8) -> UsbSetupPacket {
    UsbSetupPacket {
        bm_request_type: 0xA3, // Device-to-host | Class | Other (Port)
        b_request: HUB_REQ_GET_STATUS,
        w_value: 0,
        w_index: port as u16,
        w_length: 4,
    }
}

/// Build `SET_PORT_FEATURE` for 1-based downstream port `port`.
pub const fn hub_set_port_feature(port: u8, feature: u16) -> UsbSetupPacket {
    UsbSetupPacket {
        bm_request_type: 0x23, // Host-to-device | Class | Other (Port)
        b_request: HUB_REQ_SET_FEATURE,
        w_value: feature,
        w_index: port as u16,
        w_length: 0,
    }
}

/// Build `CLEAR_PORT_FEATURE` for 1-based downstream port `port`.
pub const fn hub_clear_port_feature(port: u8, feature: u16) -> UsbSetupPacket {
    UsbSetupPacket {
        bm_request_type: 0x23, // Host-to-device | Class | Other (Port)
        b_request: HUB_REQ_CLEAR_FEATURE,
        w_value: feature,
        w_index: port as u16,
        w_length: 0,
    }
}
