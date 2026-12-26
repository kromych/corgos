//! USB Ethernet NIC classifier and protocol framing (`no_std`).
//!
//! Supports three standard USB Ethernet transports:
//! - **CDC-ECM** (`0x02/0x06`, standard USB Ethernet — QEMU `-device usb-net` and Apple/USB-C adapters):
//!   raw Ethernet frames on Bulk IN / Bulk OUT endpoints.
//! - **CDC-NCM** (`0x02/0x0D`, Gigabit/2.5G USB-C Ethernet adapters):
//!   16-bit NTB framing (`NTH16` + `NDP16` datagram coalescing).
//! - **Realtek RTL8152 / RTL8153** (`0x0BDA:0x8152`, `0x0BDA:0x8153`):
//!   vendor-specific 8-byte TX descriptors, 24-byte RX descriptors (8-byte aligned),
//!   and OCP control register access (`bRequest = 0x05`).
//!
//! Limitations: CDC-NCM uses 16-bit NTB headers (NTH32/NDP32 not implemented); RTL8152
//! hardware checksum offload and VLAN tag insertion bits are left disabled in TX descriptors.

#![forbid(unsafe_code)]

use crate::descriptors::{
    ParsedConfig, UsbDeviceDescriptor, UsbSetupPacket, USB_CDC_SUBCLASS_ECM, USB_CDC_SUBCLASS_NCM,
    USB_CLASS_CDC, USB_CLASS_CDC_DATA, USB_CLASS_VENDOR, USB_EP_TYPE_BULK, USB_EP_TYPE_INTERRUPT,
};

pub const USB_VENDOR_REALTEK: u16 = 0x0BDA;
pub const USB_PROD_RTL8152: u16 = 0x8152;
pub const USB_PROD_RTL8153: u16 = 0x8153;
/// Linux CDC-ECM gadget / QEMU `-device usb-net` virtual USB NIC (no physical PHY cable).
pub const USB_VENDOR_QEMU_CDC: u16 = 0x0525;
pub const USB_PROD_QEMU_CDC: u16 = 0xA4A2;

/// CDC-ECM `SET_ETHERNET_PACKET_FILTER` bitmap: Directed | Broadcast | All-Multicast.
pub const CDC_ECM_FILTER_DEFAULT: u16 = 0x000E;
/// USB CDC 1.2 §6.3.1 `NETWORK_CONNECTION` notification code.
pub const CDC_NOTIFY_NETWORK_CONNECTION: u8 = 0x00;

/// CDC-NCM NTH16/NDP16 signatures (USB-IF NCM 1.0 §3.2).
pub const NCM_NTH16_SIGN: u32 = 0x484D_434E; // "NCMH"
pub const NCM_NDP16_NOCRC_SIGN: u32 = 0x304D_434E; // "NCM0"
pub const NCM_NDP16_CRC_SIGN: u32 = 0x314D_434E; // "NCM1"

/// Realtek RTL8152/RTL8153 OCP register constants.
pub const RTL8152_REQ_GET_REGS: u8 = 0x05;
pub const RTL8152_REQ_SET_REGS: u8 = 0x05;
pub const RTL8152_MCU_TYPE_PLA: u16 = 0x0100;
pub const RTL8152_MCU_TYPE_USB: u16 = 0x0000;
pub const RTL8152_BYTE_EN_DWORD: u16 = 0x00FF;
pub const RTL8152_PLA_PHYSTATUS: u16 = 0xE908; // PHY link status (bit 1 = LINK_STATUS)
pub const RTL8152_LINK_STATUS: u8 = 0x02;
pub const RTL8152_PLA_IDR: u16 = 0xC000; // 6-byte hardware MAC address
pub const RTL8152_TX_FS: u32 = 1 << 31;
pub const RTL8152_TX_LS: u32 = 1 << 30;
pub const RTL8152_TX_HDR_LEN: usize = 8;
pub const RTL8152_RX_HDR_LEN: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbNicKind {
    CdcEcm,
    CdcNcm,
    Rtl8152,
}

impl UsbNicKind {
    pub const fn name(&self) -> &'static str {
        match self {
            Self::CdcEcm => "cdc-ecm",
            Self::CdcNcm => "cdc-ncm",
            Self::Rtl8152 => "rtl8152",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbNicMatch {
    pub kind: UsbNicKind,
    pub vid: u16,
    pub pid: u16,
    pub config_val: u8,
    pub ctrl_iface: u8,
    pub data_iface: u8,
    pub data_alt: u8,
    pub ep_in_addr: u8,
    pub ep_in_dci: u8,
    pub ep_in_mps: u16,
    pub ep_in_burst: u8,
    pub ep_out_addr: u8,
    pub ep_out_dci: u8,
    pub ep_out_mps: u16,
    pub ep_out_burst: u8,
    pub ep_int_addr: u8,
    pub ep_int_dci: u8,
    pub ep_int_mps: u16,
    pub ep_int_interval: u8,
    pub mac_str_index: u8,
}

/// Parse an 8-byte USB CDC `NETWORK_CONNECTION` Interrupt IN notification (`bmRequestType=0xA1`,
/// `bNotification=0x00`, `wValue=0` link down / `1` link up).
pub fn parse_cdc_network_connection(buf: &[u8]) -> Option<bool> {
    if buf.len() < 8 {
        return None;
    }
    if buf[0] == 0xA1 && buf[1] == CDC_NOTIFY_NETWORK_CONNECTION {
        let val = u16::from_le_bytes([buf[2], buf[3]]);
        return Some(val != 0);
    }
    None
}

/// Inspect a USB device and configuration descriptor to identify CDC-ECM, CDC-NCM, or RTL8152 NICs.
pub fn classify_usb_nic(dev: &UsbDeviceDescriptor, cfg: &ParsedConfig) -> Option<UsbNicMatch> {
    let vid = dev.id_vendor;
    let pid = dev.id_product;

    // 1. Prefer standard CDC-ECM or CDC-NCM communication + data interface pairs.
    let cdc_ctrl = cfg.interfaces.iter().find(|i| {
        i.class == USB_CLASS_CDC
            && matches!(i.subclass, USB_CDC_SUBCLASS_ECM | USB_CDC_SUBCLASS_NCM)
    });
    if let Some(ctrl) = cdc_ctrl {
        let kind = if ctrl.subclass == USB_CDC_SUBCLASS_NCM {
            UsbNicKind::CdcNcm
        } else {
            UsbNicKind::CdcEcm
        };
        let ep_int = ctrl
            .endpoints
            .iter()
            .find(|e| e.transfer_type == USB_EP_TYPE_INTERRUPT && e.is_in);
        // Locate the active CDC Data alternate setting carrying both Bulk IN and Bulk OUT endpoints.
        for data_if in cfg.interfaces.iter().filter(|i| i.class == USB_CLASS_CDC_DATA) {
            let ep_in = data_if
                .endpoints
                .iter()
                .find(|e| e.transfer_type == USB_EP_TYPE_BULK && e.is_in);
            let ep_out = data_if
                .endpoints
                .iter()
                .find(|e| e.transfer_type == USB_EP_TYPE_BULK && !e.is_in);
            if let (Some(ei), Some(eo)) = (ep_in, ep_out) {
                return Some(UsbNicMatch {
                    kind,
                    vid,
                    pid,
                    config_val: cfg.config_value,
                    ctrl_iface: ctrl.number,
                    data_iface: data_if.number,
                    data_alt: data_if.alt_setting,
                    ep_in_addr: ei.addr,
                    ep_in_dci: ei.xhci_dci(),
                    ep_in_mps: ei.max_packet_size,
                    ep_in_burst: ei.max_burst,
                    ep_out_addr: eo.addr,
                    ep_out_dci: eo.xhci_dci(),
                    ep_out_mps: eo.max_packet_size,
                    ep_out_burst: eo.max_burst,
                    ep_int_addr: ep_int.map_or(0, |e| e.addr),
                    ep_int_dci: ep_int.map_or(0, |e| e.xhci_dci()),
                    ep_int_mps: ep_int.map_or(0, |e| e.max_packet_size),
                    ep_int_interval: ep_int.map_or(0, |e| e.interval),
                    mac_str_index: ctrl.cdc_ethernet.map_or(0, |c| c.mac_str_index),
                });
            }
        }
    }

    // 2. Realtek RTL8152 / RTL8153 vendor-class configuration (0x0BDA:0x8152 / 0x8153).
    if vid == USB_VENDOR_REALTEK && matches!(pid, USB_PROD_RTL8152 | USB_PROD_RTL8153) {
        for iface in cfg.interfaces.iter().filter(|i| i.class == USB_CLASS_VENDOR) {
            let ep_in = iface
                .endpoints
                .iter()
                .find(|e| e.transfer_type == USB_EP_TYPE_BULK && e.is_in);
            let ep_out = iface
                .endpoints
                .iter()
                .find(|e| e.transfer_type == USB_EP_TYPE_BULK && !e.is_in);
            let ep_int = iface
                .endpoints
                .iter()
                .find(|e| e.transfer_type == USB_EP_TYPE_INTERRUPT && e.is_in);
            if let (Some(ei), Some(eo)) = (ep_in, ep_out) {
                return Some(UsbNicMatch {
                    kind: UsbNicKind::Rtl8152,
                    vid,
                    pid,
                    config_val: cfg.config_value,
                    ctrl_iface: iface.number,
                    data_iface: iface.number,
                    data_alt: iface.alt_setting,
                    ep_in_addr: ei.addr,
                    ep_in_dci: ei.xhci_dci(),
                    ep_in_mps: ei.max_packet_size,
                    ep_in_burst: ei.max_burst,
                    ep_out_addr: eo.addr,
                    ep_out_dci: eo.xhci_dci(),
                    ep_out_mps: eo.max_packet_size,
                    ep_out_burst: eo.max_burst,
                    ep_int_addr: ep_int.map_or(0, |e| e.addr),
                    ep_int_dci: ep_int.map_or(0, |e| e.xhci_dci()),
                    ep_int_mps: ep_int.map_or(0, |e| e.max_packet_size),
                    ep_int_interval: ep_int.map_or(0, |e| e.interval),
                    mac_str_index: 0,
                });
            }
        }
    }

    None
}

/// Build an RTL8152/RTL8153 vendor control setup packet to read `len` bytes from OCP `addr`.
pub const fn rtl8152_ocp_read_setup(mcu_type: u16, ocp_addr: u16, len: u16) -> UsbSetupPacket {
    UsbSetupPacket::vendor_read(
        RTL8152_REQ_GET_REGS,
        ocp_addr,
        mcu_type | RTL8152_BYTE_EN_DWORD,
        len,
    )
}

/// Build an RTL8152/RTL8153 vendor control setup packet to write `len` bytes to OCP `addr`.
pub const fn rtl8152_ocp_write_setup(
    mcu_type: u16,
    ocp_addr: u16,
    byte_en: u16,
    len: u16,
) -> UsbSetupPacket {
    UsbSetupPacket::vendor_write(
        RTL8152_REQ_SET_REGS,
        ocp_addr,
        mcu_type | (byte_en & 0x00FF),
        len,
    )
}

/// Pack a single Ethernet frame into a 16-bit CDC-NCM Transfer Block (`NTH16` + `NDP16` + payload).
/// Returns encoded length in `out`, or `None` if `out` is too small.
pub fn ncm_pack_single_frame(seq: u16, frame: &[u8], out: &mut [u8]) -> Option<usize> {
    if frame.len() < 14 || frame.len() > 1522 {
        return None;
    }
    // Layout: NTH16 (12 B @ 0) + NDP16 (16 B @ 12: 8 B hdr + 1 datagram entry + 1 zero terminator)
    //         + 4 B alignment pad -> Ethernet frame at offset 32.
    const NDP_OFF: usize = 12;
    const DATA_OFF: usize = 32;
    let total = DATA_OFF + frame.len();
    if out.len() < total {
        return None;
    }
    out[..DATA_OFF].fill(0);
    // NTH16
    out[0..4].copy_from_slice(&NCM_NTH16_SIGN.to_le_bytes());
    out[4..6].copy_from_slice(&12u16.to_le_bytes()); // wHeaderLength
    out[6..8].copy_from_slice(&seq.to_le_bytes()); // wSequence
    out[8..10].copy_from_slice(&(total as u16).to_le_bytes()); // wBlockLength
    out[10..12].copy_from_slice(&(NDP_OFF as u16).to_le_bytes()); // wNdpIndex
    // NDP16 (length 16 = 8 header + 4 entry + 4 terminator)
    out[NDP_OFF..NDP_OFF + 4].copy_from_slice(&NCM_NDP16_NOCRC_SIGN.to_le_bytes());
    out[NDP_OFF + 4..NDP_OFF + 6].copy_from_slice(&16u16.to_le_bytes()); // wLength
    out[NDP_OFF + 6..NDP_OFF + 8].copy_from_slice(&0u16.to_le_bytes()); // wNextNdpIndex
    out[NDP_OFF + 8..NDP_OFF + 10].copy_from_slice(&(DATA_OFF as u16).to_le_bytes());
    out[NDP_OFF + 10..NDP_OFF + 12].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    // Payload
    out[DATA_OFF..total].copy_from_slice(frame);
    Some(total)
}

/// Unpack all Ethernet frames carried in a CDC-NCM 16-bit Transfer Block (`NTH16` + chained `NDP16`).
pub fn ncm_unpack_frames<'a, F: FnMut(&'a [u8])>(ntb: &'a [u8], mut on_frame: F) -> usize {
    if ntb.len() < 12 {
        return 0;
    }
    if u32::from_le_bytes([ntb[0], ntb[1], ntb[2], ntb[3]]) != NCM_NTH16_SIGN {
        return 0;
    }
    let block_len = (u16::from_le_bytes([ntb[8], ntb[9]]) as usize).min(ntb.len());
    let mut ndp_idx = u16::from_le_bytes([ntb[10], ntb[11]]) as usize;
    let mut count = 0usize;
    let mut hops = 0usize;

    while ndp_idx != 0 && ndp_idx + 12 <= block_len && hops < 16 && count < 64 {
        hops += 1;
        let sig = u32::from_le_bytes([
            ntb[ndp_idx],
            ntb[ndp_idx + 1],
            ntb[ndp_idx + 2],
            ntb[ndp_idx + 3],
        ]);
        if sig != NCM_NDP16_NOCRC_SIGN && sig != NCM_NDP16_CRC_SIGN {
            break;
        }
        let ndp_len = u16::from_le_bytes([ntb[ndp_idx + 4], ntb[ndp_idx + 5]]) as usize;
        let next_ndp = u16::from_le_bytes([ntb[ndp_idx + 6], ntb[ndp_idx + 7]]) as usize;
        if ndp_len < 12 || ndp_idx + ndp_len > block_len {
            break;
        }
        let mut entry = ndp_idx + 8;
        while entry + 4 <= ndp_idx + ndp_len && count < 64 {
            let d_idx = u16::from_le_bytes([ntb[entry], ntb[entry + 1]]) as usize;
            let d_len = u16::from_le_bytes([ntb[entry + 2], ntb[entry + 3]]) as usize;
            if d_idx == 0 || d_len == 0 {
                break;
            }
            if d_idx + d_len <= block_len && d_len >= 14 {
                let trim = if sig == NCM_NDP16_CRC_SIGN && d_len >= 18 {
                    d_len - 4
                } else {
                    d_len
                };
                on_frame(&ntb[d_idx..d_idx + trim]);
                count += 1;
            }
            entry += 4;
        }
        ndp_idx = next_ndp;
    }
    count
}

/// Encode an Ethernet frame with the 8-byte Realtek RTL8152/RTL8153 Bulk OUT TX descriptor.
pub fn rtl8152_encode_tx(frame: &[u8], out: &mut [u8]) -> Option<usize> {
    if frame.len() < 14 || frame.len() > 1522 {
        return None;
    }
    let total = RTL8152_TX_HDR_LEN + frame.len();
    if out.len() < total {
        return None;
    }
    let opts1 = RTL8152_TX_FS | RTL8152_TX_LS | (frame.len() as u32 & 0x3FFF);
    out[0..4].copy_from_slice(&opts1.to_le_bytes());
    out[4..8].copy_from_slice(&0u32.to_le_bytes());
    out[8..total].copy_from_slice(frame);
    Some(total)
}

/// Decode one or more 8-byte-aligned Realtek RTL8152/RTL8153 Bulk IN RX packets, stripping the 4-byte FCS.
pub fn rtl8152_decode_rx<'a, F: FnMut(&'a [u8])>(raw: &'a [u8], mut on_frame: F) -> usize {
    let mut off = 0usize;
    let mut count = 0usize;
    while off + RTL8152_RX_HDR_LEN <= raw.len() {
        let opts1 = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        let pkt_len = (opts1 & 0x7FFF) as usize;
        if pkt_len < 18 || off + RTL8152_RX_HDR_LEN + pkt_len > raw.len() {
            break;
        }
        let payload_start = off + RTL8152_RX_HDR_LEN;
        let payload_end = payload_start + pkt_len - 4; // strip 4-byte Ethernet CRC/FCS
        on_frame(&raw[payload_start..payload_end]);
        count += 1;
        let next = payload_start + pkt_len;
        off = (next + 7) & !7; // 8-byte alignment between aggregated RX packets
    }
    count
}

/// Unified TX encoder across CDC-ECM, CDC-NCM, and Realtek RTL8152/RTL8153.
pub fn encode_tx_frame(kind: UsbNicKind, seq: u16, frame: &[u8], out: &mut [u8]) -> Option<usize> {
    match kind {
        UsbNicKind::CdcEcm => {
            if frame.len() < 14 || frame.len() > out.len() {
                return None;
            }
            out[..frame.len()].copy_from_slice(frame);
            Some(frame.len())
        }
        UsbNicKind::CdcNcm => ncm_pack_single_frame(seq, frame, out),
        UsbNicKind::Rtl8152 => rtl8152_encode_tx(frame, out),
    }
}

/// Unified RX decoder across CDC-ECM, CDC-NCM, and Realtek RTL8152/RTL8153.
pub fn decode_rx_transfer<'a, F: FnMut(&'a [u8])>(
    kind: UsbNicKind,
    raw: &'a [u8],
    mut on_frame: F,
) -> usize {
    match kind {
        UsbNicKind::CdcEcm => {
            if raw.len() >= 14 {
                on_frame(raw);
                1
            } else {
                0
            }
        }
        UsbNicKind::CdcNcm => ncm_unpack_frames(raw, on_frame),
        UsbNicKind::Rtl8152 => rtl8152_decode_rx(raw, on_frame),
    }
}
