//! IEEE 802.11 STA management frame builders/parsers, LLC/SNAP <-> 802.3 Ethernet
//! bridging, and WPA2-PSK 4-way handshake (EAPOL-Key) state machine.

use crate::crypto::{
    aes_key_unwrap, ccmp_decrypt_with_key, ccmp_encrypt_with_key, hmac_sha1, wpa2_derive_pmk,
    wpa2_derive_ptk, Aes128EncKey,
};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub const ETH_TYPE_EAPOL: u16 = 0x888E;
pub const LLC_SNAP_HDR: [u8; 6] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00];

/// Standard WPA2-PSK CCMP RSN Information Element (tag 48, len 20):
/// Version=1, Group=CCMP(00-0F-AC:4), Pairwise=1x CCMP, AKM=1x PSK(00-0F-AC:2), RSN Caps=0.
pub const WPA2_CCMP_RSN_IE: [u8; 22] = [
    0x30, 0x14, // Tag 48 (RSN), length 20
    0x01, 0x00, // Version 1
    0x00, 0x0F, 0xAC, 0x04, // Group Cipher: CCMP-128
    0x01, 0x00, // Pairwise Cipher Count: 1
    0x00, 0x0F, 0xAC, 0x04, // Pairwise Cipher: CCMP-128
    0x01, 0x00, // AKM Suite Count: 1
    0x00, 0x0F, 0xAC, 0x02, // AKM: PSK (HMAC-SHA1)
    0x00, 0x00, // RSN Capabilities
];

/// Basic Service Set discovered from a Beacon or Probe Response management frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedBss {
    pub bssid: [u8; 6],
    pub ssid: String,
    pub channel: u8,
    pub beacon_interval: u16,
    pub capability: u16,
    pub has_rsn_wpa2: bool,
    pub has_ht: bool,
    pub ht_sec_chan_offset: u8,
    pub ht_ampdu_max_exp: u8,
    pub ht_mpdu_spacing: u8,
    pub ht_ldpc: bool,
    pub erp_use_prot: bool,
    pub ht_prot_mode: u8,
    pub has_vht: bool,
    pub vht_caps: u32,
    pub vht_rx_mcs_map: u16,
    pub vht_tx_mcs_map: u16,
    pub vht_chan_width: u8,
    pub vht_center_seg0: u8,
    pub rsn_ie: Vec<u8>,
}

/// Extract 802.11 frame type (`(fc0 >> 2) & 3`) and subtype (`(fc0 >> 4) & 0xF`).
#[inline]
pub fn frame_type_subtype(frame: &[u8]) -> Option<(u8, u8)> {
    let fc0 = *frame.first()?;
    Some(((fc0 >> 2) & 0x3, (fc0 >> 4) & 0xF))
}

/// Compute 802.11 MAC header length (24 B standard, +2 B QoS, +6 B 4-addr, +4 B HT-Control).
pub fn header_len_80211(frame: &[u8]) -> Option<usize> {
    if frame.len() < 24 {
        return None;
    }
    let fc0 = frame[0];
    let fc1 = frame[1];
    let ftype = (fc0 >> 2) & 0x3;
    let subtype = (fc0 >> 4) & 0xF;
    let mut len = 24usize;
    if ftype == 2 && (fc1 & 0x03) == 0x03 {
        len += 6; // Address 4 (WDS)
    }
    if ftype == 2 && (subtype & 0x08) != 0 {
        len += 2; // QoS Control
    }
    if (fc1 & 0x80) != 0 && (ftype == 0 || (ftype == 2 && (subtype & 0x08) != 0)) {
        len += 4; // Order / +HTC
    }
    if frame.len() < len {
        return None;
    }
    Some(len)
}

/// Parse an 802.11 Beacon (subtype 8) or Probe Response (subtype 5) management frame.
pub fn parse_beacon_or_probe_resp(frame: &[u8], rx_channel_hint: u8) -> Option<ScannedBss> {
    let (ftype, subtype) = frame_type_subtype(frame)?;
    if ftype != 0 || (subtype != 5 && subtype != 8) {
        return None;
    }
    // 24-byte management header + 12-byte fixed params (8 timestamp + 2 interval + 2 cap).
    if frame.len() < 36 {
        return None;
    }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&frame[16..22]);
    let beacon_interval = u16::from_le_bytes([frame[32], frame[33]]);
    let capability = u16::from_le_bytes([frame[34], frame[35]]);

    let mut ssid = String::new();
    let mut channel = rx_channel_hint;
    let mut has_rsn_wpa2 = false;
    let mut has_ht = false;
    let mut ht_sec_chan_offset = 0u8;
    let mut ht_ampdu_max_exp = 3u8;
    let mut ht_mpdu_spacing = 5u8;
    let mut ht_ldpc = false;
    let mut erp_use_prot = false;
    let mut ht_prot_mode = 0u8;
    let mut has_vht = false;
    let mut vht_caps = 0u32;
    let mut vht_rx_mcs_map = 0u16;
    let mut vht_tx_mcs_map = 0u16;
    let mut vht_chan_width = 0u8;
    let mut vht_center_seg0 = 0u8;
    let mut rsn_ie = Vec::new();

    let mut off = 36usize;
    while off + 2 <= frame.len() {
        let tag = frame[off];
        let len = frame[off + 1] as usize;
        off += 2;
        if off + len > frame.len() {
            break;
        }
        let body = &frame[off..off + len];
        match tag {
            0 => {
                if let Ok(s) = core::str::from_utf8(body) {
                    ssid = String::from(s);
                }
            }
            3 if len >= 1 => {
                channel = body[0]; // DS Parameter Set (2.4 GHz primary channel)
            }
            42 if len >= 1 => {
                erp_use_prot = (body[0] & 0x02) != 0; // ERP Information Use_Protection
            }
            45 if len >= 26 => {
                has_ht = true; // HT Capabilities (IEEE 802.11n)
                ht_ldpc = (body[0] & 0x01) != 0;
                ht_ampdu_max_exp = body[2] & 0x03;
                ht_mpdu_spacing = (body[2] >> 2) & 0x07;
            }
            61 if len >= 1 => {
                has_ht = true;
                channel = body[0]; // HT Operation (primary channel for 2.4/5 GHz)
                if len >= 2 {
                    ht_sec_chan_offset = body[1] & 0x03; // 0=none, 1=above, 3=below
                }
                if len >= 3 {
                    ht_prot_mode = body[2] & 0x03; // 0=none, 1=nonmember, 2=20MHz, 3=non-HT mixed
                }
            }
            191 if len >= 12 => {
                has_vht = true; // VHT Capabilities (IEEE 802.11ac)
                vht_caps = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                vht_rx_mcs_map = u16::from_le_bytes([body[4], body[5]]);
                vht_tx_mcs_map = u16::from_le_bytes([body[8], body[9]]);
            }
            192 if len >= 3 => {
                has_vht = true; // VHT Operation (IEEE 802.11ac)
                vht_chan_width = body[0];
                vht_center_seg0 = body[1];
            }
            48 if len >= 8 => {
                has_rsn_wpa2 = true;
                rsn_ie.clear();
                rsn_ie.push(48);
                rsn_ie.push(len as u8);
                rsn_ie.extend_from_slice(body);
            }
            _ => {}
        }
        off += len;
    }

    Some(ScannedBss {
        bssid,
        ssid,
        channel,
        beacon_interval,
        capability,
        has_rsn_wpa2,
        has_ht,
        ht_sec_chan_offset,
        ht_ampdu_max_exp,
        ht_mpdu_spacing,
        ht_ldpc,
        erp_use_prot,
        ht_prot_mode,
        has_vht,
        vht_caps,
        vht_rx_mcs_map,
        vht_tx_mcs_map,
        vht_chan_width,
        vht_center_seg0,
        rsn_ie,
    })
}

/// Build an 802.11 Probe Request frame targeting `ssid` (or broadcast if empty).
pub fn build_probe_req(src_mac: [u8; 6], ssid: &str, seq: u16, is_5ghz: bool) -> Vec<u8> {
    let mut f = Vec::with_capacity(64);
    f.extend_from_slice(&[0x40, 0x00, 0x00, 0x00]); // Probe Request, duration 0
    f.extend_from_slice(&[0xFF; 6]); // DA: broadcast
    f.extend_from_slice(&src_mac); // SA
    f.extend_from_slice(&[0xFF; 6]); // BSSID: wildcard
    f.extend_from_slice(&(seq << 4).to_le_bytes());
    // Tag 0: SSID
    let sb = ssid.as_bytes();
    let slen = sb.len().min(32);
    f.push(0);
    f.push(slen as u8);
    f.extend_from_slice(&sb[..slen]);
    // Tag 1: Supported Rates
    if is_5ghz {
        f.extend_from_slice(&[1, 8, 0x8C, 0x12, 0x98, 0x24, 0xB0, 0x48, 0x60, 0x6C]);
    } else {
        f.extend_from_slice(&[1, 8, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24]);
        f.extend_from_slice(&[50, 4, 0x30, 0x48, 0x60, 0x6C]);
    }
    f
}

/// Build an 802.11 Open System Authentication Request (algorithm=0, seq=1, status=0).
pub fn build_auth_req(src_mac: [u8; 6], bssid: [u8; 6], seq: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(30);
    f.extend_from_slice(&[0xB0, 0x00, 0x3A, 0x01]); // Auth, duration 314 us
    f.extend_from_slice(&bssid); // DA
    f.extend_from_slice(&src_mac); // SA
    f.extend_from_slice(&bssid); // BSSID
    f.extend_from_slice(&(seq << 4).to_le_bytes());
    f.extend_from_slice(&0u16.to_le_bytes()); // Open System
    f.extend_from_slice(&1u16.to_le_bytes()); // Auth transaction seq 1
    f.extend_from_slice(&0u16.to_le_bytes()); // Status 0
    f
}

/// Parse an 802.11 Authentication Response addressed to `our_mac` from `bssid`, returning status code.
pub fn parse_auth_resp(frame: &[u8], our_mac: [u8; 6], bssid: [u8; 6]) -> Option<u16> {
    let (ftype, subtype) = frame_type_subtype(frame)?;
    if ftype != 0 || subtype != 0x0B || frame.len() < 30 {
        return None;
    }
    if frame[4..10] != our_mac || frame[16..22] != bssid {
        return None;
    }
    let tx_seq = u16::from_le_bytes([frame[26], frame[27]]);
    if tx_seq != 2 {
        return None;
    }
    Some(u16::from_le_bytes([frame[28], frame[29]]))
}

/// Build an 802.11 Association Request carrying SSID, rates, WPA2-PSK CCMP RSN IE,
/// optional 802.11n HT Capabilities (20 MHz or 40 MHz, 1x1 or 2x2 MIMO), optional
/// 802.11ac VHT Capabilities (Tag 191, 80 MHz, Short GI, LDPC, STBC, 1x1 or 2x2 MCS 0..9),
/// and WMM Information Element (Tag 221).
#[allow(clippy::too_many_arguments)]
pub fn build_assoc_req_vht(
    src_mac: [u8; 6],
    bssid: [u8; 6],
    ssid: &str,
    seq: u16,
    is_5ghz: bool,
    include_rsn: bool,
    enable_ht: bool,
    enable_40mhz: bool,
    enable_vht: bool,
    mimo_2x2: bool,
    vht_cap_info: u32,
) -> Vec<u8> {
    let mut f = Vec::with_capacity(176);
    f.extend_from_slice(&[0x00, 0x00, 0x3A, 0x01]); // AssocReq
    f.extend_from_slice(&bssid); // DA
    f.extend_from_slice(&src_mac); // SA
    f.extend_from_slice(&bssid); // BSSID
    f.extend_from_slice(&(seq << 4).to_le_bytes());
    let cap: u16 = if include_rsn { 0x0431 } else { 0x0421 }; // ESS | ShortPreamble | ShortSlot | [Privacy]
    f.extend_from_slice(&cap.to_le_bytes());
    f.extend_from_slice(&1u16.to_le_bytes()); // Listen interval = 1 (CAM always awake)
    // Tag 0: SSID
    let sb = ssid.as_bytes();
    let slen = sb.len().min(32);
    f.push(0);
    f.push(slen as u8);
    f.extend_from_slice(&sb[..slen]);
    // Supported Rates (+ Extended Rates for 2.4 GHz)
    if is_5ghz {
        f.extend_from_slice(&[1, 8, 0x8C, 0x12, 0x98, 0x24, 0xB0, 0x48, 0x60, 0x6C]);
    } else {
        f.extend_from_slice(&[1, 8, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24]);
        f.extend_from_slice(&[50, 4, 0x30, 0x48, 0x60, 0x6C]);
    }
    if include_rsn {
        f.extend_from_slice(&WPA2_CCMP_RSN_IE);
    }
    if enable_ht {
        // Tag 45: HT Capabilities (26 bytes):
        // 20 MHz CapInfo = 0x01AD (LDPC | SMPS_DISABLED | SGI20 | TX_STBC | RX_STBC_1)
        // 40 MHz CapInfo = 0x01EF (adds 40 MHz channel width bit 1 and SGI40 bit 6).
        let ht_cap_info: u16 = if enable_40mhz { 0x01EF } else { 0x01AD };
        let mut ht = [0u8; 28];
        ht[0] = 45;
        ht[1] = 26;
        ht[2..4].copy_from_slice(&ht_cap_info.to_le_bytes());
        ht[4] = 0x17; // Max RX A-MPDU 65535 B, min spacing 4 us
        ht[5] = 0xFF; // RX MCS 0..7
        ht[6] = if mimo_2x2 { 0xFF } else { 0x00 }; // RX MCS 8..15
        f.extend_from_slice(&ht);
        if enable_vht {
            // Tag 191: VHT Capabilities (12 bytes: 4-byte cap_info + 8-byte MCS map).
            let mcs_map: u16 = if mimo_2x2 { 0xFFFA } else { 0xFFFE };
            let mut vht = [0u8; 14];
            vht[0] = 191;
            vht[1] = 12;
            vht[2..6].copy_from_slice(&vht_cap_info.to_le_bytes());
            vht[6..8].copy_from_slice(&mcs_map.to_le_bytes());
            vht[8..10].copy_from_slice(&0u16.to_le_bytes());
            vht[10..12].copy_from_slice(&mcs_map.to_le_bytes());
            vht[12..14].copy_from_slice(&0u16.to_le_bytes());
            f.extend_from_slice(&vht);
        }
        // Tag 221: WMM/WME Information Element (required by 802.11n/ac APs to activate HT/VHT rates).
        f.extend_from_slice(&[221, 7, 0x00, 0x50, 0xF2, 0x02, 0x00, 0x01, 0x00]);
    }
    f
}

/// Build an 802.11 Association Request carrying SSID, rates, WPA2-PSK CCMP RSN IE,
/// and (when `enable_ht` is true) 802.11n HT Capabilities (Tag 45, 20 MHz, Short GI,
/// 1x1 or 2x2 MIMO MCS 0..15) plus WMM Information Element (Tag 221).
#[allow(clippy::too_many_arguments)]
pub fn build_assoc_req_ht(
    src_mac: [u8; 6],
    bssid: [u8; 6],
    ssid: &str,
    seq: u16,
    is_5ghz: bool,
    include_rsn: bool,
    enable_ht: bool,
    mimo_2x2: bool,
) -> Vec<u8> {
    build_assoc_req_vht(
        src_mac,
        bssid,
        ssid,
        seq,
        is_5ghz,
        include_rsn,
        enable_ht,
        false,
        false,
        mimo_2x2,
        0,
    )
}

/// Build an 802.11 Association Request carrying SSID, rates, and WPA2-PSK CCMP RSN IE.
pub fn build_assoc_req(
    src_mac: [u8; 6],
    bssid: [u8; 6],
    ssid: &str,
    seq: u16,
    is_5ghz: bool,
    include_rsn: bool,
) -> Vec<u8> {
    build_assoc_req_ht(src_mac, bssid, ssid, seq, is_5ghz, include_rsn, false, false)
}

/// Parse an 802.11 Association Response addressed to `our_mac` from `bssid`, returning `(status, aid)`.
pub fn parse_assoc_resp(frame: &[u8], our_mac: [u8; 6], bssid: [u8; 6]) -> Option<(u16, u16)> {
    let (ftype, subtype) = frame_type_subtype(frame)?;
    if ftype != 0 || subtype != 0x01 || frame.len() < 30 {
        return None;
    }
    if frame[4..10] != our_mac || frame[16..22] != bssid {
        return None;
    }
    let status = u16::from_le_bytes([frame[26], frame[27]]);
    let aid = u16::from_le_bytes([frame[28], frame[29]]) & 0x3FFF;
    Some((status, aid))
}

/// Convert a decrypted 802.11 FromDS Data frame (header + LLC/SNAP payload) into an 802.3
/// Ethernet frame directly in `dst`, avoiding heap allocation on the hot RX path.
/// For IPv4 (`0x0800`), trims any trailing hardware-preserved CCMP MIC bytes beyond `total_len`.
pub fn data_80211_to_eth_into(hdr_80211: &[u8], llc_payload: &[u8], dst: &mut [u8]) -> Option<usize> {
    if hdr_80211.len() < 24 || llc_payload.len() < 8 {
        return None;
    }
    if llc_payload[0..6] != LLC_SNAP_HDR {
        return None;
    }
    let ethertype = &llc_payload[6..8];
    let mut payload = &llc_payload[8..];
    if ethertype == [0x08, 0x00] && payload.len() >= 20 {
        let ip_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
        if ip_len >= 20 && ip_len < payload.len() {
            payload = &payload[..ip_len];
        }
    }
    let total = 14 + payload.len();
    if total > dst.len() {
        return None;
    }
    dst[0..6].copy_from_slice(&hdr_80211[4..10]); // DA
    dst[6..12].copy_from_slice(&hdr_80211[16..22]); // SA (FromDS A3)
    dst[12..14].copy_from_slice(ethertype);
    dst[14..total].copy_from_slice(payload);
    Some(total)
}

/// Convert a decrypted 802.11 FromDS Data frame (header + LLC/SNAP payload) into an 802.3 Ethernet frame.
pub fn data_80211_to_eth(hdr_80211: &[u8], llc_payload: &[u8]) -> Option<Vec<u8>> {
    let mut eth = vec![0u8; 14 + llc_payload.len().saturating_sub(8)];
    let n = data_80211_to_eth_into(hdr_80211, llc_payload, &mut eth)?;
    eth.truncate(n);
    Some(eth)
}

/// Assemble an 802.11 ToDS Data (or QoS Data) frame prepared for hardware AES-CCMP encryption
/// (`[MAC hdr || 8-byte CCMP IV || LLC/SNAP || eth payload]`, without MIC) directly in `dst`
/// with zero heap allocations.
pub fn eth_to_80211_hw_ccmp_into(
    eth: &[u8],
    bssid: [u8; 6],
    src_mac: [u8; 6],
    seq: u16,
    use_qos: bool,
    ccmp_pn: Option<u64>,
    dst: &mut [u8],
) -> Option<usize> {
    if eth.len() < 14 {
        return None;
    }
    let hlen = if use_qos { 26 } else { 24 };
    let iv_len = if ccmp_pn.is_some() { 8 } else { 0 };
    let payload = &eth[14..];
    let total = hlen + iv_len + 8 + payload.len();
    if total > dst.len() {
        return None;
    }
    dst[0] = if use_qos { 0x88 } else { 0x08 };
    dst[1] = if ccmp_pn.is_some() { 0x41 } else { 0x01 }; // ToDS | [Protected]
    dst[2] = 0;
    dst[3] = 0;
    dst[4..10].copy_from_slice(&bssid);
    dst[10..16].copy_from_slice(&src_mac);
    dst[16..22].copy_from_slice(&eth[0..6]); // DA
    dst[22..24].copy_from_slice(&((seq & 0x0FFF) << 4).to_le_bytes());
    if use_qos {
        dst[24] = 0;
        dst[25] = 0;
    }
    let mut off = hlen;
    if let Some(pn) = ccmp_pn {
        dst[off] = (pn & 0xFF) as u8;
        dst[off + 1] = ((pn >> 8) & 0xFF) as u8;
        dst[off + 2] = 0;
        dst[off + 3] = 0x20; // ExtIV=1, KeyID=0
        dst[off + 4] = ((pn >> 16) & 0xFF) as u8;
        dst[off + 5] = ((pn >> 24) & 0xFF) as u8;
        dst[off + 6] = ((pn >> 32) & 0xFF) as u8;
        dst[off + 7] = ((pn >> 40) & 0xFF) as u8;
        off += 8;
    }
    dst[off..off + 6].copy_from_slice(&LLC_SNAP_HDR);
    dst[off + 6..off + 8].copy_from_slice(&eth[12..14]);
    off += 8;
    dst[off..off + payload.len()].copy_from_slice(payload);
    Some(total)
}

/// Parsed 802.11n Block Ack `ADDBA Request` action frame (`Category = 3, Action = 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddbaReq {
    pub dialog_token: u8,
    pub tid: u8,
    pub buf_size: u16,
    pub ssn: u16,
    pub amsdu_supported: bool,
    pub policy_immediate: bool,
}

/// Parse an 802.11 Action frame carrying an `ADDBA Request` (`Category=3, Action=0`) from `bssid`.
pub fn parse_addba_req(frame: &[u8], our_mac: [u8; 6], bssid: [u8; 6]) -> Option<AddbaReq> {
    let (ftype, subtype) = frame_type_subtype(frame)?;
    if ftype != 0 || subtype != 0x0D || frame.len() < 33 {
        return None;
    }
    if frame[4..10] != our_mac || frame[16..22] != bssid {
        return None;
    }
    if frame[24] != 3 || frame[25] != 0 {
        return None; // Category 3 (Block Ack), Action 0 (ADDBA Request)
    }
    let dialog_token = frame[26];
    let ba_param = u16::from_le_bytes([frame[27], frame[28]]);
    let ssc = u16::from_le_bytes([frame[31], frame[32]]);
    Some(AddbaReq {
        dialog_token,
        tid: ((ba_param >> 2) & 0x0F) as u8,
        buf_size: ((ba_param >> 6) & 0x03FF).clamp(1, 64),
        ssn: (ssc >> 4) & 0x0FFF,
        amsdu_supported: (ba_param & 1) != 0,
        policy_immediate: (ba_param & 2) != 0,
    })
}

/// Build an 802.11 `ADDBA Response` Action frame (`Category=3, Action=1`) accepting `req`.
pub fn build_addba_resp(src_mac: [u8; 6], bssid: [u8; 6], seq: u16, req: AddbaReq) -> Vec<u8> {
    let mut f = Vec::with_capacity(33);
    f.extend_from_slice(&[0xD0, 0x00, 0x3A, 0x01]); // Action (subtype 13)
    f.extend_from_slice(&bssid); // DA
    f.extend_from_slice(&src_mac); // SA
    f.extend_from_slice(&bssid); // BSSID
    f.extend_from_slice(&(seq << 4).to_le_bytes());
    f.push(3); // Category: Block Ack
    f.push(1); // Action: ADDBA Response
    f.push(req.dialog_token);
    f.extend_from_slice(&0u16.to_le_bytes()); // Status = 0 (Success)
    // Immediate Block Ack (bit 1), A-MSDU disabled (bit 0 = 0), matching TID and buffer size (<= 64).
    let ba_param: u16 = (1 << 1)
        | (((req.tid as u16) & 0x0F) << 2)
        | ((req.buf_size.clamp(1, 64) & 0x03FF) << 6);
    f.extend_from_slice(&ba_param.to_le_bytes());
    f.extend_from_slice(&0u16.to_le_bytes()); // BA timeout = 0 (never expire)
    f
}

/// Build an 802.11 `ADDBA Request` Action frame (`Category=3, Action=0`) initiating a
/// TX Immediate Block Ack (A-MPDU) session on `tid` starting at `ssn`.
pub fn build_addba_req(
    src_mac: [u8; 6],
    bssid: [u8; 6],
    seq: u16,
    dialog_token: u8,
    tid: u8,
    buf_size: u16,
    ssn: u16,
) -> Vec<u8> {
    let mut f = Vec::with_capacity(33);
    f.extend_from_slice(&[0xD0, 0x00, 0x3A, 0x01]); // Action (subtype 13)
    f.extend_from_slice(&bssid); // DA
    f.extend_from_slice(&src_mac); // SA
    f.extend_from_slice(&bssid); // BSSID
    f.extend_from_slice(&(seq << 4).to_le_bytes());
    f.push(3); // Category: Block Ack
    f.push(0); // Action: ADDBA Request
    f.push(dialog_token);
    // Immediate BA (bit 1), A-MSDU disabled (bit 0 = 0), TID, buffer size (1..=64).
    let ba_param: u16 = (1 << 1)
        | (((tid as u16) & 0x0F) << 2)
        | ((buf_size.clamp(1, 64) & 0x03FF) << 6);
    f.extend_from_slice(&ba_param.to_le_bytes());
    f.extend_from_slice(&0u16.to_le_bytes()); // BA timeout = 0 (never expire)
    f.extend_from_slice(&((ssn & 0x0FFF) << 4).to_le_bytes());
    f
}

/// Parsed 802.11n `ADDBA Response` Action frame (`Category=3, Action=1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddbaResp {
    pub dialog_token: u8,
    pub status: u16,
    pub tid: u8,
    pub buf_size: u16,
    pub policy_immediate: bool,
}

/// Parse an 802.11 `ADDBA Response` Action frame (`Category=3, Action=1`) from `bssid`.
pub fn parse_addba_resp(frame: &[u8], our_mac: [u8; 6], bssid: [u8; 6]) -> Option<AddbaResp> {
    let (ftype, subtype) = frame_type_subtype(frame)?;
    if ftype != 0 || subtype != 0x0D || frame.len() < 33 {
        return None;
    }
    if frame[4..10] != our_mac || frame[16..22] != bssid {
        return None;
    }
    if frame[24] != 3 || frame[25] != 1 {
        return None;
    }
    let dialog_token = frame[26];
    let status = u16::from_le_bytes([frame[27], frame[28]]);
    let ba_param = u16::from_le_bytes([frame[29], frame[30]]);
    Some(AddbaResp {
        dialog_token,
        status,
        tid: ((ba_param >> 2) & 0x0F) as u8,
        buf_size: ((ba_param >> 6) & 0x03FF).clamp(1, 64),
        policy_immediate: (ba_param & 2) != 0,
    })
}

/// Build an 802.11 Control `Compressed BlockAckReq` (BAR) frame advancing the peer's RX
/// reorder window on `tid` to `ssn`.
pub fn build_compressed_bar(
    src_mac: [u8; 6],
    bssid: [u8; 6],
    tid: u8,
    ssn: u16,
) -> [u8; 20] {
    let mut f = [0u8; 20];
    f[0] = 0x84; // Control (1) + BlockAckReq subtype (8)
    f[1] = 0x00;
    f[4..10].copy_from_slice(&bssid); // RA
    f[10..16].copy_from_slice(&src_mac); // TA
    let bar_ctl: u16 = (1 << 2) | (((tid as u16) & 0x0F) << 12); // Compressed Bitmap | TID
    f[16..18].copy_from_slice(&bar_ctl.to_le_bytes());
    f[18..20].copy_from_slice(&((ssn & 0x0FFF) << 4).to_le_bytes());
    f
}

/// Parse an incoming 802.11 Control `BlockAckReq` (BAR) addressed to `our_mac` from `bssid`,
/// returning `(tid, ssn)`.
pub fn parse_bar_tid_ssn(frame: &[u8], our_mac: [u8; 6], bssid: [u8; 6]) -> Option<(u8, u16)> {
    let (ftype, subtype) = frame_type_subtype(frame)?;
    if ftype != 1 || subtype != 8 || frame.len() < 20 {
        return None;
    }
    if frame[4..10] != our_mac || frame[10..16] != bssid {
        return None;
    }
    let bar_ctl = u16::from_le_bytes([frame[16], frame[17]]);
    let bar_ssc = u16::from_le_bytes([frame[18], frame[19]]);
    Some((((bar_ctl >> 12) & 0x0F) as u8, (bar_ssc >> 4) & 0x0FFF))
}

/// IEEE 802.11n §10.24.4 per-TID RX Block Ack reordering buffer (up to 64 frames).
///
/// Single-queue Intel 7265 and 8265 firmware delivers A-MPDU subframes immediately as they pass CRC
/// without hardware reordering. Reordering here restores in-order TCP segment delivery when
/// a single subframe in an A-MPDU requires link-layer retransmission, preventing false
/// duplicate ACKs and TCP congestion-window collapse.
pub struct RxBaReorderBuf<T = Vec<u8>> {
    active: bool,
    head_sn: u16,
    win_size: u16,
    stored: usize,
    head_wait_ns: u64,
    slots: [Option<(T, u64)>; 64],
}

impl<T> Default for RxBaReorderBuf<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> RxBaReorderBuf<T> {
    pub const fn new() -> Self {
        Self {
            active: false,
            head_sn: 0,
            win_size: 64,
            stored: 0,
            head_wait_ns: 0,
            slots: [const { None }; 64],
        }
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.active
    }

    #[inline]
    pub fn has_buffered(&self) -> bool {
        self.active && self.stored > 0
    }

    /// Start (or reset) an RX BA reordering window at `ssn` with size `win_size` (1..=64).
    pub fn start(&mut self, ssn: u16, win_size: u16, out: &mut Vec<T>) {
        self.flush_all(out);
        self.active = true;
        self.head_sn = ssn & 0x0FFF;
        self.win_size = win_size.clamp(1, 64);
        self.stored = 0;
        self.head_wait_ns = 0;
    }

    /// Tear down the session and emit any remaining buffered frames in sequence order.
    pub fn stop(&mut self, out: &mut Vec<T>) {
        self.flush_all(out);
        self.active = false;
    }

    fn flush_all(&mut self, out: &mut Vec<T>) {
        if self.stored == 0 {
            return;
        }
        let mut sn = self.head_sn;
        for _ in 0..64usize {
            let slot = (sn as usize) & 63;
            if let Some((frame, _)) = self.slots[slot].take() {
                self.stored = self.stored.saturating_sub(1);
                out.push(frame);
            }
            sn = (sn + 1) & 0x0FFF;
        }
        self.stored = 0;
        self.head_wait_ns = 0;
    }

    fn drain_contiguous(&mut self, out: &mut Vec<T>) {
        while self.stored > 0 {
            let slot = (self.head_sn as usize) & 63;
            if let Some((frame, _)) = self.slots[slot].take() {
                self.stored -= 1;
                out.push(frame);
                self.head_sn = (self.head_sn + 1) & 0x0FFF;
            } else {
                break;
            }
        }
        // Advancing across one hole must not reset the timer for a second.
        self.head_wait_ns = if self.stored > 0 {
            self.slots.iter().flatten().map(|(_, at)| *at).min().unwrap_or(0)
        } else {
            0
        };
    }

    fn advance_head_to(&mut self, target_sn: u16, out: &mut Vec<T>) {
        let steps = (target_sn.wrapping_sub(self.head_sn)) & 0x0FFF;
        if steps == 0 || steps >= 2048 {
            return;
        }
        if steps >= 64 {
            self.flush_all(out);
            self.head_sn = target_sn & 0x0FFF;
            return;
        }
        for _ in 0..steps {
            let slot = (self.head_sn as usize) & 63;
            if let Some((frame, _)) = self.slots[slot].take() {
                self.stored = self.stored.saturating_sub(1);
                out.push(frame);
            }
            self.head_sn = (self.head_sn + 1) & 0x0FFF;
        }
        self.drain_contiguous(out);
    }

    /// Fast-path in-order check: when `sn == head_sn` and no frames are buffered behind it,
    /// advances `head_sn` directly so the caller can deliver a slice without allocating a `Vec`.
    pub fn try_consume_in_order(&mut self, sn: u16) -> Option<bool> {
        if !self.active {
            return Some(true);
        }
        let sn = sn & 0x0FFF;
        let diff = sn.wrapping_sub(self.head_sn) & 0x0FFF;
        if diff >= 2048 {
            return Some(false); // Duplicate behind head_sn: drop
        }
        if diff == 0 && self.stored == 0 {
            self.head_sn = (self.head_sn + 1) & 0x0FFF;
            return Some(true);
        }
        None // Out-of-order or buffered frames exist: caller must use `insert`
    }

    /// Insert a decrypted Ethernet frame with 12-bit 802.11 sequence number `sn`.
    pub fn insert(&mut self, sn: u16, eth: T, now_ns: u64, out: &mut Vec<T>) {
        let sn = sn & 0x0FFF;
        if !self.active {
            out.push(eth);
            return;
        }
        let diff = sn.wrapping_sub(self.head_sn) & 0x0FFF;
        if diff >= 2048 {
            // Duplicate or stale frame behind the current window head; drop.
            return;
        }
        if diff >= self.win_size {
            let new_head = sn.wrapping_add(1).wrapping_sub(self.win_size) & 0x0FFF;
            self.advance_head_to(new_head, out);
        }
        if sn == self.head_sn {
            out.push(eth);
            self.head_sn = (self.head_sn + 1) & 0x0FFF;
            self.drain_contiguous(out);
            return;
        }
        let slot = &mut self.slots[(sn as usize) & 63];
        // Keep the original frame and its deadline across retransmissions.
        if slot.is_none() {
            *slot = Some((eth, now_ns));
            self.stored += 1;
            if self.stored == 1 {
                self.head_wait_ns = now_ns;
            }
        }
    }

    /// Advance the window on receipt of a `BlockAckReq` carrying starting sequence `ssn`.
    pub fn on_bar(&mut self, ssn: u16, _now_ns: u64, out: &mut Vec<T>) {
        if !self.active {
            return;
        }
        self.advance_head_to(ssn & 0x0FFF, out);
    }

    /// Remaining wait until the oldest buffered frame expires, even when RX goes idle.
    pub fn wait_ns(&self, now_ns: u64, timeout_ns: u64) -> Option<u64> {
        self.has_buffered()
            .then(|| timeout_ns.saturating_sub(now_ns.saturating_sub(self.head_wait_ns)))
    }

    /// Release through the furthest expired frame, crossing all earlier holes once.
    pub fn flush_expired(&mut self, now_ns: u64, timeout_ns: u64, out: &mut Vec<T>) {
        if self.wait_ns(now_ns, timeout_ns) != Some(0) {
            return;
        }
        for offset in (1..self.win_size).rev() {
            let sn = (self.head_sn + offset) & 0x0FFF;
            if self.slots[(sn as usize) & 63].as_ref().is_some_and(|(_, at)| {
                now_ns.saturating_sub(*at) >= timeout_ns
            }) {
                self.advance_head_to(sn, out);
                break;
            }
        }
    }
}

/// Parse an 802.11 `DELBA` Action frame (`Category=3, Action=2`) from `bssid`, returning `tid`.
pub fn parse_delba_tid(frame: &[u8], our_mac: [u8; 6], bssid: [u8; 6]) -> Option<u8> {
    let (ftype, subtype) = frame_type_subtype(frame)?;
    if ftype != 0 || subtype != 0x0D || frame.len() < 30 {
        return None;
    }
    if frame[4..10] != our_mac || frame[16..22] != bssid {
        return None;
    }
    if frame[24] != 3 || frame[25] != 2 {
        return None;
    }
    let delba_param = u16::from_le_bytes([frame[26], frame[27]]);
    Some(((delba_param >> 12) & 0x0F) as u8)
}

/// Wrap an 802.3 Ethernet frame into an 802.11 ToDS Data (24 B) or QoS Data (26 B, TID 0)
/// frame using a pre-expanded AES-128 key.
pub fn eth_to_80211_data_ex(
    eth: &[u8],
    bssid: [u8; 6],
    src_mac: [u8; 6],
    seq: u16,
    use_qos: bool,
    ccmp_tk_pn: Option<(&Aes128EncKey, u64)>,
) -> Option<Vec<u8>> {
    if eth.len() < 14 {
        return None;
    }
    let da = &eth[0..6];
    let ethertype = &eth[12..14];
    let payload = &eth[14..];

    let mut hdr_buf = [0u8; 26];
    hdr_buf[0] = if use_qos { 0x88 } else { 0x08 }; // QoS Data (8) or Data (0)
    hdr_buf[1] = if ccmp_tk_pn.is_some() { 0x41 } else { 0x01 }; // ToDS | [Protected]
    hdr_buf[4..10].copy_from_slice(&bssid); // A1: BSSID (RA)
    hdr_buf[10..16].copy_from_slice(&src_mac); // A2: STA MAC (TA)
    hdr_buf[16..22].copy_from_slice(da); // A3: DA
    hdr_buf[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
    let hlen = if use_qos { 26 } else { 24 };
    let hdr = &hdr_buf[..hlen];

    let mut llc = Vec::with_capacity(8 + payload.len());
    llc.extend_from_slice(&LLC_SNAP_HDR);
    llc.extend_from_slice(ethertype);
    llc.extend_from_slice(payload);

    let mut out = Vec::with_capacity(hlen + llc.len() + 16);
    out.extend_from_slice(hdr);
    if let Some((tk, pn)) = ccmp_tk_pn {
        let enc = ccmp_encrypt_with_key(tk, hdr, 0, pn, &llc)?;
        out.extend_from_slice(&enc);
    } else {
        out.extend_from_slice(&llc);
    }
    Some(out)
}

/// Wrap an 802.3 Ethernet frame into an 802.11 ToDS Data frame using a pre-expanded AES-128 key.
pub fn eth_to_80211_data_with_key(
    eth: &[u8],
    bssid: [u8; 6],
    src_mac: [u8; 6],
    seq: u16,
    ccmp_tk_pn: Option<(&Aes128EncKey, u64)>,
) -> Option<Vec<u8>> {
    eth_to_80211_data_ex(eth, bssid, src_mac, seq, false, ccmp_tk_pn)
}

/// Wrap an 802.3 Ethernet frame (or EAPOL payload) into an 802.11 ToDS Data frame,
/// optionally encrypting with software AES-CCMP if `ccmp_tk_pn` is `Some((tk, pn))`.
pub fn eth_to_80211_data(
    eth: &[u8],
    bssid: [u8; 6],
    src_mac: [u8; 6],
    seq: u16,
    ccmp_tk_pn: Option<(&[u8; 16], u64)>,
) -> Option<Vec<u8>> {
    let sched = ccmp_tk_pn.map(|(tk, pn)| (Aes128EncKey::new(tk), pn));
    let key_ref = sched.as_ref().map(|(k, pn)| (k, *pn));
    eth_to_80211_data_with_key(eth, bssid, src_mac, seq, key_ref)
}

// ---------------------------------------------------------------------------
// WPA2-PSK 4-Way Handshake (IEEE 802.11i EAPOL-Key)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wpa2State {
    AwaitingMsg1,
    AwaitingMsg3,
    Established,
}

pub struct Wpa2Handshake {
    pub state: Wpa2State,
    pub pmk: [u8; 32],
    pub aa: [u8; 6],
    pub spa: [u8; 6],
    pub snonce: [u8; 32],
    pub anonce: [u8; 32],
    pub kck: [u8; 16],
    pub kek: [u8; 16],
    pub tk: [u8; 16],
    pub gtk: [u8; 16],
    pub tk_sched: Aes128EncKey,
    pub gtk_sched: Aes128EncKey,
    pub gtk_key_id: u8,
    pub tx_pn: u64,
}

impl Wpa2Handshake {
    pub fn new(passphrase: &str, ssid: &str, aa: [u8; 6], spa: [u8; 6], snonce_seed: u64) -> Self {
        let pmk = wpa2_derive_pmk(passphrase.as_bytes(), ssid.as_bytes());
        // Derive deterministic-but-unique 32-byte SNonce via HMAC-SHA1 over seed + MACs.
        let mut seed_buf = [0u8; 20];
        seed_buf[0..8].copy_from_slice(&snonce_seed.to_le_bytes());
        seed_buf[8..14].copy_from_slice(&spa);
        seed_buf[14..20].copy_from_slice(&aa);
        let h1 = hmac_sha1(&pmk, &seed_buf);
        let h2 = hmac_sha1(&h1, &seed_buf);
        let mut snonce = [0u8; 32];
        snonce[0..20].copy_from_slice(&h1);
        snonce[20..32].copy_from_slice(&h2[0..12]);

        Self {
            state: Wpa2State::AwaitingMsg1,
            pmk,
            aa,
            spa,
            snonce,
            anonce: [0; 32],
            kck: [0; 16],
            kek: [0; 16],
            tk: [0; 16],
            gtk: [0; 16],
            tk_sched: Aes128EncKey::new(&[0; 16]),
            gtk_sched: Aes128EncKey::new(&[0; 16]),
            gtk_key_id: 1,
            tx_pn: 1,
        }
    }

    pub fn next_tx_pn(&mut self) -> u64 {
        let pn = self.tx_pn;
        self.tx_pn = self.tx_pn.wrapping_add(1);
        pn
    }

    /// Process an incoming EAPOL payload (after EtherType `0x888E`), returning an optional
    /// outgoing EAPOL response payload (Message 2 or Message 4) to transmit to the AP.
    pub fn handle_eapol(&mut self, eapol: &[u8]) -> Option<Vec<u8>> {
        // EAPOL header (4 B) + EAPOL-Key body (95 B min) = 99 bytes minimum.
        if eapol.len() < 99 || eapol[1] != 3 || eapol[4] != 2 {
            return None; // Not EAPOL-Key RSN (descriptor type 2)
        }
        let body_len = u16::from_be_bytes([eapol[2], eapol[3]]) as usize;
        if 4 + body_len > eapol.len() || body_len < 95 {
            return None;
        }
        let frame = &eapol[..4 + body_len];
        let key_info = u16::from_be_bytes([frame[5], frame[6]]);
        let replay_ctr = &frame[9..17];
        let nonce = &frame[17..49];
        let rx_mic = &frame[81..97];
        let key_data_len = u16::from_be_bytes([frame[97], frame[98]]) as usize;
        if 99 + key_data_len > frame.len() {
            return None;
        }
        let key_data = &frame[99..99 + key_data_len];

        let is_pairwise = (key_info & (1 << 3)) != 0;
        let is_install = (key_info & (1 << 6)) != 0;
        let is_ack = (key_info & (1 << 7)) != 0;
        let is_mic = (key_info & (1 << 8)) != 0;
        let is_secure = (key_info & (1 << 9)) != 0;
        let is_enc = (key_info & (1 << 12)) != 0;

        // Message 1: Pairwise=1, Ack=1, MIC=0
        if is_pairwise && is_ack && !is_mic {
            self.anonce.copy_from_slice(nonce);
            let ptk = wpa2_derive_ptk(&self.pmk, &self.aa, &self.spa, &self.anonce, &self.snonce);
            self.kck.copy_from_slice(&ptk[0..16]);
            self.kek.copy_from_slice(&ptk[16..32]);
            self.tk.copy_from_slice(&ptk[32..48]);
            self.tk_sched = Aes128EncKey::new(&self.tk);
            self.state = Wpa2State::AwaitingMsg3;
            return Some(self.build_eapol_msg(0x010A, replay_ctr, &self.snonce, &WPA2_CCMP_RSN_IE));
        }

        // Message 3: Pairwise=1, Ack=1, MIC=1, Install/Secure
        if is_pairwise && is_ack && is_mic && (is_install || is_secure) {
            if !self.verify_mic(frame, rx_mic) {
                return None;
            }
            if is_enc && !key_data.is_empty() {
                if let Some(plain_kd) = aes_key_unwrap(&self.kek, key_data) {
                    if let Some((gid, gtk)) = extract_gtk_kde(&plain_kd) {
                        self.gtk_key_id = gid;
                        self.gtk = gtk;
                        self.gtk_sched = Aes128EncKey::new(&self.gtk);
                    }
                }
            }
            self.state = Wpa2State::Established;
            return Some(self.build_eapol_msg(0x030A, replay_ctr, &[0u8; 32], &[]));
        }

        // Group Key Handshake Message 1: Pairwise=0, Ack=1, MIC=1, Secure=1, Enc=1
        if !is_pairwise && is_ack && is_mic && is_secure {
            if !self.verify_mic(frame, rx_mic) {
                return None;
            }
            if is_enc && !key_data.is_empty() {
                if let Some(plain_kd) = aes_key_unwrap(&self.kek, key_data) {
                    if let Some((gid, gtk)) = extract_gtk_kde(&plain_kd) {
                        self.gtk_key_id = gid;
                        self.gtk = gtk;
                        self.gtk_sched = Aes128EncKey::new(&self.gtk);
                    }
                }
            }
            return Some(self.build_eapol_msg(0x0302, replay_ctr, &[0u8; 32], &[]));
        }

        None
    }

    fn verify_mic(&self, frame: &[u8], rx_mic: &[u8]) -> bool {
        let mut zeroed = frame.to_vec();
        zeroed[81..97].fill(0);
        let calc = hmac_sha1(&self.kck, &zeroed);
        let mut diff = 0u8;
        for i in 0..16 {
            diff |= calc[i] ^ rx_mic[i];
        }
        diff == 0
    }

    fn build_eapol_msg(
        &self,
        key_info: u16,
        replay_ctr: &[u8],
        nonce: &[u8; 32],
        key_data: &[u8],
    ) -> Vec<u8> {
        let body_len = 95 + key_data.len();
        let mut f = vec![0u8; 4 + body_len];
        f[0] = 0x01; // 802.1X-2001 (broadest AP compatibility)
        f[1] = 0x03; // EAPOL-Key
        f[2..4].copy_from_slice(&(body_len as u16).to_be_bytes());
        f[4] = 0x02; // RSN Key Descriptor
        f[5..7].copy_from_slice(&key_info.to_be_bytes());
        f[7..9].copy_from_slice(&16u16.to_be_bytes()); // Key Length = 16 (CCMP-128)
        f[9..17].copy_from_slice(replay_ctr);
        f[17..49].copy_from_slice(nonce);
        // Key IV (49..65), RSC (65..73), Reserved (73..81), MIC (81..97) = 0
        f[97..99].copy_from_slice(&(key_data.len() as u16).to_be_bytes());
        f[99..99 + key_data.len()].copy_from_slice(key_data);

        let mic = hmac_sha1(&self.kck, &f);
        f[81..97].copy_from_slice(&mic[0..16]);
        f
    }

    /// Decrypt an incoming protected 802.11 Data frame using pre-expanded PTK or GTK schedule.
    pub fn decrypt_rx_data(&self, hdr: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        if self.state != Wpa2State::Established || hdr.len() < 24 {
            return None;
        }
        let is_group = (hdr[4] & 1) != 0; // DA multicast/broadcast bit
        let key = if is_group {
            &self.gtk_sched
        } else {
            &self.tk_sched
        };
        let (plain, _pn) = ccmp_decrypt_with_key(key, hdr, body)?;
        Some(plain)
    }
}

/// Extract `(key_id, gtk_16)` from decrypted EAPOL-Key Data containing GTK KDE (`0xDD len 00-0F-AC 01`).
fn extract_gtk_kde(data: &[u8]) -> Option<(u8, [u8; 16])> {
    let mut off = 0usize;
    while off + 2 <= data.len() {
        let tag = data[off];
        if tag == 0xDD {
            let len = data[off + 1] as usize;
            if off + 2 + len > data.len() {
                break;
            }
            let body = &data[off + 2..off + 2 + len];
            // OUI `00-0F-AC`, Type `0x01` (GTK KDE), 2-byte flags (`key_id = flags[0] & 3`), 16-byte GTK.
            if body.len() >= 22 && body[0..4] == [0x00, 0x0F, 0xAC, 0x01] {
                let key_id = body[4] & 0x03;
                let mut gtk = [0u8; 16];
                gtk.copy_from_slice(&body[6..22]);
                return Some((key_id, gtk));
            }
            off += 2 + len;
        } else if tag == 0x00 {
            off += 1;
        } else {
            let len = data[off + 1] as usize;
            off += 2 + len;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{aes_key_wrap, ccmp_decrypt};

    #[test]
    fn test_full_wpa2_4way_handshake_and_ccmp_bridge() {
        let aa = [0x28, 0x94, 0x01, 0x3f, 0xcf, 0xfd];
        let spa = [0xf8, 0xe4, 0xe3, 0x51, 0x2d, 0xea];
        let mut hs = Wpa2Handshake::new("supersecret123", "TestAP", aa, spa, 0x1234_5678);

        // Simulated AP Message 1
        let anonce = [0xABu8; 32];
        let mut msg1 = vec![0u8; 99];
        msg1[0] = 2;
        msg1[1] = 3;
        msg1[2..4].copy_from_slice(&95u16.to_be_bytes());
        msg1[4] = 2;
        msg1[5..7].copy_from_slice(&0x008Au16.to_be_bytes()); // Pairwise | Ack | ver=2
        msg1[7..9].copy_from_slice(&16u16.to_be_bytes());
        msg1[16] = 1; // replay counter = 1
        msg1[17..49].copy_from_slice(&anonce);

        let msg2 = hs.handle_eapol(&msg1).expect("Msg2 response");
        assert_eq!(hs.state, Wpa2State::AwaitingMsg3);
        assert!(hs.verify_mic(&msg2, &msg2[81..97]));

        // Simulated AP Message 3 with wrapped GTK KDE
        let gtk = [0x77u8; 16];
        let mut kde = vec![0xDD, 22, 0x00, 0x0F, 0xAC, 0x01, 0x01, 0x00];
        kde.extend_from_slice(&gtk);
        kde.push(0xDD);
        kde.push(0x00); // Pad to 24 bytes (multiple of 8 for RFC 3394)
        while kde.len() % 8 != 0 {
            kde.push(0x00);
        }
        let wrapped = aes_key_wrap(&hs.kek, &kde).expect("wrap gtk");

        let mut msg3 = vec![0u8; 99 + wrapped.len()];
        msg3[0] = 2;
        msg3[1] = 3;
        msg3[2..4].copy_from_slice(&((95 + wrapped.len()) as u16).to_be_bytes());
        msg3[4] = 2;
        msg3[5..7].copy_from_slice(&0x13CAu16.to_be_bytes()); // Enc | Secure | MIC | Ack | Install | Pairwise | v2
        msg3[7..9].copy_from_slice(&16u16.to_be_bytes());
        msg3[16] = 2; // replay counter = 2
        msg3[17..49].copy_from_slice(&anonce);
        msg3[97..99].copy_from_slice(&(wrapped.len() as u16).to_be_bytes());
        msg3[99..].copy_from_slice(&wrapped);
        let mic3 = hmac_sha1(&hs.kck, &msg3);
        msg3[81..97].copy_from_slice(&mic3[0..16]);

        let msg4 = hs.handle_eapol(&msg3).expect("Msg4 response");
        assert_eq!(hs.state, Wpa2State::Established);
        assert_eq!(hs.gtk, gtk);
        assert_eq!(hs.gtk_key_id, 1);
        assert!(hs.verify_mic(&msg4, &msg4[81..97]));

        // Test 802.3 -> CCMP 802.11 -> decrypt -> 802.3 round-trip (both legacy and 802.11n QoS)
        let mut eth = vec![0u8; 20];
        eth[0..6].copy_from_slice(&[0xFF; 6]);
        eth[6..12].copy_from_slice(&spa);
        eth[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        eth[14..20].copy_from_slice(b"ARP123");
        let pn = hs.next_tx_pn();
        let wframe = eth_to_80211_data(&eth, aa, spa, 42, Some((&hs.tk, pn))).expect("enc");
        let (dec_llc, dec_pn) = ccmp_decrypt(&hs.tk, &wframe[..24], &wframe[24..]).expect("dec");
        assert_eq!(dec_pn, pn);
        assert_eq!(&dec_llc[6..8], &0x0806u16.to_be_bytes());
        assert_eq!(&dec_llc[8..], b"ARP123");

        let pn2 = hs.next_tx_pn();
        let qos_frame =
            eth_to_80211_data_ex(&eth, aa, spa, 43, true, Some((&hs.tk_sched, pn2))).expect("qos");
        assert_eq!(header_len_80211(&qos_frame), Some(26));
        let (dec_llc2, dec_pn2) =
            ccmp_decrypt(&hs.tk, &qos_frame[..26], &qos_frame[26..]).expect("qos dec");
        assert_eq!(dec_pn2, pn2);
        assert_eq!(&dec_llc2[8..], b"ARP123");

        // Verify ADDBA Request parser + ADDBA Response builder
        let mut addba = vec![0u8; 33];
        addba[0] = 0xD0;
        addba[4..10].copy_from_slice(&spa);
        addba[10..16].copy_from_slice(&aa);
        addba[16..22].copy_from_slice(&aa);
        addba[24] = 3; // Block Ack
        addba[25] = 0; // ADDBA Request
        addba[26] = 7; // dialog token
        let ba_param: u16 = (1 << 1) | (64 << 6); // immediate BA, TID 0, buf 64
        addba[27..29].copy_from_slice(&ba_param.to_le_bytes());
        addba[31..33].copy_from_slice(&(123u16 << 4).to_le_bytes());
        let parsed = parse_addba_req(&addba, spa, aa).expect("parse addba");
        assert_eq!(parsed.dialog_token, 7);
        assert_eq!(parsed.tid, 0);
        assert_eq!(parsed.buf_size, 64);
        assert_eq!(parsed.ssn, 123);
        let resp = build_addba_resp(spa, aa, 99, parsed);
        assert_eq!(resp.len(), 33);
        assert_eq!(resp[24..27], [3, 1, 7]);
        assert_eq!(u16::from_le_bytes([resp[27], resp[28]]), 0); // status success

        // Verify TX ADDBA Request + Response parser + Compressed BAR round-trip
        let tx_addba = build_addba_req(spa, aa, 100, 3, 0, 64, 512);
        assert_eq!(tx_addba.len(), 33);
        assert_eq!(tx_addba[24..27], [3, 0, 3]);
        assert_eq!(u16::from_le_bytes([tx_addba[31], tx_addba[32]]) >> 4, 512);
        let parsed_resp = parse_addba_resp(&resp, spa, aa);
        assert!(parsed_resp.is_none()); // DA is aa, not spa
        let mut ap_resp = resp.clone();
        ap_resp[4..10].copy_from_slice(&spa);
        ap_resp[10..16].copy_from_slice(&aa);
        ap_resp[16..22].copy_from_slice(&aa);
        let ok_resp = parse_addba_resp(&ap_resp, spa, aa).expect("parse addba resp");
        assert_eq!(ok_resp.status, 0);
        assert_eq!(ok_resp.tid, 0);
        assert_eq!(ok_resp.buf_size, 64);
        assert!(ok_resp.policy_immediate);

        let bar = build_compressed_bar(spa, aa, 0, 777);
        assert_eq!(parse_bar_tid_ssn(&bar, aa, spa), Some((0, 777)));
    }

    #[test]
    fn test_rx_ba_reorder_buffer_recovery_wraparound_and_timeout() {
        let mut rb = RxBaReorderBuf::new();
        let mut out = Vec::new();
        rb.start(4094, 64, &mut out);
        assert!(out.is_empty());

        // In-order 4094, then 4095 lost while 0 and 1 arrive out-of-order across 12-bit wrap.
        rb.insert(4094, vec![1], 1_000_000, &mut out);
        assert_eq!(out, vec![vec![1]]);
        out.clear();

        rb.insert(0, vec![3], 2_000_000, &mut out);
        rb.insert(1, vec![4], 2_100_000, &mut out);
        assert!(out.is_empty());
        assert!(rb.has_buffered());

        // Duplicate 4094 behind head_sn=4095 must be dropped.
        rb.insert(4094, vec![99], 2_200_000, &mut out);
        assert!(out.is_empty());

        // Retransmitted 4095 arrives -> releases 4095, 0, 1 in sequence order.
        rb.insert(4095, vec![2], 2_500_000, &mut out);
        assert_eq!(out, vec![vec![2], vec![3], vec![4]]);
        assert!(!rb.has_buffered());
        out.clear();

        // Missing sn=2 while sn=3,4 arrive -> timeout expiry flushes 3,4 without permanent stall.
        rb.insert(3, vec![6], 10_000_000, &mut out);
        rb.insert(4, vec![7], 11_000_000, &mut out);
        rb.flush_expired(20_000_000, 40_000_000, &mut out);
        assert!(out.is_empty());
        rb.flush_expired(55_000_000, 40_000_000, &mut out);
        assert_eq!(out, vec![vec![6], vec![7]]);
        assert!(!rb.has_buffered());
        out.clear();

        // BAR advances past missing sn=5,6 and flushes sn=7.
        rb.insert(7, vec![10], 60_000_000, &mut out);
        rb.on_bar(7, 61_000_000, &mut out);
        assert_eq!(out, vec![vec![10]]);
        assert!(!rb.has_buffered());
    }

    #[test]
    fn rx_ba_keeps_first_copy_and_bounds_wait_across_multiple_gaps() {
        let mut rb = RxBaReorderBuf::new();
        let mut out = Vec::new();
        rb.start(4094, 8, &mut out);
        rb.insert(1, 1, 10, &mut out);
        rb.insert(1, 99, 11, &mut out);
        rb.insert(4095, 4095, 12, &mut out);
        rb.insert(3, 3, 15, &mut out);
        rb.insert(4094, 4094, 45, &mut out);
        assert_eq!(out, [4094, 4095]);
        assert_eq!(rb.wait_ns(49, 40), Some(1));
        rb.flush_expired(50, 40, &mut out);
        assert_eq!(out, [4094, 4095, 1]);
        assert_eq!(rb.wait_ns(50, 40), Some(5));
        rb.insert(5, 5, 55, &mut out);
        rb.flush_expired(95, 40, &mut out);
        assert_eq!(out, [4094, 4095, 1, 3, 5]);
        assert_eq!(rb.wait_ns(95, 40), None);
    }

    #[test]
    fn test_beacon_parser_and_mgmt_builders() {
        let bssid = [0x28, 0x94, 0x01, 0x3f, 0xcf, 0xfd];
        let sta = [0xf8, 0xe4, 0xe3, 0x51, 0x2d, 0xea];
        let mut bcn = vec![0u8; 36];
        bcn[0] = 0x80; // Beacon
        bcn[4..10].copy_from_slice(&[0xFF; 6]);
        bcn[10..16].copy_from_slice(&bssid);
        bcn[16..22].copy_from_slice(&bssid);
        bcn[32..34].copy_from_slice(&100u16.to_le_bytes());
        bcn[34..36].copy_from_slice(&0x0431u16.to_le_bytes());
        bcn.extend_from_slice(&[0, 6, b'T', b'e', b's', b't', b'A', b'P']);
        bcn.extend_from_slice(&[3, 1, 6]); // Channel 6
        bcn.extend_from_slice(&WPA2_CCMP_RSN_IE);

        let parsed = parse_beacon_or_probe_resp(&bcn, 1).expect("beacon");
        assert_eq!(parsed.ssid, "TestAP");
        assert_eq!(parsed.bssid, bssid);
        assert_eq!(parsed.channel, 6);
        assert!(parsed.has_rsn_wpa2);

        let auth = build_auth_req(sta, bssid, 1);
        assert_eq!(auth.len(), 30);
        let assoc = build_assoc_req(sta, bssid, "TestAP", 2, false, true);
        assert!(assoc.len() > 60);

        // Verify 5 GHz VHT80 Beacon IE parsing (Tag 61 HT Op + Tag 191 VHT Caps + Tag 192 VHT Op).
        let mut bcn5 = vec![0u8; 36];
        bcn5[0] = 0x80;
        bcn5[4..10].copy_from_slice(&[0xFF; 6]);
        bcn5[10..16].copy_from_slice(&bssid);
        bcn5[16..22].copy_from_slice(&bssid);
        bcn5[32..34].copy_from_slice(&100u16.to_le_bytes());
        bcn5[34..36].copy_from_slice(&0x0431u16.to_le_bytes());
        bcn5.extend_from_slice(&[0, 6, b'T', b'e', b's', b't', b'5', b'G']);
        bcn5.extend_from_slice(&[61, 22, 153, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut vht_cap = [0u8; 14];
        vht_cap[0] = 191;
        vht_cap[1] = 12;
        vht_cap[2..6].copy_from_slice(&0x0380_01B2u32.to_le_bytes());
        vht_cap[6..8].copy_from_slice(&0xFFFAu16.to_le_bytes());
        vht_cap[10..12].copy_from_slice(&0xFFFAu16.to_le_bytes());
        bcn5.extend_from_slice(&vht_cap);
        bcn5.extend_from_slice(&[192, 5, 1, 155, 0, 0xFC, 0xFF]); // 80 MHz, center seg0 = ch 155 (5775 MHz)

        let p5 = parse_beacon_or_probe_resp(&bcn5, 153).expect("5g beacon");
        assert_eq!(p5.channel, 153);
        assert!(p5.has_ht);
        assert_eq!(p5.ht_sec_chan_offset, 3);
        assert!(p5.has_vht);
        assert_eq!(p5.vht_chan_width, 1);
        assert_eq!(p5.vht_center_seg0, 155);
        assert_eq!(p5.vht_rx_mcs_map, 0xFFFA);

        let assoc_vht = build_assoc_req_vht(
            sta,
            bssid,
            "Test5G",
            3,
            true,
            true,
            true,
            true,
            true,
            true,
            0x0380_01B2,
        );
        assert!(assoc_vht.windows(2).any(|w| w == [191, 12]));
    }
}
