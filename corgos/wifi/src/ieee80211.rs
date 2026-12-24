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
            61 if len >= 1 => {
                channel = body[0]; // HT Operation (primary channel for 2.4/5 GHz)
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

/// Build an 802.11 Association Request carrying SSID, rates, and WPA2-PSK CCMP RSN IE.
pub fn build_assoc_req(
    src_mac: [u8; 6],
    bssid: [u8; 6],
    ssid: &str,
    seq: u16,
    is_5ghz: bool,
    include_rsn: bool,
) -> Vec<u8> {
    let mut f = Vec::with_capacity(96);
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
    f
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

/// Convert a decrypted 802.11 FromDS Data frame (header + LLC/SNAP payload) into an 802.3 Ethernet frame.
pub fn data_80211_to_eth(hdr_80211: &[u8], llc_payload: &[u8]) -> Option<Vec<u8>> {
    if hdr_80211.len() < 24 || llc_payload.len() < 8 {
        return None;
    }
    if llc_payload[0..6] != LLC_SNAP_HDR {
        return None;
    }
    let da = &hdr_80211[4..10];
    let sa = &hdr_80211[16..22]; // FromDS: A1=DA, A2=BSSID, A3=SA
    let ethertype = &llc_payload[6..8];
    let payload = &llc_payload[8..];

    let mut eth = Vec::with_capacity(14 + payload.len());
    eth.extend_from_slice(da);
    eth.extend_from_slice(sa);
    eth.extend_from_slice(ethertype);
    eth.extend_from_slice(payload);
    Some(eth)
}

/// Wrap an 802.3 Ethernet frame into an 802.11 ToDS Data frame using a pre-expanded AES-128 key.
pub fn eth_to_80211_data_with_key(
    eth: &[u8],
    bssid: [u8; 6],
    src_mac: [u8; 6],
    seq: u16,
    ccmp_tk_pn: Option<(&Aes128EncKey, u64)>,
) -> Option<Vec<u8>> {
    if eth.len() < 14 {
        return None;
    }
    let da = &eth[0..6];
    let ethertype = &eth[12..14];
    let payload = &eth[14..];

    let mut hdr = [0u8; 24];
    hdr[0] = 0x08; // Type=Data(2), Subtype=Data(0)
    hdr[1] = if ccmp_tk_pn.is_some() { 0x41 } else { 0x01 }; // ToDS | [Protected]
    hdr[4..10].copy_from_slice(&bssid); // A1: BSSID (RA)
    hdr[10..16].copy_from_slice(&src_mac); // A2: STA MAC (TA)
    hdr[16..22].copy_from_slice(da); // A3: DA
    hdr[22..24].copy_from_slice(&(seq << 4).to_le_bytes());

    let mut llc = Vec::with_capacity(8 + payload.len());
    llc.extend_from_slice(&LLC_SNAP_HDR);
    llc.extend_from_slice(ethertype);
    llc.extend_from_slice(payload);

    let mut out = Vec::with_capacity(24 + llc.len() + 16);
    out.extend_from_slice(&hdr);
    if let Some((tk, pn)) = ccmp_tk_pn {
        let enc = ccmp_encrypt_with_key(tk, &hdr, 0, pn, &llc)?;
        out.extend_from_slice(&enc);
    } else {
        out.extend_from_slice(&llc);
    }
    Some(out)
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

        // Test 802.3 -> CCMP 802.11 -> decrypt -> 802.3 round-trip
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
    }
}
