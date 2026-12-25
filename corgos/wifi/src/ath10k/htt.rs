//! Host Target Transport (HTT-TLV) TX/RX descriptors, ring setup, and `htt_rx_desc_v1`
//! decapsulation for QCA6174 hw3.2 (`HTT_OP_VERSION_TLV`).

use crate::ath10k::htc::{encode_htc_hdr, HTC_HDR_LEN};
use crate::ieee80211::LLC_SNAP_HDR;
use alloc::vec::Vec;

// --- HTT H2T message types ---

pub const HTT_H2T_MSG_TYPE_VERSION_REQ: u8 = 0;
pub const HTT_H2T_MSG_TYPE_TX_FRM: u8 = 1;
pub const HTT_H2T_MSG_TYPE_RX_RING_CFG: u8 = 2;
pub const HTT_H2T_MSG_TYPE_AGGR_CFG: u8 = 5;

// --- HTT-TLV T2H message types (`htt_tlv_t2h_msg_type`) ---

pub const HTT_TLV_T2H_VERSION_CONF: u8 = 0x00;
pub const HTT_TLV_T2H_RX_IND: u8 = 0x01;
pub const HTT_TLV_T2H_RX_FLUSH: u8 = 0x02;
pub const HTT_TLV_T2H_PEER_MAP: u8 = 0x03;
pub const HTT_TLV_T2H_PEER_UNMAP: u8 = 0x04;
pub const HTT_TLV_T2H_RX_ADDBA: u8 = 0x05;
pub const HTT_TLV_T2H_RX_DELBA: u8 = 0x06;
pub const HTT_TLV_T2H_TX_COMPL_IND: u8 = 0x07;
pub const HTT_TLV_T2H_SEC_IND: u8 = 0x0B;
pub const HTT_TLV_T2H_MGMT_TX_COMPL_IND: u8 = 0x0E;
pub const HTT_TLV_T2H_RX_IN_ORD_PADDR_IND: u8 = 0x12;

// --- HTT TX/RX modes (`ath10k_hw_txrx_mode`) ---

pub const ATH10K_HW_TXRX_RAW: u8 = 0;
pub const ATH10K_HW_TXRX_NATIVE_WIFI: u8 = 1;
pub const ATH10K_HW_TXRX_ETHERNET: u8 = 2;
pub const ATH10K_HW_TXRX_MGMT: u8 = 3;

// --- HTT TX descriptor flags ---

pub const HTT_TX_FLAGS0_MAC_HDR_PRESENT: u8 = 1 << 0;
pub const HTT_TX_FLAGS0_NO_AGGR: u8 = 1 << 1;
pub const HTT_TX_FLAGS0_NO_ENCRYPT: u8 = 1 << 2;
pub const HTT_TX_FLAGS0_PKT_TYPE_LSB: u8 = 5;

pub const HTT_TX_FLAGS1_VDEV_ID_MASK: u16 = 0x003F;
pub const HTT_TX_FLAGS1_EXT_TID_LSB: u16 = 6;
pub const HTT_TX_FLAGS1_POSTPONED: u16 = 1 << 11;

pub const HTT_TX_EXT_TID_NON_QOS: u8 = 16;
pub const HTT_TX_EXT_TID_MGMT: u8 = 17;
pub const HTT_INVALID_PEERID: u32 = 0xFFFF;
pub const HTT_TX_PREFETCH_LEN: usize = 50;

// --- `htt_rx_desc_v1` layout (300 bytes = 75 dwords) for QCA6174 ---

pub const HTT_RX_BUF_SIZE: usize = 2048;
pub const HTT_RX_DESC_V1_SIZE: usize = 300;
pub const HTT_RX_DESC_OFF_ATTENTION: usize = 4;
pub const HTT_RX_DESC_OFF_FRAG_INFO: usize = 8;
pub const HTT_RX_DESC_OFF_MPDU_START: usize = 12;
pub const HTT_RX_DESC_OFF_MSDU_START: usize = 24;
pub const HTT_RX_DESC_OFF_MSDU_END: usize = 40;
pub const HTT_RX_DESC_OFF_MPDU_END: usize = 80;
pub const HTT_RX_DESC_OFF_PPDU_START: usize = 84;
pub const HTT_RX_DESC_OFF_PPDU_END: usize = 124;
pub const HTT_RX_DESC_OFF_HDR_STATUS: usize = 236;
pub const HTT_RX_DESC_OFF_PAYLOAD: usize = 300;

pub const RX_ATTENTION_FLAGS_MGMT_TYPE: u32 = 1 << 8;
pub const RX_ATTENTION_FLAGS_CTRL_TYPE: u32 = 1 << 9;
pub const RX_ATTENTION_FLAGS_DECRYPT_ERR: u32 = 1 << 29;
pub const RX_ATTENTION_FLAGS_FCS_ERR: u32 = 1 << 30;
pub const RX_ATTENTION_FLAGS_MSDU_DONE: u32 = 1 << 31;

pub const RX_MSDU_START_INFO1_DECAP_SHIFT: u32 = 8;
pub const RX_MSDU_START_INFO1_DECAP_MASK: u32 = 0x3;
pub const RX_MSDU_DECAP_RAW: u32 = 0;
pub const RX_MSDU_DECAP_NATIVE_WIFI: u32 = 1;
pub const RX_MSDU_DECAP_ETHERNET2_DIX: u32 = 2;
pub const RX_MSDU_DECAP_8023_SNAP_LLC: u32 = 3;

pub const RX_IN_ORD_INFO_OFFLOAD: u8 = 1 << 5;

/// Size of `ath10k_htt_txbuf_32` (`frags[2]`(16) + `htc_hdr`(8) + `cmd_hdr`(1) + `data_tx_desc`(15)).
pub const HTT_TXBUF32_SIZE: usize = 40;
pub const HTT_TXBUF32_HTC_OFF: usize = 16;
pub const HTT_TXBUF32_SEND_LEN: usize = 24;

/// Build 4-byte `HTT_H2T_MSG_TYPE_VERSION_REQ` payload.
pub const fn build_htt_ver_req() -> [u8; 4] {
    [HTT_H2T_MSG_TYPE_VERSION_REQ, 0, 0, 0]
}

/// Build 3-byte `HTT_H2T_MSG_TYPE_AGGR_CFG` payload.
pub const fn build_htt_aggr_cfg(max_ampdu: u8, max_amsdu: u8) -> [u8; 3] {
    [HTT_H2T_MSG_TYPE_AGGR_CFG, max_ampdu, max_amsdu]
}

/// Build 40-byte `HTT_H2T_MSG_TYPE_RX_RING_CFG` payload for QCA6174 (32-bit DMA ring).
pub fn build_htt_rx_ring_cfg_32(
    fw_idx_shadow_paddr: u32,
    rx_ring_base_paddr: u32,
    rx_ring_len: u16,
    rx_ring_bufsize: u16,
    fw_idx_init_val: u16,
) -> [u8; 40] {
    let mut out = [0u8; 40];
    // hdr(1) + setup_hdr(3) = 4 bytes
    out[0] = HTT_H2T_MSG_TYPE_RX_RING_CFG;
    out[1] = 1; // num_rings = 1
    // ring32 starts at offset 4 (36 bytes):
    out[4..8].copy_from_slice(&fw_idx_shadow_paddr.to_le_bytes());
    out[8..12].copy_from_slice(&rx_ring_base_paddr.to_le_bytes());
    out[12..14].copy_from_slice(&rx_ring_len.to_le_bytes());
    out[14..16].copy_from_slice(&rx_ring_bufsize.to_le_bytes());
    // Enable all descriptor + RX class flags (`0xFFFF`), matching `ath10k_htt_send_rx_ring_cfg_32`.
    out[16..18].copy_from_slice(&0xFFFFu16.to_le_bytes());
    out[18..20].copy_from_slice(&fw_idx_init_val.to_le_bytes());
    // `htt_rx_ring_rx_desc_offsets` (10 x u16 dword offsets into `htt_rx_desc_v1`):
    let offsets: [u16; 10] = [
        (HTT_RX_DESC_OFF_HDR_STATUS / 4) as u16, // mac80211_hdr_offset = 59
        (HTT_RX_DESC_OFF_PAYLOAD / 4) as u16,    // msdu_payload_offset = 75
        (HTT_RX_DESC_OFF_PPDU_START / 4) as u16, // ppdu_start_offset = 21
        (HTT_RX_DESC_OFF_PPDU_END / 4) as u16,   // ppdu_end_offset = 31
        (HTT_RX_DESC_OFF_MPDU_START / 4) as u16, // mpdu_start_offset = 3
        (HTT_RX_DESC_OFF_MPDU_END / 4) as u16,   // mpdu_end_offset = 20
        (HTT_RX_DESC_OFF_MSDU_START / 4) as u16, // msdu_start_offset = 6
        (HTT_RX_DESC_OFF_MSDU_END / 4) as u16,   // msdu_end_offset = 10
        (HTT_RX_DESC_OFF_ATTENTION / 4) as u16,  // rx_attention_offset = 1
        (HTT_RX_DESC_OFF_FRAG_INFO / 4) as u16,  // frag_info_offset = 2
    ];
    for (i, w) in offsets.iter().enumerate() {
        let off = 20 + i * 2;
        out[off..off + 2].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Encode a 40-byte `ath10k_htt_txbuf_32` for direct CE4 scatter-gather TX (`[txbuf[16..40], msdu[..prefetch]]`).
#[allow(clippy::too_many_arguments)]
pub fn build_htt_txbuf_32(
    htt_eid: u8,
    txmode: u8,
    vdev_id: u8,
    tid: u8,
    no_encrypt: bool,
    msdu_id: u16,
    msdu_paddr: u32,
    msdu_len: u16,
    txbuf_paddr: u32,
    prefetch_len: usize,
) -> [u8; HTT_TXBUF32_SIZE] {
    let mut out = [0u8; HTT_TXBUF32_SIZE];

    // Fragment list at bytes 0..16 (`frags[0] = (msdu_paddr, msdu_len)`, `frags[1] = (0, 0)`).
    out[0..4].copy_from_slice(&msdu_paddr.to_le_bytes());
    out[4..8].copy_from_slice(&(msdu_len as u32).to_le_bytes());

    let (frags_paddr, mut flags0) = if txmode == ATH10K_HW_TXRX_MGMT {
        (
            msdu_paddr,
            HTT_TX_FLAGS0_MAC_HDR_PRESENT | (ATH10K_HW_TXRX_MGMT << HTT_TX_FLAGS0_PKT_TYPE_LSB),
        )
    } else {
        let mut f0 = (txmode & 0x7) << HTT_TX_FLAGS0_PKT_TYPE_LSB;
        if txmode == ATH10K_HW_TXRX_NATIVE_WIFI || txmode == ATH10K_HW_TXRX_RAW {
            f0 |= HTT_TX_FLAGS0_MAC_HDR_PRESENT;
        }
        (txbuf_paddr, f0)
    };
    if no_encrypt {
        flags0 |= HTT_TX_FLAGS0_NO_ENCRYPT;
    }

    let flags1: u16 = ((vdev_id as u16) & HTT_TX_FLAGS1_VDEV_ID_MASK)
        | (((tid as u16) & 0x1F) << HTT_TX_FLAGS1_EXT_TID_LSB)
        | HTT_TX_FLAGS1_POSTPONED;

    // HTC header at bytes 16..24 (`len = 16 + prefetch_len`)
    let htc_hdr = encode_htc_hdr(htt_eid, 0, (16 + prefetch_len) as u16, 0);
    out[16..16 + HTC_HDR_LEN].copy_from_slice(&htc_hdr);

    // `htt_cmd_hdr` (byte 24) + `htt_data_tx_desc` (bytes 25..40)
    out[24] = HTT_H2T_MSG_TYPE_TX_FRM;
    out[25] = flags0;
    out[26..28].copy_from_slice(&flags1.to_le_bytes());
    out[28..30].copy_from_slice(&msdu_len.to_le_bytes());
    out[30..32].copy_from_slice(&msdu_id.to_le_bytes());
    out[32..36].copy_from_slice(&frags_paddr.to_le_bytes());
    // peerid = HTT_INVALID_PEERID (0x0000_FFFF, freq = 0)
    out[36..40].copy_from_slice(&HTT_INVALID_PEERID.to_le_bytes());
    out
}

/// Decoded HTT-TLV target-to-host indication.
#[derive(Debug, PartialEq, Eq)]
pub enum HttT2hMsg {
    VersionConf {
        major: u8,
        minor: u8,
    },
    TxCompl {
        status: u8,
        msdu_ids: Vec<u16>,
    },
    MgmtTxCompl {
        desc_id: u32,
        status: u32,
    },
    PeerMap {
        vdev_id: u8,
        peer_id: u16,
        mac: [u8; 6],
    },
    PeerUnmap {
        peer_id: u16,
    },
    RxInOrdPaddr {
        vdev_id: u8,
        peer_id: u16,
        offload: bool,
        msdus: Vec<(u32, u16)>,
    },
    Other(u8),
}

/// Parse an HTT-TLV T2H message (payload after the 8-byte HTC header).
pub fn parse_htt_t2h(payload: &[u8]) -> Option<HttT2hMsg> {
    let msg_type = *payload.first()?;
    match msg_type {
        HTT_TLV_T2H_VERSION_CONF if payload.len() >= 4 => Some(HttT2hMsg::VersionConf {
            minor: payload[1],
            major: payload[2],
        }),
        HTT_TLV_T2H_TX_COMPL_IND if payload.len() >= 4 => {
            let status = payload[1] & 0x07;
            let num_msdus = payload[2] as usize;
            let mut msdu_ids = Vec::with_capacity(num_msdus);
            for i in 0..num_msdus {
                let off = 4 + i * 2;
                if off + 2 > payload.len() {
                    break;
                }
                msdu_ids.push(u16::from_le_bytes([payload[off], payload[off + 1]]));
            }
            Some(HttT2hMsg::TxCompl { status, msdu_ids })
        }
        HTT_TLV_T2H_MGMT_TX_COMPL_IND if payload.len() >= 12 => Some(HttT2hMsg::MgmtTxCompl {
            desc_id: u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]),
            status: u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]),
        }),
        HTT_TLV_T2H_PEER_MAP if payload.len() >= 10 => {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&payload[4..10]);
            Some(HttT2hMsg::PeerMap {
                vdev_id: payload[1],
                peer_id: u16::from_le_bytes([payload[2], payload[3]]),
                mac,
            })
        }
        HTT_TLV_T2H_PEER_UNMAP if payload.len() >= 4 => Some(HttT2hMsg::PeerUnmap {
            peer_id: u16::from_le_bytes([payload[2], payload[3]]),
        }),
        HTT_TLV_T2H_RX_IN_ORD_PADDR_IND if payload.len() >= 8 => {
            let info = payload[1];
            let peer_id = u16::from_le_bytes([payload[2], payload[3]]);
            let vdev_id = payload[4];
            let msdu_count = u16::from_le_bytes([payload[6], payload[7]]) as usize;
            let offload = (info & RX_IN_ORD_INFO_OFFLOAD) != 0;
            let mut msdus = Vec::with_capacity(msdu_count);
            for i in 0..msdu_count {
                let off = 8 + i * 8;
                if off + 8 > payload.len() {
                    break;
                }
                let paddr = u32::from_le_bytes([
                    payload[off],
                    payload[off + 1],
                    payload[off + 2],
                    payload[off + 3],
                ]);
                let len = u16::from_le_bytes([payload[off + 4], payload[off + 5]]);
                msdus.push((paddr, len));
            }
            Some(HttT2hMsg::RxInOrdPaddr {
                vdev_id,
                peer_id,
                offload,
                msdus,
            })
        }
        other => Some(HttT2hMsg::Other(other)),
    }
}

/// Convert a Native Wi-Fi decapped 802.11 MSDU (`[24B 802.11 hdr][8B LLC/SNAP][payload]`) into
/// an 802.3 Ethernet frame directly in `dst` with zero heap allocations.
pub fn nwifi_msdu_to_eth_into(msdu: &[u8], dst: &mut [u8]) -> Option<usize> {
    if msdu.len() < 24 + 8 {
        return None;
    }
    let fc0 = msdu[0];
    let fc1 = msdu[1];
    let ftype = (fc0 >> 2) & 0x3;
    if ftype != 2 {
        return None;
    }
    let is_4addr = (fc1 & 0x03) == 0x03;
    let hdr_len = if is_4addr { 32 } else { 24 };
    if msdu.len() < hdr_len + 8 {
        return None;
    }
    let (da, sa) = match fc1 & 0x03 {
        0x02 => (&msdu[4..10], &msdu[16..22]),  // FromDS: A1=DA, A2=BSSID, A3=SA
        0x01 => (&msdu[16..22], &msdu[10..16]), // ToDS: A1=BSSID, A2=SA, A3=DA
        0x03 => (&msdu[16..22], &msdu[24..30]), // WDS: A3=DA, A4=SA
        _ => (&msdu[4..10], &msdu[10..16]),     // IBSS: A1=DA, A2=SA
    };
    let llc = &msdu[hdr_len..];
    if llc.len() < 8 || llc[..6] != LLC_SNAP_HDR {
        return None;
    }
    let ethertype = &llc[6..8];
    let payload = &llc[8..];
    let total = 14 + payload.len();
    if total > dst.len() {
        return None;
    }
    dst[0..6].copy_from_slice(da);
    dst[6..12].copy_from_slice(sa);
    dst[12..14].copy_from_slice(ethertype);
    dst[14..total].copy_from_slice(payload);
    Some(total)
}

/// Convert a Native Wi-Fi decapped 802.11 MSDU (`[24B 802.11 hdr][8B LLC/SNAP][payload]`) into
/// an 802.3 Ethernet frame.
pub fn nwifi_msdu_to_eth(msdu: &[u8]) -> Option<Vec<u8>> {
    let mut eth = alloc::vec![0u8; msdu.len()];
    let n = nwifi_msdu_to_eth_into(msdu, &mut eth)?;
    eth.truncate(n);
    Some(eth)
}

/// Extract a decapsulated 802.3 Ethernet frame from a completed QCA6174 HTT RX ring buffer
/// directly into `dst` without heap allocation.
pub fn extract_rx_eth_frame_into(
    rx_buf: &[u8],
    msdu_len: usize,
    offload: bool,
    dst: &mut [u8],
) -> Option<usize> {
    if offload {
        if rx_buf.len() < 7 {
            return None;
        }
        let len = u16::from_le_bytes([rx_buf[0], rx_buf[1]]) as usize;
        if 7 + len > rx_buf.len() {
            return None;
        }
        return nwifi_msdu_to_eth_into(&rx_buf[7..7 + len], dst);
    }
    if rx_buf.len() < HTT_RX_DESC_V1_SIZE || HTT_RX_DESC_V1_SIZE + msdu_len > rx_buf.len() {
        return None;
    }
    let att = u32::from_le_bytes([
        rx_buf[HTT_RX_DESC_OFF_ATTENTION],
        rx_buf[HTT_RX_DESC_OFF_ATTENTION + 1],
        rx_buf[HTT_RX_DESC_OFF_ATTENTION + 2],
        rx_buf[HTT_RX_DESC_OFF_ATTENTION + 3],
    ]);
    if (att & RX_ATTENTION_FLAGS_MSDU_DONE) == 0
        || (att & (RX_ATTENTION_FLAGS_FCS_ERR | RX_ATTENTION_FLAGS_DECRYPT_ERR)) != 0
        || (att & (RX_ATTENTION_FLAGS_MGMT_TYPE | RX_ATTENTION_FLAGS_CTRL_TYPE)) != 0
    {
        return None;
    }
    let info1_off = HTT_RX_DESC_OFF_MSDU_START + 8;
    let info1 = u32::from_le_bytes([
        rx_buf[info1_off],
        rx_buf[info1_off + 1],
        rx_buf[info1_off + 2],
        rx_buf[info1_off + 3],
    ]);
    let decap = (info1 >> RX_MSDU_START_INFO1_DECAP_SHIFT) & RX_MSDU_START_INFO1_DECAP_MASK;
    let payload = &rx_buf[HTT_RX_DESC_OFF_PAYLOAD..HTT_RX_DESC_OFF_PAYLOAD + msdu_len];
    match decap {
        RX_MSDU_DECAP_NATIVE_WIFI => nwifi_msdu_to_eth_into(payload, dst),
        RX_MSDU_DECAP_ETHERNET2_DIX if payload.len() >= 14 && payload.len() <= dst.len() => {
            dst[..payload.len()].copy_from_slice(payload);
            Some(payload.len())
        }
        RX_MSDU_DECAP_8023_SNAP_LLC if payload.len() >= 22 && payload[14..20] == LLC_SNAP_HDR => {
            let total = payload.len() - 8;
            if total > dst.len() {
                return None;
            }
            dst[0..12].copy_from_slice(&payload[0..12]);
            dst[12..total].copy_from_slice(&payload[20..]);
            Some(total)
        }
        _ => None,
    }
}

/// Extract a decapsulated 802.3 Ethernet frame from a completed QCA6174 HTT RX ring buffer.
pub fn extract_rx_eth_frame(rx_buf: &[u8], msdu_len: usize, offload: bool) -> Option<Vec<u8>> {
    let mut eth = alloc::vec![0u8; rx_buf.len()];
    let n = extract_rx_eth_frame_into(rx_buf, msdu_len, offload, &mut eth)?;
    eth.truncate(n);
    Some(eth)
}

/// Build an unencrypted (or hardware-encrypted) Native Wi-Fi 802.11 ToDS frame for QCA6174 HTT TX
/// directly into `dst` with zero heap allocations.
pub fn eth_to_nwifi_tx_into(
    eth: &[u8],
    bssid: [u8; 6],
    src_mac: [u8; 6],
    seq: u16,
    hw_encrypt: bool,
    dst: &mut [u8],
) -> Option<usize> {
    if eth.len() < 14 {
        return None;
    }
    let payload = &eth[14..];
    let total = 24 + 8 + payload.len();
    if total > dst.len() {
        return None;
    }
    dst[0] = 0x08; // Data (non-QoS; firmware derives QoS header from HTT `ext_tid`)
    dst[1] = if hw_encrypt { 0x41 } else { 0x01 }; // ToDS | [Protected]
    dst[2] = 0x00;
    dst[3] = 0x00;
    dst[4..10].copy_from_slice(&bssid);
    dst[10..16].copy_from_slice(&src_mac);
    dst[16..22].copy_from_slice(&eth[0..6]); // A3 = DA
    dst[22..24].copy_from_slice(&(seq << 4).to_le_bytes());
    dst[24..30].copy_from_slice(&LLC_SNAP_HDR);
    dst[30..32].copy_from_slice(&eth[12..14]);
    dst[32..total].copy_from_slice(payload);
    Some(total)
}

/// Build an unencrypted (or hardware-encrypted) Native Wi-Fi 802.11 ToDS frame for QCA6174 HTT TX.
///
/// In Native Wi-Fi mode, QCA6174 expects a 24-byte non-QoS 802.11 header followed immediately
/// by the 8-byte LLC/SNAP header and payload (no QoS Control field and no CCMP IV/MIC). When
/// `hw_encrypt` is set, the Protected bit is set in Frame Control and hardware inserts the
/// CCMP header, encrypts the payload, and appends the MIC.
pub fn eth_to_nwifi_tx(
    eth: &[u8],
    bssid: [u8; 6],
    src_mac: [u8; 6],
    seq: u16,
    hw_encrypt: bool,
) -> Option<Vec<u8>> {
    if eth.len() < 14 {
        return None;
    }
    let mut out = alloc::vec![0u8; 24 + 8 + (eth.len() - 14)];
    let n = eth_to_nwifi_tx_into(eth, bssid, src_mac, seq, hw_encrypt, &mut out)?;
    out.truncate(n);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ath10k::{
        encode_ce_desc, encode_qca6174_service_to_pipe_map, encode_qca6174_target_ce_config,
        fw::*, htc::*, qca6174_num_banks, qca6174_targ_cpu_to_ce_addr, wmi_tlv::*,
    };
    use alloc::vec;

    #[test]
    fn test_ce_and_address_helpers() {
        assert_eq!(qca6174_num_banks(0x0034_0AFF), 9);
        assert_eq!(qca6174_targ_cpu_to_ce_addr(0x0000_0001, 0x0040_0800), 0x0030_0800);
        assert_eq!(qca6174_targ_cpu_to_ce_addr(0x0000_0001, 0x000A_0400), 0x002A_0400);
        let d = encode_ce_desc(0x1234_5678, 64, 3, true);
        assert_eq!(u32::from_le_bytes([d[0], d[1], d[2], d[3]]), 0x1234_5678);
        assert_eq!(u16::from_le_bytes([d[4], d[5]]), 64);
        assert_eq!(u16::from_le_bytes([d[6], d[7]]), (3 << 2) | 1);

        let pipe_cfg = encode_qca6174_target_ce_config();
        // CE5 override: PIPEDIR_OUT (2), nbytes_max = 2048.
        let ce5 = &pipe_cfg[5 * 24..6 * 24];
        assert_eq!(u32::from_le_bytes([ce5[0], ce5[1], ce5[2], ce5[3]]), 5);
        assert_eq!(u32::from_le_bytes([ce5[4], ce5[5], ce5[6], ce5[7]]), 2);
        assert_eq!(u32::from_le_bytes([ce5[12], ce5[13], ce5[14], ce5[15]]), 2048);

        let svc_map = encode_qca6174_service_to_pipe_map();
        // Entry 15: HTT_DATA_MSG PIPEDIR_IN overridden to pipe 1.
        let e15 = &svc_map[15 * 12..16 * 12];
        assert_eq!(u32::from_le_bytes([e15[0], e15[1], e15[2], e15[3]]), 0x0300);
        assert_eq!(u32::from_le_bytes([e15[4], e15[5], e15[6], e15[7]]), 1);
        assert_eq!(u32::from_le_bytes([e15[8], e15[9], e15[10], e15[11]]), 1);
    }

    #[test]
    fn test_firmware_sgmt_and_board2_parsers() {
        // Build synthetic `"SGMT"` firmware payload.
        let mut sgmt = Vec::new();
        sgmt.extend_from_slice(&BMI_SGMTFILE_MAGIC_NUM.to_le_bytes());
        sgmt.extend_from_slice(&0u32.to_le_bytes());
        sgmt.extend_from_slice(&0x0040_1000u32.to_le_bytes());
        sgmt.extend_from_slice(&4u32.to_le_bytes());
        sgmt.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        sgmt.extend_from_slice(&0x000A_0400u32.to_le_bytes());
        sgmt.extend_from_slice(&BMI_SGMTFILE_BEGINADDR.to_le_bytes());
        sgmt.extend_from_slice(&0u32.to_le_bytes());
        sgmt.extend_from_slice(&BMI_SGMTFILE_DONE.to_le_bytes());

        let recs = parse_sgmt_image(&sgmt).expect("sgmt");
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[0], SgmtRecord::Data { addr: 0x0040_1000, bytes: &[0xDE, 0xAD, 0xBE, 0xEF] });
        assert_eq!(recs[1], SgmtRecord::BeginAddr(0x000A_0400));
        assert_eq!(recs[2], SgmtRecord::Done);

        // Wrap inside `QCA-ATH10K` container.
        let mut blob = Vec::new();
        blob.extend_from_slice(ATH10K_FIRMWARE_MAGIC);
        blob.resize(12, 0);
        let push_ie = |dst: &mut Vec<u8>, id: u32, data: &[u8]| {
            dst.extend_from_slice(&id.to_le_bytes());
            dst.extend_from_slice(&(data.len() as u32).to_le_bytes());
            dst.extend_from_slice(data);
            let pad = (4 - (data.len() & 3)) & 3;
            dst.resize(dst.len() + pad, 0);
        };
        push_ie(&mut blob, FW_IE_FW_VERSION, b"WLAN.RM.4.4.1\0");
        push_ie(&mut blob, FW_IE_FEATURES, &0x10C0u16.to_le_bytes());
        push_ie(&mut blob, FW_IE_FW_IMAGE, &sgmt);
        push_ie(&mut blob, FW_IE_WMI_OP_VERSION, &WMI_OP_VERSION_TLV.to_le_bytes());
        push_ie(&mut blob, FW_IE_HTT_OP_VERSION, &HTT_OP_VERSION_TLV.to_le_bytes());

        let fw = parse_firmware_blob(&blob).expect("fw blob");
        assert_eq!(fw.version, "WLAN.RM.4.4.1");
        assert!(fw.has_feature(FW_FEATURE_IGNORE_OTP_RESULT));
        assert_eq!(fw.wmi_op_version, WMI_OP_VERSION_TLV);
        assert_eq!(fw.htt_op_version, HTT_OP_VERSION_TLV);
        assert_eq!(fw.fw_image, sgmt.as_slice());

        // Build synthetic `board-2.bin` with two board entries.
        let mut bd = Vec::new();
        bd.extend_from_slice(ATH10K_BOARD_MAGIC);
        bd.resize(20, 0);
        let mut entry = Vec::new();
        let name = b"bus=pci,vendor=168c,device=003e,subsystem-vendor=1a56,subsystem-device=143a";
        push_ie(&mut entry, BD_IE_BOARD_NAME, name);
        push_ie(&mut entry, BD_IE_BOARD_DATA, &[0x42; 16]);
        push_ie(&mut bd, BD_IE_BOARD, &entry);

        let found = find_board_in_board2(
            &bd,
            "bus=pci,vendor=168c,device=003e,subsystem-vendor=1a56,subsystem-device=143a",
        )
        .expect("board match");
        assert_eq!(found, &[0x42; 16]);
        assert!(find_board_in_board2(&bd, "bus=pci,vendor=168c,device=9999").is_none());
    }

    #[test]
    fn test_htc_and_wmi_tlv_roundtrip() {
        // HTC RX with credit trailer (eid=1, +2 credits)
        let mut htc_pkt = Vec::new();
        let payload = [0xAA, 0xBB, 0xCC, 0xDD];
        let trailer = [HTC_RECORD_CREDITS, 4, 0, 0, 1, 2, 0, 0];
        htc_pkt.extend_from_slice(&[
            1,
            HTC_RX_FLAG_TRAILER_PRESENT,
            (payload.len() + trailer.len()) as u8,
            0,
            trailer.len() as u8,
            0,
            0,
            0,
        ]);
        htc_pkt.extend_from_slice(&payload);
        htc_pkt.extend_from_slice(&trailer);
        let parsed = parse_htc_rx(&htc_pkt).expect("htc rx");
        assert_eq!(parsed.eid, 1);
        assert_eq!(parsed.payload, &payload);
        assert_eq!(parsed.credit_reports, vec![(1, 2)]);

        // WMI-TLV `READY_EVENT` parsing
        let mut ev = WmiTlvBuilder::new(WMI_TLV_READY_EVENTID, 40);
        let mut body = vec![0u8; 36];
        body[24..30].copy_from_slice(&[0x9C, 0xB6, 0xD0, 0x90, 0x8D, 0x9B]);
        body[32..36].copy_from_slice(&0u32.to_le_bytes());
        ev.push_tlv(TAG_STRUCT_READY_EVENT, &body);
        let raw_ev = ev.finish();
        let (ev_id, tlvs) = split_wmi_event(&raw_ev).expect("wmi ev");
        assert_eq!(ev_id, WMI_TLV_READY_EVENTID);
        let rdy = parse_ready_event(tlvs).expect("ready");
        assert_eq!(rdy.mac_addr, [0x9C, 0xB6, 0xD0, 0x90, 0x8D, 0x9B]);
        assert_eq!(rdy.status, 0);

        // Verify WMI-TLV init cmd and peer assoc cmd sizes and TLV framing
        let init_cmd = build_init_cmd(
            &[HostMemChunk {
                req_id: 1,
                paddr: 0x2000_0000,
                len: 4096,
            }],
            true,
            ATH10K_HW_TXRX_NATIVE_WIFI as u32,
        );
        let (cmd_id, init_tlvs) = split_wmi_event(&init_cmd).unwrap();
        assert_eq!(cmd_id, WMI_TLV_INIT_CMDID);
        let tags: Vec<u16> = TlvIter::new(init_tlvs).map(|(t, _)| t).collect();
        assert_eq!(
            tags,
            vec![
                TAG_STRUCT_INIT_CMD,
                TAG_STRUCT_RESOURCE_CONFIG,
                TAG_ARRAY_STRUCT
            ]
        );
    }

    #[test]
    fn test_htt_rx_ring_cfg_txbuf_and_nwifi_decap() {
        let cfg = build_htt_rx_ring_cfg_32(0x1000, 0x2000, 256, 2048, 127);
        assert_eq!(cfg[0], HTT_H2T_MSG_TYPE_RX_RING_CFG);
        assert_eq!(cfg[1], 1);
        assert_eq!(u16::from_le_bytes([cfg[20], cfg[21]]), 59);
        assert_eq!(u16::from_le_bytes([cfg[22], cfg[23]]), 75);

        let eth_in = [
            0x28, 0x94, 0x01, 0x3F, 0xCF, 0xFC, // DA
            0x9C, 0xB6, 0xD0, 0x90, 0x8D, 0x9B, // SA
            0x88, 0x8E, // EAPOL
            0x02, 0x03, 0x00, 0x5F,
        ];
        let nwifi = eth_to_nwifi_tx(
            &eth_in,
            [0x28, 0x94, 0x01, 0x3F, 0xCF, 0xFC],
            [0x9C, 0xB6, 0xD0, 0x90, 0x8D, 0x9B],
            7,
            false,
        )
        .expect("nwifi tx");
        assert_eq!(nwifi[0], 0x08);
        assert_eq!(nwifi[1], 0x01);
        assert_eq!(nwifi.len(), 24 + 8 + 4);

        // Place a FromDS Native Wi-Fi frame into a simulated `htt_rx_desc_v1` buffer.
        let mut rx_buf = vec![0u8; HTT_RX_BUF_SIZE];
        rx_buf[HTT_RX_DESC_OFF_ATTENTION..HTT_RX_DESC_OFF_ATTENTION + 4]
            .copy_from_slice(&RX_ATTENTION_FLAGS_MSDU_DONE.to_le_bytes());
        let info1 = RX_MSDU_DECAP_NATIVE_WIFI << RX_MSDU_START_INFO1_DECAP_SHIFT;
        rx_buf[HTT_RX_DESC_OFF_MSDU_START + 8..HTT_RX_DESC_OFF_MSDU_START + 12]
            .copy_from_slice(&info1.to_le_bytes());
        let mut rx_nwifi = Vec::new();
        rx_nwifi.extend_from_slice(&[0x08, 0x02, 0x00, 0x00]); // FromDS Data
        rx_nwifi.extend_from_slice(&[0x9C, 0xB6, 0xD0, 0x90, 0x8D, 0x9B]); // A1 = DA
        rx_nwifi.extend_from_slice(&[0x28, 0x94, 0x01, 0x3F, 0xCF, 0xFC]); // A2 = BSSID
        rx_nwifi.extend_from_slice(&[0x28, 0x94, 0x01, 0x3F, 0xCF, 0xFC]); // A3 = SA
        rx_nwifi.extend_from_slice(&[0x10, 0x00]);
        rx_nwifi.extend_from_slice(&LLC_SNAP_HDR);
        rx_nwifi.extend_from_slice(&[0x08, 0x00, 0x45, 0x00]);
        rx_buf[HTT_RX_DESC_OFF_PAYLOAD..HTT_RX_DESC_OFF_PAYLOAD + rx_nwifi.len()]
            .copy_from_slice(&rx_nwifi);

        let dec = extract_rx_eth_frame(&rx_buf, rx_nwifi.len(), false).expect("extract eth");
        assert_eq!(&dec[0..6], &[0x9C, 0xB6, 0xD0, 0x90, 0x8D, 0x9B]);
        assert_eq!(&dec[6..12], &[0x28, 0x94, 0x01, 0x3F, 0xCF, 0xFC]);
        assert_eq!(&dec[12..16], &[0x08, 0x00, 0x45, 0x00]);

        // Verify VHT80 channel planning and MCS map intersection for ch 153 (5765 MHz, seg0=155 -> 5775 MHz).
        let plan = plan_bss_channel(5765, true, 3, true, 1, 155);
        assert_eq!(plan.bw_mhz, 80);
        assert_eq!(plan.center_freq1_mhz, 5775);
        assert_eq!(plan.vdev_mode, MODE_11AC_VHT80);
        assert_eq!(plan.peer_mode, MODE_11AC_VHT80);
        assert_eq!(plan.chwidth_param, WMI_PEER_CHWIDTH_80MHZ);
        assert_eq!(intersect_vht_mcs_map(0xFFFA, 0xFFEA), 0xFFFA);
        assert_eq!(intersect_vht_mcs_map(0xFFFA, 0xFFF5), 0xFFF5);

        let assoc_cmd = build_peer_assoc_cmd_plan(
            0,
            [0x28, 0x94, 0x01, 0x3F, 0xCF, 0xFC],
            1,
            0x0431,
            plan,
            true,
            2,
            0x0380_01B2,
            0xFFFA,
            0xFFFA,
        );
        let (cid, tlvs) = split_wmi_event(&assoc_cmd).expect("peer assoc");
        assert_eq!(cid, WMI_TLV_PEER_ASSOC_CMDID);
        let vht_tlv = TlvIter::new(tlvs)
            .find(|&(t, _)| t == TAG_STRUCT_VHT_RATE_SET)
            .map(|(_, v)| v)
            .expect("vht rate set tlv");
        assert_eq!(u32::from_le_bytes([vht_tlv[4], vht_tlv[5], vht_tlv[6], vht_tlv[7]]), 0xFFFA);
        assert_eq!(u32::from_le_bytes([vht_tlv[12], vht_tlv[13], vht_tlv[14], vht_tlv[15]]), 0xFFFA);
    }
}
