//! Host-Target Control (HTC) framing, credit reports, and service connection handshake.

use alloc::vec::Vec;

pub const HTC_HDR_LEN: usize = 8;

pub const HTC_FLAG_NEED_CREDIT_UPDATE: u8 = 0x01;
pub const HTC_RX_FLAG_TRAILER_PRESENT: u8 = 0x02;

pub const HTC_MSG_READY_ID: u16 = 1;
pub const HTC_MSG_CONNECT_SERVICE_ID: u16 = 2;
pub const HTC_MSG_CONNECT_SERVICE_RESP_ID: u16 = 3;
pub const HTC_MSG_SETUP_COMPLETE_EX_ID: u16 = 5;

pub const HTC_CONN_FLAGS_DISABLE_CREDIT_FLOW_CTRL: u16 = 1 << 3;
pub const HTC_CONN_FLAGS_RECV_ALLOC_LSB: u16 = 8;

pub const HTC_CONN_SVC_STATUS_SUCCESS: u8 = 0;

pub const HTC_RECORD_NULL: u8 = 0;
pub const HTC_RECORD_CREDITS: u8 = 1;

// HTC service IDs (`(group << 8) | idx`)
pub const HTC_SVC_ID_RSVD_CTRL: u16 = 0x0001;
pub const HTC_SVC_ID_WMI_CONTROL: u16 = 0x0100;
pub const HTC_SVC_ID_WMI_DATA_BE: u16 = 0x0101;
pub const HTC_SVC_ID_WMI_DATA_BK: u16 = 0x0102;
pub const HTC_SVC_ID_WMI_DATA_VI: u16 = 0x0103;
pub const HTC_SVC_ID_WMI_DATA_VO: u16 = 0x0104;
pub const HTC_SVC_ID_HTT_DATA_MSG: u16 = 0x0300;
pub const HTC_SVC_ID_TEST_RAW_STREAMS: u16 = 0xFE00;

/// Decoded HTC frame header + sliced payload + credit updates parsed from any trailer.
#[derive(Debug, PartialEq, Eq)]
pub struct ParsedHtcRx<'a> {
    pub eid: u8,
    pub flags: u8,
    pub payload: &'a [u8],
    pub credit_reports: Vec<(u8, u8)>,
}

/// Encode an 8-byte HTC TX header.
#[inline]
pub const fn encode_htc_hdr(eid: u8, flags: u8, payload_len: u16, seq_no: u8) -> [u8; HTC_HDR_LEN] {
    let l = payload_len.to_le_bytes();
    [eid, flags, l[0], l[1], 0, seq_no, 0, 0]
}

/// Parse an incoming HTC packet, stripping its 8-byte header and any trailing credit records.
pub fn parse_htc_rx(buf: &[u8]) -> Option<ParsedHtcRx<'_>> {
    if buf.len() < HTC_HDR_LEN {
        return None;
    }
    let eid = buf[0];
    let flags = buf[1];
    let total_len = u16::from_le_bytes([buf[2], buf[3]]) as usize;
    let trailer_len = if (flags & HTC_RX_FLAG_TRAILER_PRESENT) != 0 {
        buf[4] as usize
    } else {
        0
    };
    if HTC_HDR_LEN + total_len > buf.len() || trailer_len > total_len {
        return None;
    }
    let payload_len = total_len - trailer_len;
    let payload = &buf[HTC_HDR_LEN..HTC_HDR_LEN + payload_len];
    let mut credit_reports = Vec::new();
    if trailer_len > 0 {
        let trailer = &buf[HTC_HDR_LEN + payload_len..HTC_HDR_LEN + total_len];
        let mut off = 0usize;
        while off + 4 <= trailer.len() {
            let rec_id = trailer[off];
            let rec_len = trailer[off + 1] as usize;
            off += 4;
            if off + rec_len > trailer.len() {
                break;
            }
            if rec_id == HTC_RECORD_CREDITS {
                let mut roff = 0usize;
                while roff + 4 <= rec_len {
                    let rep_eid = trailer[off + roff];
                    let rep_credits = trailer[off + roff + 1];
                    credit_reports.push((rep_eid, rep_credits));
                    roff += 4;
                }
            }
            off += rec_len;
        }
    }
    Some(ParsedHtcRx {
        eid,
        flags,
        payload,
        credit_reports,
    })
}

/// Parsed `ATH10K_HTC_MSG_READY_ID` control message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtcReadyInfo {
    pub credit_count: u16,
    pub credit_size: u16,
    pub max_endpoints: u8,
}

pub fn parse_htc_ready(payload: &[u8]) -> Option<HtcReadyInfo> {
    if payload.len() < 8 {
        return None;
    }
    let msg_id = u16::from_le_bytes([payload[0], payload[1]]);
    if msg_id != HTC_MSG_READY_ID {
        return None;
    }
    Some(HtcReadyInfo {
        credit_count: u16::from_le_bytes([payload[2], payload[3]]),
        credit_size: u16::from_le_bytes([payload[4], payload[5]]),
        max_endpoints: payload[6],
    })
}

/// Build an HTC `CONNECT_SERVICE` payload (8 bytes, before HTC header).
pub fn build_htc_connect_service(
    service_id: u16,
    tx_credit_alloc: u8,
    disable_credit_flow_ctrl: bool,
) -> [u8; 8] {
    let mut flags = (tx_credit_alloc as u16) << HTC_CONN_FLAGS_RECV_ALLOC_LSB;
    if disable_credit_flow_ctrl {
        flags |= HTC_CONN_FLAGS_DISABLE_CREDIT_FLOW_CTRL;
    }
    let mut out = [0u8; 8];
    out[0..2].copy_from_slice(&HTC_MSG_CONNECT_SERVICE_ID.to_le_bytes());
    out[2..4].copy_from_slice(&service_id.to_le_bytes());
    out[4..6].copy_from_slice(&flags.to_le_bytes());
    out
}

/// Parsed HTC `CONNECT_SERVICE_RESP` message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtcConnectResp {
    pub service_id: u16,
    pub status: u8,
    pub eid: u8,
    pub max_msg_size: u16,
}

pub fn parse_htc_connect_resp(payload: &[u8]) -> Option<HtcConnectResp> {
    if payload.len() < 8 {
        return None;
    }
    let msg_id = u16::from_le_bytes([payload[0], payload[1]]);
    if msg_id != HTC_MSG_CONNECT_SERVICE_RESP_ID {
        return None;
    }
    Some(HtcConnectResp {
        service_id: u16::from_le_bytes([payload[2], payload[3]]),
        status: payload[4],
        eid: payload[5],
        max_msg_size: u16::from_le_bytes([payload[6], payload[7]]),
    })
}

/// Build an HTC `SETUP_COMPLETE_EX` payload (12 bytes, before HTC header).
pub fn build_htc_setup_complete_ex() -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..2].copy_from_slice(&HTC_MSG_SETUP_COMPLETE_EX_ID.to_le_bytes());
    out
}
