//! WMI-TLV command builders and event parsers for Qualcomm Atheros QCA6174 (`firmware-6.bin`).
//!
//! Wire format: 4-byte `wmi_cmd_hdr` (`cmd_id: u32`) followed by one or more TLVs of the form
//! `[len: u16, tag: u16, value: [u8; len]]` where `len` is always rounded up to a multiple of 4.

use alloc::vec::Vec;

// --- WMI-TLV command IDs ---

pub const WMI_TLV_INIT_CMDID: u32 = 0x0001;
pub const WMI_TLV_START_SCAN_CMDID: u32 = 0x3001;
pub const WMI_TLV_STOP_SCAN_CMDID: u32 = 0x3002;
pub const WMI_TLV_SCAN_CHAN_LIST_CMDID: u32 = 0x3003;
pub const WMI_TLV_PDEV_SET_PARAM_CMDID: u32 = 0x4003;
pub const WMI_TLV_PDEV_SET_BASE_MACADDR_CMDID: u32 = 0x400D;
pub const WMI_TLV_VDEV_CREATE_CMDID: u32 = 0x5001;
pub const WMI_TLV_VDEV_DELETE_CMDID: u32 = 0x5002;
pub const WMI_TLV_VDEV_START_REQUEST_CMDID: u32 = 0x5003;
pub const WMI_TLV_VDEV_UP_CMDID: u32 = 0x5005;
pub const WMI_TLV_VDEV_STOP_CMDID: u32 = 0x5006;
pub const WMI_TLV_VDEV_DOWN_CMDID: u32 = 0x5007;
pub const WMI_TLV_VDEV_SET_PARAM_CMDID: u32 = 0x5008;
pub const WMI_TLV_VDEV_INSTALL_KEY_CMDID: u32 = 0x5009;
pub const WMI_TLV_PEER_CREATE_CMDID: u32 = 0x6001;
pub const WMI_TLV_PEER_DELETE_CMDID: u32 = 0x6002;
pub const WMI_TLV_PEER_SET_PARAM_CMDID: u32 = 0x6004;
pub const WMI_TLV_PEER_ASSOC_CMDID: u32 = 0x6005;
pub const WMI_TLV_MGMT_TX_SEND_CMD: u32 = 0x7008;
pub const WMI_TLV_STA_POWERSAVE_MODE_CMDID: u32 = 0x9001;
pub const WMI_TLV_ECHO_CMDID: u32 = 0x1D001;

// --- WMI-TLV event IDs ---

pub const WMI_TLV_SERVICE_READY_EVENTID: u32 = 0x0001;
pub const WMI_TLV_READY_EVENTID: u32 = 0x0002;
pub const WMI_TLV_SERVICE_AVAILABLE_EVENTID: u32 = 0x0003;
pub const WMI_TLV_SCAN_EVENTID: u32 = 0x3001;
pub const WMI_TLV_VDEV_START_RESP_EVENTID: u32 = 0x5001;
pub const WMI_TLV_VDEV_STOPPED_EVENTID: u32 = 0x5002;
pub const WMI_TLV_VDEV_INSTALL_KEY_COMPLETE_EVENTID: u32 = 0x5003;
pub const WMI_TLV_PEER_STA_KICKOUT_EVENTID: u32 = 0x6001;
pub const WMI_TLV_MGMT_RX_EVENTID: u32 = 0x7001;
pub const WMI_TLV_MGMT_TX_COMPLETION_EVENTID: u32 = 0x7006;
pub const WMI_TLV_MGMT_TX_BUNDLE_COMPLETION_EVENTID: u32 = 0x7007;
pub const WMI_TLV_ECHO_EVENTID: u32 = 0x1D001;

// --- WMI-TLV parameter IDs ---

pub const WMI_TLV_PDEV_PARAM_TX_CHAIN_MASK: u32 = 1;
pub const WMI_TLV_PDEV_PARAM_RX_CHAIN_MASK: u32 = 2;
pub const WMI_TLV_PDEV_PARAM_DYNAMIC_BW: u32 = 10;
pub const WMI_TLV_PDEV_PARAM_PMF_QOS: u32 = 34;
pub const WMI_TLV_PDEV_PARAM_IDLE_PS_CONFIG: u32 = 44;
pub const WMI_TLV_PDEV_PARAM_POWER_GATING_SLEEP: u32 = 45;

pub const WMI_TLV_VDEV_PARAM_BEACON_INTERVAL: u32 = 3;
pub const WMI_TLV_VDEV_PARAM_LISTEN_INTERVAL: u32 = 4;
pub const WMI_TLV_VDEV_PARAM_DTIM_PERIOD: u32 = 13;
pub const WMI_TLV_VDEV_PARAM_FEATURE_WMM: u32 = 20;
pub const WMI_TLV_VDEV_PARAM_CHWIDTH: u32 = 21;
pub const WMI_TLV_VDEV_PARAM_NSS: u32 = 34;
pub const WMI_TLV_VDEV_PARAM_DROP_UNENCRY: u32 = 47;
pub const WMI_TLV_VDEV_PARAM_TX_ENCAP_TYPE: u32 = 48;

pub const WMI_TLV_PEER_SMPS_STATE: u32 = 1;
pub const WMI_TLV_PEER_AUTHORIZE: u32 = 3;
pub const WMI_TLV_PEER_CHAN_WIDTH: u32 = 4;
pub const WMI_TLV_PEER_NSS: u32 = 5;
pub const WMI_TLV_PEER_DUMMY_VAR: u32 = 0xFF;

// --- WMI-TLV tag IDs ---

pub const TAG_ARRAY_UINT32: u16 = 16;
pub const TAG_ARRAY_BYTE: u16 = 17;
pub const TAG_ARRAY_STRUCT: u16 = 18;
pub const TAG_ARRAY_FIXED_STRUCT: u16 = 19;
pub const TAG_STRUCT_SERVICE_READY_EVENT: u16 = 32;
pub const TAG_STRUCT_HAL_REG_CAPABILITIES: u16 = 33;
pub const TAG_STRUCT_WLAN_HOST_MEM_REQ: u16 = 34;
pub const TAG_STRUCT_READY_EVENT: u16 = 35;
pub const TAG_STRUCT_SCAN_EVENT: u16 = 36;
pub const TAG_STRUCT_VDEV_START_RESPONSE_EVENT: u16 = 40;
pub const TAG_STRUCT_VDEV_INSTALL_KEY_COMPLETE_EVENT: u16 = 42;
pub const TAG_STRUCT_MGMT_RX_HDR: u16 = 44;
pub const TAG_STRUCT_ECHO_EVENT: u16 = 54;
pub const TAG_STRUCT_INIT_CMD: u16 = 74;
pub const TAG_STRUCT_RESOURCE_CONFIG: u16 = 75;
pub const TAG_STRUCT_WLAN_HOST_MEMORY_CHUNK: u16 = 76;
pub const TAG_STRUCT_START_SCAN_CMD: u16 = 77;
pub const TAG_STRUCT_STOP_SCAN_CMD: u16 = 78;
pub const TAG_STRUCT_SCAN_CHAN_LIST_CMD: u16 = 79;
pub const TAG_STRUCT_CHANNEL: u16 = 80;
pub const TAG_STRUCT_PDEV_SET_PARAM_CMD: u16 = 82;
pub const TAG_STRUCT_VDEV_CREATE_CMD: u16 = 86;
pub const TAG_STRUCT_VDEV_DELETE_CMD: u16 = 87;
pub const TAG_STRUCT_VDEV_START_REQUEST_CMD: u16 = 88;
pub const TAG_STRUCT_VDEV_UP_CMD: u16 = 92;
pub const TAG_STRUCT_VDEV_STOP_CMD: u16 = 93;
pub const TAG_STRUCT_VDEV_DOWN_CMD: u16 = 94;
pub const TAG_STRUCT_VDEV_SET_PARAM_CMD: u16 = 95;
pub const TAG_STRUCT_VDEV_INSTALL_KEY_CMD: u16 = 96;
pub const TAG_STRUCT_PEER_CREATE_CMD: u16 = 97;
pub const TAG_STRUCT_PEER_DELETE_CMD: u16 = 98;
pub const TAG_STRUCT_PEER_SET_PARAM_CMD: u16 = 100;
pub const TAG_STRUCT_PEER_ASSOC_COMPLETE_CMD: u16 = 101;
pub const TAG_STRUCT_VHT_RATE_SET: u16 = 102;
pub const TAG_STRUCT_STA_POWERSAVE_MODE_CMD: u16 = 108;
pub const TAG_STRUCT_ECHO_CMD: u16 = 149;
pub const TAG_STRUCT_PDEV_SET_BASE_MACADDR_CMD: u16 = 172;
pub const TAG_STRUCT_MGMT_TX_CMD: u16 = 422;
pub const TAG_STRUCT_MGMT_TX_COMPL_EVENT: u16 = 423;
pub const TAG_STRUCT_SERVICE_AVAILABLE_EVENT: u16 = 559;

// --- WMI-TLV constants, resource sizing, and flags ---

pub const WMI_TLV_ABI_VER0: u32 = 1 << 24;
pub const WMI_TLV_ABI_VER1: u32 = 53;
pub const WMI_TLV_ABI_VER_NS0: u32 = 0x5F41_4351;
pub const WMI_TLV_ABI_VER_NS1: u32 = 0x0000_4C4D;
pub const WMI_TLV_ABI_VER_NS2: u32 = 0;
pub const WMI_TLV_ABI_VER_NS3: u32 = 0;

pub const TARGET_TLV_NUM_VDEVS: u32 = 4;
pub const TARGET_TLV_NUM_PEERS: u32 = 33;
pub const TARGET_TLV_NUM_TIDS: u32 = TARGET_TLV_NUM_PEERS * 2;
pub const TARGET_TLV_NUM_MSDU_DESC: u32 = 1024 + 32;
pub const TARGET_TLV_NUM_WOW_PATTERNS: u32 = 22;
pub const TARGET_TLV_NUM_TDLS_VDEVS: u32 = 1;

pub const NUM_UNITS_IS_NUM_VDEVS: u32 = 1 << 0;
pub const NUM_UNITS_IS_NUM_PEERS: u32 = 1 << 1;
pub const NUM_UNITS_IS_NUM_ACTIVE_PEERS: u32 = 1 << 2;

pub const WMI_TLV_SERVICE_RX_FULL_REORDER: usize = 65;
pub const WMI_TLV_SERVICE_MGMT_TX_WMI: usize = 76;

pub const WMI_TLV_FLAG_MGMT_BUNDLE_TX_COMPL: u32 = 1 << 9;
pub const WMI_RSRC_CFG_FLAG_TX_ACK_RSSI: u32 = 1 << 18;

pub const WMI_VDEV_TYPE_STA: u32 = 2;
pub const WMI_TLV_VDEV_SUBTYPE_NONE: u32 = 0;
pub const WMI_TLV_PEER_TYPE_DEFAULT: u32 = 0;
pub const WMI_TLV_PEER_TYPE_BSS: u32 = 1;
pub const WMI_STA_PS_MODE_DISABLED: u32 = 0;

pub const WMI_KEY_PAIRWISE: u32 = 0x00;
pub const WMI_KEY_GROUP: u32 = 0x01;
pub const WMI_TLV_CIPHER_NONE: u32 = 0;
pub const WMI_TLV_CIPHER_AES_CCM: u32 = 4;

pub const WMI_CHAN_FLAG_HT40_PLUS: u32 = 1 << 6;
pub const WMI_CHAN_FLAG_PASSIVE: u32 = 1 << 7;
pub const WMI_CHAN_FLAG_ADHOC_ALLOWED: u32 = 1 << 8;
pub const WMI_CHAN_FLAG_DFS: u32 = 1 << 10;
pub const WMI_CHAN_FLAG_ALLOW_HT: u32 = 1 << 11;
pub const WMI_CHAN_FLAG_ALLOW_VHT: u32 = 1 << 12;

pub const MODE_11A: u32 = 0;
pub const MODE_11G: u32 = 1;
pub const MODE_11NA_HT20: u32 = 4;
pub const MODE_11NG_HT20: u32 = 5;
pub const MODE_11NA_HT40: u32 = 6;
pub const MODE_11NG_HT40: u32 = 7;
pub const MODE_11AC_VHT20: u32 = 8;
pub const MODE_11AC_VHT40: u32 = 9;
pub const MODE_11AC_VHT80: u32 = 10;

pub const WMI_PEER_CHWIDTH_20MHZ: u32 = 0;
pub const WMI_PEER_CHWIDTH_40MHZ: u32 = 1;
pub const WMI_PEER_CHWIDTH_80MHZ: u32 = 2;

pub const WMI_HOST_SCAN_REQ_ID_PREFIX: u32 = 0xA000;
pub const WMI_SCAN_ADD_BCAST_PROBE_REQ: u32 = 0x02;
pub const WMI_SCAN_ADD_CCK_RATES: u32 = 0x04;
pub const WMI_SCAN_ADD_OFDM_RATES: u32 = 0x08;
pub const WMI_SCAN_FILTER_PROBE_REQ: u32 = 0x20;
pub const WMI_SCAN_CONTINUE_ON_ERROR: u32 = 0x80;

pub const WMI_SCAN_EVENT_STARTED: u32 = 1 << 0;
pub const WMI_SCAN_EVENT_COMPLETED: u32 = 1 << 1;
pub const WMI_SCAN_EVENT_DEQUEUED: u32 = 1 << 4;
pub const WMI_SCAN_EVENT_START_FAILED: u32 = 1 << 6;

pub const WMI_TLV_PEER_AUTH: u32 = 0x0000_0001;
pub const WMI_TLV_PEER_QOS: u32 = 0x0000_0002;
pub const WMI_TLV_PEER_NEED_PTK_4_WAY: u32 = 0x0000_0004;
pub const WMI_TLV_PEER_NEED_GTK_2_WAY: u32 = 0x0000_0010;
pub const WMI_TLV_PEER_HT: u32 = 0x0000_1000;
pub const WMI_TLV_PEER_40MHZ: u32 = 0x0000_2000;
pub const WMI_TLV_PEER_STBC: u32 = 0x0000_8000;
pub const WMI_TLV_PEER_LDPC: u32 = 0x0001_0000;
pub const WMI_TLV_PEER_VHT: u32 = 0x0200_0000;
pub const WMI_TLV_PEER_80MHZ: u32 = 0x0400_0000;

pub const WMI_RC_DS_FLAG: u32 = 0x01;
pub const WMI_RC_CW40_FLAG: u32 = 0x02;
pub const WMI_RC_SGI_FLAG: u32 = 0x04;
pub const WMI_RC_HT_FLAG: u32 = 0x08;
pub const WMI_RC_TX_STBC_FLAG: u32 = 0x20;
pub const WMI_RC_RX_STBC_1: u32 = 1 << 6;

/// Default QCA6174 80 MHz VHT capability word: MaxMPDU=11454 (2), RXLDPC, SGI80, TXSTBC,
/// RXSTBC=1, MaxAMPDU exponent=7 (1048575 B).
pub const QCA6174_VHT_CAP_INFO_80MHZ: u32 = 0x0380_01B2;

pub const WMI_TLV_MGMT_TX_FRAME_MAX_LEN: usize = 64;

#[inline]
fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Incremental builder for a WMI-TLV command message (`[cmd_id: u32, tlv0, tlv1, ...]`).
pub struct WmiTlvBuilder {
    buf: Vec<u8>,
}

impl WmiTlvBuilder {
    pub fn new(cmd_id: u32, cap: usize) -> Self {
        let mut buf = Vec::with_capacity(4 + cap);
        buf.extend_from_slice(&cmd_id.to_le_bytes());
        Self { buf }
    }

    pub fn push_tlv(&mut self, tag: u16, value: &[u8]) {
        let padded = align4(value.len());
        self.buf.extend_from_slice(&(padded as u16).to_le_bytes());
        self.buf.extend_from_slice(&tag.to_le_bytes());
        self.buf.extend_from_slice(value);
        self.buf.resize(self.buf.len() + (padded - value.len()), 0);
    }

    pub fn push_tlv_header(&mut self, tag: u16, byte_len: usize) {
        self.buf.extend_from_slice(&(byte_len as u16).to_le_bytes());
        self.buf.extend_from_slice(&tag.to_le_bytes());
    }

    pub fn push_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Iterate over top-level `(tag, value)` pairs inside a WMI-TLV payload (after the 4-byte event ID).
pub struct TlvIter<'a> {
    data: &'a [u8],
    off: usize,
}

impl<'a> TlvIter<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, off: 0 }
    }
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.off + 4 > self.data.len() {
            return None;
        }
        let len = u16::from_le_bytes([self.data[self.off], self.data[self.off + 1]]) as usize;
        let tag = u16::from_le_bytes([self.data[self.off + 2], self.data[self.off + 3]]);
        self.off += 4;
        if self.off + len > self.data.len() {
            self.off = self.data.len();
            return None;
        }
        let val = &self.data[self.off..self.off + len];
        self.off += len;
        Some((tag, val))
    }
}

#[inline]
fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
fn put_u32(dst: &mut Vec<u8>, v: u32) {
    dst.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_u64(dst: &mut Vec<u8>, v: u64) {
    dst.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn put_wmi_mac(dst: &mut Vec<u8>, mac: [u8; 6]) {
    dst.extend_from_slice(&mac);
    dst.extend_from_slice(&[0u8; 2]);
}

/// Split an incoming WMI event payload into `(event_id, tlv_bytes)`.
pub fn split_wmi_event(payload: &[u8]) -> Option<(u32, &[u8])> {
    if payload.len() < 4 {
        return None;
    }
    let ev_id = rd_u32(payload, 0) & 0x00FF_FFFF;
    Some((ev_id, &payload[4..]))
}

/// Host memory allocation request sent by target in `WMI_TLV_SERVICE_READY_EVENTID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMemReq {
    pub req_id: u32,
    pub unit_size: u32,
    pub num_units: u32,
}

impl HostMemReq {
    pub fn total_bytes(&self) -> usize {
        let unit_aligned = align4(self.unit_size as usize);
        (self.num_units as usize).saturating_mul(unit_aligned)
    }
}

/// Host-allocated DMA chunk passed back to target in `WMI_TLV_INIT_CMDID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostMemChunk {
    pub req_id: u32,
    pub paddr: u64,
    pub len: u32,
}

/// Parsed `WMI_TLV_SERVICE_READY_EVENTID`.
#[derive(Debug, Clone)]
pub struct ServiceReadyInfo {
    pub fw_build_vers: u32,
    pub num_rf_chains: u32,
    pub vht_cap_info: u32,
    pub rx_full_reorder: bool,
    pub mgmt_tx_wmi: bool,
    pub mem_reqs: Vec<HostMemReq>,
}

pub fn parse_service_ready_event(tlvs: &[u8]) -> Option<ServiceReadyInfo> {
    let mut fw_build_vers = 0u32;
    let mut num_rf_chains = 2u32;
    let mut vht_cap_info = QCA6174_VHT_CAP_INFO_80MHZ;
    let mut got_ev = false;
    let mut got_svc_bmap = false;
    let mut rx_full_reorder = false;
    let mut mgmt_tx_wmi = false;
    let mut mem_reqs = Vec::new();

    for (tag, val) in TlvIter::new(tlvs) {
        match tag {
            TAG_STRUCT_SERVICE_READY_EVENT if val.len() >= 68 => {
                got_ev = true;
                fw_build_vers = rd_u32(val, 0);
                // abi is 6*u32 at 4..28; phy_cap at 28; max_frag at 32; num_rf_chains at 36;
                // ht_cap_info at 40; vht_cap_info at 44.
                num_rf_chains = rd_u32(val, 36).clamp(1, 4);
                let fw_vht = rd_u32(val, 44);
                if fw_vht != 0 {
                    vht_cap_info = fw_vht;
                }
            }
            TAG_ARRAY_UINT32 if !got_svc_bmap => {
                got_svc_bmap = true;
                let has_svc = |bit: usize| -> bool {
                    let wi = bit / 32;
                    let off = wi * 4;
                    if off + 4 <= val.len() {
                        ((rd_u32(val, off) >> (bit % 32)) & 1) != 0
                    } else {
                        false
                    }
                };
                rx_full_reorder = has_svc(WMI_TLV_SERVICE_RX_FULL_REORDER);
                mgmt_tx_wmi = has_svc(WMI_TLV_SERVICE_MGMT_TX_WMI);
            }
            TAG_ARRAY_STRUCT => {
                for (stag, sval) in TlvIter::new(val) {
                    if stag == TAG_STRUCT_WLAN_HOST_MEM_REQ && sval.len() >= 16 {
                        let req_id = rd_u32(sval, 0);
                        let unit_size = rd_u32(sval, 4);
                        let num_unit_info = rd_u32(sval, 8);
                        let mut num_units = rd_u32(sval, 12);
                        if (num_unit_info & NUM_UNITS_IS_NUM_ACTIVE_PEERS) != 0
                            || (num_unit_info & NUM_UNITS_IS_NUM_PEERS) != 0
                        {
                            num_units = TARGET_TLV_NUM_PEERS + 1;
                        } else if (num_unit_info & NUM_UNITS_IS_NUM_VDEVS) != 0 {
                            num_units = TARGET_TLV_NUM_VDEVS + 1;
                        }
                        if unit_size > 0 && num_units > 0 {
                            mem_reqs.push(HostMemReq {
                                req_id,
                                unit_size,
                                num_units,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if !got_ev {
        return None;
    }
    Some(ServiceReadyInfo {
        fw_build_vers,
        num_rf_chains,
        vht_cap_info,
        rx_full_reorder,
        mgmt_tx_wmi,
        mem_reqs,
    })
}

/// Parsed `WMI_TLV_READY_EVENTID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadyEventInfo {
    pub mac_addr: [u8; 6],
    pub status: u32,
}

pub fn parse_ready_event(tlvs: &[u8]) -> Option<ReadyEventInfo> {
    for (tag, val) in TlvIter::new(tlvs) {
        if tag == TAG_STRUCT_READY_EVENT && val.len() >= 36 {
            let mut mac_addr = [0u8; 6];
            // abi (24 B) + wmi_mac_addr (8 B) + status (4 B)
            mac_addr.copy_from_slice(&val[24..30]);
            let status = rd_u32(val, 32);
            return Some(ReadyEventInfo { mac_addr, status });
        }
    }
    None
}

/// Parsed `WMI_TLV_MGMT_RX_EVENTID`.
#[derive(Debug)]
pub struct MgmtRxEvent<'a> {
    pub channel: u32,
    pub snr: u32,
    pub status: u32,
    pub frame: &'a [u8],
}

pub fn parse_mgmt_rx_event(tlvs: &[u8]) -> Option<MgmtRxEvent<'_>> {
    let mut hdr: Option<&[u8]> = None;
    let mut bytes: Option<&[u8]> = None;
    for (tag, val) in TlvIter::new(tlvs) {
        match tag {
            TAG_STRUCT_MGMT_RX_HDR if val.len() >= 24 => hdr = Some(val),
            TAG_ARRAY_BYTE => bytes = Some(val),
            _ => {}
        }
    }
    let h = hdr?;
    let b = bytes?;
    let channel = rd_u32(h, 0);
    let snr = rd_u32(h, 4);
    let buf_len = rd_u32(h, 16) as usize;
    let status = rd_u32(h, 20);
    let take = buf_len.min(b.len());
    Some(MgmtRxEvent {
        channel,
        snr,
        status,
        frame: &b[..take],
    })
}

/// Parsed `WMI_TLV_SCAN_EVENTID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanEventInfo {
    pub event_type: u32,
    pub reason: u32,
    pub channel_freq: u32,
    pub scan_id: u32,
    pub vdev_id: u32,
}

pub fn parse_scan_event(tlvs: &[u8]) -> Option<ScanEventInfo> {
    for (tag, val) in TlvIter::new(tlvs) {
        if tag == TAG_STRUCT_SCAN_EVENT && val.len() >= 24 {
            return Some(ScanEventInfo {
                event_type: rd_u32(val, 0),
                reason: rd_u32(val, 4),
                channel_freq: rd_u32(val, 8),
                scan_id: rd_u32(val, 16),
                vdev_id: rd_u32(val, 20),
            });
        }
    }
    None
}

/// Parsed `WMI_TLV_VDEV_START_RESP_EVENTID`.
pub fn parse_vdev_start_resp(tlvs: &[u8]) -> Option<(u32, u32)> {
    for (tag, val) in TlvIter::new(tlvs) {
        if tag == TAG_STRUCT_VDEV_START_RESPONSE_EVENT && val.len() >= 16 {
            return Some((rd_u32(val, 0), rd_u32(val, 12)));
        }
    }
    None
}

/// Parsed `WMI_TLV_MGMT_TX_COMPLETION_EVENTID`.
pub fn parse_mgmt_tx_compl(tlvs: &[u8]) -> Option<(u32, u32)> {
    for (tag, val) in TlvIter::new(tlvs) {
        if tag == TAG_STRUCT_MGMT_TX_COMPL_EVENT && val.len() >= 8 {
            return Some((rd_u32(val, 0), rd_u32(val, 4)));
        }
    }
    None
}

// --- WMI-TLV command builders ---

/// Build `WMI_TLV_INIT_CMDID` matching QCA6174 `firmware-6.bin` TLV resource configuration.
pub fn build_init_cmd(
    chunks: &[HostMemChunk],
    rx_full_reorder: bool,
    rx_decap_mode: u32,
) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_INIT_CMDID, 256 + chunks.len() * 20);

    // 1. `wmi_tlv_init_cmd` (28 bytes)
    let mut init = Vec::with_capacity(28);
    put_u32(&mut init, WMI_TLV_ABI_VER0);
    put_u32(&mut init, WMI_TLV_ABI_VER1);
    put_u32(&mut init, WMI_TLV_ABI_VER_NS0);
    put_u32(&mut init, WMI_TLV_ABI_VER_NS1);
    put_u32(&mut init, WMI_TLV_ABI_VER_NS2);
    put_u32(&mut init, WMI_TLV_ABI_VER_NS3);
    put_u32(&mut init, chunks.len() as u32);
    b.push_tlv(TAG_STRUCT_INIT_CMD, &init);

    // 2. `wmi_tlv_resource_config` (44 * u32 = 176 bytes)
    let mut cfg = Vec::with_capacity(176);
    let (offload_peers, offload_reorder) = if rx_full_reorder {
        (TARGET_TLV_NUM_VDEVS, TARGET_TLV_NUM_VDEVS)
    } else {
        (0, 0)
    };
    let words: [u32; 44] = [
        TARGET_TLV_NUM_VDEVS,      // num_vdevs
        TARGET_TLV_NUM_PEERS,      // num_peers
        offload_peers,             // num_offload_peers
        offload_reorder,           // num_offload_reorder_bufs
        2,                         // num_peer_keys
        TARGET_TLV_NUM_TIDS,       // num_tids
        0x10,                      // ast_skid_limit
        0x7,                       // tx_chain_mask
        0x7,                       // rx_chain_mask
        0x64,                      // rx_timeout_pri[0]
        0x64,                      // rx_timeout_pri[1]
        0x64,                      // rx_timeout_pri[2]
        0x28,                      // rx_timeout_pri[3]
        rx_decap_mode,             // rx_decap_mode (1 = NATIVE_WIFI)
        4,                         // scan_max_pending_reqs
        TARGET_TLV_NUM_VDEVS,      // bmiss_offload_max_vdev
        TARGET_TLV_NUM_VDEVS,      // roam_offload_max_vdev
        8,                         // roam_offload_max_ap_profiles
        0,                         // num_mcast_groups
        0,                         // num_mcast_table_elems
        0,                         // mcast2ucast_mode
        0x400,                     // tx_dbg_log_size
        0x20,                      // num_wds_entries
        0,                         // dma_burst_size
        0,                         // mac_aggr_delim
        0,                         // rx_skip_defrag_timeout_dup_detection_check
        0,                         // vow_config
        2,                         // gtk_offload_max_vdev
        TARGET_TLV_NUM_MSDU_DESC,  // num_msdu_desc
        2,                         // max_frag_entries
        TARGET_TLV_NUM_TDLS_VDEVS, // num_tdls_vdevs
        0x20,                      // num_tdls_conn_table_entries
        2,                         // beacon_tx_offload_max_vdev
        5,                         // num_multicast_filter_entries
        TARGET_TLV_NUM_WOW_PATTERNS,
        6,                         // num_keep_alive_pattern
        0,                         // keep_alive_pattern_size
        1,                         // max_tdls_concurrent_sleep_sta
        1,                         // max_tdls_concurrent_buffer_sta
        0,                         // wmi_send_separate
        0,                         // num_ocb_vdevs
        0,                         // num_ocb_channels
        0,                         // num_ocb_schedules
        WMI_TLV_FLAG_MGMT_BUNDLE_TX_COMPL,
    ];
    for w in words {
        put_u32(&mut cfg, w);
    }
    b.push_tlv(TAG_STRUCT_RESOURCE_CONFIG, &cfg);

    // 3. `TAG_ARRAY_STRUCT` of `host_memory_chunk_tlv` (each 4B tlv + 16B chunk = 20B)
    let chunks_len = chunks.len() * 20;
    b.push_tlv_header(TAG_ARRAY_STRUCT, chunks_len);
    for c in chunks {
        let mut ch = Vec::with_capacity(16);
        put_u32(&mut ch, c.req_id);
        put_u32(&mut ch, c.paddr as u32);
        put_u32(&mut ch, c.len);
        put_u32(&mut ch, (c.paddr >> 32) as u32);
        b.push_tlv(TAG_STRUCT_WLAN_HOST_MEMORY_CHUNK, &ch);
    }

    b.finish()
}

pub fn build_pdev_set_param_cmd(param_id: u32, value: u32) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_PDEV_SET_PARAM_CMDID, 16);
    let mut v = Vec::with_capacity(12);
    put_u32(&mut v, 0);
    put_u32(&mut v, param_id);
    put_u32(&mut v, value);
    b.push_tlv(TAG_STRUCT_PDEV_SET_PARAM_CMD, &v);
    b.finish()
}

pub fn build_pdev_set_base_macaddr_cmd(mac: [u8; 6]) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_PDEV_SET_BASE_MACADDR_CMDID, 16);
    let mut v = Vec::with_capacity(12);
    put_u32(&mut v, 0);
    put_wmi_mac(&mut v, mac);
    b.push_tlv(TAG_STRUCT_PDEV_SET_BASE_MACADDR_CMD, &v);
    b.finish()
}

pub fn build_echo_cmd(value: u32) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_ECHO_CMDID, 8);
    b.push_tlv(TAG_STRUCT_ECHO_CMD, &value.to_le_bytes());
    b.finish()
}

pub fn build_vdev_create_cmd(vdev_id: u32, vdev_type: u32, subtype: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_VDEV_CREATE_CMDID, 24);
    let mut v = Vec::with_capacity(20);
    put_u32(&mut v, vdev_id);
    put_u32(&mut v, vdev_type);
    put_u32(&mut v, subtype);
    put_wmi_mac(&mut v, mac);
    b.push_tlv(TAG_STRUCT_VDEV_CREATE_CMD, &v);
    b.finish()
}

pub fn build_vdev_delete_cmd(vdev_id: u32) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_VDEV_DELETE_CMDID, 8);
    b.push_tlv(TAG_STRUCT_VDEV_DELETE_CMD, &vdev_id.to_le_bytes());
    b.finish()
}

pub fn build_vdev_down_cmd(vdev_id: u32) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_VDEV_DOWN_CMDID, 8);
    b.push_tlv(TAG_STRUCT_VDEV_DOWN_CMD, &vdev_id.to_le_bytes());
    b.finish()
}

pub fn build_vdev_stop_cmd(vdev_id: u32) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_VDEV_STOP_CMDID, 8);
    b.push_tlv(TAG_STRUCT_VDEV_STOP_CMD, &vdev_id.to_le_bytes());
    b.finish()
}

pub fn build_vdev_set_param_cmd(vdev_id: u32, param_id: u32, value: u32) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_VDEV_SET_PARAM_CMDID, 16);
    let mut v = Vec::with_capacity(12);
    put_u32(&mut v, vdev_id);
    put_u32(&mut v, param_id);
    put_u32(&mut v, value);
    b.push_tlv(TAG_STRUCT_VDEV_SET_PARAM_CMD, &v);
    b.finish()
}

pub fn build_sta_ps_mode_cmd(vdev_id: u32, ps_mode: u32) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_STA_POWERSAVE_MODE_CMDID, 12);
    let mut v = Vec::with_capacity(8);
    put_u32(&mut v, vdev_id);
    put_u32(&mut v, ps_mode);
    b.push_tlv(TAG_STRUCT_STA_POWERSAVE_MODE_CMD, &v);
    b.finish()
}

fn encode_wmi_channel(
    freq_mhz: u32,
    center_freq1_mhz: u32,
    mode: u32,
    passive: bool,
    ht40_plus: bool,
    allow_ht: bool,
    allow_vht: bool,
) -> [u8; 24] {
    let mut flags = mode & 0x3F;
    if ht40_plus {
        flags |= WMI_CHAN_FLAG_HT40_PLUS;
    }
    if passive {
        flags |= WMI_CHAN_FLAG_PASSIVE;
    }
    if allow_ht {
        flags |= WMI_CHAN_FLAG_ALLOW_HT;
    }
    if allow_vht {
        flags |= WMI_CHAN_FLAG_ALLOW_VHT;
    }
    // reginfo0: min_power=0, max_power=40 (20 dBm in 0.5 dBm units), reg_power=40, reg_classid=0
    let reginfo0: u32 = (40u32 << 8) | (40u32 << 16);
    // reginfo1: antenna_max=0, max_tx_power=40
    let reginfo1: u32 = 40u32 << 8;

    let mut out = [0u8; 24];
    out[0..4].copy_from_slice(&freq_mhz.to_le_bytes());
    out[4..8].copy_from_slice(&center_freq1_mhz.to_le_bytes());
    out[8..12].copy_from_slice(&0u32.to_le_bytes()); // band_center_freq2
    out[12..16].copy_from_slice(&flags.to_le_bytes());
    out[16..20].copy_from_slice(&reginfo0.to_le_bytes());
    out[20..24].copy_from_slice(&reginfo1.to_le_bytes());
    out
}

/// Build `WMI_TLV_SCAN_CHAN_LIST_CMDID` registering allowed 2.4/5 GHz scan channels with firmware.
pub fn build_scan_chan_list_cmd(freqs_mhz: &[u32]) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_SCAN_CHAN_LIST_CMDID, 16 + freqs_mhz.len() * 28);
    b.push_tlv(
        TAG_STRUCT_SCAN_CHAN_LIST_CMD,
        &(freqs_mhz.len() as u32).to_le_bytes(),
    );
    b.push_tlv_header(TAG_ARRAY_STRUCT, freqs_mhz.len() * 28);
    for &freq in freqs_mhz {
        let mode = if freq < 4000 { MODE_11G } else { MODE_11A };
        let is_dfs = (5260..=5720).contains(&freq);
        let ch = encode_wmi_channel(freq, freq, mode, is_dfs, false, true, freq >= 5000);
        b.push_tlv(TAG_STRUCT_CHANNEL, &ch);
    }
    b.finish()
}

/// Build `WMI_TLV_START_SCAN_CMDID` scanning `freqs_mhz` for `ssid` (plus wildcard broadcast).
pub fn build_start_scan_cmd(vdev_id: u32, scan_id: u32, freqs_mhz: &[u32], ssid: &str) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_START_SCAN_CMDID, 192 + freqs_mhz.len() * 4);

    // `wmi_tlv_start_scan_cmd`: 15*u32 common + 6*u32 fields + 2*wmi_mac_addr(16B) = 100 bytes
    let mut cmd = Vec::with_capacity(100);
    let sid = WMI_HOST_SCAN_REQ_ID_PREFIX | (scan_id & 0x0FFF);
    let req_id = WMI_HOST_SCAN_REQ_ID_PREFIX | (scan_id & 0x0FFF);
    // WMI-TLV inverts `WMI_SCAN_FILTER_PROBE_REQ` (see Linux `ath10k_wmi_tlv_op_gen_start_scan`).
    let scan_ctrl_flags = (WMI_SCAN_ADD_BCAST_PROBE_REQ
        | WMI_SCAN_ADD_CCK_RATES
        | WMI_SCAN_ADD_OFDM_RATES
        | WMI_SCAN_CONTINUE_ON_ERROR)
        ^ WMI_SCAN_FILTER_PROBE_REQ;

    let n_ssids = if ssid.is_empty() { 0u32 } else { 1u32 };
    let common_and_ext: [u32; 21] = [
        sid,                    // scan_id
        req_id,                 // scan_req_id
        vdev_id,                // vdev_id
        1,                      // scan_priority = LOW
        0x0000_FFFF,            // notify_scan_events (all)
        105,                    // dwell_time_active (ms)
        120,                    // dwell_time_passive (ms)
        50,                     // min_rest_time
        500,                    // max_rest_time
        40,                     // repeat_probe_time
        0,                      // probe_spacing_time
        50,                     // idle_time
        5_000,                  // max_scan_time, below the host's six-second watchdog
        0,                      // probe_delay
        scan_ctrl_flags,        // scan_ctrl_flags
        0,                      // burst_duration_ms
        freqs_mhz.len() as u32, // num_channels
        0,                      // num_bssids
        n_ssids,                // num_ssids
        0,                      // ie_len
        3,                      // num_probes
    ];
    for w in common_and_ext {
        put_u32(&mut cmd, w);
    }
    put_wmi_mac(&mut cmd, [0; 6]);
    put_wmi_mac(&mut cmd, [0; 6]);
    b.push_tlv(TAG_STRUCT_START_SCAN_CMD, &cmd);

    // Channel list (`TAG_ARRAY_UINT32`)
    let mut chans = Vec::with_capacity(freqs_mhz.len() * 4);
    for &f in freqs_mhz {
        put_u32(&mut chans, f);
    }
    b.push_tlv(TAG_ARRAY_UINT32, &chans);

    // SSID list (`TAG_ARRAY_FIXED_STRUCT` of 36-byte `wmi_ssid`)
    let mut ssids = Vec::with_capacity((n_ssids as usize) * 36);
    if n_ssids == 1 {
        let sb = ssid.as_bytes();
        let slen = sb.len().min(32);
        put_u32(&mut ssids, slen as u32);
        let mut sbuf = [0u8; 32];
        sbuf[..slen].copy_from_slice(&sb[..slen]);
        ssids.extend_from_slice(&sbuf);
    }
    b.push_tlv(TAG_ARRAY_FIXED_STRUCT, &ssids);

    // BSSID list (empty) and IE bytes (empty)
    b.push_tlv(TAG_ARRAY_FIXED_STRUCT, &[]);
    b.push_tlv(TAG_ARRAY_BYTE, &[]);

    b.finish()
}

/// Negotiated channel width and center frequency for STA VDEV start and peer association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelPlan {
    pub freq_mhz: u32,
    pub center_freq1_mhz: u32,
    pub bw_mhz: u8,
    pub ht40_plus: bool,
    pub has_ht: bool,
    pub has_vht: bool,
    pub vdev_mode: u32,
    pub peer_mode: u32,
    pub chwidth_param: u32,
}

/// Derive a validated 20/40/80 MHz channel plan from the scanned BSS parameters.
pub fn plan_bss_channel(
    freq_mhz: u32,
    has_ht: bool,
    ht_sec_chan_offset: u8,
    has_vht: bool,
    vht_chan_width: u8,
    vht_center_seg0: u8,
) -> ChannelPlan {
    let is_5ghz = freq_mhz >= 5000;
    if is_5ghz && has_ht && has_vht && vht_chan_width >= 1 {
        let seg0_mhz = channel_to_freq_mhz(vht_center_seg0);
        let diff = (seg0_mhz as i32 - freq_mhz as i32).abs();
        if seg0_mhz >= 5000 && (diff == 10 || diff == 30) {
            return ChannelPlan {
                freq_mhz,
                center_freq1_mhz: seg0_mhz,
                bw_mhz: 80,
                ht40_plus: ht_sec_chan_offset == 1,
                has_ht: true,
                has_vht: true,
                vdev_mode: MODE_11AC_VHT80,
                peer_mode: MODE_11AC_VHT80,
                chwidth_param: WMI_PEER_CHWIDTH_80MHZ,
            };
        }
    }
    if has_ht && (ht_sec_chan_offset == 1 || ht_sec_chan_offset == 3) {
        let plus = ht_sec_chan_offset == 1;
        let center1 = if plus { freq_mhz + 10 } else { freq_mhz - 10 };
        let use_vht = is_5ghz && has_vht;
        let vdev_mode = if is_5ghz { MODE_11NA_HT40 } else { MODE_11NG_HT40 };
        let peer_mode = if use_vht { MODE_11AC_VHT40 } else { vdev_mode };
        return ChannelPlan {
            freq_mhz,
            center_freq1_mhz: center1,
            bw_mhz: 40,
            ht40_plus: plus,
            has_ht: true,
            has_vht: use_vht,
            vdev_mode,
            peer_mode,
            chwidth_param: WMI_PEER_CHWIDTH_40MHZ,
        };
    }
    let use_vht = is_5ghz && has_ht && has_vht;
    let vdev_mode = if !is_5ghz {
        if has_ht { MODE_11NG_HT20 } else { MODE_11G }
    } else if has_ht {
        MODE_11NA_HT20
    } else {
        MODE_11A
    };
    let peer_mode = if use_vht { MODE_11AC_VHT20 } else { vdev_mode };
    ChannelPlan {
        freq_mhz,
        center_freq1_mhz: freq_mhz,
        bw_mhz: 20,
        ht40_plus: false,
        has_ht,
        has_vht: use_vht,
        vdev_mode,
        peer_mode,
        chwidth_param: WMI_PEER_CHWIDTH_20MHZ,
    }
}

/// Intersect two IEEE 802.11ac 16-bit VHT MCS maps (2 bits per stream for SS1..SS8).
pub const fn intersect_vht_mcs_map(our_map: u16, peer_map: u16) -> u16 {
    let mut out = 0u16;
    let mut i = 0u32;
    while i < 8 {
        let sh = i * 2;
        let a = (our_map >> sh) & 3;
        let b = (peer_map >> sh) & 3;
        let v = if a == 3 || b == 3 {
            3
        } else if a < b {
            a
        } else {
            b
        };
        out |= v << sh;
        i += 1;
    }
    out
}

/// Build `WMI_TLV_VDEV_START_REQUEST_CMDID` for STA join using a validated [`ChannelPlan`].
pub fn build_vdev_start_cmd_plan(
    vdev_id: u32,
    plan: ChannelPlan,
    bcn_intval: u32,
    dtim_period: u32,
    ssid: &str,
) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_VDEV_START_REQUEST_CMDID, 128);

    // `wmi_tlv_vdev_start_cmd`: 5*u32 + wmi_ssid(36B) + 4*u32 = 72 bytes
    let mut cmd = Vec::with_capacity(72);
    put_u32(&mut cmd, vdev_id);
    put_u32(&mut cmd, 0); // requestor_id
    put_u32(&mut cmd, bcn_intval.max(100));
    put_u32(&mut cmd, dtim_period.max(1));
    put_u32(&mut cmd, 0); // flags
    let sb = ssid.as_bytes();
    let slen = sb.len().min(32);
    put_u32(&mut cmd, slen as u32);
    let mut sbuf = [0u8; 32];
    sbuf[..slen].copy_from_slice(&sb[..slen]);
    cmd.extend_from_slice(&sbuf);
    put_u32(&mut cmd, 0); // bcn_tx_rate
    put_u32(&mut cmd, 0); // bcn_tx_power
    put_u32(&mut cmd, 0); // num_noa_descr
    put_u32(&mut cmd, 0); // disable_hw_ack
    b.push_tlv(TAG_STRUCT_VDEV_START_REQUEST_CMD, &cmd);

    let ch = encode_wmi_channel(
        plan.freq_mhz,
        plan.center_freq1_mhz,
        plan.vdev_mode,
        false,
        plan.ht40_plus,
        plan.has_ht,
        plan.has_vht,
    );
    b.push_tlv(TAG_STRUCT_CHANNEL, &ch);
    b.push_tlv(TAG_ARRAY_STRUCT, &[]); // empty P2P NOA list

    b.finish()
}

/// Build `WMI_TLV_VDEV_START_REQUEST_CMDID` for 20 MHz STA join on `freq_mhz`.
pub fn build_vdev_start_cmd(
    vdev_id: u32,
    freq_mhz: u32,
    bcn_intval: u32,
    dtim_period: u32,
    ssid: &str,
    has_ht: bool,
) -> Vec<u8> {
    let plan = plan_bss_channel(freq_mhz, has_ht, 0, false, 0, 0);
    build_vdev_start_cmd_plan(vdev_id, plan, bcn_intval, dtim_period, ssid)
}

pub fn build_vdev_up_cmd(vdev_id: u32, aid: u32, bssid: [u8; 6]) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_VDEV_UP_CMDID, 20);
    let mut v = Vec::with_capacity(16);
    put_u32(&mut v, vdev_id);
    put_u32(&mut v, aid);
    put_wmi_mac(&mut v, bssid);
    b.push_tlv(TAG_STRUCT_VDEV_UP_CMD, &v);
    b.finish()
}

pub fn build_peer_create_cmd(vdev_id: u32, peer_mac: [u8; 6], peer_type: u32) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_PEER_CREATE_CMDID, 20);
    let mut v = Vec::with_capacity(16);
    put_u32(&mut v, vdev_id);
    put_wmi_mac(&mut v, peer_mac);
    put_u32(&mut v, peer_type);
    b.push_tlv(TAG_STRUCT_PEER_CREATE_CMD, &v);
    b.finish()
}

pub fn build_peer_delete_cmd(vdev_id: u32, peer_mac: [u8; 6]) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_PEER_DELETE_CMDID, 16);
    let mut v = Vec::with_capacity(12);
    put_u32(&mut v, vdev_id);
    put_wmi_mac(&mut v, peer_mac);
    b.push_tlv(TAG_STRUCT_PEER_DELETE_CMD, &v);
    b.finish()
}

pub fn build_peer_set_param_cmd(
    vdev_id: u32,
    peer_mac: [u8; 6],
    param_id: u32,
    value: u32,
) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_PEER_SET_PARAM_CMDID, 24);
    let mut v = Vec::with_capacity(20);
    put_u32(&mut v, vdev_id);
    put_wmi_mac(&mut v, peer_mac);
    put_u32(&mut v, param_id);
    put_u32(&mut v, value);
    b.push_tlv(TAG_STRUCT_PEER_SET_PARAM_CMD, &v);
    b.finish()
}

/// Build `WMI_TLV_PEER_ASSOC_CMDID` configuring AP peer rates, HT/VHT20/40/80 capabilities, and flags.
#[allow(clippy::too_many_arguments)]
pub fn build_peer_assoc_cmd_plan(
    vdev_id: u32,
    bssid: [u8; 6],
    aid: u16,
    caps: u16,
    plan: ChannelPlan,
    is_wpa2: bool,
    nss: u32,
    peer_vht_caps: u32,
    peer_vht_rx_mcs: u16,
    peer_vht_tx_mcs: u16,
) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_PEER_ASSOC_CMDID, 160);
    let is_5ghz = plan.freq_mhz >= 5000;

    // Rate encoding matches `ath10k_mac_bitrate_to_rate`: 500 kbps units, bit 7 set for CCK.
    let legacy_rates: &[u8] = if is_5ghz {
        &[12, 18, 24, 36, 48, 72, 96, 108]
    } else {
        &[0x82, 0x84, 0x8B, 0x96, 12, 18, 24, 36, 48, 72, 96, 108]
    };

    let nss = nss.clamp(1, 2);
    let mut ht_rates = Vec::new();
    let mut flags = WMI_TLV_PEER_AUTH;
    if is_wpa2 {
        flags |= WMI_TLV_PEER_NEED_PTK_4_WAY | WMI_TLV_PEER_NEED_GTK_2_WAY;
    }
    let mut rate_caps = 0u32;
    let mut ht_caps = 0u32;
    let mut vht_caps = 0u32;
    let mut max_mpdu = 0u32;
    let mut mpdu_density = 0u32;
    let mut vht_rx_mcs_set = 0u32;
    let mut vht_tx_mcs_set = 0u32;

    if plan.has_ht {
        flags |= WMI_TLV_PEER_QOS | WMI_TLV_PEER_HT | WMI_TLV_PEER_LDPC | WMI_TLV_PEER_STBC;
        ht_caps = if plan.bw_mhz >= 40 { 0x01EF } else { 0x01AD };
        max_mpdu = 65535;
        mpdu_density = 5; // 4 us
        rate_caps = WMI_RC_HT_FLAG | WMI_RC_SGI_FLAG | WMI_RC_TX_STBC_FLAG | WMI_RC_RX_STBC_1;
        if plan.bw_mhz >= 40 {
            flags |= WMI_TLV_PEER_40MHZ;
            rate_caps |= WMI_RC_CW40_FLAG;
        }
        if nss >= 2 {
            rate_caps |= WMI_RC_DS_FLAG;
        }
        let max_mcs = (nss * 8) as u8;
        for mcs in 0..max_mcs {
            ht_rates.push(mcs);
        }
    }

    if plan.has_vht {
        flags |= WMI_TLV_PEER_VHT;
        if plan.bw_mhz >= 80 {
            flags |= WMI_TLV_PEER_80MHZ;
        }
        // Keep peer VHT caps (clearing 160 / 80+80 width bits so QCA6174 stays in 80 MHz).
        vht_caps = if peer_vht_caps != 0 {
            peer_vht_caps & !0x0000_000C
        } else {
            QCA6174_VHT_CAP_INFO_80MHZ
        };
        let ampdu_exp = (vht_caps >> 23) & 0x7;
        let vht_max_mpdu = (1u32 << (13 + ampdu_exp)).saturating_sub(1);
        if vht_max_mpdu > max_mpdu {
            max_mpdu = vht_max_mpdu;
        }
        let our_mcs: u16 = if nss >= 2 { 0xFFFA } else { 0xFFFE };
        let rx_map = if peer_vht_rx_mcs != 0 {
            intersect_vht_mcs_map(our_mcs, peer_vht_rx_mcs)
        } else {
            our_mcs
        };
        let tx_map = if peer_vht_tx_mcs != 0 {
            intersect_vht_mcs_map(our_mcs, peer_vht_tx_mcs)
        } else {
            our_mcs
        };
        vht_rx_mcs_set = rx_map as u32;
        vht_tx_mcs_set = tx_map as u32;
    }

    // `wmi_tlv_peer_assoc_cmd`: mac(8) + 17*u32 = 76 bytes
    let mut cmd = Vec::with_capacity(76);
    put_wmi_mac(&mut cmd, bssid);
    put_u32(&mut cmd, vdev_id);
    put_u32(&mut cmd, 1); // new_assoc
    put_u32(&mut cmd, aid as u32);
    put_u32(&mut cmd, flags);
    put_u32(&mut cmd, caps as u32);
    put_u32(&mut cmd, 1); // listen_intval
    put_u32(&mut cmd, ht_caps);
    put_u32(&mut cmd, max_mpdu);
    put_u32(&mut cmd, mpdu_density);
    put_u32(&mut cmd, rate_caps);
    put_u32(&mut cmd, if plan.has_ht { nss } else { 1 });
    put_u32(&mut cmd, vht_caps);
    put_u32(&mut cmd, plan.peer_mode);
    put_u32(&mut cmd, 0); // ht_info[0]
    put_u32(&mut cmd, 0); // ht_info[1]
    put_u32(&mut cmd, legacy_rates.len() as u32);
    put_u32(&mut cmd, ht_rates.len() as u32);
    b.push_tlv(TAG_STRUCT_PEER_ASSOC_COMPLETE_CMD, &cmd);

    b.push_tlv(TAG_ARRAY_BYTE, legacy_rates);
    b.push_tlv(TAG_ARRAY_BYTE, &ht_rates);

    // `wmi_vht_rate_set`: rx_max_rate(4), rx_mcs_set(4), tx_max_rate(4), tx_mcs_set(4)
    let mut vht_rates = Vec::with_capacity(16);
    put_u32(&mut vht_rates, 0);
    put_u32(&mut vht_rates, vht_rx_mcs_set);
    put_u32(&mut vht_rates, 0);
    put_u32(&mut vht_rates, vht_tx_mcs_set);
    b.push_tlv(TAG_STRUCT_VHT_RATE_SET, &vht_rates);
    b.finish()
}

/// Build `WMI_TLV_PEER_ASSOC_CMDID` configuring AP peer rates, HT20 capabilities, and flags.
#[allow(clippy::too_many_arguments)]
pub fn build_peer_assoc_cmd(
    vdev_id: u32,
    bssid: [u8; 6],
    aid: u16,
    caps: u16,
    is_5ghz: bool,
    has_ht: bool,
    is_wpa2: bool,
    nss: u32,
) -> Vec<u8> {
    let freq = if is_5ghz { 5180 } else { 2412 };
    let plan = plan_bss_channel(freq, has_ht, 0, false, 0, 0);
    build_peer_assoc_cmd_plan(vdev_id, bssid, aid, caps, plan, is_wpa2, nss, 0, 0, 0)
}

/// Build `WMI_TLV_VDEV_INSTALL_KEY_CMDID` to install an AES-CCMP-128 PTK or GTK in hardware.
pub fn build_vdev_install_key_cmd(
    vdev_id: u32,
    peer_mac: [u8; 6],
    key_idx: u32,
    is_group: bool,
    key_data: &[u8],
) -> Vec<u8> {
    let mut b = WmiTlvBuilder::new(WMI_TLV_VDEV_INSTALL_KEY_CMDID, 128 + key_data.len());
    // `wmi_vdev_install_key_cmd`:
    // vdev_id(4) + mac(8) + key_idx(4) + key_flags(4) + key_cipher(4) +
    // 3*seq_counter(24) + wpi_rsc(16) + wpi_tsc(16) + key_len(4) + txmic(4) + rxmic(4) = 92 B
    let mut cmd = Vec::with_capacity(92);
    put_u32(&mut cmd, vdev_id);
    put_wmi_mac(&mut cmd, peer_mac);
    put_u32(&mut cmd, key_idx);
    put_u32(&mut cmd, if is_group { WMI_KEY_GROUP } else { WMI_KEY_PAIRWISE });
    put_u32(&mut cmd, WMI_TLV_CIPHER_AES_CCM);
    cmd.extend_from_slice(&[0u8; 24 + 16 + 16]);
    put_u32(&mut cmd, key_data.len() as u32);
    put_u32(&mut cmd, 0); // key_txmic_len
    put_u32(&mut cmd, 0); // key_rxmic_len
    b.push_tlv(TAG_STRUCT_VDEV_INSTALL_KEY_CMD, &cmd);
    b.push_tlv(TAG_ARRAY_BYTE, key_data);
    b.finish()
}

/// Build `WMI_TLV_MGMT_TX_SEND_CMD` for firmware advertising `WMI_TLV_SERVICE_MGMT_TX_WMI`.
pub fn build_mgmt_tx_send_cmd(
    vdev_id: u32,
    desc_id: u32,
    chan_freq_mhz: u32,
    paddr: u64,
    frame: &[u8],
) -> Vec<u8> {
    let inline_len = frame.len().min(WMI_TLV_MGMT_TX_FRAME_MAX_LEN);
    let buf_len = align4(inline_len);
    let mut b = WmiTlvBuilder::new(WMI_TLV_MGMT_TX_SEND_CMD, 40 + buf_len);

    // `wmi_tlv_mgmt_tx_cmd`: vdev_id(4) + desc_id(4) + chanfreq(4) + paddr(8) + frame_len(4) + buf_len(4) = 28 B
    let mut cmd = Vec::with_capacity(28);
    put_u32(&mut cmd, vdev_id);
    put_u32(&mut cmd, desc_id);
    put_u32(&mut cmd, chan_freq_mhz);
    put_u64(&mut cmd, paddr);
    put_u32(&mut cmd, frame.len() as u32);
    put_u32(&mut cmd, buf_len as u32);
    b.push_tlv(TAG_STRUCT_MGMT_TX_CMD, &cmd);

    b.push_tlv(TAG_ARRAY_BYTE, &frame[..inline_len]);
    b.finish()
}

/// Convert an IEEE 802.11 center frequency in MHz to its channel number.
pub const fn freq_mhz_to_channel(freq: u32) -> u8 {
    if freq == 2484 {
        14
    } else if freq >= 2412 && freq <= 2472 {
        ((freq - 2407) / 5) as u8
    } else if freq >= 5000 && freq <= 5900 {
        ((freq - 5000) / 5) as u8
    } else {
        0
    }
}

/// Convert an IEEE 802.11 channel number to its center frequency in MHz.
pub const fn channel_to_freq_mhz(ch: u8) -> u32 {
    if ch == 14 {
        2484
    } else if ch >= 1 && ch <= 13 {
        2407 + (ch as u32) * 5
    } else if ch >= 32 && ch <= 177 {
        5000 + (ch as u32) * 5
    } else {
        0
    }
}
