//! Extensive host unit and mock-hardware integration tests for `corgos_usb`.
//!
//! Verifies:
//! 1. USB Device, Configuration, Interface, Endpoint, SuperSpeed Companion, CDC Ethernet,
//!    and UTF-16LE String descriptor parsing + MAC hex decoding.
//! 2. USB Mass Storage Bulk-Only Transport (CBW/CSW) + SCSI (`INQUIRY`, `TEST UNIT READY`
//!    with Unit Attention + `REQUEST SENSE` recovery, `READ CAPACITY(10)`, `READ(10)`,
//!    `WRITE(10)`, `SYNCHRONIZE CACHE(10)`).
//! 3. USB Ethernet NIC classification and framing for CDC-ECM, CDC-NCM (`NTH16`/`NDP16`),
//!    and Realtek RTL8152/RTL8153 (8 B TX + 24 B chained 8-byte-aligned RX descriptors).
//! 4. Full xHCI 1.2 HCD initialization (both 32 B and 64 B context strides, scratchpad array,
//!    BIOS handoff), Command/Transfer/Event ring wraparound, `AddressDevice`, Control Stage
//!    TRB direction rules, `ConfigureEndpoint`, and 64 KiB boundary Bulk TRB chaining.

use corgos_usb::dbc::{
    ErstEntry, Trb, TRB_FLAG_CYCLE, TRB_FLAG_IOC, TRB_FLAG_TOGGLE_CYCLE, TRB_TYPE_LINK,
    TRB_TYPE_NORMAL, TRB_TYPE_TRANSFER_EVENT,
};
use corgos_usb::descriptors::{
    decode_usb_string_desc, encode_usb_string_desc, parse_config_descriptor, parse_mac_hex_string,
    UsbDeviceDescriptor, UsbSetupPacket, USB_CDC_FUNC_ETHERNET, USB_CDC_SUBCLASS_ECM,
    USB_CDC_SUBCLASS_NCM, USB_CLASS_CDC, USB_CLASS_CDC_DATA, USB_CLASS_MASS_STORAGE,
    USB_CLASS_VENDOR, USB_DESC_CONFIG, USB_DESC_CS_INTERFACE, USB_DESC_DEVICE, USB_DESC_ENDPOINT,
    USB_DESC_INTERFACE, USB_DESC_SS_EP_COMPANION, USB_EP_TYPE_BULK, USB_EP_TYPE_INTERRUPT,
    USB_MSC_PROTO_BOT, USB_MSC_SUBCLASS_SCSI,
};
use corgos_usb::msc_scsi::{
    classify_usb_msc, Cbw, Csw, UsbBulkTransport, UsbScsiDisk, CSW_STATUS_FAILED,
    CSW_STATUS_PASSED, SCSI_INQUIRY, SCSI_READ_10, SCSI_READ_CAPACITY_10, SCSI_REQUEST_SENS,
    SCSI_SYNC_CACHE_10, SCSI_TEST_UNIT_READY, SCSI_WRITE_10,
};
use corgos_usb::usb_net::{
    classify_usb_nic, decode_rx_transfer, encode_tx_frame, ncm_pack_single_frame,
    ncm_unpack_frames, rtl8152_decode_rx, rtl8152_encode_tx, rtl8152_ocp_read_setup, UsbNicKind,
    NCM_NDP16_CRC_SIGN, NCM_NTH16_SIGN, RTL8152_MCU_TYPE_PLA, RTL8152_PLA_IDR, RTL8152_RX_HDR_LEN,
    USB_PROD_RTL8153, USB_VENDOR_REALTEK,
};
use corgos_usb::xhci::{
    MmioSpace, CAP_CAPLENGTH, CAP_DBOFF, CAP_HCCPARAMS1, CAP_HCSPARAMS1, CAP_RTSOFF,
    XHCI_EXT_CAP_LEGACY,
};
use corgos_usb::xhci_hcd::{
    DmaArena, ProducerRing, XhciController, XhciEpConfig, XhciEvent, CAP_HCSPARAMS2, CC_SUCCESS,
    EP_TYPE_BULK_IN, EP_TYPE_BULK_OUT, IMAN_IE, INTR0_OFF, INTR_ERDP, INTR_ERSTBA, INTR_ERSTSZ,
    INTR_IMAN, OP_CONFIG, OP_CRCR, OP_DCBAAP, OP_PORTSC_BASE, OP_USBCMD, OP_USBSTS, PAGE_TRBS,
    PORTSC_CCS, PORTSC_PP, PORTSC_PR, TRB_FLAG_CHAIN, TRB_FLAG_IDT, TRB_FLAG_ISP,
    TRB_TYPE_CMD_COMPLETION, TRB_TYPE_DATA_STAGE, TRB_TYPE_SETUP_STAGE, TRB_TYPE_STATUS_STAGE,
    USBCMD_HCRST, USBCMD_INTE, USBCMD_RS, USBSTS_HCH,
};
use std::cell::RefCell;
use std::collections::BTreeMap;

fn build_qemu_cdc_ecm_config() -> Vec<u8> {
    let mut cfg = vec![
        9, USB_DESC_CONFIG, 0, 0, 2, 1, 0, 0xC0, 50,
        // Interface 0 alt 0: CDC Control (ECM)
        9, USB_DESC_INTERFACE, 0, 0, 1, USB_CLASS_CDC, USB_CDC_SUBCLASS_ECM, 0, 0,
        // CDC Ethernet Functional Descriptor (iMACAddress = 3, wMaxSegmentSize = 1514)
        13, USB_DESC_CS_INTERFACE, USB_CDC_FUNC_ETHERNET, 3, 0, 0, 0, 0, 0xEA, 0x05, 0, 0, 0,
        // Interrupt IN endpoint 0x81
        7, USB_DESC_ENDPOINT, 0x81, USB_EP_TYPE_INTERRUPT, 16, 0, 9,
        // Interface 1 alt 0: CDC Data (0 endpoints, default inactive)
        9, USB_DESC_INTERFACE, 1, 0, 0, USB_CLASS_CDC_DATA, 0, 0, 0,
        // Interface 1 alt 1: CDC Data (active, Bulk IN 0x82, Bulk OUT 0x02)
        9, USB_DESC_INTERFACE, 1, 1, 2, USB_CLASS_CDC_DATA, 0, 0, 0,
        7, USB_DESC_ENDPOINT, 0x82, USB_EP_TYPE_BULK, 0x00, 0x02, 0,
        7, USB_DESC_ENDPOINT, 0x02, USB_EP_TYPE_BULK, 0x00, 0x02, 0,
    ];
    let total = cfg.len() as u16;
    cfg[2..4].copy_from_slice(&total.to_le_bytes());
    cfg
}

fn build_usb3_msc_config() -> Vec<u8> {
    let mut cfg = vec![
        9, USB_DESC_CONFIG, 0, 0, 1, 1, 0, 0x80, 50,
        9, USB_DESC_INTERFACE, 0, 0, 2, USB_CLASS_MASS_STORAGE, USB_MSC_SUBCLASS_SCSI, USB_MSC_PROTO_BOT, 0,
        7, USB_DESC_ENDPOINT, 0x81, USB_EP_TYPE_BULK, 0x00, 0x04, 0, // 1024 B MPS
        6, USB_DESC_SS_EP_COMPANION, 15, 0, 0, 0,                    // max_burst = 15
        7, USB_DESC_ENDPOINT, 0x02, USB_EP_TYPE_BULK, 0x00, 0x04, 0,
        6, USB_DESC_SS_EP_COMPANION, 7, 0, 0, 0,                     // max_burst = 7
    ];
    let total = cfg.len() as u16;
    cfg[2..4].copy_from_slice(&total.to_le_bytes());
    cfg
}

#[test]
fn test_descriptors_and_mac_string_parsing() {
    let mut raw_dev = [0u8; 18];
    raw_dev[0] = 18;
    raw_dev[1] = USB_DESC_DEVICE;
    raw_dev[2..4].copy_from_slice(&0x0300u16.to_le_bytes());
    raw_dev[7] = 9; // 2^9 = 512 on USB 3.0
    raw_dev[8..10].copy_from_slice(&0x0525u16.to_le_bytes());
    raw_dev[10..12].copy_from_slice(&0xA4A1u16.to_le_bytes());
    raw_dev[17] = 1;
    let dev = UsbDeviceDescriptor::from_bytes(&raw_dev).expect("parse device desc");
    assert_eq!({ dev.id_vendor }, 0x0525);
    assert_eq!({ dev.id_product }, 0xA4A1);

    let cfg_raw = build_qemu_cdc_ecm_config();
    let cfg = parse_config_descriptor(&cfg_raw).expect("parse CDC-ECM config");
    assert_eq!(cfg.config_value, 1);
    assert_eq!(cfg.interfaces.len(), 3);
    assert_eq!(cfg.interfaces[0].cdc_ethernet.unwrap().mac_str_index, 3);
    assert_eq!(cfg.interfaces[0].cdc_ethernet.unwrap().max_segment_size, 1514);

    let nic = classify_usb_nic(&dev, &cfg).expect("classify CDC-ECM");
    assert_eq!(nic.kind, UsbNicKind::CdcEcm);
    assert_eq!(nic.ctrl_iface, 0);
    assert_eq!(nic.data_iface, 1);
    assert_eq!(nic.data_alt, 1);
    assert_eq!(nic.ep_in_addr, 0x82);
    assert_eq!(nic.ep_in_dci, 5);
    assert_eq!(nic.ep_out_addr, 0x02);
    assert_eq!(nic.ep_out_dci, 4);
    assert_eq!(nic.mac_str_index, 3);

    // UTF-16LE string roundtrip + MAC parsing
    let mut sbuf = [0u8; 64];
    let slen = encode_usb_string_desc("525400123457", &mut sbuf);
    let decoded = decode_usb_string_desc(&sbuf[..slen]);
    assert_eq!(decoded, "525400123457");
    assert_eq!(
        parse_mac_hex_string(&decoded),
        Some([0x52, 0x54, 0x00, 0x12, 0x34, 0x57])
    );

    // USB 3.0 Mass Storage descriptor + SuperSpeed companion burst
    let msc_cfg = parse_config_descriptor(&build_usb3_msc_config()).expect("parse MSC config");
    let msc = classify_usb_msc(&msc_cfg).expect("classify USB MSC");
    assert_eq!(msc.ep_in_dci, 3);
    assert_eq!(msc.ep_in_mps, 1024);
    assert_eq!(msc.ep_in_burst, 15);
    assert_eq!(msc.ep_out_dci, 4);
    assert_eq!(msc.ep_out_burst, 7);
}

/// In-memory USB Mass Storage BOT + SCSI device emulator for host testing.
struct MockScsiDevice {
    sectors: Vec<[u8; 512]>,
    unit_attention: bool,
    pending_in: Vec<u8>,
    pending_csw: Option<Csw>,
    pending_write: Option<(usize, usize, u32)>, // (lba, count, tag)
    synced: bool,
}

impl MockScsiDevice {
    fn new(sector_count: usize) -> Self {
        Self {
            sectors: vec![[0u8; 512]; sector_count],
            unit_attention: true,
            pending_in: Vec::new(),
            pending_csw: None,
            pending_write: None,
            synced: false,
        }
    }
}

impl UsbBulkTransport for MockScsiDevice {
    fn bulk_out(&mut self, data: &[u8]) -> Result<usize, i32> {
        if let Some((lba, count, tag)) = self.pending_write.take() {
            assert_eq!(data.len(), count * 512);
            for i in 0..count {
                self.sectors[lba + i].copy_from_slice(&data[i * 512..(i + 1) * 512]);
            }
            self.pending_csw = Some(Csw {
                tag,
                data_residue: 0,
                status: CSW_STATUS_PASSED,
            });
            return Ok(data.len());
        }

        let cbw = Cbw::from_bytes(data).expect("valid CBW");
        let opcode = cbw.cb[0];
        self.pending_in.clear();
        match opcode {
            SCSI_INQUIRY => {
                let mut inq = vec![0u8; 36];
                inq[0] = 0x00; // Direct-access block device
                inq[1] = 0x80; // Removable
                inq[8..16].copy_from_slice(b"CORGOS  ");
                inq[16..32].copy_from_slice(b"USB Flash Drive ");
                inq[32..36].copy_from_slice(b"1.00");
                self.pending_in = inq;
                self.pending_csw = Some(Csw {
                    tag: cbw.tag,
                    data_residue: 0,
                    status: CSW_STATUS_PASSED,
                });
            }
            SCSI_TEST_UNIT_READY => {
                let status = if self.unit_attention {
                    CSW_STATUS_FAILED
                } else {
                    CSW_STATUS_PASSED
                };
                self.pending_csw = Some(Csw {
                    tag: cbw.tag,
                    data_residue: 0,
                    status,
                });
            }
            SCSI_REQUEST_SENS => {
                let mut sense = vec![0u8; 18];
                sense[0] = 0x70;
                sense[2] = if self.unit_attention { 0x06 } else { 0x00 }; // Unit Attention
                sense[12] = 0x28;
                self.unit_attention = false;
                self.pending_in = sense;
                self.pending_csw = Some(Csw {
                    tag: cbw.tag,
                    data_residue: 0,
                    status: CSW_STATUS_PASSED,
                });
            }
            SCSI_READ_CAPACITY_10 => {
                let mut cap = vec![0u8; 8];
                let last_lba = (self.sectors.len() - 1) as u32;
                cap[0..4].copy_from_slice(&last_lba.to_be_bytes());
                cap[4..8].copy_from_slice(&512u32.to_be_bytes());
                self.pending_in = cap;
                self.pending_csw = Some(Csw {
                    tag: cbw.tag,
                    data_residue: 0,
                    status: CSW_STATUS_PASSED,
                });
            }
            SCSI_READ_10 => {
                let lba = u32::from_be_bytes([cbw.cb[2], cbw.cb[3], cbw.cb[4], cbw.cb[5]]) as usize;
                let count = u16::from_be_bytes([cbw.cb[7], cbw.cb[8]]) as usize;
                for i in 0..count {
                    self.pending_in.extend_from_slice(&self.sectors[lba + i]);
                }
                self.pending_csw = Some(Csw {
                    tag: cbw.tag,
                    data_residue: 0,
                    status: CSW_STATUS_PASSED,
                });
            }
            SCSI_WRITE_10 => {
                let lba = u32::from_be_bytes([cbw.cb[2], cbw.cb[3], cbw.cb[4], cbw.cb[5]]) as usize;
                let count = u16::from_be_bytes([cbw.cb[7], cbw.cb[8]]) as usize;
                self.pending_write = Some((lba, count, cbw.tag));
            }
            SCSI_SYNC_CACHE_10 => {
                self.synced = true;
                self.pending_csw = Some(Csw {
                    tag: cbw.tag,
                    data_residue: 0,
                    status: CSW_STATUS_PASSED,
                });
            }
            other => panic!("unexpected SCSI opcode {other:#x}"),
        }
        Ok(data.len())
    }

    fn bulk_in(&mut self, dst: &mut [u8]) -> Result<usize, i32> {
        if !self.pending_in.is_empty() {
            let n = dst.len().min(self.pending_in.len());
            dst[..n].copy_from_slice(&self.pending_in[..n]);
            self.pending_in.drain(..n);
            return Ok(n);
        }
        if let Some(csw) = self.pending_csw.take() {
            let bytes = csw.to_bytes();
            let n = dst.len().min(bytes.len());
            dst[..n].copy_from_slice(&bytes[..n]);
            return Ok(n);
        }
        Err(-5)
    }
}

#[test]
fn test_usb_scsi_bot_disk_full_lifecycle() {
    let mut disk = UsbScsiDisk::new(MockScsiDevice::new(256));
    disk.init().expect("SCSI init should recover from Unit Attention");
    assert_eq!(disk.vendor, "CORGOS");
    assert_eq!(disk.product, "USB Flash Drive");
    assert_eq!(disk.sector_count, 256);
    assert_eq!(disk.sector_size, 512);

    // Multi-sector write and read-back verification.
    let mut pattern = vec![0u8; 4096]; // 8 sectors
    for (i, b) in pattern.iter_mut().enumerate() {
        *b = ((i * 37) ^ 0xA5) as u8;
    }
    assert_eq!(disk.write_sectors(16, 8, &pattern).unwrap(), 4096);
    disk.sync_cache().unwrap();
    assert!(disk.transport_mut().synced);

    let mut readback = vec![0u8; 4096];
    assert_eq!(disk.read_sectors(16, 8, &mut readback).unwrap(), 4096);
    assert_eq!(readback, pattern);

    // Out-of-bounds LBA must be rejected.
    assert!(disk.read_sectors(250, 8, &mut readback).is_err());
}

#[test]
fn test_usb_nic_ecm_ncm_and_rtl8152_framing() {
    let mut eth_frame = vec![0u8; 64];
    eth_frame[0..6].copy_from_slice(&[0xFF; 6]);
    eth_frame[6..12].copy_from_slice(&[0x52, 0x54, 0x00, 0x11, 0x22, 0x33]);
    eth_frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    for (i, b) in eth_frame[14..].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(11);
    }

    // 1. CDC-ECM roundtrip
    let mut wire = vec![0u8; 2048];
    let n = encode_tx_frame(UsbNicKind::CdcEcm, 1, &eth_frame, &mut wire).unwrap();
    let mut got = Vec::new();
    assert_eq!(
        decode_rx_transfer(UsbNicKind::CdcEcm, &wire[..n], |f| got.push(f.to_vec())),
        1
    );
    assert_eq!(got[0], eth_frame);

    // 2. CDC-NCM single-frame pack + unpack
    let n = ncm_pack_single_frame(42, &eth_frame, &mut wire).unwrap();
    got.clear();
    assert_eq!(ncm_unpack_frames(&wire[..n], |f| got.push(f.to_vec())), 1);
    assert_eq!(got[0], eth_frame);

    // 2b. CDC-NCM multi-datagram CRC-appended (`NCM1`) unpack
    let mut ntb = vec![0u8; 256];
    let f2 = vec![0xABu8; 24];
    ntb[0..4].copy_from_slice(&NCM_NTH16_SIGN.to_le_bytes());
    ntb[4..6].copy_from_slice(&12u16.to_le_bytes());
    ntb[8..10].copy_from_slice(&256u16.to_le_bytes());
    ntb[10..12].copy_from_slice(&12u16.to_le_bytes());
    // NDP16 at 12: header (8) + 2 entries (8) + terminator (4) = 20 bytes
    ntb[12..16].copy_from_slice(&NCM_NDP16_CRC_SIGN.to_le_bytes());
    ntb[16..18].copy_from_slice(&20u16.to_le_bytes());
    ntb[20..22].copy_from_slice(&48u16.to_le_bytes());
    ntb[22..24].copy_from_slice(&((eth_frame.len() + 4) as u16).to_le_bytes());
    ntb[24..26].copy_from_slice(&128u16.to_le_bytes());
    ntb[26..28].copy_from_slice(&((f2.len() + 4) as u16).to_le_bytes());
    ntb[48..48 + eth_frame.len()].copy_from_slice(&eth_frame);
    ntb[128..128 + f2.len()].copy_from_slice(&f2);
    got.clear();
    assert_eq!(ncm_unpack_frames(&ntb, |f| got.push(f.to_vec())), 2);
    assert_eq!(got[0], eth_frame);
    assert_eq!(got[1], f2);

    // 3. Realtek RTL8152 / RTL8153 classifier + TX + aggregated RX framing
    let rtl_dev = UsbDeviceDescriptor {
        id_vendor: USB_VENDOR_REALTEK,
        id_product: USB_PROD_RTL8153,
        ..Default::default()
    };
    let mut rtl_cfg_raw = vec![
        9, USB_DESC_CONFIG, 0, 0, 1, 1, 0, 0xA0, 100,
        9, USB_DESC_INTERFACE, 0, 0, 2, USB_CLASS_VENDOR, 0xFF, 0x00, 0,
        7, USB_DESC_ENDPOINT, 0x81, USB_EP_TYPE_BULK, 0x00, 0x02, 0,
        7, USB_DESC_ENDPOINT, 0x02, USB_EP_TYPE_BULK, 0x00, 0x02, 0,
    ];
    let tlen = rtl_cfg_raw.len() as u16;
    rtl_cfg_raw[2..4].copy_from_slice(&tlen.to_le_bytes());
    let rtl_cfg = parse_config_descriptor(&rtl_cfg_raw).unwrap();
    let rtl_match = classify_usb_nic(&rtl_dev, &rtl_cfg).expect("classify RTL8153");
    assert_eq!(rtl_match.kind, UsbNicKind::Rtl8152);
    let mac_req = rtl8152_ocp_read_setup(RTL8152_MCU_TYPE_PLA, RTL8152_PLA_IDR, 6);
    assert_eq!({ mac_req.w_value }, RTL8152_PLA_IDR);

    let tx_len = rtl8152_encode_tx(&eth_frame, &mut wire).unwrap();
    assert_eq!(tx_len, 8 + eth_frame.len());
    let opts1 = u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]);
    assert_eq!(opts1 & 0x3FFF, eth_frame.len() as u32);
    assert_eq!(&wire[8..tx_len], &eth_frame[..]);

    // Build two chained 8-byte-aligned RTL8152 RX frames (each with 4-byte FCS).
    let mut rx_raw = Vec::new();
    for frame in [&eth_frame, &f2] {
        let mut hdr = [0u8; RTL8152_RX_HDR_LEN];
        let with_fcs = (frame.len() + 4) as u32;
        hdr[0..4].copy_from_slice(&with_fcs.to_le_bytes());
        rx_raw.extend_from_slice(&hdr);
        rx_raw.extend_from_slice(frame);
        rx_raw.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // FCS
        while rx_raw.len() % 8 != 0 {
            rx_raw.push(0);
        }
    }
    got.clear();
    assert_eq!(rtl8152_decode_rx(&rx_raw, |f| got.push(f.to_vec())), 2);
    assert_eq!(got[0], eth_frame);
    assert_eq!(got[1], f2);

    // 4. CDC-NCM classifier check
    let mut ncm_raw = build_qemu_cdc_ecm_config();
    ncm_raw[15] = USB_CDC_SUBCLASS_NCM;
    let ncm_cfg = parse_config_descriptor(&ncm_raw).unwrap();
    let ncm_match = classify_usb_nic(&UsbDeviceDescriptor::default(), &ncm_cfg).unwrap();
    assert_eq!(ncm_match.kind, UsbNicKind::CdcNcm);
}

/// Mock xHCI MMIO register file simulating capability, operational, runtime, doorbell, and legacy regs.
struct MockXhciMmio {
    regs: RefCell<BTreeMap<usize, u32>>,
    doorbells: RefCell<Vec<(usize, u32)>>,
    op_base: usize,
    db_base: usize,
    legacy_off: usize,
}

impl MockXhciMmio {
    fn new(csz_64: bool, scratchpads: u32, max_ports: u32) -> Self {
        let mut m = BTreeMap::new();
        let op_base = 0x40usize;
        let db_base = 0x2000usize;
        let rt_base = 0x1000usize;
        let legacy_off = 0x400usize;

        m.insert(CAP_CAPLENGTH, (0x0100u32 << 16) | (op_base as u32));
        m.insert(CAP_HCSPARAMS1, (max_ports << 24) | (1 << 8) | 16);
        let sp_lo = scratchpads & 0x1F;
        let sp_hi = (scratchpads >> 5) & 0x1F;
        m.insert(CAP_HCSPARAMS2, (sp_lo << 27) | (sp_hi << 21));
        let hcc1 = ((legacy_off as u32 / 4) << 16) | if csz_64 { 1 << 2 } else { 0 } | 1;
        m.insert(CAP_HCCPARAMS1, hcc1);
        m.insert(CAP_DBOFF, db_base as u32);
        m.insert(CAP_RTSOFF, rt_base as u32);
        // Legacy capability with BIOS Owned bit 16 initially set.
        m.insert(legacy_off, (XHCI_EXT_CAP_LEGACY as u32) | (1 << 16));
        // Operational starts halted; port 1 connected (SuperSpeed).
        m.insert(op_base + OP_USBSTS, USBSTS_HCH);
        m.insert(op_base + OP_PORTSC_BASE, PORTSC_CCS | PORTSC_PP | (4 << 10));

        Self {
            regs: RefCell::new(m),
            doorbells: RefCell::new(Vec::new()),
            op_base,
            db_base,
            legacy_off,
        }
    }
}

impl MmioSpace for MockXhciMmio {
    fn read32(&self, offset: usize) -> u32 {
        *self.regs.borrow().get(&offset).unwrap_or(&0)
    }

    fn write32(&self, offset: usize, val: u32) {
        if offset >= self.db_base && offset < self.db_base + 128 {
            let slot = (offset - self.db_base) / 4;
            self.doorbells.borrow_mut().push((slot, val));
            return;
        }
        let mut r = self.regs.borrow_mut();
        if offset == self.legacy_off && (val & (1 << 24)) != 0 {
            // Simulate firmware releasing BIOS Owned bit 16 when OS Owned bit 24 is asserted.
            r.insert(offset, (val & !(1 << 16)) | (1 << 24));
            return;
        }
        if offset == self.op_base + OP_USBCMD {
            if (val & USBCMD_HCRST) != 0 {
                // Reset completes and clears HCRST.
                r.insert(offset, val & !USBCMD_HCRST);
                r.insert(self.op_base + OP_USBSTS, USBSTS_HCH);
                return;
            }
            let sts = if (val & USBCMD_RS) != 0 { 0 } else { USBSTS_HCH };
            r.insert(self.op_base + OP_USBSTS, sts);
        }
        r.insert(offset, val);
    }
}

fn alloc_aligned_dma_backing(pages: usize) -> Vec<u8> {
    // Allocate with 4 KiB headroom so we can slice a 4 KiB-aligned sub-region.
    vec![0u8; (pages + 1) * 4096]
}

fn make_arena(backing: &mut [u8], pages: usize) -> DmaArena {
    let raw = backing.as_mut_ptr() as usize;
    let aligned = (raw + 4095) & !4095;
    // SAFETY: `backing` has `(pages + 1) * 4096` bytes so `[aligned, aligned + pages * 4096)` is valid.
    unsafe { DmaArena::new(aligned, aligned as u64, pages * 4096) }
}

#[test]
fn test_xhci_init_csz64_scratchpads_commands_and_rings() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut arena = make_arena(&mut backing, 64);
    let mmio = MockXhciMmio::new(true, 4, 8);
    let mut hc = XhciController::init(mmio, &mut arena, |_| {}).expect("xHCI init");

    assert_eq!(hc.ctx_stride, 64);
    assert_eq!(hc.max_ports, 8);
    assert_eq!(hc.mmio.read32(hc.op_base + OP_CONFIG), 16);
    assert_eq!(hc.mmio.read64(hc.op_base + OP_DCBAAP), hc.dcbaa.pa);
    assert_eq!(hc.mmio.read64(hc.op_base + OP_CRCR), hc.cmd_ring.pa | 1);
    assert_eq!(
        hc.mmio.read32(hc.op_base + OP_USBCMD) & (USBCMD_RS | USBCMD_INTE),
        USBCMD_RS | USBCMD_INTE
    );
    assert_eq!(hc.mmio.read32(hc.rt_base + INTR0_OFF + INTR_ERSTSZ), 1);
    assert_eq!(hc.mmio.read64(hc.rt_base + INTR0_OFF + INTR_ERSTBA), hc.erst.pa);
    assert_ne!(hc.mmio.read32(hc.rt_base + INTR0_OFF + INTR_IMAN) & IMAN_IE, 0);

    // Verify BIOS handoff cleared bit 16 and set bit 24.
    let legsup = hc.mmio.read32(hc.mmio.legacy_off);
    assert_eq!(legsup & (1 << 16), 0);
    assert_ne!(legsup & (1 << 24), 0);

    // Verify scratchpad array pointer stored in DCBAA[0] with 4 non-zero buffer pointers.
    // SAFETY: `hc.dcbaa.va` points into our live `backing` buffer.
    let sp_arr_pa = unsafe { *(hc.dcbaa.va as *const u64) };
    assert_ne!(sp_arr_pa, 0);
    for i in 0..4usize {
        // SAFETY: `sp_arr_pa` is a host virtual address in `backing` with 4 scratchpad entries.
        let p = unsafe { *((sp_arr_pa as usize + i * 8) as *const u64) };
        assert_ne!(p, 0);
        assert_eq!(p & 0xFFF, 0);
    }

    // Verify ERST entry 0 points to Event Ring with 256 TRBs.
    // SAFETY: `hc.erst.va` holds a valid `ErstEntry`.
    let erst0 = unsafe { *(hc.erst.va as *const ErstEntry) };
    assert_eq!(erst0.seg_base, hc.event_ring.pa);
    assert_eq!(erst0.seg_size, PAGE_TRBS as u32);

    // Port reset preserves PP and sets PR without clearing PED unintentionally.
    hc.start_port_reset(1);
    let psc = hc.read_portsc(1);
    assert_ne!(psc & PORTSC_PP, 0);
    assert_ne!(psc & PORTSC_PR, 0);

    // Enable Slot + Address Device + Control IN + Configure Endpoints + Bulk 64 KiB boundary split.
    let enable_pa = hc.submit_enable_slot();
    assert_eq!(hc.mmio.doorbells.borrow().last(), Some(&(0, 0)));

    let addr_pa = hc.submit_address_device(1, 1, 4, &mut arena).unwrap();
    assert_ne!(addr_pa, 0);
    // Verify DCBAA[1] points to slot 1 Device Context.
    // SAFETY: `hc.dcbaa.va + 8` lies within the 4 KiB DCBAA page.
    let dc1 = unsafe { *((hc.dcbaa.va + 8) as *const u64) };
    assert_eq!(dc1, hc.slots[1].dev_ctx.pa);

    // Control IN transfer: Setup (IDT, TRT=3) + Data (DIR=1) + Status (IOC, DIR=0).
    let setup = UsbSetupPacket::get_device_desc(18);
    let data_buf = arena.alloc_pages(1).unwrap();
    let status_pa = hc.submit_control(1, setup, data_buf.pa).unwrap();
    assert_eq!(hc.mmio.doorbells.borrow().last(), Some(&(1, 1)));
    let ep0_va = hc.slots[1].rings[1].unwrap().va;
    // SAFETY: `ep0_va` holds the 3 just-pushed control TRBs in `backing`.
    let (t0, t1, t2) = unsafe {
        (
            *(ep0_va as *const Trb),
            *((ep0_va + 16) as *const Trb),
            *((ep0_va + 32) as *const Trb),
        )
    };
    assert_eq!(t0.trb_type(), TRB_TYPE_SETUP_STAGE);
    assert_ne!(t0.control & TRB_FLAG_IDT, 0);
    assert_eq!((t0.control >> 16) & 3, 3); // TRT = IN Data
    assert_eq!(t1.trb_type(), TRB_TYPE_DATA_STAGE);
    assert_ne!(t1.control & (1 << 16), 0); // Data DIR = IN
    assert_eq!(t2.trb_type(), TRB_TYPE_STATUS_STAGE);
    assert_eq!(t2.control & (1 << 16), 0); // Status DIR = OUT for IN Data.
    assert_ne!(t2.control & TRB_FLAG_IOC, 0);
    assert_eq!(status_pa, hc.slots[1].rings[1].unwrap().pa + 32);

    // Configure Bulk IN (DCI=3) + Bulk OUT (DCI=4).
    hc.submit_configure_endpoints(
        1,
        &[
            XhciEpConfig {
                dci: 3,
                ep_type: EP_TYPE_BULK_IN,
                max_packet_size: 512,
                max_burst: 0,
                interval: 0,
            },
            XhciEpConfig {
                dci: 4,
                ep_type: EP_TYPE_BULK_OUT,
                max_packet_size: 512,
                max_burst: 0,
                interval: 0,
            },
        ],
        &mut arena,
    )
    .unwrap();

    // Test 64 KiB physical boundary splitting on Bulk IN.
    let cross_pa = 0x10_F800u64; // 2048 bytes before 0x11_0000 boundary
    let bulk_last = hc.submit_bulk(1, 3, cross_pa, 4096, true).unwrap();
    let bi_ring = hc.slots[1].rings[3].unwrap();
    assert_eq!(bi_ring.enq, 2, "4 KiB crossing 64 KiB boundary must split into 2 TRBs");
    // SAFETY: `bi_ring.va` holds the 2 chained Normal TRBs in `backing`.
    let (b0, b1) = unsafe { (*(bi_ring.va as *const Trb), *((bi_ring.va + 16) as *const Trb)) };
    assert_eq!(b0.trb_type(), TRB_TYPE_NORMAL);
    assert_eq!(b0.param, cross_pa);
    assert_eq!(b0.status, 2048);
    assert_ne!(b0.control & TRB_FLAG_CHAIN, 0);
    assert_ne!(b0.control & TRB_FLAG_ISP, 0);
    assert_eq!(b1.param, 0x11_0000);
    assert_eq!(b1.status, 2048);
    assert_eq!(b1.control & TRB_FLAG_CHAIN, 0);
    assert_ne!(b1.control & TRB_FLAG_IOC, 0);
    assert_eq!(bulk_last, bi_ring.pa + 16);

    // Inject 260 synthetic Event Ring entries to test full wraparound, cycle flip, and ERDP advance.
    for i in 0..260usize {
        let slot = i % PAGE_TRBS;
        let cycle = (i / PAGE_TRBS) % 2 == 0;
        let ev_trb = if i == 0 {
            Trb {
                param: enable_pa,
                status: (CC_SUCCESS as u32) << 24,
                control: (TRB_TYPE_CMD_COMPLETION << 10)
                    | (1 << 24)
                    | if cycle { TRB_FLAG_CYCLE } else { 0 },
            }
        } else {
            Trb {
                param: bulk_last,
                status: ((CC_SUCCESS as u32) << 24) | 12,
                control: (TRB_TYPE_TRANSFER_EVENT << 10)
                    | (1 << 24)
                    | (3 << 16)
                    | if cycle { TRB_FLAG_CYCLE } else { 0 },
            }
        };
        // SAFETY: `slot < PAGE_TRBS` lies within the 4 KiB Event Ring page.
        unsafe {
            core::ptr::write_volatile((hc.event_ring.va + slot * 16) as *mut Trb, ev_trb);
        }
        let drained = hc.drain_events();
        assert_eq!(drained.len(), 1);
        if i == 0 {
            assert_eq!(
                drained[0],
                XhciEvent::CmdComplete {
                    cmd_trb_pa: enable_pa,
                    slot_id: 1,
                    cc: CC_SUCCESS,
                }
            );
        } else {
            assert_eq!(
                drained[0],
                XhciEvent::Transfer {
                    trb_pa: bulk_last,
                    slot_id: 1,
                    dci: 3,
                    cc: CC_SUCCESS,
                    residual: 12,
                }
            );
        }
    }
    assert_eq!(hc.event_ring.deq, 4);
    assert!(!hc.event_ring.cycle);
    assert_eq!(
        hc.mmio.read64(hc.rt_base + INTR0_OFF + INTR_ERDP) & !0xF,
        hc.event_ring.pa + 4 * 16
    );
}

#[test]
fn test_producer_ring_wraparound_toggles_link_cycle() {
    let mut backing = alloc_aligned_dma_backing(4);
    let mut arena = make_arena(&mut backing, 4);
    let page = arena.alloc_pages(1).unwrap();
    let mut ring = ProducerRing::init(page);

    for i in 0..(PAGE_TRBS + 5) {
        let pa = ring.push(Trb {
            param: i as u64,
            status: 0,
            control: TRB_TYPE_NORMAL << 10,
        });
        assert!(pa >= page.pa && pa < page.pa + 4096);
    }
    assert!(!ring.cycle, "cycle bit must flip after wrapping past Link TRB");
    assert_eq!(ring.enq, 6);
    // Verify Link TRB at index 255 has Toggle Cycle + previous cycle bit (1).
    // SAFETY: index 255 lies inside `page`.
    let link = unsafe { *((page.va + 255 * 16) as *const Trb) };
    assert_eq!(link.trb_type(), TRB_TYPE_LINK);
    assert_eq!(link.param, page.pa);
    assert_ne!(link.control & TRB_FLAG_TOGGLE_CYCLE, 0);
    assert_ne!(link.control & TRB_FLAG_CYCLE, 0);
}

#[test]
fn test_usb_hub_descriptors_port_status_and_nested_xhci_topology() {
    use corgos_usb::descriptors::USB_CLASS_HUB;
    use corgos_usb::hub::{
        classify_usb_hub, hub_get_descriptor, hub_get_port_status, hub_set_depth,
        hub_set_port_feature, HubPortStatus, UsbHubDescriptor, HUB_PORT_FEAT_POWER,
        PORT_CHANGE_RESET, PORT_STAT_CONNECTION, PORT_STAT_ENABLE, PORT_STAT_HIGH_SPEED,
        PORT_STAT_LOW_SPEED, USB_DESC_HUB, USB_DESC_SS_HUB,
    };
    use corgos_usb::xhci_hcd::{SlotTopology, EP_TYPE_INTR_IN};

    // 1. Parse USB 2.0 Hub Descriptor (0x29): 4 ports, TTT = 2 (bits 6:5), 100 ms power-on.
    let raw_usb2_hub = [9, USB_DESC_HUB, 4, 0x49, 0x00, 50, 100, 0x00, 0xFF];
    let d2 = UsbHubDescriptor::parse(&raw_usb2_hub, false).expect("parse USB 2.0 hub desc");
    assert_eq!(d2.num_ports, 4);
    assert_eq!(d2.power_on_ms, 100);
    assert_eq!(d2.ttt, 2);
    assert!(!d2.is_superspeed);
    assert!(UsbHubDescriptor::parse(&raw_usb2_hub, true).is_none());

    // 2. Parse USB 3.0 SuperSpeed Hub Descriptor (0x2A): 4 ports, 100 ms power-on, TTT = 0.
    let raw_ss_hub = [12, USB_DESC_SS_HUB, 4, 0x00, 0x00, 50, 0, 0, 0, 0, 0x04, 0x00];
    let d3 = UsbHubDescriptor::parse(&raw_ss_hub, true).expect("parse SS hub desc");
    assert_eq!(d3.num_ports, 4);
    assert_eq!(d3.power_on_ms, 100);
    assert_eq!(d3.ttt, 0);
    assert!(d3.is_superspeed);

    // 3. Hub class setup packet encoding checks.
    assert_eq!({ hub_get_descriptor(false, 16).w_value }, 0x2900);
    assert_eq!({ hub_get_descriptor(true, 16).w_value }, 0x2A00);
    assert_eq!(hub_set_depth(1).b_request, 0x0C);
    assert_eq!({ hub_set_depth(1).w_value }, 1);
    assert_eq!({ hub_get_port_status(3).w_index }, 3);
    assert_eq!({ hub_set_port_feature(2, HUB_PORT_FEAT_POWER).w_value }, 8);

    // 4. Port status decoding: bit 9 is LOW_SPEED on USB 2.0 hubs, but PORT_POWER on SS hubs.
    let st_ss = HubPortStatus::from_bytes(&[
        (PORT_STAT_CONNECTION | PORT_STAT_ENABLE) as u8,
        (PORT_STAT_LOW_SPEED >> 8) as u8, // bit 9 = PORT_POWER on USB 3.0 hub
        PORT_CHANGE_RESET as u8,
        0,
    ])
    .unwrap();
    assert!(st_ss.connected() && st_ss.enabled() && st_ss.reset_changed());
    assert_eq!(st_ss.child_speed_id(4), 4, "SS hub bit 9 must not report Low-Speed");
    assert_eq!(st_ss.child_speed_id(3), 2, "USB 2.0 hub bit 9 reports Low-Speed");

    let st_hs = HubPortStatus {
        status: PORT_STAT_CONNECTION | PORT_STAT_ENABLE | PORT_STAT_HIGH_SPEED,
        change: 0,
    };
    assert_eq!(st_hs.child_speed_id(3), 3);
    let st_fs = HubPortStatus {
        status: PORT_STAT_CONNECTION | PORT_STAT_ENABLE,
        change: 0,
    };
    assert_eq!(st_fs.child_speed_id(3), 1);

    // 5. Multi-TT hub interface classification prefers alt 1 (protocol=2).
    let mut hub_cfg = vec![
        9, USB_DESC_CONFIG, 0, 0, 1, 1, 0, 0xE0, 50,
        // Alt 0: Single-TT (proto 1)
        9, USB_DESC_INTERFACE, 0, 0, 1, USB_CLASS_HUB, 0, 1, 0,
        7, USB_DESC_ENDPOINT, 0x81, USB_EP_TYPE_INTERRUPT, 1, 0, 12,
        // Alt 1: Multi-TT (proto 2)
        9, USB_DESC_INTERFACE, 0, 1, 1, USB_CLASS_HUB, 0, 2, 0,
        7, USB_DESC_ENDPOINT, 0x81, USB_EP_TYPE_INTERRUPT, 1, 0, 12,
    ];
    let tot = hub_cfg.len() as u16;
    hub_cfg[2..4].copy_from_slice(&tot.to_le_bytes());
    let parsed_hub = parse_config_descriptor(&hub_cfg).unwrap();
    let hub_dev = UsbDeviceDescriptor {
        b_device_class: USB_CLASS_HUB,
        b_device_protocol: 2,
        ..Default::default()
    };
    let hm = classify_usb_hub(&hub_dev, &parsed_hub).expect("classify Multi-TT hub");
    assert_eq!(hm.alt_setting, 1);
    assert!(hm.is_mtt);
    assert_eq!(hm.intr_ep_dci, Some(3));

    // 6. Nested 3-tier topology: Root Port 13 -> Hub #1 (slot 2, HS MTT) -> Hub #2 (slot 3, HS) -> Flash (slot 4, HS)
    //    plus a FS device behind Hub #2 -> TT must point to nearest HS parent (slot 3, port 4).
    let t_hub1 = SlotTopology::root(13, 3);
    assert_eq!(t_hub1.port_path_string(), "13");
    let t_hub2 = t_hub1.child(2, true, 2, 3).expect("tier 1 child");
    assert_eq!(t_hub2.root_port, 13);
    assert_eq!(t_hub2.route_string, 0x00002);
    assert_eq!(t_hub2.hub_depth, 1);
    assert_eq!(t_hub2.tt_hub_slot_id, 0);
    assert_eq!(t_hub2.port_path_string(), "13.2");

    let t_flash = t_hub2.child(3, false, 3, 3).expect("tier 2 HS flash");
    assert_eq!(t_flash.root_port, 13);
    assert_eq!(t_flash.route_string, 0x00032);
    assert_eq!(t_flash.hub_depth, 2);
    assert_eq!(t_flash.tt_hub_slot_id, 0);
    assert_eq!(t_flash.port_path_string(), "13.2.3");

    let t_fs_child = t_hub2.child(3, false, 4, 1).expect("tier 2 FS child behind HS hub2");
    assert_eq!(t_fs_child.route_string, 0x00042);
    assert_eq!(t_fs_child.tt_hub_slot_id, 3);
    assert_eq!(t_fs_child.tt_port_num, 4);
    assert!(!t_fs_child.mtt);

    // Tier 5 max depth enforcement: depth 5 cannot spawn depth 6.
    let mut deep = SlotTopology::root(1, 4);
    for tier in 1..=5u8 {
        deep = deep.child(tier + 1, false, tier, 4).expect("depth <= 5");
    }
    assert_eq!(deep.hub_depth, 5);
    assert_eq!(deep.route_string, 0x54321);
    assert!(deep.child(10, false, 1, 4).is_none());

    // 7. Verify xHCI Input Context Slot DW0/DW1/DW2 for `submit_configure_hub` AND nested `submit_configure_endpoints`.
    let mmio = MockXhciMmio::new(false, 0, 16);
    let mut backing = alloc_aligned_dma_backing(48);
    let mut arena = make_arena(&mut backing, 48);
    let mut hc = XhciController::init(mmio, &mut arena, |_| {}).unwrap();

    // Address Hub #1 (slot 2) and configure as 4-port Multi-TT HS hub with Interrupt IN DCI=3.
    hc.submit_address_device_topo(2, t_hub1, &mut arena).unwrap();
    hc.submit_configure_hub(
        2,
        4,
        true,
        2,
        Some(XhciEpConfig {
            dci: 3,
            ep_type: EP_TYPE_INTR_IN,
            max_packet_size: 1,
            max_burst: 0,
            interval: 12,
        }),
        &mut arena,
    )
    .unwrap();
    // SAFETY: `hc.input_ctx.va` maps a 4 KiB DMA page in `backing`.
    let (h_dw0, h_dw1, h_dw2, ep3_dw4) = unsafe {
        let base = hc.input_ctx.va;
        let stride = hc.ctx_stride;
        (
            *((base + stride) as *const u32),
            *((base + stride + 4) as *const u32),
            *((base + stride + 8) as *const u32),
            *((base + 4 * stride + 16) as *const u32),
        )
    };
    assert_ne!(h_dw0 & (1 << 26), 0, "Hub flag must be set");
    assert_ne!(h_dw0 & (1 << 25), 0, "MTT flag must be set");
    assert_eq!((h_dw1 >> 24) & 0xFF, 4, "Number of Ports must be 4");
    assert_eq!((h_dw1 >> 16) & 0xFF, 13, "RootHubPortNumber must be 13");
    assert_eq!((h_dw2 >> 16) & 0x3, 2, "TTT must be 2");
    assert_eq!((ep3_dw4 >> 16) & 0xFFFF, 1, "Interrupt Max ESIT Payload Lo must be 1");
    assert_eq!(ep3_dw4 & 0xFFFF, 1, "Interrupt Average TRB Length must not exceed Max ESIT Payload");

    // Address Tier-3 Flash Drive (slot 4) and configure Bulk IN/OUT; verify Route String 0x00032 is preserved.
    hc.submit_address_device_topo(4, t_flash, &mut arena).unwrap();
    hc.submit_configure_endpoints(
        4,
        &[
            XhciEpConfig {
                dci: 3,
                ep_type: EP_TYPE_BULK_IN,
                max_packet_size: 512,
                max_burst: 0,
                interval: 0,
            },
            XhciEpConfig {
                dci: 4,
                ep_type: EP_TYPE_BULK_OUT,
                max_packet_size: 512,
                max_burst: 0,
                interval: 0,
            },
        ],
        &mut arena,
    )
    .unwrap();
    // SAFETY: `hc.input_ctx.va` maps a 4 KiB DMA page in `backing`.
    let (f_dw0, f_dw1, f_dw2) = unsafe {
        let base = hc.input_ctx.va;
        let stride = hc.ctx_stride;
        (
            *((base + stride) as *const u32),
            *((base + stride + 4) as *const u32),
            *((base + stride + 8) as *const u32),
        )
    };
    assert_eq!(f_dw0 & 0x000F_FFFF, 0x00032, "Nested Route String must be preserved in Configure Endpoint");
    assert_eq!((f_dw0 >> 27) & 0x1F, 4, "ContextEntries must be 4");
    assert_eq!((f_dw1 >> 16) & 0xFF, 13, "RootHubPortNumber must remain 13");
    assert_eq!(f_dw2, 0, "HS device must have TT fields = 0");
}

#[test]
fn test_xhci_control_ring_wrap_never_straddles_link_trb() {
    use corgos_usb::dbc::{Trb, TRB_FLAG_CYCLE, TRB_TYPE_LINK};
    use corgos_usb::xhci_hcd::{
        XhciController, PAGE_TRBS, TRB_TYPE_DATA_STAGE, TRB_TYPE_NOOP, TRB_TYPE_SETUP_STAGE,
        TRB_TYPE_STATUS_STAGE, TRB_TYPE_STOP_EP,
    };

    let mut backing = alloc_aligned_dma_backing(60);
    let mut arena = make_arena(&mut backing, 60);
    let mmio = MockXhciMmio::new(false, 0, 16);
    let mut hc = XhciController::init(mmio, &mut arena, |_| {}).expect("init");
    hc.submit_address_device(1, 1, 3, &mut arena).unwrap();

    // Alternate 2-TRB (no-data) and 3-TRB (IN-data) control transfers across >3 full EP0 ring wraps.
    for i in 0..320u16 {
        let ring_before = hc.slots[1].rings[1].unwrap();
        let setup = if i % 2 == 0 {
            UsbSetupPacket::set_configuration(1)
        } else {
            UsbSetupPacket::get_device_desc(18)
        };
        let status_pa = hc.submit_control(1, setup, 0x3000_0000).unwrap();
        let ring_after = hc.slots[1].rings[1].unwrap();
        let trb_sz = core::mem::size_of::<Trb>() as u64;
        let status_idx = ((status_pa - ring_after.pa) / trb_sz) as usize;
        assert!(status_idx < PAGE_TRBS - 1);
        let td_slots = if setup.w_length > 0 { 3 } else { 2 };
        assert!(
            status_idx >= td_slots - 1,
            "Control TD straddled Link TRB on iter {i} (before_enq={}, status_idx={status_idx})",
            ring_before.enq
        );
        // Verify Setup/Data/Status TRB types sit contiguously right before `status_idx`.
        // SAFETY: `ring_after.va` maps a 4 KiB EP0 Transfer Ring page inside `backing`.
        unsafe {
            let base = ring_after.va as *const Trb;
            let st_trb = *base.add(status_idx);
            assert_eq!(st_trb.trb_type(), TRB_TYPE_STATUS_STAGE);
            if td_slots == 3 {
                assert_eq!((*base.add(status_idx - 1)).trb_type(), TRB_TYPE_DATA_STAGE);
                assert_eq!((*base.add(status_idx - 2)).trb_type(), TRB_TYPE_SETUP_STAGE);
            } else {
                assert_eq!((*base.add(status_idx - 1)).trb_type(), TRB_TYPE_SETUP_STAGE);
            }
            let link = *base.add(PAGE_TRBS - 1);
            assert_eq!(link.trb_type(), TRB_TYPE_LINK);
            if ring_before.enq + td_slots > PAGE_TRBS - 1 {
                for pad in ring_before.enq..(PAGE_TRBS - 1) {
                    assert_eq!((*base.add(pad)).trb_type(), TRB_TYPE_NOOP);
                }
                assert_ne!(ring_after.cycle, ring_before.cycle);
                assert_eq!(
                    (link.control & TRB_FLAG_CYCLE) != 0,
                    ring_before.cycle,
                    "Link TRB cycle must match previous cycle on wrap"
                );
            }
        }
    }

    // Verify `submit_stop_endpoint` encodes TRB_TYPE_STOP_EP with slot + DCI.
    let stop_pa = hc.submit_stop_endpoint(4, 1);
    let cmd_idx = ((stop_pa - hc.cmd_ring.pa) / core::mem::size_of::<Trb>() as u64) as usize;
    // SAFETY: `hc.cmd_ring.va` maps the 4 KiB Command Ring page inside `backing`.
    let stop_trb = unsafe { *(hc.cmd_ring.va as *const Trb).add(cmd_idx) };
    assert_eq!(stop_trb.trb_type(), TRB_TYPE_STOP_EP);
    assert_eq!((stop_trb.control >> 24) & 0xFF, 4);
    assert_eq!((stop_trb.control >> 16) & 0x1F, 1);
}

#[test]
fn test_xhci_drain_events_clears_iman_ip_on_late_arrival() {
    use corgos_usb::dbc::{Trb, TRB_FLAG_CYCLE, TRB_TYPE_TRANSFER_EVENT};
    use corgos_usb::xhci::MmioSpace;
    use corgos_usb::xhci_hcd::{
        XhciController, IMAN_IE, IMAN_IP, INTR0_OFF, INTR_IMAN, OP_USBSTS, USBSTS_EINT,
    };

    let mut backing = alloc_aligned_dma_backing(28);
    let mut arena = make_arena(&mut backing, 28);
    let mmio = MockXhciMmio::new(false, 0, 16);
    let mut hc = XhciController::init(mmio, &mut arena, |_| {}).expect("init");

    // Empty ring with `clear_irq=false` must return 0 without touching MMIO.
    let ir0 = hc.rt_base + INTR0_OFF;
    hc.mmio.write32(ir0 + INTR_IMAN, IMAN_IE);
    assert_eq!(hc.drain_events_with(false, |_| {}), 0);

    // Inject a late Event Ring TRB and verify `drain_events_with(false)` clears IMAN.IP + USBSTS.EINT.
    // SAFETY: `hc.event_ring.va` maps the 4 KiB Event Ring DMA page inside `backing`.
    unsafe {
        *(hc.event_ring.va as *mut Trb) = Trb {
            param: 0x1234_0000,
            status: 1 << 24, // CC_SUCCESS
            control: (TRB_TYPE_TRANSFER_EVENT << 10) | (1 << 16) | (2 << 24) | TRB_FLAG_CYCLE,
        };
    }
    let mut seen = 0usize;
    assert_eq!(hc.drain_events_with(false, |_| seen += 1), 1);
    assert_eq!(seen, 1);
    assert_ne!(hc.mmio.read32(ir0 + INTR_IMAN) & IMAN_IP, 0);
    assert_ne!(hc.mmio.read32(hc.op_base + OP_USBSTS) & USBSTS_EINT, 0);
}
