//! Round 1 adversarial USB descriptor, HID, and USB NIC framing fuzz tests (`corgos_usb`).

use corgos_usb::descriptors::{
    decode_usb_string_desc, parse_config_descriptor, UsbDeviceDescriptor,
};
use corgos_usb::hid::{
    decode_hid_mouse_report, decode_hid_report_id_mouse, HidKbdState,
};
use corgos_usb::usb_net::{
    ncm_unpack_frames, parse_cdc_network_connection, rtl8152_decode_rx, NCM_NDP16_NOCRC_SIGN,
    NCM_NTH16_SIGN,
};

#[test]
fn test_ncm_frame_amplification_capped_at_64() {
    // Craft an NTB with an NDP16 listing 200 duplicate datagram entries pointing to the same
    // 60-byte Ethernet frame; `ncm_unpack_frames` must cap output at 64 frames.
    let mut ntb = vec![0u8; 2048];
    ntb[0..4].copy_from_slice(&NCM_NTH16_SIGN.to_le_bytes());
    ntb[4..6].copy_from_slice(&12u16.to_le_bytes());
    let ntb_len = ntb.len() as u16;
    ntb[8..10].copy_from_slice(&ntb_len.to_le_bytes());
    ntb[10..12].copy_from_slice(&12u16.to_le_bytes()); // wNdpIndex = 12
    let ndp = 12usize;
    let ndp_len = 8 + 200 * 4 + 4;
    ntb[ndp..ndp + 4].copy_from_slice(&NCM_NDP16_NOCRC_SIGN.to_le_bytes());
    ntb[ndp + 4..ndp + 6].copy_from_slice(&(ndp_len as u16).to_le_bytes());
    ntb[ndp + 6..ndp + 8].copy_from_slice(&0u16.to_le_bytes());
    for i in 0..200usize {
        let e = ndp + 8 + i * 4;
        ntb[e..e + 2].copy_from_slice(&1024u16.to_le_bytes());
        ntb[e + 2..e + 4].copy_from_slice(&60u16.to_le_bytes());
    }
    let mut seen = 0usize;
    let n = ncm_unpack_frames(&ntb, |_| seen += 1);
    assert_eq!(n, 64);
    assert_eq!(seen, 64);
}

#[test]
fn test_usb_parsers_fuzz_1000_hostile_inputs() {
    let mut x = 0x05B0_CAFE_7788_1122u64;
    let mut kbd = HidKbdState::new();
    let mut evs = Vec::new();
    for _ in 0..1000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let len = (x as usize % 256) + 1;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xFF) as u8;
        }
        let _ = UsbDeviceDescriptor::from_bytes(&buf);
        let _ = parse_config_descriptor(&buf);
        let _ = decode_usb_string_desc(&buf);
        let _ = parse_cdc_network_connection(&buf);
        let _ = ncm_unpack_frames(&buf, |_| {});
        let _ = rtl8152_decode_rx(&buf, |_| {});
        evs.clear();
        kbd.feed_report(&buf, &mut evs);
        decode_hid_mouse_report(&buf, &mut evs);
        decode_hid_report_id_mouse(&buf, &mut evs);
    }
}
