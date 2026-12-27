use super::*;
use crate::ath10k::wmi_tlv::*;
use crate::ieee80211::{parse_beacon_or_probe_resp, WPA2_CCMP_RSN_IE};

fn config() -> WifiConfig {
    WifiConfig {
        ssid: "test".into(),
        psk: "fixture-only".into(),
    }
}

fn beacon(id: u8, channel: u8) -> ScannedBss {
    let mut bytes = vec![0; 36];
    bytes[0] = 0x80;
    bytes[16..22].copy_from_slice(&[2, 0, 0, 0, 0, id]);
    bytes[32] = 100;
    bytes[34] = 0x31;
    bytes.extend_from_slice(b"\0\x04test");
    bytes.extend_from_slice(&[61, 2, channel, 0]);
    if channel == 153 {
        bytes.extend_from_slice(&[192, 3, 1, 155, 0]);
    }
    bytes.extend_from_slice(&WPA2_CCMP_RSN_IE);
    parse_beacon_or_probe_resp(&bytes, 0).unwrap()
}

fn done(id: u32) -> ScanEventInfo {
    ScanEventInfo {
        event_type: WMI_SCAN_EVENT_COMPLETED,
        reason: 0,
        channel_freq: 0,
        scan_id: WMI_HOST_SCAN_REQ_ID_PREFIX | id,
        vdev_id: 0,
    }
}

#[test]
fn best_result_wins_in_either_order_and_other_band_survives_a_retry() {
    for order in [[7, 153], [153, 7]] {
        let cfg = config();
        let mut scan = Scan::default();
        assert!(matches!(scan.step(0, None), Action::Start(1)));
        for ch in order {
            scan.consider(&cfg, beacon(ch, ch), if ch == 7 { 41 } else { 25 });
            assert!(matches!(scan.step(20, None), Action::Wait));
        }
        assert!(matches!(scan.step(30, Some(done(0))), Action::Wait));
        let other = ScanEventInfo {
            vdev_id: 1,
            ..done(1)
        };
        assert!(matches!(scan.step(40, Some(other)), Action::Wait));
        let Action::Join(best) = scan.step(50, Some(done(1))) else {
            panic!()
        };
        assert_eq!((best.bss.channel, best.plan.bw_mhz), (153, 80));
        scan.retry(60, true);
        assert!(matches!(scan.step(60 + RETRY_NS - 1, None), Action::Wait));
        let Action::Join(next) = scan.step(60 + RETRY_NS, None) else {
            panic!()
        };
        assert_eq!((next.bss.channel, next.plan.bw_mhz), (7, 20));
        scan.retry(60 + RETRY_NS, true);
        assert!(matches!(
            scan.step(60 + 2 * RETRY_NS, None),
            Action::Start(2)
        ));
    }
}

#[test]
fn weak_or_duplicate_results_do_not_crowd_out_reliable_fallbacks() {
    let cfg = config();
    let mut scan = Scan::default();
    scan.step(0, None);
    scan.submitted(1_000_000_000);
    for id in 1..=50 {
        scan.consider(&cfg, beacon(id, 7), u32::from(id));
        scan.consider(&cfg, beacon(id, 7), u32::MAX);
        assert!(scan.candidates.len() <= MAX_CANDIDATES);
    }
    scan.consider(&cfg, beacon(51, 153), 11);
    assert_eq!(scan.candidates.len(), MAX_CANDIDATES);
    let deadline = SCAN_TIMEOUT_NS + 1_000_000_000;
    assert!(matches!(scan.step(deadline - 1, None), Action::Wait));
    let Action::Join(top) = scan.step(deadline, None) else {
        panic!()
    };
    assert_eq!(top.snr, 50);
    assert_eq!(top.bss.channel, 7);
    assert_eq!(
        scan.candidates.iter().map(|c| c.snr).collect::<Vec<_>>(),
        [47, 48, 49]
    );
}

#[test]
fn expired_or_unconfirmed_fallbacks_force_a_new_scan() {
    let cfg = config();
    for (now, allow) in [(MAX_AGE_NS + 1, true), (25, false)] {
        let mut scan = Scan::default();
        scan.consider(&cfg, beacon(1, 153), 35); // before starting
        scan.step(0, None);
        scan.consider(&cfg, beacon(2, 7), 33);
        scan.consider(&cfg, beacon(3, 7), 32);
        let Action::Join(top) = scan.step(1, Some(done(1))) else {
            panic!()
        };
        assert_eq!(top.bss.channel, 7);
        scan.retry(now, allow);
        assert!(matches!(scan.step(now + RETRY_NS, None), Action::Start(2)));
        assert!(scan.candidates.is_empty());
    }
}

#[test]
fn failed_or_empty_scans_back_off_and_discard_stale_results() {
    let mut scan = Scan::default();
    scan.step(0, None);
    scan.consider(&config(), beacon(1, 153), 33);
    let failed = ScanEventInfo {
        event_type: WMI_SCAN_EVENT_START_FAILED,
        ..done(1)
    };
    assert!(matches!(scan.step(1, Some(failed)), Action::Wait));
    assert!(!scan.active() && scan.candidates.is_empty());
    assert!(matches!(scan.step(RETRY_NS, None), Action::Wait));
    assert!(matches!(scan.step(RETRY_NS + 1, None), Action::Start(2)));
    let n = RETRY_NS + 2;
    assert!(matches!(scan.step(n, Some(done(2))), Action::Wait));
    assert!(matches!(scan.step(n + RESCAN_NS - 1, None), Action::Wait));
    assert!(matches!(scan.step(n + RESCAN_NS, None), Action::Start(3)));
}

#[test]
fn protected_and_open_profiles_are_disjoint() {
    let mut cfg = config();
    let secure = beacon(1, 7);
    assert!(matches_profile(&cfg, &secure));
    let mut open = beacon(2, 153);
    open.rsn_ie.clear();
    open.has_rsn_wpa2 = false;
    assert!(!matches_profile(&cfg, &open));
    open.capability &= !0x10;
    assert!(!matches_profile(&cfg, &open));
    let mut scan = Scan::default();
    scan.step(0, None);
    scan.consider(&cfg, open.clone(), 90);
    scan.consider(&cfg, secure.clone(), 18);
    assert_eq!(scan.candidates.len(), 1);
    assert_eq!(scan.candidates[0].bss.channel, 7);
    cfg.psk.clear();
    assert!(matches_profile(&cfg, &open));
    assert!(!matches_profile(&cfg, &secure));
    open.ssid.clear();
    assert!(!matches_profile(&cfg, &open));
}

#[test]
fn requires_psk_ccmp_in_well_formed_suite_lists() {
    let ie = WPA2_CCMP_RSN_IE;
    for i in 0..ie.len() {
        let mut partial = ie[..i].to_vec();
        if i >= 2 {
            partial[1] = (i - 2) as u8;
        }
        assert_eq!(supports_psk(&partial), i == 20); // caps optional
    }
    for (index, value) in [
        (1, 0),
        (2, 2),
        (7, 2),
        (8, 255),
        (13, 2),
        (19, 1),
        (19, 8),
        (20, 64),
    ] {
        let mut unsupported = ie;
        unsupported[index] = value;
        assert!(!supports_psk(&unsupported));
    }
    let mut mixed = ie.to_vec();
    mixed[1] += 4;
    mixed[14] = 2;
    mixed.splice(16..16, [0, 15, 172, 8]); // SAE plus WPA2-PSK
    assert!(supports_psk(&mixed));
}

#[test]
fn wmi_scan_completion_and_station_cleanup_wire_layout() {
    let mut event = WmiTlvBuilder::new(WMI_TLV_SCAN_EVENTID, 28);
    let id = done(17).scan_id;
    let fields = [WMI_SCAN_EVENT_COMPLETED, 0, 0, 0xdead, id, 0];
    let bytes: Vec<u8> = fields.into_iter().flat_map(u32::to_le_bytes).collect();
    event.push_tlv(TAG_STRUCT_SCAN_EVENT, &bytes);
    let event = event.finish();
    assert_eq!(parse_scan_event(&event[4..]), Some(done(17)));
    let scan = build_start_scan_cmd(0, 17, &[2442, 5765], "test");
    assert_eq!(&scan[8..12], &id.to_le_bytes());
    assert_eq!(&scan[56..60], &5000u32.to_le_bytes());
    for (cmd, id, tag, bytes) in [
        (
            build_vdev_down_cmd(1),
            WMI_TLV_VDEV_DOWN_CMDID,
            TAG_STRUCT_VDEV_DOWN_CMD,
            4,
        ),
        (
            build_peer_delete_cmd(1, [2; 6]),
            WMI_TLV_PEER_DELETE_CMDID,
            TAG_STRUCT_PEER_DELETE_CMD,
            12,
        ),
        (
            build_vdev_stop_cmd(1),
            WMI_TLV_VDEV_STOP_CMDID,
            TAG_STRUCT_VDEV_STOP_CMD,
            4,
        ),
    ] {
        assert_eq!(&cmd[..4], &id.to_le_bytes());
        assert_eq!(&cmd[6..8], &tag.to_le_bytes());
        assert_eq!(cmd.len(), bytes + 8);
        assert_eq!(&cmd[8..12], &1u32.to_le_bytes());
        if bytes == 12 {
            assert_eq!(&cmd[12..], &[2, 2, 2, 2, 2, 2, 0, 0]);
        }
    }
}
