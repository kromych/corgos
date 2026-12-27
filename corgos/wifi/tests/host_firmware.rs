//! Exercise actual firmware containers through the shipping parsers.
use corgos_wifi::{ath10k::fw, iwl7265_fw};
use std::path::Path;

fn firmware(name: &str) -> Vec<u8> {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendor/firmware");
    std::fs::read(source.join(name)).unwrap()
}

#[test]
fn gpd_micropc_7265d() {
    let bytes = firmware("iwlwifi-7265D-29.ucode");
    let image = iwl7265_fw::parse_tlv_firmware(&bytes).unwrap();
    assert!(!image.init_sections.is_empty());
    assert!(!image.runtime_sections.is_empty());
}

#[test]
fn xps_9370_killer_1435() {
    let bytes = firmware("ath10k/QCA6174/hw3.0/firmware-6.bin");
    let image = fw::parse_firmware_blob(&bytes).unwrap();
    assert_eq!(image.version, "WLAN.RM.4.4.1-00309-");
    assert_eq!((image.wmi_op_version, image.htt_op_version), (4, 3));
    assert!(!fw::parse_sgmt_image(image.fw_image).unwrap().is_empty());
    let boards = firmware("ath10k/QCA6174/hw3.0/board-2.bin");
    let key = "bus=pci,vendor=168c,device=003e,subsystem-vendor=1a56,subsystem-device=143a";
    let board = fw::find_board_in_board2(&boards, key).unwrap();
    assert_eq!(board.len(), 8124);
}

#[test]
fn xps_8930_dw1810() {
    let bytes = firmware("ath10k/QCA9377/hw1.0/firmware-6.bin");
    let image = fw::parse_firmware_blob(&bytes).unwrap();
    assert_eq!(image.version, "WLAN.TF.2.1-00021-QCARMSWP-1");
    assert_eq!((image.wmi_op_version, image.htt_op_version), (4, 3));
    let boards = firmware("ath10k/QCA9377/hw1.0/board-2.bin");
    let key = "bus=pci,vendor=168c,device=0042,subsystem-vendor=1028,subsystem-device=1810";
    let board = fw::find_board_in_board2(&boards, key).unwrap();
    assert_eq!(board.len(), 8124);
}
