//! Host integration tests verifying the full chunked `data/hwdata/pci.ids.gz.*`
//! database and streaming [`corgos_pkg::pci_ids`] resolver.

use corgos_pkg::pci_ids::{fallback_class_name, resolve_pci_ids_bytes, PciLookupQuery};
use std::fs;
use std::path::PathBuf;

fn load_repo_pci_ids_gz() -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../data/hwdata");
    let mut parts: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("read data/hwdata")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("pci.ids.gz."))
        })
        .collect();
    parts.sort();
    assert!(!parts.is_empty(), "expected chunked data/hwdata/pci.ids.gz.* files");

    let mut joined = Vec::new();
    for p in parts {
        let bytes = fs::read(&p).expect("read pci.ids.gz chunk");
        assert!(
            bytes.len() <= 200_000,
            "{} exceeds 200 KiB limit ({} bytes)",
            p.display(),
            bytes.len()
        );
        joined.extend_from_slice(&bytes);
    }
    joined
}

#[test]
fn test_resolve_full_repo_pci_ids_gz_real_hardware_and_qemu() {
    let gz = load_repo_pci_ids_gz();

    let queries = [
        // Dell XPS 13 9370: Intel Kaby Lake-R UHD 620
        PciLookupQuery {
            vendor_id: 0x8086,
            device_id: 0x5917,
            subsys_vendor_id: 0x1028,
            subsys_device_id: 0x07E6,
            class_code: 0x03,
            subclass: 0x00,
            prog_if: 0x00,
        },
        // Dell XPS 13 9370: Intel Sunrise Point-LP xHCI
        PciLookupQuery {
            vendor_id: 0x8086,
            device_id: 0x9D2F,
            subsys_vendor_id: 0x1028,
            subsys_device_id: 0x07E6,
            class_code: 0x0C,
            subclass: 0x03,
            prog_if: 0x30,
        },
        // Dell XPS 13 9370: Realtek RTS525A Card Reader
        PciLookupQuery {
            vendor_id: 0x10EC,
            device_id: 0x525A,
            subsys_vendor_id: 0,
            subsys_device_id: 0,
            class_code: 0xFF,
            subclass: 0x00,
            prog_if: 0x00,
        },
        // Dell XPS 13 9370: Qualcomm Atheros QCA6174 Wi-Fi
        PciLookupQuery {
            vendor_id: 0x168C,
            device_id: 0x003E,
            subsys_vendor_id: 0x1A56,
            subsys_device_id: 0x1535,
            class_code: 0x02,
            subclass: 0x80,
            prog_if: 0x00,
        },
        // Dell XPS 13 9370: SanDisk / WD PC SN730 NVMe SSD
        PciLookupQuery {
            vendor_id: 0x15B7,
            device_id: 0x5006,
            subsys_vendor_id: 0x15B7,
            subsys_device_id: 0x5006,
            class_code: 0x01,
            subclass: 0x08,
            prog_if: 0x02,
        },
        // QEMU VirtIO network device
        PciLookupQuery {
            vendor_id: 0x1AF4,
            device_id: 0x1000,
            subsys_vendor_id: 0x1AF4,
            subsys_device_id: 0x0001,
            class_code: 0x02,
            subclass: 0x00,
            prog_if: 0x00,
        },
        // QEMU xHCI controller
        PciLookupQuery {
            vendor_id: 0x1B36,
            device_id: 0x000D,
            subsys_vendor_id: 0,
            subsys_device_id: 0,
            class_code: 0x0C,
            subclass: 0x03,
            prog_if: 0x30,
        },
    ];

    let res = resolve_pci_ids_bytes(&gz, &queries).expect("stream gzipped pci.ids");
    assert_eq!(res.len(), queries.len());

    assert_eq!(res[0].vendor.as_deref(), Some("Intel Corporation"));
    assert!(res[0].device.as_deref().unwrap().contains("UHD Graphics 620"));
    assert_eq!(res[0].subsys_vendor.as_deref(), Some("Dell"));
    assert_eq!(res[0].display_class(0x03, 0x00, 0x00), "VGA compatible controller");

    assert_eq!(res[1].vendor.as_deref(), Some("Intel Corporation"));
    assert!(res[1].device.as_deref().unwrap().contains("Sunrise Point-LP USB 3.0 xHCI"));
    assert_eq!(res[1].display_class(0x0C, 0x03, 0x30), "USB controller");
    assert_eq!(res[1].prog_if_name.as_deref(), Some("XHCI"));

    assert_eq!(res[2].vendor.as_deref(), Some("Realtek Semiconductor Co., Ltd."));
    assert!(res[2].device.as_deref().unwrap().contains("RTS525A"));

    assert_eq!(res[3].vendor.as_deref(), Some("Qualcomm Atheros"));
    assert!(res[3].device.as_deref().unwrap().contains("QCA6174"));
    assert_eq!(res[3].subsys_vendor.as_deref(), Some("Rivet Networks"));

    assert_eq!(res[4].vendor.as_deref(), Some("Sandisk Corp"));
    assert!(res[4].device.as_deref().unwrap().contains("SN730"));
    assert_eq!(res[4].display_class(0x01, 0x08, 0x02), "Non-Volatile memory controller");
    assert_eq!(res[4].prog_if_name.as_deref(), Some("NVM Express"));

    assert_eq!(res[5].vendor.as_deref(), Some("Red Hat, Inc."));
    assert!(res[5].device.as_deref().unwrap().contains("Virtio network device"));

    assert_eq!(res[6].vendor.as_deref(), Some("Red Hat, Inc."));
    assert!(res[6].device.as_deref().unwrap().contains("QEMU XHCI"));
}

#[test]
fn test_resolve_plain_text_and_subsystems_and_fallbacks() {
    let sample = b"\
# sample pci.ids
1028  Dell
8086  Intel Corporation
\t9d2f  Sunrise Point-LP USB 3.0 xHCI Controller
\t\t1028 07e6  XPS 13 9370 xHCI
C 0c  Serial bus controller
\t03  USB controller
\t\t30  XHCI
";
    let q = [
        PciLookupQuery {
            vendor_id: 0x8086,
            device_id: 0x9D2F,
            subsys_vendor_id: 0x1028,
            subsys_device_id: 0x07E6,
            class_code: 0x0C,
            subclass: 0x03,
            prog_if: 0x30,
        },
        PciLookupQuery {
            vendor_id: 0x9999,
            device_id: 0x1234,
            subsys_vendor_id: 0,
            subsys_device_id: 0,
            class_code: 0x01,
            subclass: 0x08,
            prog_if: 0x02,
        },
    ];
    let res = resolve_pci_ids_bytes(sample, &q).expect("parse plain pci.ids");
    assert_eq!(res[0].vendor.as_deref(), Some("Intel Corporation"));
    assert_eq!(
        res[0].device.as_deref(),
        Some("Sunrise Point-LP USB 3.0 xHCI Controller")
    );
    assert_eq!(res[0].subsys_vendor.as_deref(), Some("Dell"));
    assert_eq!(res[0].subsys_name.as_deref(), Some("XPS 13 9370 xHCI"));
    assert_eq!(res[0].prog_if_name.as_deref(), Some("XHCI"));

    assert_eq!(res[1].vendor, None);
    assert_eq!(res[1].device, None);
    assert_eq!(
        res[1].display_class(0x01, 0x08, 0x02),
        fallback_class_name(0x01, 0x08, 0x02)
    );
}
