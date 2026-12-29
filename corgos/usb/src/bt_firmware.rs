//! USB Bluetooth firmware candidates, relative to `/lib/firmware`.
//! Selection is side-effect free. It neither probes nor programs a controller.

#![forbid(unsafe_code)]

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revision {
    Intel {
        hw_platform: u8,
        hw_variant: u8,
        dev_revid: u16,
    },
    QcaRome {
        rom_version: u32,
        nvm: RomeNvm,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RomeNvm {
    /// The controller and board have been confirmed to use the standard NVM.
    Standard,
    Board(u16),
    Regional,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwarePair {
    pub image: &'static str,
    pub config: &'static str,
}

// Keep the file names and the bytes compiled into the USB driver in lockstep.
// The offline media checks pin both files against vendor/firmware/bluetooth.json.
// Embed only on x86_64 CorgOS and test hosts. Integration tests compile this
// library as an ordinary dependency without cfg(test).
pub(super) struct RomeFirmware {
    pub paths: FirmwarePair,
    pub bytes: Option<(&'static [u8], &'static [u8])>,
}

pub(super) fn rome(rom_version: u32) -> Option<RomeFirmware> {
    macro_rules! pair {
        ($image:literal, $config:literal) => {
            RomeFirmware {
                paths: FirmwarePair {
                    image: $image,
                    config: $config,
                },
                #[cfg(any(
                    target_arch = "x86_64",
                    test,
                    target_os = "macos",
                    target_os = "linux"
                ))]
                bytes: Some((
                    include_bytes!(concat!("../../../vendor/firmware/", $image)),
                    include_bytes!(concat!("../../../vendor/firmware/", $config)),
                )),
                #[cfg(not(any(
                    target_arch = "x86_64",
                    test,
                    target_os = "macos",
                    target_os = "linux"
                )))]
                bytes: None,
            }
        };
    }
    Some(match rom_version {
        0x200 => pair!("qca/rampatch_usb_00000200.bin", "qca/nvm_usb_00000200.bin"),
        // The bundled 0x201 patch declares 0x200. Never upload it to a 0x201 ROM.
        0x300 => pair!("qca/rampatch_usb_00000300.bin", "qca/nvm_usb_00000300.bin"),
        0x302 => pair!("qca/rampatch_usb_00000302.bin", "qca/nvm_usb_00000302.bin"),
        _ => return None,
    })
}

/// Require a unique controller report and an exact match for both files.
/// USB identity alone is insufficient. Never substitute a generic NVM for
/// an unknown, regional or board-specific configuration.
pub fn select(vid: u16, pid: u16, revisions: &[Revision]) -> Option<FirmwarePair> {
    let [revision] = revisions else { return None };
    let (image, config) = match (vid, pid, *revision) {
        (
            0x8087,
            0x0a2b,
            Revision::Intel {
                hw_platform: 0x37,
                hw_variant,
                dev_revid,
            },
        ) => match (hw_variant, dev_revid) {
            (11, 5) => ("intel/ibt-11-5.sfi", "intel/ibt-11-5.ddc"),
            (12, 16) => ("intel/ibt-12-16.sfi", "intel/ibt-12-16.ddc"),
            _ => return None,
        },
        (
            0x0489,
            0xe0a2,
            Revision::QcaRome {
                rom_version,
                nvm: RomeNvm::Standard,
            },
        ) => return Some(rome(rom_version)?.paths),
        _ => return None,
    };
    Some(FirmwarePair { image, config })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Revision::{Intel, QcaRome};

    #[test]
    fn known_revisions_select_matching_image_and_config() {
        for (hw_variant, dev_revid) in [(11, 5), (12, 16)] {
            let rev = Intel {
                hw_platform: 0x37,
                hw_variant,
                dev_revid,
            };
            let fw = select(0x8087, 0x0a2b, &[rev]).unwrap();
            assert_eq!(fw.image, format!("intel/ibt-{hw_variant}-{dev_revid}.sfi"));
            assert_eq!(fw.config, format!("intel/ibt-{hw_variant}-{dev_revid}.ddc"));
        }
        for rom_version in [0x200, 0x300, 0x302] {
            let rev = QcaRome {
                rom_version,
                nvm: RomeNvm::Standard,
            };
            let fw = select(0x0489, 0xe0a2, &[rev]).unwrap();
            assert_eq!(fw.image, format!("qca/rampatch_usb_{rom_version:08x}.bin"));
            assert_eq!(fw.config, format!("qca/nvm_usb_{rom_version:08x}.bin"));
        }
    }

    #[test]
    fn mismatched_missing_and_ambiguous_reports_have_no_fallback() {
        let intel = |hw_platform, hw_variant, dev_revid| Intel {
            hw_platform,
            hw_variant,
            dev_revid,
        };
        let a = intel(0x37, 12, 16);
        let b = intel(0x37, 11, 5);
        let qca = QcaRome {
            rom_version: 0x302,
            nvm: RomeNvm::Standard,
        };
        assert_eq!(select(0x8087, 0x0a2b, &[]), None);
        assert_eq!(select(0x8087, 0x0a2b, &[a, b]), None);
        assert_eq!(select(0x0489, 0xe0a2, &[qca, qca]), None);
        assert_eq!(select(0x8087, 0x0a2c, &[a]), None);
        assert_eq!(select(0x0489, 0x0a2b, &[a]), None);
        assert_eq!(select(0x0489, 0xe0a2, &[a]), None);
        for rev in [
            qca,
            intel(0x38, 12, 16),
            intel(0x37, 12, 5),
            intel(0x37, 11, 16),
        ] {
            assert_eq!(select(0x8087, 0x0a2b, &[rev]), None);
        }
        for nvm in [
            RomeNvm::Unknown,
            RomeNvm::Regional,
            RomeNvm::Board(0),
            RomeNvm::Board(0x10a),
        ] {
            assert_eq!(
                select(
                    0x0489,
                    0xe0a2,
                    &[QcaRome {
                        rom_version: 0x302,
                        nvm
                    }]
                ),
                None
            );
        }
        for rom_version in [0x201, 0x130302] {
            let unknown = QcaRome {
                rom_version,
                nvm: RomeNvm::Standard,
            };
            assert_eq!(select(0x0489, 0xe0a2, &[unknown]), None);
        }
    }
}
