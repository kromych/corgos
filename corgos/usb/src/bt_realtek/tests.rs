use super::*;

const COLD: &[u8] = &[14, 12, 1, 1, 16, 0, 10, 11, 0, 10, 93, 0, 0x61, 0x87];
const WARM: &[u8] = &[14, 12, 1, 1, 16, 0, 10, 0xc6, 0xdf, 10, 93, 0, 0x22, 0xd9];
const KEY: &[u8] = &[14, 6, 1, 0x61, 0xfc, 0, 0, 0];

fn rom_event(rom: u8) -> [u8; 7] {
    [14, 5, 1, 0x6d, 0xfc, 0, rom]
}

fn ack(index: u8) -> [u8; 7] {
    [14, 5, 1, 0x20, 0xfc, 0, index]
}

fn begin(program: bool) -> Realtek {
    let mut rtl = Realtek::new(program);
    assert_eq!(rtl.next(&[]), Ok(Step::Command(vec![1, 16, 0])));
    rtl
}

fn cold(program: bool, rom: u8) -> Realtek {
    let mut rtl = begin(program);
    assert_eq!(rtl.next(COLD), Ok(Step::Command(vec![0x6d, 0xfc, 0])));
    assert_eq!(
        rtl.next(&rom_event(rom)),
        Ok(Step::Command(vec![
            0x61, 0xfc, 5, 0x10, 0xa4, 0xad, 0, 0xb0
        ]))
    );
    rtl
}

#[test]
fn probe_and_recognized_warm_controller_never_write() {
    for rom in [0, 1] {
        let mut rtl = cold(false, rom);
        assert_eq!(rtl.next(KEY), Ok(Step::Done));
        assert!(rtl
            .summary()
            .contains(&format!("ROM {rom} RTL8761BU project 14")));
        assert_eq!(rtl.next(&[]), Err(Error::Sequence));
    }
    for program in [false, true] {
        let mut rtl = begin(program);
        assert_eq!(rtl.next(WARM), Ok(Step::Done));
        assert!(rtl.summary().contains("AlreadyLoaded"));
        assert!(rtl.summary().contains("dfc6d922"));
        assert_eq!(rtl.next(COLD), Err(Error::Sequence));
    }
}

#[test]
fn both_pinned_roms_stream_exact_patch_header_version_and_config() {
    let files = Realtek::new(true).files.unwrap();
    for (rom, start, n, final_index) in [(0, 48, 14_048, 0xb7), (1, 14_208, 30_204, 0xf7)] {
        let mut rtl = cold(true, rom);
        let mut next = rtl.next(KEY).unwrap();
        let mut received = Vec::new();
        for index in 0..=(final_index & 0x7f) {
            let Step::Command(command) = next else {
                panic!("missing fragment")
            };
            let tag = if index == (final_index & 0x7f) {
                final_index
            } else {
                index
            };
            assert_eq!(command[..2], [0x20, 0xfc]);
            assert_eq!(usize::from(command[2]) + 3, command.len());
            assert_eq!(command[3], tag);
            if index == tag {
                assert_eq!(command.len(), 256);
            } else {
                assert!(command.len() < 256);
            }
            received.extend_from_slice(&command[4..]);
            next = rtl.next(&ack(tag)).unwrap();
        }
        assert_eq!(received.len(), n + 6);
        assert_eq!(received[..n - 4], files.image[start..start + n - 4]);
        assert_eq!(&received[n - 4..n], &[0x22, 0xd9, 0xc6, 0xdf]);
        assert_eq!(&received[n..], &[0x55, 0xab, 0x23, 0x87, 0, 0]);
        assert_eq!(next, Step::Command(vec![1, 16, 0]));
        assert_eq!(rtl.next(WARM), Ok(Step::Done));
        assert!(rtl.summary().contains("Loaded"));
        assert_eq!(rtl.next(&[]), Err(Error::Sequence));
    }
}

#[test]
fn unknown_ic_eco_or_project_key_never_select_a_patch() {
    // The 8761CU also advertises LMP subversion 8761 but uses project 51.
    let mut cu = COLD.to_vec();
    cu[7] = 0x0e;
    let mut rtl = begin(true);
    assert_eq!(rtl.next(&cu), Err(Error::UnknownChip));
    assert!(rtl.summary().contains("HCI 0a/000e"));
    for byte in 6..COLD.len() {
        let mut version = COLD.to_vec();
        version[byte] ^= 1;
        let mut rtl = begin(true);
        assert_eq!(rtl.next(&version), Err(Error::UnknownChip));
        assert_eq!(rtl.next(COLD), Err(Error::UnknownChip));
    }
    for rom in [2, 0x7f, 0xff] {
        let mut rtl = begin(true);
        rtl.next(COLD).unwrap();
        assert_eq!(rtl.next(&rom_event(rom)), Err(Error::UnknownRom));
        assert_eq!(rtl.next(KEY), Err(Error::UnknownRom));
    }
    for program in [true, false] {
        let mut rtl = cold(program, 1);
        let mut key = KEY.to_vec();
        key[6] = 1;
        assert_eq!(rtl.next(&key), Err(Error::UnsupportedKey));
        assert_eq!(rtl.next(KEY), Err(Error::UnsupportedKey));
    }
}

#[test]
fn failed_or_mismatched_completions_terminate_the_transaction() {
    let mut rtl = Realtek::new(true);
    assert_eq!(rtl.next(COLD), Err(Error::Sequence));
    for cut in 0..COLD.len() {
        assert_eq!(begin(true).next(&COLD[..cut]), Err(Error::MalformedEvent));
    }
    for (i, value, error) in [
        (0, 15, Error::MalformedEvent),
        (1, 11, Error::MalformedEvent),
        (2, 0, Error::NoCredit),
        (3, 3, Error::WrongOpcode),
        (4, 12, Error::WrongOpcode),
        (5, 1, Error::Controller(1)),
    ] {
        let mut event = COLD.to_vec();
        event[i] = value;
        let mut rtl = begin(true);
        assert_eq!(rtl.next(&event), Err(error));
        assert_eq!(rtl.next(COLD), Err(error));
    }
    let mut rtl = cold(true, 1);
    rtl.next(KEY).unwrap();
    rtl.next(&ack(0)).unwrap();
    assert_eq!(rtl.next(&ack(0)), Err(Error::WrongFragment));
    assert_eq!(rtl.next(&ack(1)), Err(Error::WrongFragment));
    let mut rtl = cold(true, 1);
    rtl.next(KEY).unwrap();
    let mut event = ack(0);
    event[5] = 12;
    assert_eq!(rtl.next(&event), Err(Error::Controller(12)));
}

#[test]
fn final_ack_does_not_replace_post_download_verification() {
    let mut rtl = cold(true, 0);
    rtl.next(KEY).unwrap();
    for i in 0..55 {
        rtl.next(&ack(i)).unwrap();
    }
    assert_eq!(rtl.next(&ack(0xb7)), Ok(Step::Command(vec![1, 16, 0])));
    assert_eq!(rtl.next(COLD), Err(Error::Verification));
    assert_eq!(rtl.next(WARM), Err(Error::Verification));
}

#[test]
fn reject_truncated_altered_or_ambiguous_epatch_tables_and_config() {
    let files = Realtek::new(true).files.unwrap();
    for cut in [0, 7, 8, 12, 14, 22, 30, 48, 14096, 44412, 44483] {
        assert_eq!(
            patch(
                Files {
                    image: &files.image[..cut],
                    ..files
                },
                1
            ),
            Err(Error::InvalidFirmware)
        );
    }
    let mut image = files.image.to_vec();
    for i in (0..30).chain(image.len() - 8..image.len()) {
        image[i] ^= 1;
        for rom in [0, 1] {
            assert_eq!(
                patch(
                    Files {
                        image: &image,
                        ..files
                    },
                    rom
                ),
                Err(Error::InvalidFirmware)
            );
        }
        image[i] ^= 1;
    }
    image[16..18].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(
        patch(
            Files {
                image: &image,
                ..files
            },
            0
        ),
        Err(Error::InvalidFirmware)
    );
    assert_eq!(
        patch(
            Files {
                config: &files.config[..5],
                ..files
            },
            1
        ),
        Err(Error::InvalidFirmware)
    );
    assert_eq!(patch(files, 2), Err(Error::UnknownRom));
    assert_eq!(fragment(files, 1, 120), Err(Error::Sequence));
}

#[test]
fn missing_package_allows_probe_but_blocks_download() {
    let mut probe = cold(false, 1);
    probe.files = None;
    assert_eq!(probe.next(KEY), Ok(Step::Done));
    let mut rtl = cold(true, 1);
    rtl.files = None;
    assert_eq!(rtl.next(KEY), Err(Error::MissingFirmware));
}
