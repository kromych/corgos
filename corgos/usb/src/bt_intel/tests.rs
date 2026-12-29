use super::*;

const VERSION_REQUEST: &[u8] = &[0x05, 0xfc, 1, 0xff];
const BOOT_REQUEST: &[u8] = &[0x0d, 0xfc, 0];
const ADDRESS_REQUEST: &[u8] = &[9, 0x10, 0];
const SECURE_OK: &[u8] = &[0xff, 5, 6, 0, 9, 0xfc, 0];
const BOOT_OK: &[u8] = &[0xff, 7, 2, 0, 1, 0, 0, 0, 0];
const START_FW: &[u8] = &[1, 0xfc, 8, 0, 1, 0, 1, 0, 0, 0, 0];
const ADDRESS: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

fn completion(opcode: u16, data: &[u8]) -> Vec<u8> {
    let [lo, hi] = opcode.to_le_bytes();
    let mut event = vec![0x0e, (3 + data.len()) as u8, 1, lo, hi];
    event.extend_from_slice(data);
    event
}

fn version(variant: u8, mode: u8) -> Vec<u8> {
    completion(VERSION, &[0, 0x37, variant, 2, mode, 7, 9, 4, 20, 0])
}

fn parameters(rev: u16) -> Vec<u8> {
    let mut params = [0; 23];
    params[4..6].copy_from_slice(&rev.to_le_bytes());
    params[6] = 1;
    params[12..18].copy_from_slice(&ADDRESS);
    completion(BOOT_PARAMS, &params)
}

fn identity(program: bool) -> Intel {
    let mut intel = Intel::new(program);
    assert_eq!(intel.next(&[]), Ok(Step::Command(VERSION_REQUEST.to_vec())));
    intel
}

fn bootloader(program: bool, variant: u8) -> Intel {
    let mut intel = identity(program);
    assert_eq!(
        intel.next(&version(variant, BOOTLOADER)),
        Ok(Step::Command(BOOT_REQUEST.to_vec()))
    );
    intel
}

fn fail(mut intel: Intel, event: &[u8], error: Error) {
    assert_eq!(intel.next(event), Err(error));
    assert_eq!(intel.next(&[]), Err(Error::Closed));
    assert_eq!(intel.next(&parameters(5)), Err(Error::Closed));
    assert!(intel.summary().contains("Failed"));
}

fn finish(mut intel: Intel) {
    let mut response = vec![0];
    response.extend_from_slice(&ADDRESS);
    assert_eq!(
        intel.next(&completion(READ_ADDRESS, &response)),
        Ok(Step::Done)
    );
    assert_eq!(intel.next(&[]), Err(Error::Closed));
    let summary = intel.summary();
    assert!(summary.contains("operational"));
    assert!(summary.contains("build=9-4.20"));
    assert!(!summary.to_lowercase().contains("aa:bb"));
    assert!(!summary.to_lowercase().contains("ff:ee"));
}

#[test]
fn probes_never_reset_or_write_and_running_controllers_stay_running() {
    assert!(Intel::matches(0x8087, 0x0a2b));
    assert!(!Intel::matches(0x8087, 0x0a2a));
    assert!(!Intel::matches(0x0489, 0xe0a2));
    for (variant, revision) in [(11, 5), (12, 16)] {
        let mut intel = bootloader(false, variant);
        assert_eq!(intel.next(&parameters(revision)), Ok(Step::Done));
        let summary = intel.summary();
        assert!(summary.contains("bootloader"));
        assert!(summary.contains(&format!("dev_revid={revision}")));
        assert!(summary.contains(&format!("ibt-{variant}-{revision}.sfi")));
        assert_eq!(intel.next(&parameters(revision)), Err(Error::Closed));
        for program in [true, false] {
            let mut live = identity(program);
            assert_eq!(
                live.next(&version(variant, OPERATIONAL)),
                Ok(Step::Command(ADDRESS_REQUEST.to_vec()))
            );
            finish(live);
        }
    }
}

#[test]
fn no_programming_on_unrecognized_or_incompatible_parameters() {
    let mut wrong = version(11, BOOTLOADER);
    wrong[6] = 0x36;
    for event in [wrong, version(13, BOOTLOADER), version(11, 0x20)] {
        fail(identity(true), &event, Error::Unsupported);
    }
    for (variant, rev) in [(11, 16), (12, 5), (11, 0x105), (12, 0xffff)] {
        fail(
            bootloader(true, variant),
            &parameters(rev),
            Error::UnknownRevision,
        );
    }
    let mut probe = bootloader(false, 12);
    let mut unknown = parameters(98);
    unknown[5 + 21] = 1;
    assert_eq!(probe.next(&unknown), Ok(Step::Done));
    assert!(probe.summary().contains("limited_cce=1"));
    assert!(probe.summary().contains("candidate=none"));

    let mut limited = parameters(5);
    limited[5 + 21] = 1;
    fail(bootloader(true, 11), &limited, Error::LimitedCce);
    let mut newer = parameters(5);
    newer[5 + 20] = 20;
    fail(bootloader(true, 11), &newer, Error::MinimumBuild);
    for bad in [[0; 6], [0xff; 6], [0, 0x8b, 0x9e, 0x19, 3, 0]] {
        let mut invalid = parameters(5);
        invalid[5 + 12..5 + 18].copy_from_slice(&bad);
        fail(bootloader(true, 11), &invalid, Error::InvalidAddress);
        let mut live = identity(true);
        live.next(&version(11, OPERATIONAL)).unwrap();
        let mut answer = vec![0];
        answer.extend_from_slice(&bad);
        fail(
            live,
            &completion(READ_ADDRESS, &answer),
            Error::InvalidAddress,
        );
    }
}

#[test]
fn require_complete_hci_events_and_success_of_the_expected_opcode() {
    fail(Intel::new(true), &[1], Error::UnexpectedEvent);
    let answer = version(11, BOOTLOADER);
    for n in 0..answer.len() {
        fail(identity(true), &answer[..n], Error::UnexpectedEvent);
    }
    for (index, value, error) in [
        (0, 0x0f, Error::UnexpectedEvent),
        (1, 12, Error::UnexpectedEvent),
        (2, 0, Error::NoCredits),
        (3, 0x0d, Error::UnexpectedEvent),
        (5, 0x0c, Error::Status(0x0c)),
    ] {
        let mut bad = answer.clone();
        bad[index] = value;
        fail(identity(true), &bad, error);
    }
    fail(
        identity(true),
        &completion(VERSION, &[0; 11]),
        Error::UnexpectedEvent,
    );
    fail(identity(true), &completion(VERSION, &[1]), Error::Status(1));
    fail(
        bootloader(true, 11),
        &completion(BOOT_PARAMS, &[0; 22]),
        Error::UnexpectedEvent,
    );
    fail(
        bootloader(true, 11),
        &completion(BOOT_PARAMS, &[0; 24]),
        Error::UnexpectedEvent,
    );
}

fn begin() -> Intel {
    let mut intel = bootloader(true, 11);
    assert!(matches!(intel.next(&parameters(5)), Ok(Step::Bulk(_))));
    intel
}

#[test]
fn fragment_ack_is_mandatory_and_any_error_is_terminal() {
    fail(begin(), SECURE_OK, Error::UnexpectedEvent);
    fail(
        begin(),
        &completion(SECURE_SEND, &[0x0c]),
        Error::Status(0x0c),
    );
    fail(
        begin(),
        &completion(WRITE_DDC, &[0]),
        Error::UnexpectedEvent,
    );
    fail(
        begin(),
        &completion(SECURE_SEND, &[0, 0]),
        Error::UnexpectedEvent,
    );
    let mut bad = SECURE_OK.to_vec();
    for idx in [1, 2, 3, 6] {
        bad[idx] ^= 1;
        let mut intel = begin();
        intel.phase = Phase::Final;
        fail(intel, &bad, Error::SecureResult);
        bad[idx] ^= 1;
    }
    for (first, expected) in [
        (SECURE_OK, Error::UnexpectedEvent),
        (&completion(SECURE_SEND, &[0])[..], Error::SecureResult),
    ] {
        let mut intel = begin();
        intel.phase = Phase::Final;
        assert_eq!(intel.next(first), Ok(Step::Wait));
        fail(intel, first, expected);
    }
}

#[test]
fn secure_send_diagnostics_never_replace_the_transport_ack() {
    let mut intel = begin();
    intel.phase = Phase::Final;
    let diagnostic = [0xff, 5, 6, 0, 0x0e, 0xfc, 0];
    assert_eq!(intel.next(&diagnostic), Ok(Step::Wait));
    assert!(intel
        .summary()
        .contains("send_result=0x00 opcode=0xfc0e status=0x00"));
    // Even a Command Complete matching the diagnostic is the wrong ACK.
    fail(intel, &completion(0xfc0e, &[0]), Error::UnexpectedEvent);

    let ack = completion(SECURE_SEND, &[0]);
    for (result, status) in [(3, 0), (0, 0x0c), (5, 0x12)] {
        let mut intel = begin();
        intel.phase = Phase::Final;
        assert_eq!(intel.next(&ack), Ok(Step::Wait));
        assert_eq!(
            intel.next(&[0xff, 5, 6, result, 0x8e, 0xfc, status]),
            Err(Error::SecureResult)
        );
        assert!(intel.summary().contains(&format!(
            "send_result=0x{result:02x} opcode=0xfc8e status=0x{status:02x}"
        )));
        assert_eq!(intel.next(SECURE_OK), Err(Error::Closed));
    }
    for malformed in [
        &diagnostic[..6],
        &[0xff, 5, 6, 0, 0, 0, 0, 0],
        &[0xff, 5, 2, 0, 0, 0, 0],
        &[0xfe, 5, 6, 0, 0, 0, 0],
    ] {
        let mut intel = begin();
        intel.phase = Phase::FinalResult;
        fail(intel, malformed, Error::SecureResult);
    }
}

#[test]
fn wsp_all_fragment_acks_then_download_result_with_distinct_opcode() {
    let mut intel = bootloader(true, 12);
    let mut step = intel.next(&parameters(16)).unwrap();
    let ack = completion(SECURE_SEND, &[0]);
    for _ in 0..2361 {
        assert!(matches!(step, Step::Bulk(_)));
        step = intel.next(&ack).unwrap();
    }
    assert_eq!(step, Step::Wait);
    // Synthetic step 2365. The result's opcode is diagnostic, including zero.
    assert_eq!(
        intel.next(&[0xff, 5, 6, 0, 0, 0, 0]),
        Ok(Step::Command(START_FW.to_vec()))
    );
    assert!(intel
        .summary()
        .contains("send_result=0x00 opcode=0x0000 status=0x00"));
    assert_eq!(intel.next(BOOT_OK), Ok(Step::Command(vec![5, 0xfc, 0])));
    fail(intel, &version(12, BOOTLOADER), Error::Verify);
}

#[test]
fn preflight_rejects_corrupt_or_incomplete_firmware() {
    let mut wrong = begin().image.unwrap();
    wrong.checksums[1] ^= 1;
    assert_eq!(wrong.check([0; 3]), Err(Error::InvalidImage));
    wrong.sfi = &[1, 2];
    assert_eq!(wrong.check([0; 3]), Err(Error::InvalidImage));
    for data in [
        &[][..],
        &[0x8e, 0xfc][..],
        &[2, 0xfc, 2, 0],
        &[9, 0xfc, 1, 0],
        &[0; 256],
    ] {
        assert_eq!(group(data), Err(Error::InvalidImage));
    }
    for data in [&[][..], &[0], &[1, 0], &[5, 1, 2], &[255; 256]] {
        assert_eq!(record(data), Err(Error::InvalidImage));
    }
}

#[test]
fn no_ddc_before_boot_and_version_confirmation() {
    let boot = || {
        let mut intel = begin();
        intel.phase = Phase::Boot;
        intel
    };
    fail(boot(), &[0xff, 1, 0x02], Error::Boot);
    fail(boot(), &[0xff, 7, 2, 0, 1, 0, 0, 0, 1], Error::Boot);
    fail(boot(), &completion(RESET, &[1]), Error::Status(1));
    for answer in [version(12, OPERATIONAL), version(11, BOOTLOADER)] {
        let mut intel = boot();
        assert_eq!(intel.next(BOOT_OK), Ok(Step::Command(vec![5, 0xfc, 0])));
        fail(intel, &answer, Error::Verify);
    }
    let mut intel = boot();
    intel.next(BOOT_OK).unwrap();
    assert!(matches!(
        intel.next(&version(11, OPERATIONAL)),
        Ok(Step::Command(_))
    ));
    fail(intel, &completion(WRITE_DDC, &[1]), Error::Status(1));
}

#[test]
fn actual_images_both_event_orders_one_ack_per_bulk_and_ddc_record() {
    for (variant, revision, count, ddc_count) in [(11, 5, 2373, 4), (12, 16, 2361, 3)] {
        let mut intel = bootloader(true, variant);
        let mut step = intel.next(&parameters(revision)).unwrap();
        let image = intel.image.unwrap();
        let ack = completion(SECURE_SEND, &[0]);
        let mut payload = Vec::new();
        for i in 0..count {
            let Step::Bulk(bytes) = step else {
                panic!("expected fragment {i}")
            };
            let expected = match i {
                0 => Some((0, &image.sfi[..128])),
                1 => Some((3, &image.sfi[128..380])),
                2 => Some((3, &image.sfi[380..384])),
                3 => Some((2, &image.sfi[388..640])),
                4 => Some((2, &image.sfi[640..644])),
                _ => None,
            };
            assert_eq!(&bytes[..2], &[0x09, 0xfc]);
            assert_eq!(usize::from(bytes[2]) + 3, bytes.len());
            assert!(bytes.len() <= 256);
            if let Some((kind, data)) = expected {
                assert_eq!(bytes[3], kind);
                assert_eq!(&bytes[4..], data);
            } else {
                assert_eq!(bytes[3], 1);
                assert_eq!((bytes.len() - 4) % 4, 0);
                payload.extend_from_slice(&bytes[4..]);
            }
            if i + 1 == count && variant == 12 {
                step = intel.next(SECURE_OK).unwrap();
            } else {
                step = intel.next(&ack).unwrap();
            }
        }
        assert_eq!(payload.as_slice(), &image.sfi[644..]);
        assert_eq!(step, Step::Wait);
        let last = if variant == 12 { &ack[..] } else { SECURE_OK };
        assert_eq!(intel.next(last), Ok(Step::Command(START_FW.to_vec())));
        assert!(intel
            .summary()
            .contains("send_result=0x00 opcode=0xfc09 status=0x00"));
        if variant == 11 {
            assert_eq!(intel.next(&completion(RESET, &[0])), Ok(Step::Wait));
        }
        assert_eq!(intel.next(BOOT_OK), Ok(Step::Command(vec![5, 0xfc, 0])));
        let mut step = intel.next(&version(variant, OPERATIONAL)).unwrap();
        let mut config = Vec::new();
        for _ in 0..ddc_count {
            let Step::Command(cmd) = step else {
                panic!("expected a DDC write")
            };
            assert_eq!(&cmd[..2], &[0x8b, 0xfc]);
            assert_eq!(cmd[2], cmd[3] + 1);
            assert_eq!(cmd.len(), 3 + usize::from(cmd[2]));
            config.extend_from_slice(&cmd[3..]);
            step = intel.next(&completion(WRITE_DDC, &[0])).unwrap();
        }
        assert_eq!(config, image.ddc);
        assert_eq!(step, Step::Command(ADDRESS_REQUEST.to_vec()));
        finish(intel);
    }
}
