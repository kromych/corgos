use super::*;

const VERSION: Step = Step::Read {
    request: 9,
    length: 20,
};
const STATUS: Step = Step::Read {
    request: 5,
    length: 1,
};

fn version(rom: u32, patch: u32) -> [u8; 20] {
    let mut reply = [0; 20];
    reply[..4].copy_from_slice(&rom.to_le_bytes());
    reply[4..8].copy_from_slice(&patch.to_le_bytes());
    reply[8..12].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    reply[12..16].copy_from_slice(&[0xab, 0x01, 0x80, 0x00]);
    reply
}

fn report(loader: &mut Qca, reply: &[u8], status: u8) -> Result<Step, Error> {
    assert_eq!(loader.next(reply), Ok(STATUS));
    loader.next(&[status])
}

fn start(program: bool, reply: &[u8], status: u8) -> (Qca, Result<Step, Error>) {
    let mut loader = Qca::new(program);
    assert_eq!(loader.next(&[]), Ok(VERSION));
    let step = report(&mut loader, reply, status);
    (loader, step)
}

fn upload(loader: &mut Qca, first: Step, bytes: &[u8], header: usize) {
    assert_eq!(first, Step::Header(bytes[..header].to_vec()));
    assert_eq!(loader.next(&[]), Ok(Step::Delay(20)));
    for chunk in bytes[header..].chunks(1024) {
        assert_eq!(loader.next(&[]), Ok(Step::Bulk(chunk.to_vec())));
    }
    // The final OUT has completed. Do not advance without new device evidence.
    assert_eq!(loader.next(&[]), Ok(VERSION));
}

#[test]
fn all_bundled_pairs_round_trip_with_exact_transfer_boundaries() {
    for (rom, revision, lengths) in [
        (0x200, 0x299, (54_432, 1859)),
        (0x300, 0x3e8, (65_776, 1857)),
        (0x302, 0x3e8, (68_644, 1998)),
    ] {
        let (patch, nvm) = rome(rom).unwrap().bytes.unwrap();
        assert_eq!((patch.len(), nvm.len()), lengths);
        let (mut loader, first) = start(true, &version(rom, 0), 0x01);
        upload(&mut loader, first.unwrap(), patch, 28);
        let updated = version(rom, revision);
        let config = report(&mut loader, &updated, 0x81).unwrap();
        upload(&mut loader, config, nvm, 4);
        assert_eq!(report(&mut loader, &updated, 0xc1), Ok(Step::Done));
        assert_eq!(loader.next(&[]), Ok(Step::Done));
    }
}

#[test]
fn probe_and_already_current_device_do_not_write() {
    let (loader, result) = start(false, &version(0x302, 0x123), 0x02);
    assert_eq!(result, Ok(Step::Done));
    assert_eq!(
        loader.summary(),
        "qca rom=0x00000302 patch=0x00000123 ram=0x12345678 chip=0xab platform=0x01 flags=0x0080 status=0x02"
    );
    let (mut loader, result) = start(true, &version(0x302, 0x3e8), 0xc0);
    assert_eq!(result, Ok(Step::Done));
    assert_eq!(loader.next(&[]), Ok(Step::Done));
}

#[test]
fn recover_only_the_missing_component_at_equal_revision() {
    let (patch, nvm) = rome(0x302).unwrap().bytes.unwrap();
    let reply = version(0x302, 0x3e8);
    for (status, bytes, header) in [(0x40, patch, 28), (0x80, nvm, 4)] {
        let (mut loader, first) = start(true, &reply, status);
        upload(&mut loader, first.unwrap(), bytes, header);
        assert_eq!(report(&mut loader, &reply, 0xc0), Ok(Step::Done));
    }
}

#[test]
fn reject_unknown_rom_board_specific_nvm_and_version_mismatches_before_writes() {
    let mut board = version(0x302, 0);
    board[15] = 0x80;
    for (reply, status, expected) in [
        (version(0x201, 0), 0, Error::UnsupportedRom),
        (version(0x130302, 0), 0, Error::UnsupportedRom),
        (board, 0, Error::MultiNvm),
        (version(0x302, 0x3e9), 0, Error::PatchMismatch),
        (version(0x302, 0x103e8), 0, Error::PatchMismatch),
        (version(0x302, 0x3e7), 0x80, Error::PatchMismatch),
    ] {
        for program in [true, false] {
            let (mut loader, first) = start(program, &reply, status);
            assert_eq!(first, Err(expected));
            assert_eq!(loader.next(&[]), Err(expected));
        }
    }
}

#[test]
fn reject_bad_image_headers_and_mismatched_rom() {
    let (patch, nvm) = rome(0x302).unwrap().bytes.unwrap();
    assert_eq!(patch_revision(0x300, patch, nvm), Err(Error::RomMismatch));
    for (p, n) in [
        (&patch[..27], nvm),
        (&patch[1..], nvm),
        (patch, &nvm[..3]),
        (patch, &nvm[..nvm.len() - 1]),
        (nvm, patch),
    ] {
        assert_eq!(patch_revision(0x302, p, n), Err(Error::InvalidFirmware));
    }
}

#[test]
fn reject_stale_or_changed_target_after_patch_before_nvm() {
    let (patch, _) = rome(0x302).unwrap().bytes.unwrap();
    let correct = version(0x302, 0x3e8);
    let mut board = correct;
    board[15] = 0x80;
    for (reply, status, expected) in [
        (correct, 0x00, Error::StatusMismatch),
        (version(0x302, 0x3e7), 0x80, Error::PatchMismatch),
        (version(0x300, 0x3e8), 0x80, Error::RomMismatch),
        (board, 0x80, Error::MultiNvm),
    ] {
        let (mut loader, first) = start(true, &version(0x302, 0), 0);
        upload(&mut loader, first.unwrap(), patch, 28);
        let result = match loader.next(&reply) {
            Ok(STATUS) => loader.next(&[status]),
            other => other,
        };
        assert_eq!(result, Err(expected));
        assert_eq!(loader.next(&[]), Err(expected));
    }
}

#[test]
fn final_report_must_confirm_both_flags_and_patch_revision() {
    let (_, nvm) = rome(0x302).unwrap().bytes.unwrap();
    let correct = version(0x302, 0x3e8);
    for (reply, status, expected) in [
        (correct, 0x40, Error::StatusMismatch),
        (correct, 0x80, Error::StatusMismatch),
        (version(0x302, 0), 0xc0, Error::PatchMismatch),
    ] {
        let (mut loader, first) = start(true, &correct, 0x80);
        upload(&mut loader, first.unwrap(), nvm, 4);
        assert_eq!(report(&mut loader, &reply, status), Err(expected));
        assert_eq!(loader.next(&[]), Err(expected));
    }
}

fn wrong_length(mut loader: Qca, bytes: &[u8]) {
    assert_eq!(loader.next(bytes), Err(Error::ReplyLength));
    assert_eq!(loader.next(&[]), Err(Error::ReplyLength));
}

#[test]
fn every_completion_requires_exact_length_and_errors_are_terminal() {
    wrong_length(Qca::new(true), &[1]);
    for length in [0, 19, 21] {
        let mut loader = Qca::new(true);
        assert_eq!(loader.next(&[]), Ok(VERSION));
        wrong_length(loader, &[0; 21][..length]);
    }
    for length in [0, 2] {
        let mut loader = Qca::new(true);
        assert_eq!(loader.next(&[]), Ok(VERSION));
        assert_eq!(loader.next(&version(0x302, 0)), Ok(STATUS));
        wrong_length(loader, &[0; 2][..length]);
    }
    for completed in 0..=2 {
        let (mut loader, first) = start(true, &version(0x302, 0), 0);
        assert!(matches!(first, Ok(Step::Header(_))));
        for _ in 0..completed {
            loader.next(&[]).unwrap();
        }
        wrong_length(loader, &[1]);
    }
}
