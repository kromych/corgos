use super::*;

fn tlv(fw: &mut Vec<u8>, kind: u32, value: &[u8]) {
    fw.extend(kind.to_le_bytes());
    fw.extend((value.len() as u32).to_le_bytes());
    fw.extend(value);
    fw.resize(fw.len().next_multiple_of(4), 0);
}

fn section(fw: &mut Vec<u8>, kind: u32, addr: u32, data: &[u8]) {
    let mut value = addr.to_le_bytes().to_vec();
    value.extend(data);
    tlv(fw, kind, &value);
}

fn header() -> Vec<u8> {
    let mut fw = vec![0; 88];
    fw[4..8].copy_from_slice(b"IWL\n");
    fw[72..76].copy_from_slice(&36u32.to_le_bytes());
    fw[76..80].copy_from_slice(&42u32.to_le_bytes());
    tlv(&mut fw, 29, &[0, 0, 0, 0, 0, 0, 0x10, 0]);
    tlv(&mut fw, 27, &2u32.to_le_bytes());
    fw
}

fn dual_cpu() -> Vec<u8> {
    let mut fw = header();
    // Alternate INIT and runtime records and use both Intel section tag families.
    for (addr, data) in [
        (0, &[1, 2, 3][..]),
        (0xffff_cccc, &[]),
        (0x80_0000, &[4, 5]),
    ] {
        section(&mut fw, 25, addr, data);
        section(&mut fw, 19, addr, data);
    }
    fw
}

fn paged() -> Vec<u8> {
    let mut fw = dual_cpu();
    tlv(&mut fw, 32, &4096u32.to_le_bytes());
    section(&mut fw, 19, 0xaaaa_bbbb, &[]);
    section(&mut fw, 19, 0x1000, &[7; 32]);
    section(&mut fw, 19, 0x2000, &[8; 4096]);
    fw
}

#[test]
fn identifies_only_the_8265_family() {
    assert!(PROFILE.matches(0x8086, 0x24fd));
    assert!(!PROFILE.matches(0x10ec, 0x24fd));
    for device in [0x095a, 0x095b, 0x15d8] {
        assert!(!PROFILE.matches(0x8086, device));
    }
    assert_eq!(PROFILE.api, 36);
    assert_eq!(PROFILE.firmware_path, "/lib/firmware/iwlwifi-8265-36.ucode");
}

#[test]
fn separates_both_processors_and_runtime_paging() {
    let mut fw = paged();
    tlv(&mut fw, 0x5678, &[1]); // unknown, padded
    let parsed = parse_tlv_firmware(&fw).unwrap();
    assert_eq!(parsed.build, 42);
    for image in [&parsed.init, &parsed.runtime] {
        assert_eq!(image.cpu1().len(), 1);
        assert_eq!(image.cpu1()[0].data, [1, 2, 3]);
        assert_eq!(image.cpu2().len(), 1);
        assert_eq!(image.cpu2()[0].dst_addr, 0x80_0000);
        assert_eq!(image.cpu2()[0].data, [4, 5]);
    }
    assert!(parsed.init.paging.is_none());
    let area = parsed.runtime.paging.unwrap();
    assert_eq!(area.css.data, [7; 32]);
    assert_eq!(area.pages.data, &[8; 4096]);
}

#[test]
fn checks_version_encoding_and_complete_tlvs() {
    let mut fw = dual_cpu();
    // End with a complete CPU2 section, including the padding bytes.
    for end in 0..fw.len() {
        assert!(parse_tlv_firmware(&fw[..end]).is_err(), "prefix {end}");
    }
    fw[72] = 29;
    assert_eq!(parse_tlv_firmware(&fw).unwrap_err(), FirmwareError::Api);
    fw[72..76].copy_from_slice(&[1, 36, 2, 3]);
    assert_eq!(parse_tlv_firmware(&fw).unwrap_err(), FirmwareError::Api);
    fw.drain(88..104); // remove the API_NEW_VERSION record
    assert!(parse_tlv_firmware(&fw).unwrap().runtime.paging.is_none());
    fw.extend([0xff; 8]);
    assert_eq!(
        parse_tlv_firmware(&fw).unwrap_err(),
        FirmwareError::TruncatedTlv
    );
}

#[test]
fn requires_exactly_two_nonempty_cpu_groups_per_image() {
    for count in [0, 1, 3] {
        let mut fw = dual_cpu();
        fw[112] = count;
        assert_eq!(
            parse_tlv_firmware(&fw).unwrap_err(),
            FirmwareError::CpuCount
        );
    }
    let mut fw = dual_cpu();
    tlv(&mut fw, 27, &2u32.to_le_bytes());
    assert_eq!(
        parse_tlv_firmware(&fw).unwrap_err(),
        FirmwareError::CpuCount
    );

    for kind in [19, 20, 24, 25] {
        let mut fw = header();
        section(&mut fw, kind, 0xffff_cccc, &[]);
        assert_eq!(
            parse_tlv_firmware(&fw).unwrap_err(),
            FirmwareError::CpuLayout
        );
        let mut fw = dual_cpu();
        section(&mut fw, kind, 0xffff_cccc, &[]);
        assert_eq!(
            parse_tlv_firmware(&fw).unwrap_err(),
            FirmwareError::CpuLayout
        );
    }
    let mut fw = dual_cpu();
    for _ in 1..16 {
        section(&mut fw, 19, 0x1000, &[1]);
    }
    assert_eq!(
        parse_tlv_firmware(&fw).unwrap_err(),
        FirmwareError::CpuLayout
    );
}

#[test]
fn rejects_invalid_sections_and_orphaned_paging() {
    for (addr, data) in [(1, &[][..]), (u32::MAX, &[1])] {
        let mut fw = dual_cpu();
        section(&mut fw, 19, addr, data);
        assert_eq!(
            parse_tlv_firmware(&fw).unwrap_err(),
            FirmwareError::SectionSize
        );
    }
    for kind in [19, 20] {
        let mut fw = dual_cpu();
        section(&mut fw, kind, 0xaaaa_bbbb, &[]);
        assert_eq!(
            parse_tlv_firmware(&fw).unwrap_err(),
            FirmwareError::PagingLayout
        );
    }
    let mut fw = paged();
    section(&mut fw, 19, 0x3000, &[1]);
    assert_eq!(
        parse_tlv_firmware(&fw).unwrap_err(),
        FirmwareError::PagingLayout
    );
}

#[test]
fn paging_requires_a_css_page_and_exact_declared_length() {
    for size in [0u32, 4097, 1024 * 1024 + 4096] {
        let mut fw = dual_cpu();
        tlv(&mut fw, 32, &size.to_le_bytes());
        assert_eq!(
            parse_tlv_firmware(&fw).unwrap_err(),
            FirmwareError::PagingSize
        );
    }
    for (css, data) in [(4097, 4096), (4, 4095), (4, 4097)] {
        let mut fw = dual_cpu();
        tlv(&mut fw, 32, &4096u32.to_le_bytes());
        assert_eq!(
            parse_tlv_firmware(&fw).unwrap_err(),
            FirmwareError::PagingLayout
        );
        section(&mut fw, 19, 0xaaaa_bbbb, &[]);
        section(&mut fw, 19, 0x1000, &vec![0; css]);
        assert_eq!(
            parse_tlv_firmware(&fw).unwrap_err(),
            FirmwareError::PagingLayout
        );
        section(&mut fw, 19, 0x2000, &vec![0; data]);
        assert_eq!(
            parse_tlv_firmware(&fw).unwrap_err(),
            FirmwareError::PagingSize
        );
    }
}

#[derive(Default)]
struct MockFh<'a> {
    completed: Vec<FhOperation<'a>>,
    fail_at: Option<usize>,
    attempts: usize,
}

impl<'a> FhTransport<'a> for MockFh<'a> {
    type Error = usize;

    fn execute(&mut self, op: FhOperation<'a>) -> Result<(), usize> {
        let index = self.attempts;
        self.attempts += 1;
        if self.fail_at == Some(index) {
            return Err(index);
        }
        self.completed.push(op);
        Ok(())
    }
}

fn chunk(dst_addr: u32, data: &[u8], extended: bool) -> FhOperation<'_> {
    FhOperation::Chunk {
        dst_addr,
        data,
        extended,
    }
}

#[test]
fn fh_reports_completed_sections_in_order_and_excludes_paging() {
    use FhOperation::*;

    let mut fw = header();
    for kind in [20, 24] {
        section(&mut fw, kind, 0, &[1]);
        section(&mut fw, kind, 0x400, &[2]);
        section(&mut fw, kind, 0xffff_cccc, &[]);
        section(&mut fw, kind, 0x8000, &[3]);
        section(&mut fw, kind, 0x8400, &[4]);
    }
    tlv(&mut fw, 32, &4096u32.to_le_bytes());
    section(&mut fw, 24, 0xaaaa_bbbb, &[]);
    section(&mut fw, 24, 0x1000, &[5]);
    section(&mut fw, 24, 0x2000, &[6; 4096]);
    let parsed = parse_tlv_firmware(&fw).unwrap();
    for image in [&parsed.init, &parsed.runtime] {
        let mut trace = MockFh::default();
        image.upload(&mut trace).unwrap();
        assert_eq!(
            trace.completed,
            [
                ReleaseCpuReset,
                chunk(0, &[1], false),
                SectionDone(1),
                chunk(0x400, &[2], false),
                SectionDone(3),
                EnableInterrupts,
                CpuDone(0xffff),
                chunk(0x8000, &[3], false),
                SectionDone(0x1_ffff),
                chunk(0x8400, &[4], false),
                SectionDone(0x3_ffff),
                EnableInterrupts,
                CpuDone(0xffff_ffff),
            ]
        );
    }
}

#[test]
fn fh_splits_at_transfer_and_address_space_limits_and_stops_on_any_failure() {
    use FhOperation::*;

    let mut fw = dual_cpu();
    let payload: Vec<_> = (0..0x38005).map(|i| (i % 251) as u8).collect();
    section(&mut fw, 19, 0x3_fffc, &payload);
    let parsed = parse_tlv_firmware(&fw).unwrap();
    let mut trace = MockFh::default();
    parsed.runtime.upload(&mut trace).unwrap();
    assert_eq!(
        &trace.completed[6..],
        &[
            SectionDone(0x1_ffff),
            chunk(0x3_fffc, &payload[..4], false),
            chunk(0x4_0000, &payload[4..0x18004], true),
            chunk(0x5_8000, &payload[0x18004..0x38004], false),
            chunk(0x7_8000, &payload[0x38004..], false),
            SectionDone(0x3_ffff),
            EnableInterrupts,
            CpuDone(0xffff_ffff),
        ]
    );
    // Inject a failure at every step, including the last transfer of a
    // multi-chunk section. No later command or acknowledgement may escape.
    for fail_at in 0..trace.completed.len() {
        let mut mock = MockFh {
            fail_at: Some(fail_at),
            ..Default::default()
        };
        assert_eq!(parsed.runtime.upload(&mut mock), Err(fail_at));
        assert_eq!(mock.attempts, fail_at + 1);
        assert_eq!(mock.completed, trace.completed[..fail_at]);
    }
}
