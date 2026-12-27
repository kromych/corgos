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
    tlv(&mut fw, 23, &0x0033_0018u32.to_le_bytes());
    tlv(&mut fw, 22, &[0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0]);
    tlv(&mut fw, 22, &[1, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0]);
    tlv(&mut fw, 36, &[36, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 0]);
    tlv(&mut fw, 48, &[1, 0, 3, 0]);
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

#[test]
fn require_distinct_calibration_profiles_before_upload() {
    let mut bytes = dual_cpu();
    let parsed = parse_tlv_firmware(&bytes).unwrap();
    assert_eq!(
        parsed.runtime_calib,
        DefCalib {
            flow_trigger: 1,
            event_trigger: 2
        }
    );
    assert_eq!(
        parsed.init_calib,
        DefCalib {
            flow_trigger: 3,
            event_trigger: 4
        }
    );
    for bad in [&[0u8; 12][..], &[1; 11], &[3; 12]] {
        let len = bytes.len();
        tlv(&mut bytes, 22, bad);
        assert_eq!(
            parse_tlv_firmware(&bytes).unwrap_err(),
            FirmwareError::InvalidTlv
        );
        bytes.truncate(len);
    }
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

#[test]
fn approved_load_rejects_wrong_size_and_same_size_substitutes() {
    let mut bytes = dual_cpu();
    assert_eq!(
        parse_approved_firmware(&bytes).unwrap_err(),
        FirmwareError::UnapprovedImage
    );
    // Even a complete structural match must never authorize an unpinned file.
    let remaining = APPROVED_FIRMWARE_SIZE - bytes.len() - 8;
    tlv(&mut bytes, 0x5678, &vec![0; remaining]);
    assert_eq!(bytes.len(), APPROVED_FIRMWARE_SIZE);
    assert!(parse_tlv_firmware(&bytes).is_ok());
    assert_eq!(
        parse_approved_firmware(&bytes).unwrap_err(),
        FirmwareError::UnapprovedImage
    );
    bytes.push(0);
    assert_eq!(
        parse_approved_firmware(&bytes).unwrap_err(),
        FirmwareError::UnapprovedImage
    );
}

#[test]
fn verifies_phy_sku_build_and_legacy_alive_abi() {
    for kind in [23, 29, 36, 48] {
        let mut bytes = dual_cpu();
        tlv(&mut bytes, kind, &[0; 8]);
        assert!(parse_tlv_firmware(&bytes).is_err());
    }
    let mut bytes = dual_cpu();
    let start = 88 + 16 + 12; // header, API changes and NUM_OF_CPU
    bytes[start + 8..start + 12].fill(0);
    assert_eq!(
        parse_tlv_firmware(&bytes).unwrap_err(),
        FirmwareError::InvalidTlv
    );
    let mut bytes = dual_cpu();
    bytes[76] += 1;
    assert_eq!(parse_tlv_firmware(&bytes).unwrap_err(), FirmwareError::Api);
    for version in [[1, 0, 2, 0], [1, 0, 3, 1], [1, 7, 3, 0]] {
        let mut bytes = dual_cpu();
        let end = header().len();
        bytes[end - 4..end].copy_from_slice(&version);
        assert_eq!(parse_tlv_firmware(&bytes).unwrap_err(), FirmwareError::Api);
    }
}

#[test]
fn separator_payloads_and_both_paging_areas_stay_out_of_uploads() {
    let mut bytes = header();
    tlv(&mut bytes, 32, &4096u32.to_le_bytes());
    for kind in [19, 20] {
        section(&mut bytes, kind, 0x404000, &[1; 4]);
        section(&mut bytes, kind, 0xffff_cccc, &[2; 32]);
        section(&mut bytes, kind, 0xc0080000, &[3; 4]);
        section(&mut bytes, kind, 0xaaaa_bbbb, &[4; 4]);
        section(&mut bytes, kind, 0x440000, &[5; 664]);
        section(&mut bytes, kind, 0x0100_0000, &[6; 4096]);
    }
    let parsed = parse_tlv_firmware(&bytes).unwrap();
    for image in [&parsed.init, &parsed.runtime] {
        assert_eq!(image.paging.as_ref().unwrap().pages.data.len(), 4096);
        let mut trace = MockFh::default();
        image.upload(&mut trace).unwrap();
        assert_eq!(trace.completed.len(), 9);
        assert_eq!(trace.completed[1], chunk(0x404000, &[1; 4], false));
        assert_eq!(trace.completed[5], chunk(0xc0080000, &[3; 4], false));
    }
    for (addr, length) in [(0xffff_ccccu32, 4), (0xaaaa_bbbb, 32)] {
        let mut sections = Sections::default();
        sections.push(&[0, 0, 0, 0, 1]).unwrap();
        if addr == 0xaaaa_bbbb {
            sections.push(&[0xcc, 0xcc, 0xff, 0xff]).unwrap();
            sections.push(&[0, 1, 0, 0, 1]).unwrap();
        }
        let mut marker = addr.to_le_bytes().to_vec();
        marker.resize(length + 4, 0);
        assert!(sections.push(&marker).is_err());
    }
}

#[test]
fn validates_alive_v3_before_returning_fields() {
    let mut msg = [0u8; 68];
    msg[0..2].copy_from_slice(&0xcafeu16.to_le_bytes());
    msg[2] = 1;
    msg[4..8].copy_from_slice(&36u32.to_le_bytes());
    msg[8..12].copy_from_slice(&0xc8e8_e144u32.to_le_bytes());
    msg[20..24].copy_from_slice(&0x0080_1000u32.to_le_bytes());
    msg[40..44].copy_from_slice(&0x0080_2400u32.to_le_bytes());
    assert_eq!(
        parse_alive_v3(&msg).unwrap(),
        Alive {
            major: 36,
            minor: 0xc8e8_e144,
            rfkill: true,
            scd_base: 0x0080_2400,
            error_event_table: 0x0080_1000,
        }
    );
    for end in 0..msg.len() {
        assert!(parse_alive_v3(&msg[..end]).is_err());
    }
    assert_eq!(parse_alive_v3(&[0; 69]), Err(FirmwareError::AliveLayout));
    for offset in [20, 40] {
        let mut invalid = msg;
        invalid[offset] |= 1;
        assert_eq!(parse_alive_v3(&invalid), Err(FirmwareError::AliveLayout));
    }
    msg[40..44].fill(0);
    assert_eq!(parse_alive_v3(&msg), Err(FirmwareError::AliveLayout));
    msg[0..2].copy_from_slice(&0xdeadu16.to_le_bytes());
    assert_eq!(parse_alive_v3(&msg), Err(FirmwareError::AliveStatus));
}

#[test]
fn approved_8265_api36_upload_plan() {
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vendor/firmware/iwlwifi-8265-36.ucode"
    ))
    .unwrap();
    let parsed = parse_approved_firmware(&bytes).unwrap();
    assert_eq!(parsed.build, 0xc8e8_e144);
    assert_eq!(parsed.phy_sku, 0x0033_0018);
    for (image, count, total) in [(&parsed.init, 5, 676_972), (&parsed.runtime, 4, 636_520)] {
        assert_eq!((image.cpu1().len(), image.cpu2().len()), (count, 4));
        let paging = image.paging.as_ref().unwrap();
        let cmd = paging
            .command(&[0x1000, 0x8000, 0x10000, 0x18000, 0x20000, 0x28000])
            .unwrap();
        assert_eq!(&cmd[..12], &[7, 3, 0, 0, 15, 0, 0, 0, 5, 0, 0, 0]);
        let last = paging.blocks().unwrap().last().unwrap();
        let mut buf = vec![0xff; 32768];
        last.copy_into(&mut buf).unwrap();
        assert_eq!(&buf[..28672], &paging.pages.data[131072..]);
        assert!(buf[28672..].iter().all(|&x| x == 0));
        assert_eq!(
            (paging.css.data.len(), paging.pages.data.len()),
            (664, 159_744)
        );
        let mut trace = MockFh::default();
        image.upload(&mut trace).unwrap();
        let mut transferred = 0;
        let mut extended_bytes = 0;
        let mut chunks = 0;
        for op in trace.completed {
            if let FhOperation::Chunk {
                dst_addr,
                data,
                extended,
            } = op
            {
                assert!(data.len() <= FH_CHUNK_BYTES);
                assert_ne!(dst_addr, paging.css.dst_addr);
                assert_ne!(dst_addr, paging.pages.dst_addr);
                transferred += data.len();
                chunks += 1;
                if extended {
                    assert_eq!(dst_addr, 0x40000);
                    extended_bytes += data.len();
                }
            }
        }
        assert_eq!(
            (transferred, chunks, extended_bytes),
            (total, count + 6, 65536)
        );
    }
}

fn paging_data(pages: &[u8]) -> Paging<'_> {
    Paging {
        css: Section {
            dst_addr: 0x440000,
            data: &[4, 3, 2, 1],
        },
        pages: Section {
            dst_addr: 0x0100_0000,
            data: pages,
        },
    }
}

#[test]
fn paging_encodes_wide_command_and_clears_all_dma_slack() {
    assert_eq!((PAGING_GROUP, FW_PAGING_BLOCK_CMD), (1, 0x4f));
    let bytes = [5; 9 * 4096];
    let area = paging_data(&bytes);
    let mut blocks = area.blocks().unwrap();
    assert_eq!(blocks.len(), 3);
    let css = blocks.next().unwrap();
    assert_eq!(css.allocation_bytes(), 4096);
    let mut buf = vec![0xee; 32768];
    css.copy_into(&mut buf[..4096]).unwrap();
    assert_eq!(&buf[..4], &[4, 3, 2, 1]);
    assert!(buf[4..4096].iter().all(|&b| b == 0));
    let first = blocks.next().unwrap();
    assert_eq!(first.allocation_bytes(), 32768);
    first.copy_into(&mut buf).unwrap();
    assert_eq!(&buf, &bytes[..32768]);
    let last = blocks.next().unwrap();
    assert_eq!(last.allocation_bytes(), 32768);
    assert!(last.copy_into(&mut buf[..4096]).is_err());
    last.copy_into(&mut buf).unwrap();
    assert_eq!(&buf[..4096], &bytes[32768..]);
    assert!(buf[4096..].iter().all(|&b| b == 0));
    let command = area.command(&[0x1000, 0x8000, 0x1_0001_0000]).unwrap();
    assert_eq!(command.len(), 144);
    assert_eq!(
        &command[..24],
        &[1, 3, 0, 0, 15, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 8, 0, 0, 0, 16, 0, 16, 0]
    );
    assert!(command[24..].iter().all(|&b| b == 0));
}

#[test]
fn paging_covers_all_256_page_counts_and_bounds_the_address_table() {
    let bytes = vec![0x44; 1024 * 1024 + 4096];
    let addresses: Vec<u64> = (1..=33).map(|i| i * 32768).collect();
    for pages in 1usize..=256 {
        let area = paging_data(&bytes[..pages * 4096]);
        let n = pages.div_ceil(8);
        let cmd = area.command(&addresses[..n + 1]).unwrap();
        assert_eq!(word(&cmd), 0x300 + ((pages - 1) % 8 + 1) as u32);
        assert_eq!(word(&cmd[8..]), n as u32);
        assert_eq!(word(&cmd[12 + 4 * n..]), 8 * (n as u32 + 1));
        assert!(cmd[16 + 4 * n..].iter().all(|&b| b == 0));
    }
    for size in [0, 1, 4095, 4097, bytes.len()] {
        assert!(paging_data(&bytes[..size]).blocks().is_err());
    }
    let mut area = paging_data(&bytes[..4096]);
    for size in [0, 4097] {
        area.css.data = &bytes[..size];
        assert!(area.blocks().is_err());
    }
}

#[test]
fn paging_checks_complete_dma_spans_and_nonaliasing() {
    let bytes = [9; 4096];
    let area = paging_data(&bytes);
    let limit = 1u64 << 36;
    assert!(area.command(&[limit - 4096, 0x1000]).is_ok());
    assert!(area.command(&[0x1000, limit - 32768]).is_ok());
    for addr in [0, 1, 4097, limit, u64::MAX, u64::MAX - 4095] {
        assert_eq!(
            area.command(&[addr, 0x10000]),
            Err(FirmwareError::PagingAddress)
        );
        assert_eq!(
            area.command(&[0x10000, addr]),
            Err(FirmwareError::PagingAddress)
        );
    }
    // The last block holds just one page but owns eight.
    assert!(area.command(&[0x1000, limit - 4096]).is_err());
    assert!(area.command(&[0x8000, 0x1000]).is_err());
    assert!(area.command(&[0x9000, 0x1000]).is_ok());
    assert!(area.command(&[0x1000, 0x1000]).is_err());
    assert!(area.command(&[0x1000]).is_err());
    assert!(area.command(&[0x1000, 0x8000, 0x10000]).is_err());
    assert!(paging_data(&[0; 9 * 4096])
        .command(&[0x1000, 0x8000, 0xf000])
        .is_err());
}
