//! Synthetic configuration descriptors. No controller or camera is required.
use corgos_abi::posix::{CAMERA_MJPEG, CAMERA_MJPEG_STREAM};
use corgos_usb::uvc::parse_config;

const STREAM: &[u8] = &[9, 4, 1, 0, 0, 14, 2, 0, 0];
const INPUT: &[u8] = &[14, 0x24, 1, 1, 59, 0, 0x81, 0, 1, 0, 0, 0, 1, 0];
const MJPEG: &[u8] = &[11, 0x24, 6, 1, 1, 0, 1, 0, 0, 0, 0];
const BULK: &[u8] = &[7, 5, 0x81, 2, 0, 2, 0];

fn config(parts: &[&[u8]]) -> Vec<u8> {
    let mut raw = vec![9, 2, 0, 0, 2, 1, 0, 0x80, 50];
    for part in parts {
        raw.extend_from_slice(part);
    }
    let len = raw.len() as u16;
    raw[2..4].copy_from_slice(&len.to_le_bytes());
    raw
}

fn frame(subtype: u8, count: u8, ticks: &[u32]) -> Vec<u8> {
    let mut d = vec![0; 26];
    d[..5].copy_from_slice(&[(26 + 4 * ticks.len()) as u8, 0x24, subtype, 1, 0]);
    d[5..7].copy_from_slice(&640u16.to_le_bytes());
    d[7..9].copy_from_slice(&480u16.to_le_bytes());
    d[21..25].copy_from_slice(&ticks[0].to_le_bytes());
    d[25] = count;
    for tick in ticks {
        d.extend_from_slice(&tick.to_le_bytes());
    }
    d
}

fn report(raw: &[u8]) -> String {
    parse_config(raw).unwrap().report(1, 7, 0x5986, 0x2115)
}

#[test]
fn composite_camera_reports_only_the_matching_capture_pipe() {
    let raw = config(&[
        &[9, 4, 0, 0, 1, 14, 1, 0, 0], // VideoControl
        &[7, 5, 0x83, 3, 32, 0, 4],
        STREAM,
        INPUT,
        MJPEG,
        &frame(7, 2, &[333_333, 666_666]),
        &[9, 4, 1, 1, 1, 14, 2, 0, 0],
        &[7, 5, 0x81, 5, 0, 2, 1],
        &[9, 4, 1, 2, 1, 14, 2, 0, 0],
        &[7, 5, 0x81, 5, 0, 0x14, 1],
        &[7, 5, 0x82, 2, 0, 2, 0],    // different IN endpoint
        &[9, 4, 2, 0, 1, 3, 1, 1, 0], // HID
        BULK,
        &frame(7, 1, &[125_000]),
    ]);
    assert_eq!(
        report(&raw),
        "camera 1:7 5986:2115\n\
         endpoint 1:7 if=1 alt=1 ep=81 isochronous packet=512 interval=1 transactions=1\n\
         endpoint 1:7 if=1 alt=2 ep=81 isochronous packet=1024 interval=1 transactions=3\n\
         mode 1:7 if=1 MJPEG 640x480 fps=30,15\n"
    );
}

#[test]
fn yuy2_continuous_intervals_and_superspeed_bulk() {
    let mut yuy2 = vec![27, 0x24, 4, 1, 1];
    yuy2.extend_from_slice(b"YUY2\0\0\x10\0\x80\0\0\xaa\0\x38\x9b\x71");
    yuy2.extend_from_slice(&[16, 1, 0, 0, 0, 0]);
    let build = |format: &[u8]| {
        config(&[
            &[9, 4, 1, 0, 1, 14, 2, 1, 0],
            &[14, 0x24, 1, 1, 79, 0, 0x81, 0, 1, 0, 0, 0, 1, 0],
            format,
            &frame(5, 0, &[333_667, 2_000_000, 1]),
            &[7, 5, 0x81, 2, 0, 4, 0],
            &[6, 48, 7, 0, 0, 0],
        ])
    };
    assert_eq!(
        report(&build(&yuy2)),
        "camera 1:7 5986:2115\n\
         endpoint 1:7 if=1 alt=0 ep=81 bulk packet=1024 interval=0 burst=8\n\
         mode 1:7 if=1 YUY2 640x480 fps=5-29.97 step_100ns=1\n"
    );
    // Matching just the FOURCC can mislabel an unrelated vendor format.
    yuy2[20] ^= 1;
    let unknown = report(&build(&yuy2));
    assert!(unknown.contains("bulk") && !unknown.contains("mode "));
}

#[test]
fn ignore_output_interfaces_non_video_and_data_after_total_length() {
    let output = config(&[
        STREAM,
        &[9, 0x24, 2, 1, 9, 0, 1, 1, 0],
        &[7, 5, 1, 2, 0, 2, 0],
    ]);
    assert!(parse_config(&output).is_none());
    let mut other = config(&[&[9, 4, 0, 0, 1, 8, 6, 80, 0], INPUT, MJPEG, BULK]);
    other.extend_from_slice(STREAM);
    other.extend_from_slice(INPUT);
    assert!(parse_config(&other).is_none());
}

#[test]
fn short_reads_never_invent_complete_records() {
    let raw = config(&[
        STREAM,
        INPUT,
        MJPEG,
        &frame(7, 2, &[333_333, 666_666]),
        BULK,
    ]);
    for n in 0..raw.len() {
        if n < 9 + STREAM.len() {
            assert!(parse_config(&raw[..n]).is_none());
        } else {
            let text = report(&raw[..n]);
            assert!(text.ends_with("incomplete 1:7\n"));
            assert!(!text.contains("endpoint "));
            assert_eq!(text.contains("mode "), n >= raw.len() - BULK.len());
        }
    }
    assert!(!report(&raw).contains("incomplete"));
}

#[test]
fn incomplete_or_malformed_input_headers_warn_instead_of_hiding_the_camera() {
    for bad in [
        &[3, 0x24, 1][..], // Missing endpoint address
        &[14, 0x24, 1, 255, 59, 0, 0x81, 0, 1, 0, 0, 0, 255, 0],
        &[14, 0x24, 1, 1, 59, 0, 0x80, 0, 1, 0, 0, 0, 1, 0],
    ] {
        let raw = config(&[STREAM, bad, MJPEG, &frame(7, 2, &[333_333, 666_666]), BULK]);
        assert_eq!(report(&raw), "camera 1:7 5986:2115\nincomplete 1:7\n");
    }
}

#[test]
fn superspeed_companion_only_describes_the_adjacent_endpoint() {
    let raw = config(&[
        STREAM,
        INPUT,
        MJPEG,
        &frame(7, 2, &[333_333, 666_666]),
        &[9, 4, 1, 1, 1, 14, 2, 1, 0],
        &[7, 5, 0x81, 1, 0, 4, 1],
        &[6, 48, 1, 1, 0, 16],
        &[9, 4, 1, 2, 1, 14, 2, 1, 0],
        &[7, 5, 0x81, 1, 0, 0x1c, 1], // reserved HS transaction encoding
        &[6, 48, 0, 0, 0, 1],
    ]);
    let text = report(&raw);
    assert!(text.contains("burst=2 mult=2 bytes_per_interval=4096\n"));
    assert_eq!(text.matches("endpoint ").count(), 1);
    assert!(text.ends_with("incomplete 1:7\n"));
}

#[test]
fn reject_bad_lengths_zero_intervals_and_mismatched_frame_types() {
    for bad in [
        vec![0, 0x24],
        vec![1, 0x24],
        vec![255, 0x24, 7],
        frame(7, 255, &[1]),
        frame(7, 2, &[333_333, 0]),
        frame(7, 0, &[1, 2, 0]),
        frame(7, 0, &[2, 1, 1]),
        frame(5, 1, &[1]),
    ] {
        let text = report(&config(&[STREAM, INPUT, MJPEG, &bad, BULK]));
        assert!(!text.contains("mode "));
        assert!(text.ends_with("incomplete 1:7\n"));
    }
}

#[test]
fn descriptor_and_report_limits_keep_line_boundaries() {
    let large = config(&[
        STREAM,
        INPUT,
        MJPEG,
        &frame(7, 1, &[333_333]),
        &BULK.repeat(1024),
    ]);
    let text = report(&large);
    assert_eq!(text.matches("endpoint ").count(), 64);
    assert!(text.ends_with("incomplete 1:7\n"));
    assert!(text.is_ascii() && text.len() <= 16 * 1024);
}

#[test]
fn capture_chooses_the_nearest_advertised_interval_in_bounds() {
    let choose = |count: u8, ticks: &[u32]| {
        let mode = frame(7, count, ticks);
        let mut input = INPUT.to_vec();
        input[4] = (input.len() + MJPEG.len() + mode.len()) as u8;
        let raw = config(&[
            &[9, 4, 0, 0, 0, 14, 1, 0, 0],
            &[13, 0x24, 1, 0x10, 1, 13, 0, 0, 0, 0, 0, 1, 1],
            STREAM, &input, MJPEG, &mode, BULK,
        ]);
        let camera = parse_config(&raw).unwrap();
        // Modes outside the capture policy are still useful in the inventory.
        assert!(camera.report(1, 7, 0, 0).contains("mode 1:7 if=1 MJPEG 640x480"));
        let probe = camera.propose(3, CAMERA_MJPEG).ok()?.probe();
        Some(u32::from_le_bytes(probe[4..8].try_into().unwrap()))
    };
    assert_eq!(choose(0, &[30_000, 2_000_000, 90_000]), Some(660_000));
    assert_eq!(choose(0, &[100_000, 800_000, 150_000]), Some(700_000));
    assert_eq!(choose(0, &[1, u32::MAX, 1]), Some(666_667));
    assert_eq!(choose(0, &[100_000, 500_000, 150_000]), Some(400_000));
    assert_eq!(choose(0, &[5_000_000, u32::MAX, u32::MAX]), Some(5_000_000));
    assert_eq!(choose(0, &[5_000_001, u32::MAX, 1]), None);
    assert_eq!(choose(0, &[1, u32::MAX, u32::MAX]), None);
    assert_eq!(choose(2, &[100_000, 2_000_000]), Some(2_000_000));
    assert_eq!(choose(2, &[100_000, 6_000_000]), None);
}

#[test]
fn capture_requires_complete_consistent_descriptor_and_negotiation() {
    let vc = &[9, 4, 0, 0, 0, 14, 1, 0, 0];
    let alt = &[9, 4, 1, 1, 1, 14, 2, 0, 0];
    let iso = &[7, 5, 0x81, 5, 0, 0x14, 1];
    for (minor, size) in [(0, 26), (0x10, 34), (0x50, 48)] {
        let header = &[13, 0x24, 1, minor, 1, 13, 0, 0, 0, 0, 0, 1, 1];
        let raw = config(&[vc, header, STREAM, INPUT, MJPEG,
            &frame(7, 2, &[333_333, 666_666]), alt, iso]);
        let camera = parse_config(&raw).unwrap();
        assert!(camera.propose(4, CAMERA_MJPEG).is_err());
        assert!(parse_config(&raw[..raw.len()-1]).unwrap().propose(3, CAMERA_MJPEG).is_err());
        let plan = camera.propose(3, CAMERA_MJPEG).unwrap();
        assert_eq!((plan.set_probe().w_length, plan.commit().w_length), (size, size));
        let mut buf = plan.probe();
        let reply = &mut buf[..size as usize];
        reply[18..22].copy_from_slice(&614400u32.to_le_bytes());
        reply[22..26].copy_from_slice(&3072u32.to_le_bytes());
        let stream = camera.negotiated(plan, reply).unwrap();
        assert_eq!((stream.bytes, stream.alt, stream.endpoint.max_burst), (3072, 1, 2));
        for n in 0..reply.len() {
            assert!(camera.negotiated(plan, &reply[..n]).is_err());
        }
        for field in [2, 3, 4, 22] {
            reply[field] += 1;
            assert!(camera.negotiated(plan, reply).is_err());
            reply[field] -= 1;
        }
    }
}

#[test]
fn stream_keeps_first_packet_across_fid_transition_and_discards_damaged_images() {
    use corgos_usb::uvc::capture::Frame;
    let (mut wire, mut ready) = (Frame::default(), Frame::default());
    wire.stream_payload(&[2, 0, 0xff, 0xd8, 1, 0xff, 0xd9], &mut ready).unwrap();
    assert!(ready.bytes().is_empty());
    wire.stream_payload(&[2, 1, 0xff, 0xd8, 2], &mut ready).unwrap();
    assert_eq!(ready.bytes(), [0xff, 0xd8, 1, 0xff, 0xd9]);
    wire.stream_payload(&[2, 3, 0xff, 0xd9], &mut ready).unwrap();
    assert_eq!(ready.bytes(), [0xff, 0xd8, 2, 0xff, 0xd9]);
    wire.stream_payload(&[2, 0x42, 0xff, 0xd8, 3, 0xff, 0xd9], &mut ready).unwrap();
    assert_eq!(ready.bytes(), [0xff, 0xd8, 2, 0xff, 0xd9]);
    ready.clear();
    wire.stream_payload(&[2, 3, 0xff, 0xd8, 4, 0xff, 0xd9], &mut ready).unwrap();
    assert_eq!(ready.bytes(), [0xff, 0xd8, 4, 0xff, 0xd9]);
}

#[test]
fn fid_change_without_eof_requires_an_intact_jpeg() {
    use corgos_usb::uvc::capture::Frame;
    let mut frame = Frame::default();
    assert!(!frame.payload(&[2, 0x80, 0xff, 0xd8, 1]).unwrap()); // no EOI
    assert!(!frame.payload(&[2, 0xc1, 0xff, 0xd8, 2, 0xff, 0xd9]).unwrap()); // ERR
    assert!(!frame.payload(&[2, 0x80, 0xff, 0xd8, 3, 0xff, 0xd9]).unwrap());
    assert!(frame.payload(&[2, 0x81, 0xff, 0xd8, 4]).unwrap());
    assert_eq!(frame.bytes(), &[0xff, 0xd8, 3, 0xff, 0xd9]);
}

#[test]
fn mjpeg_payloads_resync_on_fid_and_reject_bad_headers_and_oversize() {
    use corgos_abi::posix::{BLK_PROC_MAX_BYTES, EIO, ENOSPC};
    use corgos_usb::uvc::capture::Frame;
    let mut frame = Frame::default();
    for bad in [&[2][..], &[1,0], &[5,0], &[2,4], &[2,8], &[8,12,0,0,0,0,0,0]] {
        assert_eq!(frame.payload(bad), Err(-EIO));
    }
    assert!(!frame.payload(&[]).unwrap());
    assert!(!frame.payload(&[2,0x80,0xff,0xd8,0,0]).unwrap());
    assert!(!frame.payload(&[2,0x83,0xff,0xd9]).unwrap()); // FID changed
    assert!(!frame.payload(&[2,0xc2,0xff,0xd8,0xff,0xd9]).unwrap()); // ERR
    assert!(!frame.payload(&[6,0x85,1,2,3,4,0xff,0xd8,5]).unwrap());
    assert!(frame.payload(&[8,0x8b,0,0,0,0,0,0,6,0xff,0xd9]).unwrap());
    assert_eq!(frame.bytes(), &[0xff,0xd8,5,6,0xff,0xd9]);
    let mut huge = vec![0; BLK_PROC_MAX_BYTES+2];
    huge[0] = 2;
    assert!(!frame.payload(&huge).unwrap());
    assert_eq!(frame.payload(&[2,2,1]), Err(-ENOSPC));
}

#[test]
fn x1_gen6_selects_supported_frames_and_the_smallest_sufficient_alt() {
    use corgos_abi::posix::CAMERA_YUY2;

    // Reconstruct the modes and bandwidths from the 5986:2115 inventory on
    // the ThinkPad. Descriptor indices and negotiation replies are synthetic.
    let sizes: [(u16, u16); 9] = [
        (1280, 720), (320, 180), (320, 240), (352, 288), (424, 240),
        (640, 360), (640, 480), (848, 480), (960, 540),
    ];
    let mut vs = vec![15, 36, 1, 2, 0, 0, 0x81, 0, 2, 0, 0, 0, 1, 0, 0];
    for compressed in [true, false] {
        if compressed {
            vs.extend_from_slice(&[11, 36, 6, 1, 9, 0, 1, 0, 0, 0, 0]);
        } else {
            vs.extend_from_slice(&[27, 36, 4, 2, 9]);
            vs.extend_from_slice(b"YUY2\0\0\x10\0\x80\0\0\xaa\0\x38\x9b\x71");
            vs.extend_from_slice(&[16, 1, 0, 0, 0, 0]);
        }
        for (index, (width, height)) in sizes.into_iter().enumerate() {
            let ticks = match (compressed, width) {
                (false, 1280) => 1_000_000,
                (false, 960) => 666_667,
                (false, 848) => 500_000,
                _ => 333_333,
            };
            let mut mode = frame(if compressed { 7 } else { 5 }, 1, &[ticks]);
            mode[3] = index as u8 + 1;
            mode[5..7].copy_from_slice(&width.to_le_bytes());
            mode[7..9].copy_from_slice(&height.to_le_bytes());
            let n = u32::from(width) * u32::from(height) * 2;
            mode[17..21].copy_from_slice(&n.to_le_bytes());
            vs.extend_from_slice(&mode);
        }
    }
    let len = vs.len() as u16;
    vs[4..6].copy_from_slice(&len.to_le_bytes());
    let capacity = [192u16, 384, 512, 640, 800, 944, 1280, 1600, 1984, 2880, 3060];
    for (i, bytes) in capacity.into_iter().enumerate() {
        let transactions = bytes.div_ceil(1024);
        let [lo, hi] = ((bytes / transactions) | ((transactions - 1) << 11)).to_le_bytes();
        vs.extend_from_slice(&[9, 4, 1, i as u8 + 1, 1, 14, 2, 0, 0, 7, 5, 0x81, 5, lo, hi, 1]);
    }
    let raw = config(&[
        &[9, 4, 0, 0, 0, 14, 1, 0, 0],
        &[13, 36, 1, 0, 1, 13, 0, 0, 0, 0, 0, 1, 1],
        STREAM, &vs,
    ]);
    let camera = parse_config(&raw).unwrap();
    for (format, w, h) in [(CAMERA_MJPEG, 640, 480), (CAMERA_YUY2, 320, 240), (CAMERA_MJPEG_STREAM, 320, 240)] {
        let proposal = camera.propose(3, format).unwrap();
        assert_eq!((proposal.width, proposal.height), (w, h));
        let mut reply = proposal.probe();
        let size = u32::from(w) * u32::from(h) * 2;
        reply[18..22].copy_from_slice(&size.to_le_bytes());
        let mut previous = 2;
        for (i, bytes) in capacity.into_iter().enumerate() {
            for n in [previous + 1, bytes] {
                reply[22..26].copy_from_slice(&u32::from(n).to_le_bytes());
                let stream = camera.negotiated(proposal, &reply[..26]).unwrap();
                assert_eq!((stream.alt, stream.bytes), (i as u8 + 1, usize::from(bytes)));
            }
            previous = bytes;
        }
        reply[22..26].copy_from_slice(&3061u32.to_le_bytes());
        assert!(camera.negotiated(proposal, &reply[..26]).is_err());
    }
}
