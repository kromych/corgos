//! The camera listing must distinguish a healthy empty bus from a partial report.
use super::cameras;

#[path = "../../../user/apps/src/bin/snout/report.rs"]
mod report;

#[test]
fn empty_snapshot() {
    let (text, complete) = report::render(b"cameras v1 count=0 omitted=0\n").unwrap();
    assert!(complete);
    assert_eq!(text, "snout: no USB video inputs reported\n");
}

#[test]
fn explicit_camera_ids_never_fall_back_to_automatic_selection() {
    assert_eq!(report::camera_id("1:7"), Some((1, 7)));
    assert_eq!(report::camera_id("002:007"), Some((2, 7)));
    for bad in ["", "0:0", "1:0", "0:7", "1", ":7", "+1:2", "2:256", "1:2:3"] {
        assert_eq!(report::camera_id(bad), None);
    }
}

#[test]
fn groups_interfaces_by_camera() {
    let (text, complete) = report::render(
        b"cameras v1 count=2 omitted=0\n\
        camera 1:7 5986:2115\n\
        endpoint 1:7 if=1 alt=2 ep=81 isochronous packet=1024 interval=1\n\
        mode 1:7 if=1 MJPEG 640x480 fps=30,15\n\
        camera 2:7 5986:2115\n\
        endpoint 2:7 if=1 alt=0 ep=81 bulk packet=512 interval=0\n",
    )
    .unwrap();
    assert!(complete);
    let (first, second) = text.split_once("Camera 2:7").unwrap();
    assert!(first.contains("Camera 1:7  USB 5986:2115"));
    assert!(first.contains("isochronous") && first.contains("MJPEG 640x480 fps=30,15"));
    assert!(second.contains("bulk") && second.contains("no recognized video modes"));
    assert!(second.contains("--camera BUS:SLOT --capture"));
    assert!(second.contains("--camera BUS:SLOT --preview"));
}

#[test]
fn partial_snapshot_preserves_usable_details() {
    let (text, complete) = report::render(
        b"cameras v1 count=2 omitted=1\n\
        camera 1:7 5986:2115\n\
        mode 1:7 if=1 YUY2 320x240 fps=5-30\n\
        incomplete 1:7\n",
    )
    .unwrap();
    assert!(!complete);
    assert!(text.contains("incomplete") && text.contains("1 of 2 cameras omitted"));
    assert!(text.contains("--capture photo.png") && !text.contains("photo.jpg"));
    assert!(text.contains("YUY2 320x240"));
}

#[test]
fn malformed_or_inconsistent_snapshot() {
    for bad in [
        "",
        "cameras v2 count=0 omitted=0\n",
        "cameras v1 count=0 omitted=0",
        "cameras v1 count=0 omitted=1\n",
        "cameras v1 count=1 omitted=0\n",
        "cameras v1 count=1 omitted=0\ncamera 1:7 5986:2115\nincomplete 2:7\n",
        "cameras v1 count=1 omitted=0\ncamera 1:7 5986:2115\nmode 2:7 if=1\n",
        "cameras v1 count=1 omitted=0\ncamera 1:7 5986:2115\x1b[2J\n",
    ] {
        assert!(report::render(bad.as_bytes()).is_none(), "{bad:?}");
    }
}

#[test]
fn from_uvc_input_to_terminal_including_short_reads() {
    // Synthetic camera with one 640x480 MJPEG mode. There is no image data.
    let mut raw = vec![9u8, 2, 0, 0, 1, 1, 0, 0x80, 25];
    raw.extend([9, 4, 1, 0, 1, 0x0e, 2, 0, 0]);
    raw.extend([14, 0x24, 1, 1, 55, 0, 0x81, 0, 1, 0, 0, 0, 1, 0]);
    raw.extend([11, 0x24, 6, 1, 1, 0, 1, 0, 0, 0, 0]);
    let mut frame = [0u8; 30];
    frame[..9].copy_from_slice(&[30, 0x24, 7, 1, 0, 128, 2, 224, 1]);
    frame[21..25].copy_from_slice(&333_333u32.to_le_bytes());
    frame[25] = 1;
    frame[26..].copy_from_slice(&333_333u32.to_le_bytes());
    raw.extend(frame);
    raw.extend([7, 5, 0x81, 2, 0, 2, 0]);
    let total = raw.len() as u16;
    raw[2..4].copy_from_slice(&total.to_le_bytes());

    let mut recognized = 0;
    for end in 0..=raw.len() {
        if let Some(camera) = corgos_usb::uvc::parse_config(&raw[..end]) {
            recognized += 1;
            let body = camera.report(2, 4, 0x1234, 0xabcd);
            let snapshot = cameras::snapshot(core::iter::once(body.as_str()));
            let (text, complete) = report::render(snapshot.as_bytes()).unwrap();
            assert_eq!(complete, end == raw.len(), "{end} bytes: {text}");
            if complete {
                assert!(text.contains("Camera 2:4  USB 1234:abcd"));
                assert!(text.contains("bulk packet=512"));
                assert!(text.contains("MJPEG 640x480 fps=30\n"));
            }
        } else {
            assert_ne!(end, raw.len());
        }
    }
    assert!(recognized > 1);
}
