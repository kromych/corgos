//! Synthetic UVC 1.0 profiles based on the advertised USB parameters in
//! kromych/slstk3400a-blink-rs@134f7cb and slstk3701a-blink-rs@0a204e1
//! (support/*usb*/src/video.rs). No board code or demo artwork is needed.

use super::*;
use corgos_abi::posix::{ENOSPC, EOPNOTSUPP};
use corgos_usb::xhci_hcd::{XhciEpConfig, EP_TYPE_BULK_IN, EP_TYPE_INTR_IN, EP_TYPE_ISOCH_IN};

#[derive(Clone, Copy)]
pub(super) struct Board {
    width: u16,
    height: u16,
    pub(super) packet: u16,
}

const HG322: Board = Board {
    width: 160,
    height: 120,
    packet: 512,
};
const GG11B: Board = Board {
    width: 320,
    height: 240,
    packet: 1023,
};
const TICKS: u32 = 2_000_000; // 5 fps in 100 ns units

impl Board {
    fn bytes(self) -> u32 {
        2 * u32::from(self.width) * u32::from(self.height)
    }

    fn descriptors(self) -> Vec<u8> {
        #[rustfmt::skip]
        let mut v = vec![
            9, 2, 167, 0, 2, 1, 0, 128, 50,
            8, 11, 0, 2, 14, 3, 0, 0, // IAD
            9, 4, 0, 0, 0, 14, 1, 0, 0,
            13, 36, 1, 0, 1, 39, 0, 0, 108, 220, 2, 1, 1,
            17, 36, 2, 1, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0,
            9, 36, 3, 2, 1, 1, 0, 1, 0,
            9, 4, 1, 0, 0, 14, 2, 0, 0, // VS alt 0
            14, 36, 1, 1, 77, 0, 129, 0, 2, 0, 0, 0, 1, 0,
            27, 36, 4, 1, 1,
        ];
        v.extend_from_slice(b"YUY2\0\0\x10\0\x80\0\0\xaa\0\x38\x9b\x71");
        v.extend_from_slice(&[16, 1, 0, 0, 0, 0, 30, 36, 5, 1, 0]);
        v.extend(self.width.to_le_bytes());
        v.extend(self.height.to_le_bytes());
        let bitrate = self.bytes() * 8 * 5;
        for value in [bitrate, bitrate, self.bytes(), TICKS] {
            v.extend(value.to_le_bytes());
        }
        v.push(1);
        v.extend(TICKS.to_le_bytes());
        v.extend_from_slice(&[6, 36, 13, 1, 1, 4]);
        v.extend_from_slice(&[9, 4, 1, 1, 1, 14, 2, 0, 0, 7, 5, 0x81, 5]);
        v.extend(self.packet.to_le_bytes());
        v.push(1);
        assert_eq!(v.len(), 167);
        v
    }

    pub(super) fn device(self) -> Device {
        let config = parse_config(&self.descriptors()).unwrap();
        let report = config.report_at_speed(1, 1, 0xcafe, 6, 1);
        assert!(report.contains(&format!("YUY2 {}x{} fps=5", self.width, self.height)));
        Device {
            slot_id: 1,
            speed: 1,
            camera: Some(capture::Camera {
                config,
                report,
                enabled: true,
                failures: 0,
                slow_start_logged: false,
            }),
        }
    }

    fn reply(self) -> [u8; 26] {
        let mut reply = [0; 26];
        reply[2..4].copy_from_slice(&[1, 1]);
        reply[4..8].copy_from_slice(&TICKS.to_le_bytes());
        reply[18..22].copy_from_slice(&self.bytes().to_le_bytes());
        reply[22..26].copy_from_slice(&u32::from(self.packet).to_le_bytes());
        reply
    }

    pub(super) fn control(self, s: UsbSetupPacket, data: &mut [u8]) {
        if s.w_length == 0 {
            return;
        }
        assert_eq!((s.w_index, s.w_length), (1, 26));
        let data = &mut data[..26];
        match (s.bm_request_type, s.b_request, s.w_value) {
            (0x21, 1, 256) => {
                assert_eq!(&data[..4], &[1, 0, 1, 1]);
                assert_eq!(&data[4..8], &TICKS.to_le_bytes());
            }
            (0xa1, 129, 256) => data.copy_from_slice(&self.reply()),
            (0x21, 1, 512) => assert_eq!(data, self.reply()),
            _ => panic!("unexpected UVC request"),
        }
    }
}

#[test]
fn full_speed_board_frames_cross_packet_and_pixel_pair_boundaries() {
    for board in [HG322, GG11B] {
        let mut backing = alloc_aligned_dma_backing(96);
        let mut h = XhciHost::with_board(&mut backing, true, Some(board));
        let baseline = h.arena.used_pages();
        let mut out = vec![0; BLK_PROC_MAX_BYTES];
        assert_eq!(
            h.request_as(0, false, &mut out, CAMERA_MJPEG).0,
            Err(-EOPNOTSUPP)
        );
        assert_eq!(h.request_as(0, false, &mut out, 2).0, Err(-EINVAL));
        assert!(h.controls.is_empty());
        let token = h.start(&mut out);
        assert_eq!(
            h.request_as(token, true, &mut out, CAMERA_MJPEG).0,
            Err(-ENODEV)
        );
        let ctx = h.hc.input_ctx.va + 4 * h.hc.ctx_stride;
        let mps = u32::from(board.packet);
        // SAFETY: DCI 3 occupies entry 4 inside the mock's mapped input context.
        let dw = |word: usize| unsafe { *(ctx as *const u32).add(word) };
        assert_eq!(dw(0), 3 << 16); // one millisecond
        assert_eq!(dw(1), (mps << 16) | (EP_TYPE_ISOCH_IN << 3));
        assert_eq!(dw(4), (mps << 16) | mps);
        assert!(h.hc.enqueue_video_in(1, 0, mps as usize + 1).is_err());
        h.packet(0, &[2, 0]); // idle
        h.packet(1, &[2, 2, 99, 100]); // partial first frame, no EOH bit
        h.advance();
        assert_eq!(h.request(token, false, &mut out).0, Err(-EAGAIN));
        let pixels: Vec<_> = (0..board.bytes()).map(|i| (i % 251) as u8).collect();
        let chunks = pixels.chunks(usize::from(board.packet) - 2);
        let count = chunks.len();
        for (i, chunk) in chunks.enumerate() {
            let mut packet = vec![2, if i + 1 == count { 3 } else { 1 }];
            packet.extend_from_slice(chunk);
            h.packet(i + 2, &packet);
            h.advance();
        }
        assert_eq!(
            h.controls.last(),
            Some(&UsbSetupPacket::set_interface(1, 0))
        );
        assert_eq!(h.arena.used_pages(), baseline);
        let (r, reply) = h.request(token, false, &mut out);
        r.unwrap();
        assert_eq!(
            &reply.words[..3],
            &[
                u64::from(board.bytes()),
                board.width.into(),
                board.height.into()
            ]
        );
        assert_eq!(&out[..pixels.len()], pixels.as_slice());
        let token = h.start(&mut out);
        h.request(token, true, &mut out).0.unwrap();
        h.advance();
        assert_eq!(h.arena.used_pages(), baseline);
        assert!(h.hc.slots[1].rings[3].is_none());
    }
}

#[test]
fn yuy2_requires_whole_rows_consistent_extents_and_exact_frame_boundaries() {
    let config = parse_config(&HG322.descriptors()).unwrap();
    for speed in [0, 2, 4, 5] {
        assert!(config.propose(speed, CAMERA_YUY2).is_err());
    }
    for board in [
        Board {
            width: 159,
            ..HG322
        }, // partial pixel pair
        Board {
            width: 640,
            height: 480,
            ..HG322
        }, // exceeds shared frame cap
        Board {
            packet: 1024,
            ..HG322
        }, // high-speed only
        Board {
            packet: 0x0a00,
            ..HG322
        }, // two transactions
    ] {
        let cfg = parse_config(&board.descriptors()).unwrap();
        assert!(cfg.propose(1, CAMERA_YUY2).is_err());
    }
    let mut raw = HG322.descriptors();
    let attr = raw.len() - 4;
    raw[attr] = 0x15; // feedback endpoint
    assert!(parse_config(&raw).unwrap().propose(1, CAMERA_YUY2).is_err());
    let plan = config.propose(1, CAMERA_YUY2).unwrap();
    let mut reply = HG322.reply();
    reply[18] ^= 1; // negotiated frame disagrees with the mode
    assert!(config.negotiated(plan, &reply).is_err());
    let mut frame = plan.new_frame();
    let mut payload = vec![0; HG322.bytes() as usize + 2];
    payload[0] = 2;
    payload[1] = 0x42; // UVC ERR, even an exact-sized frame must be dropped
    assert!(!frame.payload(&payload).unwrap());
    payload[1] = 1;
    assert!(!frame.payload(&payload).unwrap());
    assert!(frame.payload(&[2, 0]).unwrap()); // FID toggle without EOF
    payload.push(0);
    assert_eq!(frame.payload(&payload), Err(-ENOSPC));
}

#[test]
fn full_speed_isochronous_limits_interval_and_high_speed_hub_route() {
    use corgos_usb::xhci_hcd::SlotTopology;
    let mut backing = alloc_aligned_dma_backing(96);
    let mut h = XhciHost::new(&mut backing, true);
    let topo = SlotTopology::root(1, 3).child(1, true, 4, 1).unwrap();
    h.hc.submit_address_device_topo(2, topo, &mut h.arena)
        .unwrap();
    let ep = XhciEpConfig {
        dci: 3,
        ep_type: EP_TYPE_ISOCH_IN,
        max_packet_size: 512,
        max_burst: 0,
        interval: 3, // 4 ms, unlike interrupt endpoint bInterval
    };
    let baseline = h.arena.used_pages();
    for invalid in [
        XhciEpConfig {
            max_packet_size: 1024,
            ..ep
        },
        XhciEpConfig { max_burst: 1, ..ep },
        XhciEpConfig { dci: 2, ..ep },
        XhciEpConfig {
            ep_type: EP_TYPE_INTR_IN,
            ..ep
        },
        XhciEpConfig {
            ep_type: EP_TYPE_BULK_IN,
            ..ep
        },
        XhciEpConfig { interval: 0, ..ep },
    ] {
        assert!(h
            .hc
            .submit_video_endpoint(2, invalid, &mut h.arena)
            .is_err());
    }
    assert_eq!(h.arena.used_pages(), baseline);
    h.hc.submit_video_endpoint(2, ep, &mut h.arena).unwrap();
    let ctx = h.hc.input_ctx.va;
    let stride = h.hc.ctx_stride;
    // SAFETY: both slot and DCI 3 entries lie inside the fixture's input context.
    let dw =
        |entry: usize, word: usize| unsafe { *((ctx + entry * stride) as *const u32).add(word) };
    assert_eq!(dw(4, 0), 5 << 16);
    assert_eq!(dw(1, 2), (4 << 8) | 1);
    assert_ne!(dw(1, 0) & (1 << 25), 0);
    h.hc.submit_drop_video(2).unwrap();
    h.hc.reclaim_video_dma(2, &mut h.arena);
    assert_eq!(h.arena.used_pages(), baseline);
}
