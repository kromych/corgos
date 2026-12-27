//! Run the real xhcid snapshot state machine against the mock xHCI rings.
//! Only EP0 responses, command completions, clock and kernel IPC are simulated.

#[path = "../../../user/servers/src/bin/xhcid/capture.rs"]
mod capture;
#[path = "efm32.rs"]
mod efm32;

use super::{alloc_aligned_dma_backing, make_arena, MockXhciMmio, Trb, UsbSetupPacket};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{
    BLK_PROC_MAX_BYTES, CAMERA_MJPEG, CAMERA_YUY2, EAGAIN, EBUSY, EINVAL, EIO, ENODEV, ETIMEDOUT,
};
use corgos_usb::uvc::parse_config;
use corgos_usb::xhci_hcd::{
    DmaArena, DmaSlice, XhciController, XhciEvent, CC_SHORT_PACKET, CC_SUCCESS,
};
use std::{collections::VecDeque, println as uprintln};

mod sys {
    use super::BLK_PROC_MAX_BYTES;
    use corgos_abi::{cap::CapId, vm::VmPerms};
    use std::cell::Cell;
    thread_local! {
        pub static TIME: Cell<u64> = const {Cell::new(0)};
        static RNG: Cell<u64> = const {Cell::new(123)};
    }
    pub fn clock_ns() -> u64 {
        TIME.get()
    }
    pub fn random_word() -> u64 {
        RNG.set(RNG.get() + 1);
        RNG.get()
    }
    pub fn vm_map(_: CapId, cap: CapId, va: u64, _: VmPerms, pages: u64) -> Result<(), ()> {
        assert_eq!((cap, pages * 4096), (9, BLK_PROC_MAX_BYTES as u64));
        assert_ne!(va, 0);
        Ok(())
    }
    pub fn vm_unmap(_: CapId, _: u64, _: u64) -> Result<(), ()> {
        Ok(())
    }
}

struct Device {
    slot_id: u8,
    speed: u8,
    camera: Option<capture::Camera>,
}

struct XhciHost {
    bus_num: u8,
    online: bool,
    hotplug_follow_up: bool,
    devices: Vec<Device>,
    hc: XhciController<MockXhciMmio>,
    arena: DmaArena,
    pending: VecDeque<XhciEvent>,
    capture: Option<capture::Job>,
    controls: Vec<UsbSetupPacket>,
    fail_cmd: bool,
    short_probe: bool,
    isoch: bool,
    board: Option<efm32::Board>,
}

fn device(isoch: bool) -> Device {
    #[rustfmt::skip]
    let mut descriptors = vec![
        9, 2, 0, 0, 2, 1, 0, 0x80, 50,             // Configuration
        9, 4, 0, 0, 0, 14, 1, 0, 0,               // VideoControl
        13, 0x24, 1, 0x10, 1, 13, 0, 0, 0, 0, 0, 1, 1,
        9, 4, 1, 0, u8::from(!isoch), 14, 2, 0, 0, // VideoStreaming
        14, 0x24, 1, 1, 59, 0, 0x81, 0, 1, 0, 0, 0, 1, 0,
        11, 0x24, 6, 2, 1, 0, 1, 0, 0, 0, 0,       // MJPEG format 2
        34, 0x24, 7, 3, 0, 0x80, 2, 0xe0, 1,       // Frame 3, 640x480
    ];
    descriptors.extend_from_slice(&[0; 12]);
    descriptors.extend_from_slice(&333333u32.to_le_bytes());
    descriptors.push(2);
    descriptors.extend_from_slice(&333333u32.to_le_bytes());
    descriptors.extend_from_slice(&666666u32.to_le_bytes());
    if isoch {
        for (alt, packet) in [(1, 0x02), (2, 0x0c), (3, 0x14)] {
            descriptors
                .extend_from_slice(&[9, 4, 1, alt, 1, 14, 2, 0, 0, 7, 5, 0x81, 5, 0, packet, 1]);
        }
    } else {
        descriptors.extend_from_slice(&[7, 5, 0x81, 2, 0, 2, 0]);
    }
    let n = descriptors.len() as u16;
    descriptors[2..4].copy_from_slice(&n.to_le_bytes());
    let config = parse_config(&descriptors).unwrap();
    let report = config.report_at_speed(1, 1, 0x1234, 0x5678, 3);
    Device {
        slot_id: 1,
        speed: 3,
        camera: Some(capture::Camera {
            report,
            config,
            enabled: true,
            failures: 0,
        }),
    }
}

impl XhciHost {
    fn new(backing: &mut [u8], isoch: bool) -> Self {
        Self::with_board(backing, isoch, None)
    }

    fn with_board(backing: &mut [u8], isoch: bool, board: Option<efm32::Board>) -> Self {
        let mut arena = make_arena(backing, 96);
        let mut hc =
            XhciController::init(MockXhciMmio::new(isoch, 0, 4), &mut arena, |_| {}).unwrap();
        let dev = board.map_or_else(|| device(isoch), efm32::Board::device);
        hc.submit_address_device(1, 1, dev.speed, &mut arena)
            .unwrap();
        Self {
            bus_num: 1,
            online: true,
            hotplug_follow_up: false,
            devices: vec![dev],
            hc,
            arena,
            pending: VecDeque::new(),
            capture: None,
            controls: Vec::new(),
            fail_cmd: false,
            short_probe: false,
            isoch,
            board,
        }
    }

    fn check_slot_port(&self, id: u8) -> Result<(), i32> {
        if id == 1 && self.online {
            Ok(())
        } else {
            Err(-ENODEV)
        }
    }

    fn control_xfer_timeout(
        &mut self,
        _: u8,
        s: UsbSetupPacket,
        data: &mut [u8],
        _: u64,
    ) -> Result<usize, i32> {
        self.controls.push(s);
        if let Some(board) = self.board {
            board.control(s, data);
        } else if s.w_length > 0 {
            assert_eq!((s.w_index, s.w_length), (1, 34));
            assert_eq!(&data[..4], &[1, 0, 2, 3]);
            assert_eq!(&data[4..8], &666666u32.to_le_bytes());
            if s.b_request == 0x81 {
                data[18..22].copy_from_slice(&614400u32.to_le_bytes());
                let payload = if self.isoch { 1700u32 } else { 16384 };
                data[22..26].copy_from_slice(&payload.to_le_bytes());
                if self.short_probe {
                    return Ok(26);
                }
            }
        }
        Ok(s.w_length as usize)
    }

    fn wait_cmd(&self, _: u64, _: u64) -> Result<(u8, u8), i32> {
        if self.fail_cmd {
            Err(-ETIMEDOUT)
        } else {
            Ok((1, CC_SUCCESS))
        }
    }

    fn request(&mut self, token: u64, cancel: bool, out: &mut [u8]) -> (Result<(), i32>, IpcMsg) {
        let format = if self.board.is_some() {
            CAMERA_YUY2
        } else {
            CAMERA_MJPEG
        };
        self.request_as(token, cancel, out, format)
    }

    fn request_as(
        &mut self,
        token: u64,
        cancel: bool,
        out: &mut [u8],
        format: u64,
    ) -> (Result<(), i32>, IpcMsg) {
        assert_eq!(out.len(), BLK_PROC_MAX_BYTES);
        let msg = IpcMsg {
            cap_count: 1,
            caps: [9, 0, 0, 0],
            words: [
                0,
                0,
                token,
                cancel as u64,
                sys::clock_ns() + 500_000_000,
                format,
            ],
            ..IpcMsg::default()
        };
        let mut reply = IpcMsg::default();
        let res = capture::request(
            std::slice::from_mut(self),
            &msg,
            &mut reply,
            out.as_mut_ptr() as u64,
        );
        (res, reply)
    }

    fn advance(&mut self) {
        capture::advance(std::slice::from_mut(self));
    }

    fn start(&mut self, out: &mut [u8]) -> u64 {
        assert!(self.devices[0].camera.as_ref().unwrap().report.contains(
            if self.board.is_some() {
                "speed=12M bcdUVC=0100"
            } else {
                "speed=480M bcdUVC=0110"
            }
        ));
        self.controls.clear();
        let (r, reply) = self.request(0, false, out);
        assert_eq!(r, Err(-EAGAIN));
        assert_ne!(reply.words[1], 0);
        for _ in 0..5 {
            self.advance();
        }
        let controls: Vec<_> = self
            .controls
            .iter()
            .map(|s| (s.b_request, s.w_value))
            .collect();
        assert_eq!(&controls[..3], &[(1, 256), (0x81, 256), (1, 512)]);
        if self.isoch {
            let alt = if self.board.is_some() { 1 } else { 2 };
            assert_eq!(self.controls[3], UsbSetupPacket::set_interface(1, alt));
        }
        reply.words[1]
    }

    fn packet(&mut self, index: usize, payload: &[u8]) {
        let ring = self.hc.slots[1].rings[3].unwrap();
        assert!(index < ring.enq);
        // SAFETY: ring is a 4 KiB page allocated in the fixture, index was posted.
        let trb = unsafe { *(ring.va as *const Trb).add(index) };
        let len = self
            .board
            .map_or(if self.isoch { 2048 } else { 16384 }, |b| {
                u32::from(b.packet)
            });
        assert_eq!(trb.status, len);
        assert_eq!((trb.control >> 10) & 63, if self.isoch { 5 } else { 1 });
        assert_eq!(trb.control >> 31, u32::from(self.isoch));
        assert!(payload.len() <= len as usize);
        // SAFETY: test arena maps physical addresses identically to virtual addresses.
        // The posted TD owns a full len-byte buffer and the fixture is single-threaded.
        unsafe {
            std::ptr::copy_nonoverlapping(payload.as_ptr(), trb.param as *mut u8, payload.len());
        }
        self.pending.push_back(XhciEvent::Transfer {
            slot_id: 1,
            dci: 3,
            cc: if payload.len() == len as usize {
                CC_SUCCESS
            } else {
                CC_SHORT_PACKET
            },
            trb_pa: ring.pa + index as u64 * 16,
            residual: len - payload.len() as u32,
        });
    }
}

#[test]
fn short_probe_never_commits_or_arms_the_camera() {
    let mut backing = alloc_aligned_dma_backing(96);
    let mut h = XhciHost::new(&mut backing, true);
    h.short_probe = true;
    let baseline = h.arena.used_pages();
    let mut out = vec![0; BLK_PROC_MAX_BYTES];
    let (result, reply) = h.request(0, false, &mut out);
    assert_eq!(result, Err(-EAGAIN));
    h.advance(); // SET_CUR
    h.advance(); // GET_CUR returns only 26 of 34 requested bytes
    assert_eq!(h.request(reply.words[1], false, &mut out).0, Err(-EIO));
    assert_eq!(h.controls.len(), 2);
    assert_eq!(h.arena.used_pages(), baseline);
}

#[test]
fn capture_drives_both_transports_preserves_unrelated_events_and_restarts() {
    for iso in [true, false] {
        let mut backing = alloc_aligned_dma_backing(96);
        let mut h = XhciHost::new(&mut backing, iso);
        let baseline = h.arena.used_pages();
        let mut out = vec![0; BLK_PROC_MAX_BYTES];
        for _ in 0..20 {
            let token = h.start(&mut out);
            assert_eq!(h.request(0, false, &mut out).0, Err(-EBUSY));
            assert_eq!(h.request(token + 1, false, &mut out).0, Err(-ENODEV));
            h.pending
                .push_back(XhciEvent::PortChange { port_id: 2, cc: 1 });
            h.packet(0, &[2, 0x80, 0xff, 0xd8, 1]);
            h.advance();
            assert_eq!(h.request(token, false, &mut out).0, Err(-EAGAIN));
            h.packet(1, &[2, 0x82, 2, 0xff, 0xd9]);
            h.advance();
            assert_eq!(
                h.pending.pop_front(),
                Some(XhciEvent::PortChange { port_id: 2, cc: 1 })
            );
            assert_eq!(h.arena.used_pages(), baseline);
            let idle = if iso {
                UsbSetupPacket::set_interface(1, 0)
            } else {
                UsbSetupPacket::clear_endpoint_halt(0x81)
            };
            assert_eq!(h.controls.last(), Some(&idle));
            let (r, reply) = h.request(token, false, &mut out);
            r.unwrap();
            assert_eq!(&reply.words[..3], &[6, 640, 480]);
            assert_eq!(&out[..6], &[0xff, 0xd8, 1, 2, 0xff, 0xd9]);
            assert_eq!(h.request(token, false, &mut out).0, Err(-ENODEV));
        }
    }
}

#[test]
fn capture_rejects_ambiguity_expires_and_quarantines_failed_drop() {
    let mut backing = alloc_aligned_dma_backing(96);
    let mut h = XhciHost::new(&mut backing, true);
    let baseline = h.arena.used_pages();
    let mut out = vec![0; BLK_PROC_MAX_BYTES];
    h.devices.push(device(false));
    assert_eq!(h.request(0, false, &mut out).0, Err(-EINVAL));
    h.devices.pop();
    let token = h.start(&mut out);
    h.request(token, true, &mut out).0.unwrap();
    h.advance();
    assert!(h.capture.is_none());
    assert_eq!(h.arena.used_pages(), baseline);
    let token = h.start(&mut out);
    sys::TIME.set(sys::clock_ns() + 3_000_000_000);
    h.advance();
    assert_eq!(h.request(token, false, &mut out).0, Err(-ETIMEDOUT));
    assert_eq!(h.arena.used_pages(), baseline);
    let token = h.start(&mut out);
    h.packet(1, &[2, 0x82, 0xff, 0xd8, 0xff, 0xd9]); // stale / out-of-order
    h.advance();
    assert_eq!(h.request(token, false, &mut out).0, Err(-EIO));
    assert_eq!(h.arena.used_pages(), baseline);
    let token = h.start(&mut out);
    h.packet(0, &[2, 0x82, 0xff, 0xd8, 0xff, 0xd9]);
    h.fail_cmd = true;
    h.advance();
    assert_eq!(h.request(token, false, &mut out).0, Err(-EIO));
    assert!(h.arena.used_pages() > baseline);
    assert!(out.iter().all(|&b| b == 0));
    h.hc.reclaim_slot_dma(1, &mut h.arena);
    assert_eq!(h.arena.used_pages(), baseline - 2);
}

#[test]
fn high_bandwidth_isoch_preserves_composite_interface_and_expires_unclaimed_frame() {
    use corgos_usb::xhci_hcd::{XhciEpConfig, EP_TYPE_INTR_IN, EP_TYPE_ISOCH_IN};
    let mut backing = alloc_aligned_dma_backing(96);
    let mut h = XhciHost::new(&mut backing, true);
    let hid = XhciEpConfig {
        dci: 7,
        ep_type: EP_TYPE_INTR_IN,
        max_packet_size: 8,
        max_burst: 0,
        interval: 4,
    };
    h.hc.submit_configure_endpoints(1, &[hid], &mut h.arena)
        .unwrap();
    let hid_ring = h.hc.slots[1].rings[7].unwrap().pa;
    let baseline = h.arena.used_pages();
    let mut out = vec![0; BLK_PROC_MAX_BYTES];
    let token = h.start(&mut out);
    let ctx = h.hc.input_ctx.va;
    let stride = h.hc.ctx_stride;
    // SAFETY: all examined dwords are inside the mock controller's mapped input context.
    let dw =
        |entry: usize, word: usize| unsafe { *((ctx + entry * stride) as *const u32).add(word) };
    assert_eq!(dw(1, 0) >> 27, 7); // preserve the higher-numbered HID endpoint
    assert_eq!(dw(4, 1), (1024 << 16) | (1 << 8) | (EP_TYPE_ISOCH_IN << 3));
    assert_eq!(dw(4, 4), (2048 << 16) | 2048);
    assert!(h.hc.enqueue_video_in(1, 65535, 2048).is_err());
    assert!(h.hc.enqueue_video_in(1, usize::MAX, 2048).is_err());
    h.packet(0, &[2, 0x82, 0xff, 0xd8, 0xff, 0xd9]);
    h.advance();
    assert_eq!((dw(0, 0), dw(0, 1), dw(1, 0) >> 27), (1 << 3, 1, 7));
    assert_eq!(h.hc.slots[1].rings[7].unwrap().pa, hid_ring);
    assert_eq!(h.arena.used_pages(), baseline);
    sys::TIME.set(sys::clock_ns() + 1_000_000_001);
    h.advance();
    assert_eq!(h.request(token, false, &mut out).0, Err(-ENODEV));
    assert!(out.iter().all(|&b| b == 0));
}
