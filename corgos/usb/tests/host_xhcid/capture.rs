//! Run the real xhcid snapshot state machine against the mock xHCI rings.
//! Only EP0 responses, command completions, clock and kernel IPC are simulated.

#[path = "../../../user/servers/src/bin/xhcid/capture.rs"]
mod capture;
#[path = "efm32.rs"]
mod efm32;
#[path = "../../../user/servers/src/bin/xhcid/events.rs"]
mod events;

use super::{alloc_aligned_dma_backing, make_arena, MockXhciMmio, Trb, UsbSetupPacket};
use corgos_abi::ipc::IpcMsg;
use corgos_abi::posix::{
    CameraLease, BLK_PROC_MAX_BYTES, CAMERA_MJPEG, CAMERA_MJPEG_STREAM, CAMERA_YUY2, EAGAIN, EBUSY, EINVAL, EIO, ENODEV, ETIMEDOUT,
};
use corgos_usb::uvc::parse_config;
use corgos_usb::xhci_hcd::{
    DmaArena, DmaSlice, XhciController, XhciEvent, CC_SHORT_PACKET, CC_STALL, CC_SUCCESS,
    TRB_TYPE_CONFIGURE_EP, TRB_TYPE_STOP_EP,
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
    live: bool,
    delay_activation: bool,
    active_status: Option<u64>,
    recoveries: Vec<bool>,
    stops: usize,
    stuck_endpoint: bool,
    disconnected: bool,
    isoch: bool,
    board: Option<efm32::Board>,
}

fn device(isoch: bool) -> Device {
    let version = if isoch { 0x50 } else { 0x10 };
    let frame_len = if isoch { 30 } else { 34 };
    #[rustfmt::skip]
    let mut descriptors = vec![
        9, 2, 0, 0, 2, 1, 0, 0x80, 50,             // Configuration
        9, 4, 0, 0, 0, 14, 1, 0, 0,               // VideoControl
        13, 0x24, 1, version, 1, 13, 0, 0, 0, 0, 0, 1, 1,
        9, 4, 1, 0, u8::from(!isoch), 14, 2, 0, 0, // VideoStreaming
        14, 0x24, 1, 1, 25 + frame_len, 0, 0x81, 0, 1, 0, 0, 0, 1, 0,
        11, 0x24, 6, 2, 1, 0, 1, 0, 0, 0, 0,       // MJPEG format 2
        frame_len, 0x24, 7, 3, 0, 0x80, 2, 0xe0, 1, // Frame 3, 640x480
    ];
    descriptors.extend_from_slice(&[0; 12]);
    descriptors.extend_from_slice(&333333u32.to_le_bytes());
    descriptors.push(if isoch { 1 } else { 2 });
    descriptors.extend_from_slice(&333333u32.to_le_bytes());
    if isoch {
        // Model the XPS 9370 Realtek 0bda:58f4 high-speed endpoint at 30 fps.
        for (alt, size, transactions) in [
            (1, 1024u16, 1),
            (2, 576, 2),
            (3, 930, 2),
            (4, 1024, 2),
            (5, 746, 3),
            (6, 938, 3),
            (7, 1024, 3),
        ] {
            let [lo, hi] = (size | ((transactions - 1) << 11)).to_le_bytes();
            descriptors
                .extend_from_slice(&[9, 4, 1, alt, 1, 14, 2, 0, 0, 7, 5, 0x81, 5, lo, hi, 1]);
        }
    } else {
        descriptors.extend_from_slice(&666666u32.to_le_bytes());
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
            slow_start_logged: false,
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
            XhciController::init(MockXhciMmio::new(!isoch, 0, 4), &mut arena, |_| {}).unwrap();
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
            live: false,
            delay_activation: false,
            active_status: None,
            recoveries: Vec::new(),
            stops: 0,
            stuck_endpoint: false,
            disconnected: false,
            isoch,
            board,
        }
    }

    fn check_slot_port(&self, id: u8) -> Result<(), i32> {
        if id == 1 && self.online && !self.disconnected {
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
        assert!(self.active_status.is_none(), "control reused a busy EP0");
        self.hc.submit_control(1, s, 0).unwrap();
        self.controls.push(s);
        if let Some(board) = self.board {
            board.control(s, data);
        } else if s.w_length > 0 {
            assert_eq!(
                (s.w_index, s.w_length),
                (1, if self.isoch { 48 } else { 34 })
            );
            assert_eq!(&data[..4], &[1, 0, 2, 3]);
            let ticks: u32 = if self.isoch || self.live { 333333 } else { 666666 };
            assert_eq!(&data[4..8], &ticks.to_le_bytes());
            if s.b_request == 0x81 {
                data[18..22].copy_from_slice(&614400u32.to_le_bytes());
                let payload = if self.isoch { 1900u32 } else { 16384 };
                data[22..26].copy_from_slice(&payload.to_le_bytes());
                if self.short_probe {
                    return Ok(26);
                }
            }
        }
        Ok(s.w_length as usize)
    }

    fn submit_camera_alt(&mut self, slot: u8, interface: u8, alt: u8) -> Result<u64, i32> {
        assert!(self.active_status.is_none());
        let setup = UsbSetupPacket::set_interface(interface, alt);
        self.controls.push(setup);
        let pa = self.hc.submit_control(slot, setup, 0)?;
        self.active_status = Some(pa);
        if !self.delay_activation {
            self.complete(pa, CC_SUCCESS);
        }
        Ok(pa)
    }

    fn complete(&mut self, pa: u64, cc: u8) {
        events::queue_event(
            &mut self.pending,
            &mut 0,
            XhciEvent::Transfer {
                slot_id: 1,
                dci: 1,
                trb_pa: pa,
                cc,
                residual: 0,
            },
        );
    }

    fn wait_control_xfer(
        &mut self,
        slot: u8,
        pa: u64,
        data: bool,
        timeout: u64,
    ) -> Result<(u8, u32), i32> {
        assert_eq!((Some(pa), data, timeout), (self.active_status, false, 0));
        let result = events::ControlCompletion::new(pa, data).take(slot, &mut self.pending);
        if result == Some((CC_SUCCESS, 0)) {
            self.active_status = None;
        }
        result.ok_or(-ETIMEDOUT)
    }

    fn recover_ep0(&mut self, slot: u8, stop: bool, data: bool) {
        assert_eq!((slot, data), (1, false));
        assert!(self.active_status.take().is_some());
        self.recoveries.push(stop);
        if stop {
            self.hc.submit_stop_endpoint(1, 1);
        } else {
            self.hc.submit_reset_endpoint(1, 1);
        }
        self.hc.submit_set_tr_deq(1, 1).unwrap();
    }

    fn wait_cmd(&mut self, pa: u64, _: u64) -> Result<(u8, u8), i32> {
        if self.fail_cmd {
            return Err(-ETIMEDOUT);
        }
        let base = self.hc.cmd_ring.pa;
        assert!((base..=base + 4096 - 16).contains(&pa) && pa.is_multiple_of(16));
        // SAFETY: the mock arena is identity-mapped and pa addresses one command TRB.
        let command = unsafe { *(pa as *const Trb) };
        let offset = 3 * self.hc.ctx_stride;
        let dev = self.hc.slots[1].dev_ctx;
        assert!(offset + 4 <= dev.len);
        let state = (dev.va + offset) as *mut u32;
        match command.control >> 10 & 63 {
            TRB_TYPE_CONFIGURE_EP => {
                // SAFETY: the first input context word holds the Drop mask.
                let drop = unsafe { *(self.hc.input_ctx.va as *const u32) } != 0;
                if !drop || !self.stuck_endpoint {
                    // SAFETY: the checked output-context offset is DCI 3's first dword.
                    unsafe { *state = u32::from(!drop) };
                }
            }
            TRB_TYPE_STOP_EP => {
                assert_eq!(command.control >> 16 & 31, 3);
                // SAFETY: the output-context offset is checked above.
                unsafe { *state = 3 };
                self.stops += 1;
                self.pending.push_back(XhciEvent::Transfer {
                    slot_id: 1,
                    dci: 3,
                    trb_pa: self.hc.slots[1].rings[3].unwrap().pa,
                    cc: 26,
                    residual: 0, // Stopped, must not survive ring reuse
                });
            }
            _ => panic!("unexpected command"),
        }
        Ok((1, CC_SUCCESS))
    }

    fn request(&mut self, token: u64, cancel: bool, out: &mut [u8]) -> (Result<(), i32>, IpcMsg) {
        let format = if self.live {
            CAMERA_MJPEG_STREAM
        } else if self.board.is_some() {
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
            } else if self.isoch {
                "speed=480M bcdUVC=0150"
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
        if self.isoch && !self.delay_activation {
            self.advance();
        }
        let controls: Vec<_> = self
            .controls
            .iter()
            .map(|s| (s.b_request, s.w_value))
            .collect();
        assert_eq!(&controls[..3], &[(1, 256), (0x81, 256), (1, 512)]);
        if self.isoch {
            let alt = if self.board.is_some() { 1 } else { 4 };
            assert_eq!(self.controls[3], UsbSetupPacket::set_interface(1, alt));
        }
        reply.words[1]
    }

    fn packet(&mut self, index: usize, payload: &[u8]) {
        let ring = self.hc.slots[1].rings[3].unwrap();
        if self.live {
            let count = if self.isoch { 64 } else { 8 };
            assert!(index < 255 && (1..=count).contains(&((ring.enq + 255 - index) % 255)));
        } else {
            assert!(index < ring.enq);
        }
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
fn sustained_capture_reposts_across_ring_wrap_without_restarting() {
    for iso in [true, false] {
        let mut backing = alloc_aligned_dma_backing(96);
        let mut h = XhciHost::new(&mut backing, iso);
        h.live = true;
        let baseline = h.arena.used_pages();
        let mut out = vec![0; BLK_PROC_MAX_BYTES];
        let token = h.start(&mut out);
        let pages = h.arena.used_pages();
        let controls = h.controls.len();
        assert_eq!(h.request_as(token, false, &mut out, CAMERA_MJPEG).0, Err(-ENODEV));
        for i in 0..900 {
            let fid = (i & 1) as u8;
            h.packet(2 * i % 255, &[2, fid, 0xff, 0xd8, i as u8]);
            h.packet((2 * i + 1) % 255, &[2, fid | 2, 0xff, 0xd9]);
            h.advance();
            assert_eq!(h.controls.len(), controls);
            assert_eq!(h.arena.used_pages(), pages);
            assert_eq!(h.stops, 0);
            // A slow consumer should see only the newest complete image.
            if i % 3 == 2 {
                let (r, reply) = h.request(token, false, &mut out);
                r.unwrap();
                assert_eq!(&reply.words[..3], &[5, 640, 480]);
                assert_eq!(&out[..5], &[0xff, 0xd8, i as u8, 0xff, 0xd9]);
                assert_eq!(h.request(token, false, &mut out).0, Err(-EAGAIN));
            }
            sys::TIME.set(sys::clock_ns() + 33_333_333);
        }
        h.request(token, true, &mut out).0.unwrap();
        h.advance();
        assert_eq!(h.stops, 1);
        assert!(h.capture.is_none());
        assert_eq!(h.arena.used_pages(), baseline);
    }
}

#[test]
fn stalled_stream_expires_even_with_an_unclaimed_frame() {
    let mut backing = alloc_aligned_dma_backing(96);
    let mut h = XhciHost::new(&mut backing, true);
    h.live = true;
    let baseline = h.arena.used_pages();
    let mut out = vec![0; BLK_PROC_MAX_BYTES];
    let token = h.start(&mut out);
    h.packet(0, &[2, 2, 0xff, 0xd8, 1, 0xff, 0xd9]);
    h.advance();
    sys::TIME.set(sys::clock_ns() + CameraLease::IDLE_NS);
    h.advance();
    assert_eq!(h.request(token, false, &mut out).0, Err(-ETIMEDOUT));
    assert!(out.iter().all(|&b| b == 0));
    assert_eq!(h.stops, 1);
    assert_eq!(h.arena.used_pages(), baseline);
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
    h.advance(); // GET_CUR returns only 26 of 48 requested bytes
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
        assert_eq!(h.stops, 20);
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

#[test]
fn delayed_second_activation_reuses_ring_only_after_a_matching_status() {
    let mut backing = alloc_aligned_dma_backing(96);
    let mut h = XhciHost::new(&mut backing, true);
    let baseline = h.arena.used_pages();
    let mut out = vec![0; BLK_PROC_MAX_BYTES];
    // Exercise EP0 wraparound and repeated reuse of the same video DMA.
    for i in 0..24 {
        h.delay_activation = i != 0;
        let token = h.start(&mut out);
        if i != 0 {
            let pa = h.active_status.unwrap();
            assert!(h.capture.as_ref().unwrap().owns_ep0(1));
            assert!(!h.capture.as_ref().unwrap().owns_ep0(2));
            // As in service_host_events, finish the synchronous configure pass.
            h.hotplug_follow_up = events::service_batch(|| false);
            sys::TIME.set(sys::clock_ns() + 180_000_000);
            let wait = capture::advance(std::slice::from_mut(&mut h));
            assert_eq!(events::wait_timeout(wait, h.hotplug_follow_up), 20_000_000);
            assert_eq!(h.hc.slots[1].rings[3].unwrap().enq, 0);
            assert_eq!(h.request(token, false, &mut out).0, Err(-EAGAIN));
            // No new IRQ. Another waiter drained the status into pending.
            h.complete(pa, CC_SUCCESS);
            h.advance();
            assert!(!h.capture.as_ref().unwrap().owns_ep0(1));
        }
        h.packet(0, &[2, 0x82, 0xff, 0xd8, i, 0xff, 0xd9]);
        h.advance();
        assert_eq!(h.request(token, false, &mut out).0, Ok(()));
        assert_eq!(out[2], i);
        assert_eq!(h.hc.endpoint_state(1, 3), 0);
        assert_eq!(h.arena.used_pages(), baseline);
        assert!(h.pending.is_empty());
    }
    assert!(h.recoveries.is_empty());
    assert_eq!(h.stops, 24);
    assert!(h.devices[0].camera.as_ref().unwrap().slow_start_logged);
}

#[test]
fn timeout_retires_ep0_and_late_status_cannot_start_the_next_capture() {
    let mut backing = alloc_aligned_dma_backing(96);
    let mut h = XhciHost::new(&mut backing, true);
    let baseline = h.arena.used_pages();
    let mut out = vec![0; BLK_PROC_MAX_BYTES];
    h.delay_activation = true;
    let token = h.start(&mut out);
    let old = h.active_status.unwrap();
    sys::TIME.set(999_999_999);
    assert_eq!(capture::advance(std::slice::from_mut(&mut h)), Some(1));
    sys::TIME.set(1_000_000_000);
    h.advance();
    assert_eq!(h.request(token, false, &mut out).0, Err(-ETIMEDOUT));
    assert_eq!(h.recoveries, [true]);
    assert_eq!(
        h.controls.last(),
        Some(&UsbSetupPacket::set_interface(1, 0))
    );
    assert_eq!(h.arena.used_pages(), baseline);
    let token = h.start(&mut out);
    let new = h.active_status.unwrap();
    assert_ne!(old, new);
    h.complete(old, CC_SUCCESS);
    h.advance();
    assert_eq!(h.hc.slots[1].rings[3].unwrap().enq, 0);
    h.complete(new, CC_SUCCESS);
    h.advance();
    h.packet(0, &[2, 0x82, 0xff, 0xd8, 0xff, 0xd9]);
    h.advance();
    assert_eq!(h.request(token, false, &mut out).0, Ok(()));
    assert_eq!(h.arena.used_pages(), baseline);
}

#[test]
fn pending_activation_cancellation_deadline_disconnect_and_stall_never_arm_video() {
    for case in [
        "cancel",
        "cancel_ready",
        "activation_ready_at_limit",
        "deadline_ready",
        "disconnect",
        "stall",
    ] {
        let mut backing = alloc_aligned_dma_backing(96);
        let mut h = XhciHost::new(&mut backing, true);
        let baseline = h.arena.used_pages();
        let mut out = vec![0; BLK_PROC_MAX_BYTES];
        h.delay_activation = true;
        let token = h.start(&mut out);
        let status = h.active_status.unwrap();
        let ring = h.hc.slots[1].rings[3].unwrap();
        match case {
            "cancel" | "cancel_ready" => {
                if case == "cancel_ready" {
                    h.complete(status, CC_SUCCESS);
                }
                h.request(token, true, &mut out).0.unwrap();
            }
            "activation_ready_at_limit" => {
                sys::TIME.set(sys::clock_ns() + 1_000_000_000);
                h.complete(status, CC_SUCCESS);
            }
            "deadline_ready" => {
                sys::TIME.set(sys::clock_ns() + 3_000_000_000);
                h.complete(status, CC_SUCCESS);
            }
            "disconnect" => h.disconnected = true,
            "stall" => h.complete(status, CC_STALL),
            _ => unreachable!(),
        }
        h.advance();
        if case.starts_with("cancel") {
            assert!(h.capture.is_none());
        } else {
            let expected = match case {
                "activation_ready_at_limit" | "deadline_ready" => -ETIMEDOUT,
                "stall" => -EIO,
                _ => -ENODEV,
            };
            assert_eq!(h.request(token, false, &mut out).0, Err(expected));
        }
        assert!(h.active_status.is_none());
        assert_eq!(
            h.recoveries.as_slice(),
            match case {
                "cancel" | "disconnect" => &[true][..],
                "stall" => &[false][..],
                _ => &[][..],
            }
        );
        // SAFETY: the backing vector still owns the mocked DMA page and
        // no further allocation has occurred. A posted TRB writes control.
        assert_eq!(unsafe { (*(ring.va as *const Trb)).control }, 0);
        assert_eq!(h.arena.used_pages(), baseline);
        assert!(out.iter().all(|&b| b == 0));
    }
}

#[test]
fn matching_drop_with_still_enabled_endpoint_does_not_recycle_dma() {
    let mut backing = alloc_aligned_dma_backing(96);
    let mut h = XhciHost::new(&mut backing, true);
    let baseline = h.arena.used_pages();
    let mut out = vec![0; BLK_PROC_MAX_BYTES];
    let token = h.start(&mut out);
    h.stuck_endpoint = true;
    h.packet(0, &[2, 0x82, 0xff, 0xd8, 0xff, 0xd9]);
    h.advance();
    assert_eq!(h.request(token, false, &mut out).0, Err(-EIO));
    assert_eq!(h.hc.endpoint_state(1, 3), 3);
    assert!(h.hc.slots[1].rings[3].is_some());
    assert!(h.arena.used_pages() > baseline);
    assert!(out.iter().all(|&b| b == 0));
}
