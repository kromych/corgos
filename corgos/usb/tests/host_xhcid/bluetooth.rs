//! Real xhcid transport and xHCI rings. Simulate only IPC, time, controller
//! completions and descriptors. These are representative USB 2 shapes,
//! not descriptor captures or evidence of either machine's firmware version.

#[path = "../../../user/servers/src/bin/xhcid/bluetooth.rs"]
mod bluetooth;
#[path = "../../../user/servers/src/bin/xhcid/bt_io.rs"]
mod bt_io;
use super::events;

use super::{alloc_aligned_dma_backing, make_arena, MockXhciMmio, Trb};
use corgos_abi::{
    bt_usb as wire,
    ipc::IpcMsg,
    posix::{EAGAIN, EBUSY, EINVAL, EIO, ENODEV, ETIMEDOUT},
};
use corgos_usb::{
    bt_hci::{classify, Ports},
    descriptors::UsbDeviceDescriptor,
    xhci_hcd::{
        DmaArena, XhciController, XhciEvent, CC_SHORT_PACKET, CC_STALL, CC_SUCCESS, PAGE_TRBS,
    },
};
use std::collections::VecDeque;

mod sys {
    use super::{wire, IpcMsg};
    use corgos_abi::{cap::CapId, vm::VmPerms};
    use std::cell::Cell;
    thread_local! {
        pub static TIME: Cell<u64> = const {Cell::new(0)};
        pub static IPC: Cell<Option<IpcMsg>> = const {Cell::new(None)};
        pub static MAPPED: Cell<bool> = const {Cell::new(false)};
        pub static DELETED: Cell<usize> = const {Cell::new(0)};
    }
    pub fn clock_ns() -> u64 {
        TIME.get()
    }
    pub fn ipc_try_recv(ep: CapId) -> Result<(IpcMsg, CapId), ()> {
        assert_eq!(ep, wire::SLOT);
        Ok((IPC.take().unwrap(), 32))
    }
    pub fn ipc_reply(cap: CapId, msg: &IpcMsg) -> Result<(), ()> {
        assert_eq!(cap, 32);
        assert!(!MAPPED.get());
        IPC.set(Some(*msg));
        Ok(())
    }
    pub fn cap_delete(cap: CapId) -> Result<(), ()> {
        assert_eq!(cap, 9);
        DELETED.set(DELETED.get() + 1);
        Ok(())
    }
    pub fn vm_map(_: CapId, frame: CapId, _: u64, _: VmPerms, pages: u64) -> Result<(), ()> {
        assert_eq!((frame, pages), (9, 1));
        assert!(!MAPPED.replace(true));
        Ok(())
    }
    pub fn vm_unmap(_: CapId, _: u64, pages: u64) -> Result<(), ()> {
        assert_eq!(pages, 1);
        assert!(MAPPED.replace(false));
        Ok(())
    }
}

const X1: (u16, u16) = (0x8087, 0x0a2b);
const DELL: (u16, u16) = (0x0489, 0xe0a2);
const RESET: &[u8] = &[3, 12, 0];
const ACL: &[u8] = &[1, 32, 2, 0, 0xaa, 0xbb];

fn descriptors(id: (u16, u16)) -> (UsbDeviceDescriptor, Vec<u8>) {
    let dev = UsbDeviceDescriptor {
        id_vendor: id.0,
        id_product: id.1,
        b_device_class: 0xe0,
        b_device_sub_class: 1,
        b_device_protocol: 1,
        b_max_packet_size0: 64,
        ..Default::default()
    };
    let event_size = if id == X1 { 64 } else { 16 };
    #[rustfmt::skip]
    let mut raw=vec![
        9,2,0,0,2,1,0,0xe0,50,
        9,4,0,0,3,0xe0,1,1,0,
        7,5,0x81,3,event_size,0,1,
        7,5,0x82,2,64,0,0,
        7,5,0x02,2,64,0,0,
        9,4,1,0,2,0xe0,1,1,0,
        7,5,0x83,1,0,0,1,
        7,5,0x03,1,0,0,1,
        9,4,1,1,2,0xe0,1,1,0,
        7,5,0x83,1,9,0,1,
        7,5,0x03,1,9,0,1,
    ];
    if id == DELL {
        raw[25..39].rotate_left(7);
    }
    raw[2] = raw.len() as u8;
    (dev, raw)
}

#[test]
fn validate_alt_zero_ep0_interrupt_and_both_bulk_directions() {
    let (mut dev, mut raw) = descriptors(X1);
    let ports = classify(&dev, &raw, 1).unwrap();
    assert_eq!(ports.mask(), (1 << 3) | (1 << 4) | (1 << 5));
    let setup = ports.command(RESET).unwrap();
    assert_eq!(setup.to_u64_le(), (3 << 48) | 0x20);
    for cut in 0..raw.len() {
        assert_eq!(classify(&dev, &raw[..cut], 1), None);
    }
    for (i, value) in [
        (5, 0),
        (12, 1),
        (13, 2),
        (14, 3),
        (15, 2),
        (16, 2),
        (20, 0x80),
        (20, 0xf1),
        (20, 0x82),
        (20, 1),
        (21, 2),
        (22, 0),
        (24, 0),
        (27, 2),
        (29, 63),
        (30, 8),
        (35, 3),
        (50, 0x81),
    ] {
        let mut bad = raw.clone();
        bad[i] = value;
        assert_eq!(classify(&dev, &bad, 1), None, "index {i}");
    }
    dev.b_max_packet_size0 = 63;
    assert_eq!(classify(&dev, &raw, 1), None);
    dev.b_max_packet_size0 = 64;
    assert_eq!(classify(&dev, &raw, 2), None);
    assert_eq!(classify(&dev, &raw, 3), None);
    // Composite high-speed controller with interface zero owned by HID.
    dev.b_device_class = 0xef;
    dev.b_device_sub_class = 2;
    raw[4] = 3;
    raw[11] = 2;
    raw[29..31].copy_from_slice(&512u16.to_le_bytes());
    raw[36..38].copy_from_slice(&512u16.to_le_bytes());
    raw.extend_from_slice(&[9, 4, 0, 0, 1, 3, 1, 1, 0, 7, 5, 0x84, 3, 8, 0, 1]);
    raw[2] = raw.len() as u8;
    let setup = classify(&dev, &raw, 3).unwrap().command(RESET).unwrap();
    assert_eq!(setup.to_u64_le(), (3 << 48) | (2 << 32) | 0x21);
}

#[derive(Clone, Copy)]
struct Device {
    slot_id: u8,
    vid: u16,
    pid: u16,
    bt_ports: Option<Ports>,
}

struct XhciHost {
    online: bool,
    bus_num: u8,
    hotplug_follow_up: bool,
    hc: XhciController<MockXhciMmio>,
    arena: DmaArena,
    devices: Vec<Device>,
    pending: VecDeque<XhciEvent>,
    bluetooth: Option<bluetooth::Link>,
    control_pages: events::ControlPages,
    fail_cmd: bool,
    serial: u64,
    page: [u8; 4096],
}

impl XhciHost {
    fn new(backing: &mut [u8], id: (u16, u16)) -> Self {
        sys::TIME.set(1);
        sys::DELETED.set(0);
        let mut arena = make_arena(backing, 64);
        let mut hc =
            XhciController::init(MockXhciMmio::new(id == X1, 0, 4), &mut arena, |_| {}).unwrap();
        hc.submit_address_device(1, 1, 1, &mut arena).unwrap();
        let (dev, raw) = descriptors(id);
        let bt_ports = classify(&dev, &raw, 1);
        assert!(bt_ports.is_some());
        let mut control_pages = events::ControlPages::default();
        control_pages.get(1, &mut arena).unwrap();
        Self {
            online: true,
            bus_num: 1,
            hotplug_follow_up: false,
            hc,
            arena,
            devices: vec![Device {
                slot_id: 1,
                vid: id.0,
                pid: id.1,
                bt_ports,
            }],
            pending: VecDeque::new(),
            bluetooth: None,
            control_pages,
            fail_cmd: false,
            serial: 0,
            page: [0; 4096],
        }
    }
    fn check_slot_port(&self, slot: u8) -> Result<(), i32> {
        if slot == 1 && self.online {
            Ok(())
        } else {
            Err(-ENODEV)
        }
    }
    fn wait_cmd(&self, _: u64, ms: u64) -> Result<(u8, u8), i32> {
        assert!(ms <= 100);
        if self.fail_cmd {
            Err(-ETIMEDOUT)
        } else {
            Ok((1, CC_SUCCESS))
        }
    }
    fn call(&mut self, request: IpcMsg) -> IpcMsg {
        let deleted = sys::DELETED.get();
        sys::IPC.set(Some(request));
        let mut serial = self.serial;
        let mut frame = std::mem::replace(&mut self.page, [0; 4096]);
        bluetooth::dispatch(
            std::slice::from_mut(self),
            frame.as_mut_ptr() as u64,
            &mut serial,
        );
        self.page = frame;
        self.serial = serial;
        assert_eq!(sys::DELETED.get() - deleted, request.cap_count as usize);
        sys::IPC.take().unwrap()
    }
    fn status(&mut self, req: IpcMsg) -> i32 {
        self.call(req).words[0] as i32
    }
    fn attach(&mut self) -> u64 {
        let d = self.devices[0];
        let reply = self.call(wire::attach(d.vid, d.pid));
        assert_eq!(
            reply.words,
            [0, self.serial, d.vid.into(), d.pid.into(), 1, 1]
        );
        assert_ne!(self.serial, 0);
        self.serial
    }
    fn advance(&mut self) -> u64 {
        bluetooth::advance(std::slice::from_mut(self)).unwrap_or(0)
    }
    fn trb(&self, dci: u8, back: usize) -> (u64, Trb) {
        let ring = self.hc.slots[1].rings[dci as usize].unwrap();
        let idx = (ring.enq + PAGE_TRBS - 2 - back) % (PAGE_TRBS - 1);
        // SAFETY: idx addresses a data TRB in a live mock ring. The aligned
        // backing outlives the host and the mock has no concurrent DMA.
        let trb = unsafe { std::ptr::read_volatile((ring.va + 16 * idx) as *const Trb) };
        (ring.pa + 16 * idx as u64, trb)
    }
    fn completion(&mut self, dci: u8, cc: u8, residual: u32) {
        let event = XhciEvent::Transfer {
            slot_id: 1,
            dci,
            cc,
            trb_pa: self.trb(dci, 0).0,
            residual,
        };
        events::queue_event(&mut self.pending, &mut 0, event);
    }
    fn input(&mut self, dci: u8, bytes: &[u8]) {
        let (_, trb) = self.trb(dci, 0);
        let size = trb.status & 0x1ffff;
        assert!(bytes.len() <= size as usize && size <= 1024);
        // SAFETY: make_arena uses the mapped host address as the simulated PA.
        // The TRB still owns its IN region and the payload fits its recorded size.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), trb.param as *mut u8, bytes.len()) };
        self.completion(
            dci,
            if bytes.len() == size as usize {
                CC_SUCCESS
            } else {
                CC_SHORT_PACKET
            },
            size - bytes.len() as u32,
        );
    }
}

#[test]
fn shared_rings_handle_hci_frames_short_transfers_and_busy_pipes() {
    for id in [X1, DELL] {
        let mut backing = alloc_aligned_dma_backing(64);
        let mut h = XhciHost::new(&mut backing, id);
        let baseline = h.arena.used_pages();
        let generation = h.attach();
        assert_eq!(h.arena.used_pages(), baseline + 4);
        let recv = wire::recv(generation, 9);
        let command = wire::send_command(generation, 9, RESET.len());
        assert_eq!(h.status(recv), -EAGAIN);
        h.page[..3].copy_from_slice(&[3, 12, 1]);
        assert_eq!(h.status(command), -EINVAL);
        h.page[..3].copy_from_slice(&[1, 0xfc, 0]);
        assert_eq!(h.status(command), -EINVAL);
        h.page[..3].copy_from_slice(RESET);
        assert_eq!(h.status(command), 0);
        assert!(h.bluetooth.as_ref().unwrap().owns_ep0(1));
        assert_eq!(h.trb(1, 2).1.param, (3 << 48) | 0x20);
        assert_eq!(h.status(command), -EBUSY);
        assert_eq!(h.status(wire::detach(generation)), -EBUSY);
        let out = wire::send_acl(generation, 9, ACL.len());
        assert_eq!(h.status(out), -EINVAL);
        h.page[..ACL.len()].copy_from_slice(ACL);
        assert_eq!(h.status(out), 0);
        assert_eq!(h.status(out), -EBUSY);
        h.page.fill(0);
        for (dci, back, bytes) in [(1, 1, RESET), (4, 0, ACL)] {
            let (_, trb) = h.trb(dci, back);
            // SAFETY: Both TRBs identify distinct live OUT buffers in the
            // identity-mapped arena, with the exact submitted payload length.
            assert_eq!(
                unsafe { std::slice::from_raw_parts(trb.param as *const u8, bytes.len()) },
                bytes
            );
        }
        let unrelated =
            [(2, 3), (3, 5), (4, 4), (1, 9)].map(|(slot_id, dci)| XhciEvent::Transfer {
                trb_pa: 0x10000,
                slot_id,
                dci,
                cc: CC_SUCCESS,
                residual: 0,
            });
        h.pending.extend(unrelated);
        h.completion(1, CC_SUCCESS, 0);
        h.completion(4, CC_SUCCESS, 0);
        h.input(3, &[0x0e, 4, 1, 3, 12, 0]);
        h.input(5, ACL);
        assert_eq!(h.advance(), wire::IDLE_NS);
        assert_eq!(h.pending, unrelated);
        let event = h.call(recv);
        assert_eq!(event.words[..4], [0, generation, wire::EVENT, 6]);
        assert_eq!(&h.page[..6], &[0x0e, 4, 1, 3, 12, 0]);
        h.input(3, &[1, 0]);
        h.advance();
        let acl = h.call(recv);
        assert_eq!(acl.words[..4], [0, generation, wire::ACL, ACL.len() as u64]);
        assert_eq!(&h.page[..ACL.len()], ACL);
        assert_eq!(h.call(recv).words[3], 2);
        assert_eq!(h.status(recv), -EAGAIN);
        h.input(5, &[]);
        h.advance();
        assert_eq!(h.status(recv), -EAGAIN);
        assert_eq!(h.status(wire::detach(generation)), 0);
        assert_eq!(h.arena.used_pages(), baseline);
        assert_eq!(h.pending, unrelated);
    }
}

#[test]
fn stale_generation_rejected_after_100_simulated_replacements() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = XhciHost::new(&mut backing, X1);
    let baseline = h.arena.used_pages();
    let mut old = 0;
    for _ in 0..100 {
        let generation = h.attach();
        assert!(generation > old);
        if old != 0 {
            assert_eq!(h.status(wire::detach(old)), -ENODEV);
        }
        let page_count = h.arena.used_pages();
        bluetooth::retire(&mut h, 1);
        assert_eq!(h.status(wire::recv(generation, 9)), -ENODEV);
        assert_eq!(h.arena.used_pages(), page_count);
        bluetooth::disabled(&mut h, 1);
        h.hc.reclaim_slot_dma(1, &mut h.arena);
        h.hc.submit_address_device(1, 1, 1, &mut h.arena).unwrap();
        assert_eq!(h.arena.used_pages(), baseline);
        old = generation;
    }
}

#[test]
fn ring_wrap_and_logical_detach_preserve_a_sibling_hid_ring() {
    use corgos_usb::xhci_hcd::{XhciEpConfig, EP_TYPE_INTR_IN};
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = XhciHost::new(&mut backing, X1);
    let keyboard = XhciEpConfig {
        dci: 9,
        ep_type: EP_TYPE_INTR_IN,
        max_packet_size: 8,
        interval: 8,
        max_burst: 0,
    };
    h.hc.submit_configure_endpoints(1, &[keyboard], &mut h.arena)
        .unwrap();
    let keyboard_ring = h.hc.slots[1].rings[9].unwrap().pa;
    let baseline = h.arena.used_pages();
    let generation = h.attach();
    let recv = wire::recv(generation, 9);
    // A late completion pointing at a different TD must not expose stale input.
    let mut delayed = XhciEvent::Transfer {
        slot_id: 1,
        dci: 3,
        cc: CC_SUCCESS,
        trb_pa: h.trb(3, 0).0 + 16,
        residual: 0,
    };
    h.pending.push_back(delayed);
    h.advance();
    assert_eq!(h.status(recv), -EAGAIN);
    for index in 0..(PAGE_TRBS * 2) {
        let bytes = [index as u8; 64];
        h.input(3, &bytes);
        h.advance();
        let reply = h.call(recv);
        assert_eq!(reply.words[..4], [0, generation, wire::EVENT, 64]);
        assert_eq!(&h.page[..64], &bytes);
    }
    if let XhciEvent::Transfer { dci, .. } = &mut delayed {
        *dci = 9;
    }
    h.pending.push_back(delayed);
    assert_eq!(h.status(wire::detach(generation)), 0);
    assert_eq!(h.hc.slots[1].rings[9].unwrap().pa, keyboard_ring);
    assert_eq!(h.pending, [delayed]);
    // SAFETY: The mock owns this mapped input context page exclusively.
    let dropped = unsafe { std::ptr::read_volatile(h.hc.input_ctx.va as *const u32) };
    assert_eq!(dropped, (1 << 3) | (1 << 4) | (1 << 5));
    assert_eq!(h.arena.used_pages(), baseline);
    assert_ne!(h.attach(), generation);
}

#[test]
fn command_timeout_and_inconclusive_setup_keep_dma_until_disable() {
    for timeout in [false, true] {
        let mut backing = alloc_aligned_dma_backing(64);
        let mut h = XhciHost::new(&mut backing, X1);
        let base = h.arena.used_pages();
        let attach = wire::attach(X1.0, X1.1);
        if timeout {
            let generation = h.attach();
            h.page[..RESET.len()].copy_from_slice(RESET);
            assert_eq!(h.status(wire::send_command(generation, 9, RESET.len())), 0);
            let deadline = h.advance();
            assert!(deadline > 0 && deadline < wire::IDLE_NS);
            sys::TIME.set(1 + deadline);
            h.advance();
            assert_eq!(h.status(wire::recv(generation, 9)), -ENODEV);
        } else {
            h.fail_cmd = true;
            assert_eq!(h.status(attach), -EIO);
        }
        assert_eq!(h.status(attach), -EBUSY);
        assert_eq!(h.arena.used_pages(), base + 4);
        bluetooth::disabled(&mut h, 1);
        h.hc.reclaim_slot_dma(1, &mut h.arena);
        assert!(h.arena.used_pages() < base);
    }
}

#[test]
fn no_fallback_on_ambiguous_adapters_timeout_or_failed_drop() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = XhciHost::new(&mut backing, DELL);
    let attach = wire::attach(DELL.0, DELL.1);
    h.devices.push(h.devices[0]);
    assert_eq!(h.status(attach), -EBUSY);
    h.devices.pop();
    assert_eq!(h.status(wire::attach(X1.0, X1.1)), -ENODEV);
    let base = h.arena.used_pages();
    let generation = h.attach();
    sys::TIME.set(1 + wire::IDLE_NS);
    h.advance();
    assert_eq!(h.arena.used_pages(), base);
    assert_eq!(h.status(wire::recv(generation, 9)), -ENODEV);
    h.attach();
    h.completion(3, CC_SHORT_PACKET, 1025);
    h.advance();
    assert_eq!(h.arena.used_pages(), base);
    h.attach();
    h.completion(5, CC_STALL, 0);
    h.fail_cmd = true;
    h.advance();
    assert_eq!(h.arena.used_pages(), base + 4);
    assert_eq!(h.status(attach), -EBUSY);
    bluetooth::disabled(&mut h, 1);
    h.hc.reclaim_slot_dma(1, &mut h.arena);
    assert!(h.arena.used_pages() < base);
}
