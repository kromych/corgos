//! Real xhcid transport and xHCI rings. Simulate only IPC, time, controller
//! completions and descriptors. These are representative USB 2 shapes,
//! not descriptor captures or evidence of either machine's firmware version.

#[path = "../../../user/servers/src/bin/xhcid/bluetooth.rs"]
mod bluetooth;
#[path = "bluetooth_boot.rs"]
mod boot;
#[path = "../../../user/servers/src/bin/xhcid/bt_boot.rs"]
mod bt_boot;
#[path = "../../../user/servers/src/bin/xhcid/bt_io.rs"]
mod bt_io;
#[path = "bluetooth_multiple.rs"]
mod multiple;
use super::events;

use super::{alloc_aligned_dma_backing, make_arena, MockXhciMmio, Trb};
use corgos_abi::{
    bt_usb as wire,
    ipc::IpcMsg,
    posix::{EAGAIN, EBUSY, EEXIST, EINVAL, EIO, ENODEV, ETIMEDOUT},
};
use corgos_usb::{
    bt_hci::{classify, Ports},
    descriptors::UsbDeviceDescriptor,
    xhci_hcd::{
        DmaArena, SlotTopology, XhciController, XhciEvent, CC_SHORT_PACKET, CC_STALL, CC_SUCCESS,
        PAGE_TRBS,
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
    pub fn random_bytes(bytes: &mut [u8]) {
        bytes.fill(0x25);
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
const DONGLE: (u16, u16) = (0x1234, 0xabcd);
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
    bt_id: u64,
    bt_static: u64,
    bt_released: bool,
}

struct XhciHost {
    online: bool,
    disconnected: Option<u8>,
    bus_num: u8,
    hotplug_follow_up: bool,
    hc: XhciController<MockXhciMmio>,
    arena: DmaArena,
    devices: Vec<Device>,
    pending: VecDeque<XhciEvent>,
    bluetooth: Vec<bluetooth::Link>,
    control_pages: events::ControlPages,
    fail_cmd: bool,
    serial: u64,
    page: [u8; 4096],
}

impl XhciHost {
    fn new(backing: &mut [u8], id: (u16, u16)) -> Self {
        Self::new_at(backing, id, SlotTopology::root(1, 1))
    }
    fn new_at(backing: &mut [u8], id: (u16, u16), topo: SlotTopology) -> Self {
        sys::TIME.set(1);
        sys::DELETED.set(0);
        let mut arena = make_arena(backing, 64);
        let hc =
            XhciController::init(MockXhciMmio::new(id == X1, 0, 8), &mut arena, |_| {}).unwrap();
        let mut host = Self {
            online: true,
            disconnected: None,
            bus_num: 1,
            hotplug_follow_up: false,
            hc,
            arena,
            devices: Vec::new(),
            pending: VecDeque::new(),
            bluetooth: Vec::new(),
            control_pages: events::ControlPages::default(),
            fail_cmd: false,
            serial: 0,
            page: [0; 4096],
        };
        host.add(id, topo);
        host
    }
    fn add(&mut self, id: (u16, u16), topo: SlotTopology) {
        let slot = self.devices.len() as u8 + 1;
        self.hc
            .submit_address_device_topo(slot, topo, &mut self.arena)
            .unwrap();
        self.control_pages.get(slot, &mut self.arena).unwrap();
        let (dev, mut raw) = descriptors(id);
        if topo.speed == 3 {
            // Both high-speed bulk endpoint descriptors use 512-byte packets.
            for off in [29, 36] {
                raw[off..off + 2].copy_from_slice(&512u16.to_le_bytes());
            }
        }
        let bt_ports = classify(&dev, &raw, topo.speed);
        assert!(bt_ports.is_some());
        self.devices.push(Device {
            slot_id: slot,
            vid: id.0,
            pid: id.1,
            bt_ports,
            bt_id: 0,
            bt_static: 0,
            bt_released: false,
        });
    }
    fn check_slot_port(&self, slot: u8) -> Result<(), i32> {
        if self.online && self.disconnected != Some(slot) && self.hc.slots[slot as usize].active {
            Ok(())
        } else {
            Err(-ENODEV)
        }
    }
    fn wait_cmd(&self, pa: u64, ms: u64) -> Result<(u8, u8), i32> {
        assert!(ms <= 100);
        if self.fail_cmd {
            Err(-ETIMEDOUT)
        } else {
            let base = self.hc.cmd_ring.pa;
            assert!((base..=base + 4096 - 16).contains(&pa) && pa.is_multiple_of(16));
            // SAFETY: The checked TRB lies in the mock's identity-mapped command ring.
            let command = unsafe { std::ptr::read_volatile(pa as *const Trb) };
            Ok(((command.control >> 24) as u8, CC_SUCCESS))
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
            [
                0,
                self.serial,
                d.vid.into(),
                d.pid.into(),
                self.devices[0].bt_id,
                0
            ]
        );
        assert_ne!(self.serial, 0);
        self.serial
    }
    fn advance(&mut self) -> u64 {
        bluetooth::advance(std::slice::from_mut(self)).unwrap_or(0)
    }
    fn trb(&self, dci: u8, back: usize) -> (u64, Trb) {
        self.trb_for(1, dci, back)
    }
    fn trb_for(&self, slot: u8, dci: u8, back: usize) -> (u64, Trb) {
        let ring = self.hc.slots[slot as usize].rings[dci as usize].unwrap();
        let idx = (ring.enq + PAGE_TRBS - 2 - back) % (PAGE_TRBS - 1);
        // SAFETY: idx addresses a data TRB in a live mock ring. The aligned
        // backing outlives the host and the mock has no concurrent DMA.
        let trb = unsafe { std::ptr::read_volatile((ring.va + 16 * idx) as *const Trb) };
        (ring.pa + 16 * idx as u64, trb)
    }
    fn completion(&mut self, dci: u8, cc: u8, residual: u32) {
        self.complete_for(1, dci, cc, residual);
    }
    fn clear_toggles(&mut self) -> u64 {
        use corgos_usb::xhci_hcd::{TRB_TYPE_SETUP_STAGE, TRB_TYPE_STATUS_STAGE};
        let mut due = 0;
        for addr in [0x81u8, 0x82, 0x02] {
            let (start, setup) = self.trb(1, 1);
            let (end, status) = self.trb(1, 0);
            assert_eq!(setup.param, (u64::from(addr) << 32) | 0x0102);
            assert_eq!((setup.control >> 10) & 63, TRB_TYPE_SETUP_STAGE);
            assert_eq!((status.control >> 10) & 63, TRB_TYPE_STATUS_STAGE);
            assert_eq!(end, start + 16);
            assert_eq!(status.param, 0);
            for dci in [3, 4, 5] {
                assert_eq!(self.hc.slots[1].rings[dci].unwrap().enq, 0);
            }
            assert_eq!(self.advance(), 1_000_000_000);
            assert_eq!(self.trb(1, 0).0, end);
            self.completion(1, CC_SUCCESS, 0);
            due = self.advance();
        }
        due
    }
    fn complete_for(&mut self, slot: u8, dci: u8, cc: u8, residual: u32) {
        let event = XhciEvent::Transfer {
            slot_id: slot,
            dci,
            cc,
            trb_pa: self.trb_for(slot, dci, 0).0,
            residual,
        };
        events::queue_event(&mut self.pending, &mut 0, event);
    }
    fn input(&mut self, dci: u8, bytes: &[u8]) {
        self.input_for(1, dci, bytes);
    }
    fn input_for(&mut self, slot: u8, dci: u8, bytes: &[u8]) {
        let (_, trb) = self.trb_for(slot, dci, 0);
        let size = trb.status & 0x1ffff;
        assert!(bytes.len() <= size as usize && size as usize <= wire::MAX_FRAGMENT);
        // SAFETY: make_arena uses the mapped host address as the simulated PA.
        // The TRB still owns its IN region and the payload fits its recorded size.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), trb.param as *mut u8, bytes.len()) };
        self.complete_for(
            slot,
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

fn request(
    hosts: &mut [XhciHost],
    serial: &mut u64,
    msg: IpcMsg,
) -> (IpcMsg, Vec<wire::Controller>) {
    let mut page = [0u8; 4096];
    let listing = msg.tag == wire::CONTROLLERS;
    let before = sys::DELETED.get();
    sys::IPC.set(Some(msg));
    let rescan = bluetooth::dispatch(hosts, page.as_mut_ptr() as u64, serial);
    assert_eq!(rescan, !listing);
    assert_eq!(sys::DELETED.get() - before, msg.cap_count as usize);
    let reply = sys::IPC.take().unwrap();
    let mut rows = Vec::new();
    if listing {
        assert_eq!(reply.words[0], 0);
        let used = reply.words[1] as usize * wire::RECORD_BYTES;
        for record in page[..used].as_chunks::<{ wire::RECORD_BYTES }>().0 {
            rows.push(wire::Controller::decode(record).unwrap());
        }
    }
    (reply, rows)
}

#[test]
fn mixed_inventory_filters_incompatible_functions_without_touching_rings() {
    let mut a = alloc_aligned_dma_backing(64);
    let mut b = alloc_aligned_dma_backing(64);
    let mut c = alloc_aligned_dma_backing(64);
    let mut hosts = [
        XhciHost::new(&mut a, X1),
        XhciHost::new(&mut b, DONGLE),
        XhciHost::new(&mut c, DONGLE),
    ];
    hosts[1].bus_num = 2;
    hosts[1].hc.slots[1].topo.route_string = 0x53;
    hosts[2].bus_num = 3;
    // Same IDs and endpoint sizes, but a non-HCI interface on the third host.
    let (device, mut raw) = descriptors(DONGLE);
    raw[14] = 0xff;
    hosts[2].devices[0].bt_ports = classify(&device, &raw, 1);
    assert!(hosts[2].devices[0].bt_ports.is_none());
    // Even a stale cached ID cannot override descriptor classification.
    hosts[2].devices[0].bt_id = 987;
    let pages = hosts.each_ref().map(|h| h.arena.used_pages());
    let heads = |h: &XhciHost| (h.hc.cmd_ring.enq, h.hc.slots[1].rings[1].unwrap().enq);
    let rings = hosts.each_ref().map(heads);
    let mut serial = 0;
    let list = wire::controllers(9);
    let (_, rows) = request(&mut hosts, &mut serial, list);
    assert_eq!(rows.len(), 2);
    let internal = rows[0];
    let external = rows[1];
    assert_eq!((internal.vid, internal.pid, internal.bus), (X1.0, X1.1, 1));
    assert_eq!(
        (external.vid, external.pid, external.bus),
        (DONGLE.0, DONGLE.1, 2)
    );
    assert_eq!((external.slot, external.port, external.route), (1, 1, 0x53));
    assert_eq!(request(&mut hosts, &mut serial, list).1, rows);
    let stale = wire::attach_at(DONGLE.0, DONGLE.1, internal.id);
    assert_eq!(
        request(&mut hosts, &mut serial, stale).0.words[0] as i32,
        -ENODEV
    );
    let invalid = wire::attach_at(DONGLE.0, DONGLE.1, 987);
    assert_eq!(
        request(&mut hosts, &mut serial, invalid).0.words[0] as i32,
        -ENODEV
    );
    assert_eq!(hosts.each_ref().map(heads), rings);
    assert!(hosts
        .iter()
        .all(|h| h.bluetooth.is_empty() && !h.hotplug_follow_up));
    assert_eq!(hosts.each_ref().map(|h| h.arena.used_pages()), pages);
    let req = wire::attach(DONGLE.0, DONGLE.1);
    let attached = request(&mut hosts, &mut serial, req).0;
    assert_eq!((attached.words[0], attached.words[4]), (0, external.id));
    assert!(hosts[0].bluetooth.is_empty() && hosts[2].bluetooth.is_empty());
    assert_eq!(hosts[1].bluetooth.len(), 1);
    assert_eq!(request(&mut hosts, &mut serial, list).1, rows);
    assert_eq!(
        request(&mut hosts, &mut serial, wire::detach(attached.words[1]))
            .0
            .words[0],
        0
    );
    assert_eq!(hosts.each_ref().map(|h| h.arena.used_pages()), pages);
    hosts[1].online = false;
    assert_eq!(request(&mut hosts, &mut serial, list).1, [internal]);
    assert_eq!(
        request(&mut hosts, &mut serial, req).0.words[0] as i32,
        -ENODEV
    );
    let by_id = wire::attach_at(DONGLE.0, DONGLE.1, external.id);
    assert_eq!(
        request(&mut hosts, &mut serial, by_id).0.words[0] as i32,
        -ENODEV
    );
}

#[test]
fn identical_adapters_require_an_exact_current_id_and_do_not_switch_automatically() {
    let mut a = alloc_aligned_dma_backing(64);
    let mut b = alloc_aligned_dma_backing(64);
    let mut hosts = [XhciHost::new(&mut a, DONGLE), XhciHost::new(&mut b, DONGLE)];
    hosts[1].bus_num = 2;
    let mut serial = 0;
    let list = wire::controllers(9);
    let rows = request(&mut hosts, &mut serial, list).1;
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[0].id, rows[1].id);
    let unknown = wire::attach(DONGLE.0, DONGLE.1);
    assert_eq!(
        request(&mut hosts, &mut serial, unknown).0.words[0] as i32,
        -EEXIST
    );
    assert!(hosts.iter().all(|h| h.bluetooth.is_empty()));
    let attach = |i: usize| wire::attach_at(DONGLE.0, DONGLE.1, rows[i].id);
    let leased = request(&mut hosts, &mut serial, attach(1)).0;
    assert_eq!((leased.words[0], leased.words[4]), (0, rows[1].id));
    assert!(hosts[0].bluetooth.is_empty());
    // A lease on one matching adapter never makes the other implicit.
    assert_eq!(
        request(&mut hosts, &mut serial, unknown).0.words[0] as i32,
        -EEXIST
    );
    assert_eq!(
        request(&mut hosts, &mut serial, attach(1)).0.words[0] as i32,
        -EBUSY
    );
    assert_eq!(
        request(&mut hosts, &mut serial, wire::detach(leased.words[1]))
            .0
            .words[0],
        0
    );
    assert_eq!(request(&mut hosts, &mut serial, list).1, rows);
    hosts[1].disconnected = Some(1);
    assert_eq!(
        request(&mut hosts, &mut serial, attach(1)).0.words[0] as i32,
        -ENODEV
    );
    assert!(hosts[0].bluetooth.is_empty());
    let another = request(&mut hosts, &mut serial, attach(0)).0;
    assert_eq!((another.words[0], another.words[4]), (0, rows[0].id));
    assert_eq!(
        request(&mut hosts, &mut serial, wire::detach(leased.words[1]))
            .0
            .words[0] as i32,
        -ENODEV
    );
    assert_eq!(
        request(&mut hosts, &mut serial, wire::detach(another.words[1]))
            .0
            .words[0],
        0
    );
}

#[test]
fn shared_rings_handle_hci_frames_short_transfers_and_busy_pipes() {
    for id in [X1, DELL, DONGLE] {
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
        assert!(h.bluetooth[0].owns_ep0(1));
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
    let descriptor = h.devices[0];
    let mut old = 0;
    for _ in 0..100 {
        let inventory = h.call(wire::controllers(9));
        assert_eq!(inventory.words[..3], [0, 1, 0]);
        let id = wire::Controller::decode(&h.page[..wire::RECORD_BYTES])
            .unwrap()
            .id;
        assert!(id > old);
        let generation = h.attach();
        assert!(generation > old);
        if old != 0 {
            assert_eq!(h.status(wire::detach(old)), -ENODEV);
        }
        let page_count = h.arena.used_pages();
        h.disconnected = Some(1);
        assert_eq!(h.call(wire::controllers(9)).words, [0; 6]);
        assert_eq!(h.advance(), 0);
        assert_eq!(h.status(wire::recv(generation, 9)), -ENODEV);
        assert_eq!(h.arena.used_pages(), page_count);
        assert_eq!(h.devices[0].bt_id, 0);
        bluetooth::disabled(&mut h, 1);
        h.hc.reclaim_slot_dma(1, &mut h.arena);
        h.hc.submit_address_device(1, 1, 1, &mut h.arena).unwrap();
        h.devices[0] = descriptor;
        h.disconnected = None;
        assert_eq!(h.status(wire::attach_at(X1.0, X1.1, id)), -ENODEV);
        assert_eq!(h.arena.used_pages(), baseline);
        old = generation;
    }
}

#[test]
fn fresh_connection_event_precedes_acl_without_starving_it() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = XhciHost::new(&mut backing, DONGLE);
    let g = h.attach();
    let recv = wire::recv(g, 9);
    // A lone LE Create Connection status must not give future ACL data
    // priority over the event that establishes its connection handle.
    h.input(3, &[0x0f, 4, 0, 1, 0x0d, 0x20]);
    h.advance();
    assert_eq!(h.call(recv).words[..4], [0, g, wire::EVENT, 6]);
    let connected = [
        0x3e, 19, 1, 0, 1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 32, 0, 0, 0, 0x90, 1, 0,
    ];
    h.input(5, ACL);
    h.input(3, &connected);
    h.advance();
    assert_eq!(h.call(recv).words[..4], [0, g, wire::EVENT, 21]);
    assert_eq!(&h.page[..connected.len()], &connected);
    // The waiting ACL must win even if a new event is ready immediately.
    h.input(3, &[0x0e, 4, 1, 3, 12, 0]);
    h.advance();
    assert_eq!(h.call(recv).words[..4], [0, g, wire::ACL, ACL.len() as u64]);
    assert_eq!(&h.page[..ACL.len()], ACL);
    assert_eq!(h.call(recv).words[..4], [0, g, wire::EVENT, 6]);
    assert_eq!(h.status(recv), -EAGAIN);
}

#[test]
fn acl_in_spans_transactions_and_survives_concurrent_events() {
    for speed in [1, 3] {
        let mut backing = alloc_aligned_dma_backing(64);
        let mut h = XhciHost::new_at(&mut backing, DONGLE, SlotTopology::root(1, speed));
        let g = h.attach();
        let recv = wire::recv(g, 9);
        // Include exact packet multiples and a full 1024-byte ACL payload.
        for len in [64, 65, 256, 512, 1024, 1028] {
            let (posted, input) = h.trb(5, 0);
            assert_eq!(input.status & 0x1ffff, 1028);
            let mut frame = vec![0xa5; len];
            frame[..2].copy_from_slice(&[1, 0x20]);
            frame[2..4].copy_from_slice(&((len - 4) as u16).to_le_bytes());
            h.page[..len].copy_from_slice(&frame);
            assert_eq!(h.status(wire::send_acl(g, 9, len)), 0);
            h.page.fill(0);
            let output = h.trb(4, 0).1;
            assert!(input.param + 1028 <= output.param);
            h.completion(4, CC_SUCCESS, 0);
            h.input(5, &frame);
            h.input(3, &[0x0e, 4, 1, 3, 12, 0]);
            h.advance();
            let event = h.call(recv);
            assert_eq!(event.words[..4], [0, g, wire::EVENT, 6]);
            h.advance();
            assert_eq!(h.trb(5, 0).0, posted);
            let acl = h.call(recv);
            assert_eq!(acl.words[..4], [0, g, wire::ACL, len as u64]);
            assert_eq!(wire::recv_length(acl.words[2], acl.words[3]), Some(len));
            assert_eq!(&h.page[..len], frame);
            assert_ne!(h.trb(5, 0).0, posted);
            assert_eq!(h.status(recv), -EAGAIN);
        }
        h.input(5, &[]);
        h.advance();
        assert_eq!(h.status(recv), -EAGAIN);
        h.completion(5, CC_SHORT_PACKET, 1029);
        h.advance();
        assert_eq!(h.status(recv), -ENODEV);
    }
}

#[test]
fn interrupt_in_collects_a_multitransaction_event_and_checks_residual() {
    let mut backing = alloc_aligned_dma_backing(64);
    let mut h = XhciHost::new(&mut backing, (0x33fa, 0x0010));
    let generation = h.attach();
    let recv = wire::recv(generation, 9);
    for len in [42, 257, 6] {
        let size = h.trb(3, 0).1.status & 0x1ffff;
        assert_eq!(size, 257);
        let mut event = vec![0xa5; len];
        event[0] = 62;
        event[1] = (len - 2) as u8;
        h.input(3, &event);
        h.advance();
        assert_eq!(h.call(recv).words[..4], [0, generation, wire::EVENT, len as u64]);
        assert_eq!(&h.page[..len], &event);
    }
    h.completion(3, CC_SHORT_PACKET, 258);
    h.advance();
    assert_eq!(h.status(recv), -ENODEV);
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
    assert_eq!(h.clear_toggles(), wire::IDLE_NS);
    assert_eq!(h.hc.slots[1].rings[9].unwrap().pa, keyboard_ring);
    assert_eq!(h.pending, [delayed]);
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
    assert_eq!(h.status(attach), -EEXIST);
    h.devices.pop();
    assert_eq!(h.status(wire::attach(X1.0, X1.1)), -ENODEV);
    let base = h.arena.used_pages();
    let generation = h.attach();
    sys::TIME.set(1 + wire::IDLE_NS);
    h.advance();
    assert_eq!(h.arena.used_pages(), base);
    assert_eq!(h.status(wire::recv(generation, 9)), -ENODEV);
    h.attach();
    h.clear_toggles();
    h.completion(3, CC_SHORT_PACKET, 1025);
    h.advance();
    assert_eq!(h.arena.used_pages(), base);
    h.attach();
    h.clear_toggles();
    h.completion(5, CC_STALL, 0);
    h.fail_cmd = true;
    h.advance();
    assert_eq!(h.arena.used_pages(), base + 4);
    assert_eq!(h.status(attach), -EBUSY);
    bluetooth::disabled(&mut h, 1);
    h.hc.reclaim_slot_dma(1, &mut h.arena);
    assert!(h.arena.used_pages() < base);
}
