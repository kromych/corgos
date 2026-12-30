//! Exercise the daemon's actual request handling and scheduling. Only the
//! endpoint is substituted. No synthetic peer is available to the daemon.
use super::*;
use crate::replay::{COMPLETED, CONNECTION, LOST};
use alloc::{collections::VecDeque, vec};

#[derive(Default)]
struct Radio {
    online: bool,
    busy: bool,
    missing: bool,
    fail_reset: bool,
    silent_reset: bool,
    silent_disconnect: bool,
    detach_busy: bool,
    wrong_id: bool,
    firmware_state: u64,
    resets: usize,
    sends: usize,
    input: VecDeque<Rx>,
}

impl Transport for Radio {
    fn controllers(&self) -> Result<(Vec<bt_usb::Controller>, bool), i32> {
        if self.missing {
            return Ok((Vec::new(), false));
        }
        Ok((
            vec![
                bt_usb::Controller {
                    id: 17,
                    vid: 0x8087,
                    pid: 0x0a2b,
                    bus: 1,
                    slot: 3,
                    port: 7,
                    route: 0,
                },
                bt_usb::Controller {
                    id: 21,
                    vid: 0x1234,
                    pid: 0xabcd,
                    bus: 2,
                    slot: 4,
                    port: 1,
                    route: 0xf2,
                },
            ],
            false,
        ))
    }
    fn attach(&mut self, vid: u16, pid: u16, id: u64) -> Result<u64, i32> {
        let (rows, _) = self.controllers()?;
        let Some(row) = rows
            .iter()
            .find(|r| (vid, pid) == (r.vid, r.pid) && (id == 0 || id == r.id))
        else {
            return Err(-ENODEV);
        };
        self.online = true;
        Ok(if self.wrong_id { row.id + 1 } else { row.id })
    }
    fn boot(&mut self, vid: u16, pid: u16, id: u64, _program: bool) -> Result<u64, i32> {
        self.attach(vid, pid, id)
    }
    fn boot_status(&mut self) -> Result<(u64, String), i32> {
        Ok((self.firmware_state, "example steps=3".into()))
    }
    fn detach(&mut self) -> Result<(), i32> {
        if self.detach_busy {
            return Err(-EBUSY);
        }
        self.online = false;
        self.input.clear();
        if self.missing {
            Err(-ENODEV)
        } else {
            Ok(())
        }
    }
    fn recv(&mut self) -> Result<Option<Rx>, i32> {
        if !self.online {
            return Err(-ENODEV);
        }
        Ok(self.input.pop_front())
    }
    fn send(&mut self, packet: &Tx) -> Result<(), i32> {
        if self.busy {
            return Err(-EBUSY);
        }
        self.sends += 1;
        match packet {
            Tx::Command(cmd) => {
                let [lo, hi] = [cmd[0], cmd[1]];
                if cmd == &[3, 12, 0] {
                    self.resets += 1;
                    if self.silent_reset {
                        return Ok(());
                    }
                }
                let body: &[u8] = match u16::from_le_bytes([lo, hi]) {
                    0x0406 if self.silent_disconnect => return Ok(()),
                    0x0c03 if self.fail_reset => {
                        self.input.push_back(Rx::Event(vec![14, 4, 1, lo, hi, 1]));
                        return Ok(());
                    }
                    0x0c03 | 0x0c01 | 0x2001 | 0x200b | 0x200c | 0x200e => &[],
                    0x1001 => &[9, 1, 0, 9, 2, 0, 3, 0],
                    0x1003 => &[0, 0, 0, 0, 0x60, 0, 0, 0],
                    0x2003 => &[0; 8],
                    0x1009 => &[6, 5, 4, 3, 2, 1],
                    0x2002 => &[27, 0, 1],
                    0x200d | 0x0406 => {
                        self.input.push_back(Rx::Event(vec![15, 4, 0, 1, lo, hi]));
                        let done = if hi == 32 {
                            CONNECTION.to_vec()
                        } else {
                            LOST.to_vec()
                        };
                        self.input.push_back(Rx::Event(done));
                        return Ok(());
                    }
                    _ => panic!("unexpected HCI command {cmd:?}"),
                };
                let mut reply = vec![14, 4 + body.len() as u8, 1, lo, hi, 0];
                reply.extend_from_slice(body);
                self.input.push_back(Rx::Event(reply));
                if cmd == &[12, 32, 2, 1, 1] {
                    self.input.push_back(Rx::Event(vec![
                        62, 17, 2, 1, 0, 0, 1, 2, 3, 4, 5, 6, 5, 4, 9, b'B', 27, b'T', 200,
                    ]));
                }
            }
            Tx::Acl(acl) => {
                assert_eq!(acl, &[66, 0, 7, 0, 3, 0, 4, 0, 10, 3, 0]);
                self.input.push_back(Rx::Event(COMPLETED.to_vec()));
                self.input
                    .push_back(Rx::Acl(vec![66, 32, 6, 0, 2, 0, 4, 0, 11, 86]));
            }
        }
        Ok(())
    }
}

fn call(c: &mut Control<Radio>, op: u64, a: u64, b: u64, now: u64) -> Result<String, i32> {
    let mut msg = ctl::request(op, a, b, 0);
    let mut bytes = Vec::new();
    loop {
        let reply = c.handle(&msg, now)?;
        for word in &reply.words[3..] {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        let count = reply.words[2] as usize;
        if bytes.len() >= count {
            bytes.truncate(count);
            return Ok(String::from_utf8(bytes).unwrap());
        }
        msg = ctl::request(ctl::MORE, reply.words[1], bytes.len() as u64, 0);
    }
}

fn attach(c: &mut Control<Radio>) {
    assert_eq!(c.wait_ms(0), 0);
    call(c, ctl::ATTACH, 0x8087, 0x0a2b, 0).unwrap();
    for n in 0..4 {
        c.pump(n);
    }
    assert_eq!(c.host.state(), State::Ready);
}

#[test]
fn explicit_probe_never_resets_and_only_verified_initialize_starts_hci() {
    for op in [ctl::PROBE, ctl::INITIALIZE] {
        for state in [bt_usb::COMPLETE, bt_usb::FAILED, bt_usb::PENDING] {
            let mut c = Control::new(Radio {
                firmware_state: bt_usb::PENDING,
                ..Default::default()
            });
            let request = ctl::request(op, 0x8087, 0xa2b, 17);
            c.handle(&request, 0).unwrap();
            c.pump(1);
            assert_eq!(c.wait_ms(1), 50);
            assert_eq!(c.usb.sends, 0);
            assert!(c.status().contains("steps=3"));
            assert_eq!(c.handle(&request, 2).unwrap_err(), -EBUSY);
            assert_eq!(call(&mut c, ctl::SCAN, 5, 0, 2), Err(-EBUSY));
            c.usb.firmware_state = state;
            let start = if state == bt_usb::PENDING { 95_000 } else { 50 };
            for n in start..start + 6 {
                c.pump(n);
            }
            if state == bt_usb::COMPLETE && op == ctl::INITIALIZE {
                assert_eq!(c.host.state(), State::Ready);
                assert_eq!(c.usb.resets, 1);
                assert!(c.usb.online);
            } else {
                assert_eq!(c.usb.sends, 0);
                assert!(!c.usb.online);
                assert_eq!(c.wait_ms(start + 6), 0);
                assert_eq!(
                    c.status().contains("Probe complete"),
                    state == bt_usb::COMPLETE
                );
            }
            assert_eq!(c.stats.errors, u64::from(state != bt_usb::COMPLETE));
        }
    }
}

#[test]
fn listing_is_passive_and_selection_tracks_the_exact_device() {
    let mut c = Control::new(Radio::default());
    let rows = call(&mut c, ctl::CONTROLLERS, 0, 0, 0).unwrap();
    assert_eq!(
        rows,
        "ID 17 8087:0a2b bus 1 slot 3 port 7\nID 21 1234:abcd bus 2 slot 4 port 1.2.15\n"
    );
    assert_eq!(c.wait_ms(0), 0);
    let stale = ctl::request(ctl::ATTACH, 0x1234, 0xabcd, 17);
    assert_eq!(c.handle(&stale, 0).unwrap_err(), -ENODEV);
    let select = ctl::request(ctl::ATTACH, 0x1234, 0xabcd, 21);
    c.usb.wrong_id = true;
    assert_eq!(c.handle(&select, 0).unwrap_err(), -EIO);
    c.pump(0);
    assert!(!c.usb.online && c.usb.sends == 0 && c.usb.resets == 0);
    c.usb.wrong_id = false;
    c.handle(&select, 1).unwrap();
    for n in 1..5 {
        c.pump(n);
    }
    let sent = c.usb.sends;
    assert_eq!(c.usb.resets, 1);
    let status = call(&mut c, ctl::STATUS, 0, 0, 5).unwrap();
    assert!(status.starts_with("Ready 1234:abcd") && status.contains("ID 21"));
    let rows = call(&mut c, ctl::CONTROLLERS, 0, 0, 5).unwrap();
    assert!(rows.contains("port 1.2.15 [attached]"));
    assert_eq!(rows.matches("[attached]").count(), 1);
    assert_eq!(c.handle(&select, 5).unwrap_err(), -EBUSY);
    assert_eq!(c.usb.sends, sent);
    c.usb.missing = true;
    assert_eq!(call(&mut c, ctl::DETACH, 0, 0, 5), Err(-ENODEV));
    assert_eq!(c.host.state(), State::Detached);
    assert_eq!(
        call(&mut c, ctl::CONTROLLERS, 0, 0, 6).unwrap(),
        "no compatible USB Bluetooth controllers"
    );
    assert_eq!(c.usb.resets, 1);
}

#[test]
fn control_scan_connect_gatt_read_and_detach() {
    let mut c = Control::new(Radio::default());
    attach(&mut c);
    let first = c.handle(&ctl::request(ctl::STATUS, 0, 0, 0), 3).unwrap();
    assert!(call(&mut c, ctl::STATUS, 0, 0, 3)
        .unwrap()
        .contains("8087:0a2b HCI 9"));
    assert_eq!(
        c.handle(&ctl::request(ctl::MORE, first.words[1], 24, 0), 4)
            .unwrap_err(),
        -EAGAIN
    );
    call(&mut c, ctl::SCAN, 1, 0, 5).unwrap();
    c.pump(5);
    assert_eq!(c.host.state(), State::Scanning);
    let devices = call(&mut c, ctl::DEVICES, 0, 0, 6).unwrap();
    assert_eq!(
        devices,
        "06:05:04:03:02:01 public -56 dBm connectable B?T\n"
    );
    assert_eq!(call(&mut c, ctl::DETACH, 0, 0, 6), Err(-EBUSY));
    c.pump(1005);
    assert_eq!(c.host.state(), State::Ready);
    let peer = 0x0605_0403_0201;
    assert_eq!(call(&mut c, ctl::HID_ON, peer, 0, 1006), Err(-ENOTCONN));
    call(&mut c, ctl::CONNECT, peer, 0, 1006).unwrap();
    c.pump(1006);
    assert_eq!(c.host.state(), State::Connected);
    // A connected peer is not an authenticated input device. A refused
    // request must leave normal GATT reads available.
    assert_eq!(call(&mut c, ctl::HID_ON, peer, 0, 1007), Err(-EACCES));
    assert_eq!(call(&mut c, ctl::HID_ON, peer, 1, 1007), Err(-EACCES));
    assert_eq!(call(&mut c, ctl::HID_OFF, 0, 0, 1007), Err(-ENODATA));
    assert!(!c.private_link && c.input.is_none());
    call(&mut c, ctl::READ, 3, 0, 1007).unwrap();
    assert_eq!(call(&mut c, ctl::RESULT, 0, 0, 1007).unwrap(), "pending");
    c.pump(1008);
    assert_eq!(
        call(&mut c, ctl::RESULT, 0, 0, 1009).unwrap(),
        "handle 3 56"
    );
    call(&mut c, ctl::DISCONNECT, 0, 0, 1010).unwrap();
    c.pump(1010);
    assert_eq!(call(&mut c, ctl::RESULT, 0, 0, 1011), Err(-ENODATA));
    assert_eq!(call(&mut c, ctl::DETACH, 0, 0, 1011).unwrap(), "Detached");
    assert_eq!(c.wait_ms(1011), 0);
}

fn blocked_read() -> Control<Radio> {
    let mut c = Control::new(Radio::default());
    attach(&mut c);
    call(&mut c, ctl::CONNECT, 0x0605_0403_0201, 0, 5).unwrap();
    c.pump(5);
    c.usb.busy = true;
    call(&mut c, ctl::READ, 3, 0, 6).unwrap();
    c
}

#[test]
fn refused_acl_cannot_earn_credit_or_satisfy_a_read() {
    for premature in [
        Rx::Event(COMPLETED.to_vec()),
        Rx::Acl(vec![66, 32, 6, 0, 2, 0, 4, 0, 11, 86]),
    ] {
        let mut c = blocked_read();
        let id = c.adapter.as_ref().unwrap().generation;
        c.usb.input.push_back(premature);
        assert!(c.step(id, 7, &|| 7).is_err());
        assert_eq!(c.host.state(), State::Fault);
    }
}

#[test]
fn refused_acl_retries_once_or_expires_at_the_original_deadline() {
    let mut c = blocked_read();
    let sends = c.usb.sends;
    c.pump(7);
    c.pump(8);
    assert_eq!(c.usb.sends, sends);
    c.usb.busy = false;
    c.pump(9);
    assert_eq!(c.usb.sends, sends + 1);
    assert_eq!(call(&mut c, ctl::RESULT, 0, 0, 10).unwrap(), "handle 3 56");

    let mut c = blocked_read();
    c.pump(7);
    c.pump(10_005);
    assert_eq!(c.host.state(), State::Connected);
    c.host.tick(10_006);
    assert_eq!(c.host.state(), State::Fault);
}

#[test]
fn refused_acl_is_discarded_on_link_loss_even_when_the_handle_is_reused() {
    let mut c = blocked_read();
    c.usb.input.push_back(Rx::Event(LOST.to_vec()));
    c.pump(7);
    assert_eq!(c.host.state(), State::Ready);
    let sends = c.usb.sends;
    c.usb.busy = false;
    call(&mut c, ctl::CONNECT, 0x0605_0403_0201, 0, 8).unwrap();
    c.pump(8);
    assert_eq!(c.host.state(), State::Connected);
    assert_eq!(c.usb.sends, sends + 1);
    assert_eq!(call(&mut c, ctl::RESULT, 0, 0, 9), Err(-ENODATA));
}

#[test]
fn absent_controller_writes_nothing_and_software_test_needs_no_lease() {
    let mut c = Control::new(Radio {
        missing: true,
        ..Radio::default()
    });
    assert_eq!(call(&mut c, ctl::STATUS, 0, 0, 0).unwrap(), "Detached");
    assert!(call(&mut c, ctl::SELFTEST, 0, 0, 0)
        .unwrap()
        .contains("passed"));
    assert_eq!(call(&mut c, ctl::ATTACH, 0x8087, 0x0a2b, 0), Err(-ENODEV));
    for op in [ctl::SCAN, ctl::READ, ctl::CONNECT] {
        assert_eq!(call(&mut c, op, 1, 0, 0), Err(-ENODEV));
    }
    assert_eq!(c.usb.sends, 0);
}

#[test]
fn busy_command_waits_for_credit_if_controller_retracts_it() {
    let mut c = Control::new(Radio::default());
    attach(&mut c);
    let sends = c.usb.sends;
    c.usb.busy = true;
    call(&mut c, ctl::SCAN, 1, 0, 5).unwrap();
    c.usb.input.push_back(Rx::Event(vec![14, 3, 0, 0, 0]));
    c.pump(5);
    c.usb.busy = false;
    c.pump(6);
    assert_eq!(c.usb.sends, sends);
    c.usb.input.push_back(Rx::Event(vec![15, 4, 0, 1, 0, 0]));
    c.pump(7);
    assert_eq!(c.host.state(), State::Scanning);
    assert_eq!(c.usb.sends, sends + 2);
}

#[test]
fn busy_retries_once_timeout_drops_pending_and_loss_invalidates_lease() {
    let mut c = Control::new(Radio {
        busy: true,
        ..Radio::default()
    });
    call(&mut c, ctl::ATTACH, 0x8087, 0x0a2b, 0).unwrap();
    c.pump(1);
    assert_eq!(c.usb.sends, 0);
    assert!(c.host.command.as_ref().is_some_and(|cmd| !cmd.sent()));
    c.usb.busy = false;
    c.pump(2);
    assert_eq!(c.usb.sends, 4);
    c.pump(3);
    c.pump(4);
    assert_eq!(c.host.state(), State::Ready);
    c.usb.online = false;
    c.pump(5);
    assert_eq!(c.wait_ms(5), 0);
    assert!(call(&mut c, ctl::STATUS, 0, 0, 5)
        .unwrap()
        .contains("USB error -19"));
    c.usb.busy = true;
    call(&mut c, ctl::ATTACH, 0x8087, 0x0a2b, 6).unwrap();
    c.pump(7);
    c.pump(3000);
    assert!(c.host.command.is_none() && !c.usb.online);
    assert!(call(&mut c, ctl::STATUS, 0, 0, 3000)
        .unwrap()
        .contains("Timeout"));
    c.usb.busy = false;
    c.usb.fail_reset = true;
    call(&mut c, ctl::ATTACH, 0x8087, 0x0a2b, 3001).unwrap();
    c.pump(3001);
    assert!(call(&mut c, ctl::STATUS, 0, 0, 3001)
        .unwrap()
        .contains("Controller(1)"));
    assert_eq!(c.wait_ms(3001), 0);
}

fn scanning() -> Control<Radio> {
    let mut c = Control::new(Radio::default());
    attach(&mut c);
    call(&mut c, ctl::SCAN, 10, 0, 5).unwrap();
    c.pump(5);
    assert_eq!(c.host.state(), State::Scanning);
    c
}

const PADDED_FEATURES: [u8; 17] = [0x0e, 14, 1, 4, 0x10, 0, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0];

#[test]
fn barrot_zero_trailers_do_not_poison_scan_or_stop() {
    let mut c = scanning();
    let adapter = c.adapter.as_mut().unwrap();
    (adapter.vid, adapter.pid) = (0x33fa, 0x0010);
    let mut report = vec![0x3e, 30, 2, 1, 0, 0, 1, 2, 3, 4, 5, 7, 18, 17, 9];
    report.extend_from_slice(b"CorgOS test peer");
    report.extend_from_slice(&[200, 0]);
    assert_eq!(report.len(), 33);
    for input in [PADDED_FEATURES.to_vec(), report] {
        c.usb.input.push_back(Rx::Event(input));
        c.pump(10);
        assert!(c.host.event_rx.data.is_empty());
    }
    assert!(call(&mut c, ctl::DEVICES, 0, 0, 11)
        .unwrap()
        .contains("CorgOS test peer"));
    c.pump(10 + crate::COMMAND_MS);
    assert_eq!(c.host.state(), State::Scanning);
    c.pump(10_005);
    assert_eq!(c.host.state(), State::Ready);
    assert_eq!(c.usb.resets, 1);
}

#[test]
fn barrot_padding_requires_an_isolated_aligned_event() {
    let mut c = scanning();
    let event = PADDED_FEATURES;
    assert_eq!(c.usb_event(&event), event);
    let adapter = c.adapter.as_mut().unwrap();
    (adapter.vid, adapter.pid) = (0x33fa, 0x0010);
    for (offset, value) in [(1, 13), (1, 15), (1, 16), (3, 5), (16, 0x3e)] {
        let mut other = event;
        other[offset] = value;
        assert_eq!(c.usb_event(&other), other);
    }
    let mut full = [0; 257];
    full[..3].copy_from_slice(&[0x3e, 255, 2]);
    assert_eq!(c.usb_event(&full), full);
    let joined = [&event[..16], &event[..]].concat();
    assert_eq!(c.usb_event(&joined), joined);
    let mut unaligned = [0; 18];
    unaligned[..3].copy_from_slice(&[0x3e, 15, 2]);
    assert_eq!(c.usb_event(&unaligned), unaligned);
    unaligned[1] = 14;
    assert_eq!(c.usb_event(&unaligned), unaligned);

    // A split header leaves the next transfer inside the previous event,
    // even when that transfer happens to resemble a padded event.
    let event = [0x3e, 14, 2, 1, 0, 0, 1, 2, 3, 4, 5, 6, 2, 1, 9, 200, 0];
    c.usb.input.push_back(Rx::Event(vec![0xff]));
    c.usb.input.push_back(Rx::Event(event.to_vec()));
    c.usb.input.push_back(Rx::Acl(event.to_vec()));
    c.pump(10);
    assert_eq!(&c.host.event_rx.data[1..], &event);
    assert_eq!(c.host.acl_rx.data, event);
}

fn malformed_report(c: &mut Control<Radio>) {
    c.usb.input.push_back(Rx::Event(vec![62, 4, 2, 1, 0, 0]));
    c.pump(10);
}

#[test]
fn scan_fault_resets_before_usb_release_and_waits_for_the_status_stage() {
    let mut c = scanning();
    c.usb.detach_busy = true;
    malformed_report(&mut c);
    assert_eq!(c.usb.resets, 2);
    assert!(c.usb.online);
    assert!(call(&mut c, ctl::STATUS, 0, 0, 10)
        .unwrap()
        .contains("Releasing"));
    assert_eq!(call(&mut c, ctl::SCAN, 1, 0, 10), Err(-EBUSY));
    c.usb.detach_busy = false;
    c.pump(15);
    assert_eq!(c.wait_ms(15), 0);
    assert!(!c.usb.online);
    assert_eq!(c.usb.resets, 2);
    let status = call(&mut c, ctl::STATUS, 0, 0, 15).unwrap();
    assert!(status.contains("Malformed, controller reset confirmed"));
}

#[test]
fn scan_timeout_reports_only_frame_lengths_after_retirement() {
    let mut c = scanning();
    c.usb.input.push_back(Rx::Event(vec![62, 40, 2, 1, 0, 0, 0xba, 0xdb]));
    c.pump(10);
    c.pump(10 + crate::COMMAND_MS);
    let status = call(&mut c, ctl::STATUS, 0, 0, 3000).unwrap();
    assert!(status.contains("Timeout in Scanning credits=1 event=8/42"), "{status}");
    assert!(status.contains("radio state unconfirmed"));
    assert_eq!(c.usb.resets, 1);
}

#[test]
fn loss_and_missing_or_failed_reset_do_not_claim_the_radio_stopped() {
    let mut c = scanning();
    c.usb.online = false;
    c.pump(7);
    assert_eq!(c.usb.resets, 1);
    assert!(call(&mut c, ctl::STATUS, 0, 0, 8)
        .unwrap()
        .contains("radio state unconfirmed"));

    for silent in [true, false] {
        let mut c = scanning();
        c.usb.silent_reset = silent;
        c.usb.fail_reset = !silent;
        malformed_report(&mut c);
        if silent {
            assert_eq!(c.host.state(), State::Resetting);
            c.pump(1000);
            assert!(c.usb.online);
            c.pump(10 + crate::COMMAND_MS);
        }
        assert_eq!(c.wait_ms(3000), 0);
        assert_eq!(c.usb.resets, 2);
        assert!(call(&mut c, ctl::STATUS, 0, 0, 3000)
            .unwrap()
            .contains("radio state unconfirmed"));
    }
}

#[test]
fn disconnect_timeout_reuses_only_an_unsubmitted_credit() {
    for busy in [true, false] {
        let mut c = Control::new(Radio::default());
        attach(&mut c);
        call(&mut c, ctl::CONNECT, 0x0605_0403_0201, 0, 5).unwrap();
        c.pump(5);
        assert_eq!(c.host.state(), State::Connected);
        c.usb.busy = busy;
        c.usb.silent_disconnect = !busy;
        call(&mut c, ctl::DISCONNECT, 0, 0, 10).unwrap();
        c.pump(10);
        assert_eq!(c.host.state(), State::Disconnecting);
        c.pump(10 + crate::COMMAND_MS);
        c.usb.busy = false;
        c.pump(20 + crate::COMMAND_MS);
        let status = call(&mut c, ctl::STATUS, 0, 0, 3000).unwrap();
        if busy {
            assert_eq!(c.usb.resets, 2);
            assert!(status.contains("controller reset confirmed"));
        } else {
            assert_eq!(c.usb.resets, 1);
            assert!(status.contains("radio state unconfirmed"));
        }
    }
}
