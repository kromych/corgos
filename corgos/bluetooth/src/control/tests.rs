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
    sends: usize,
    input: VecDeque<Rx>,
}

impl Transport for Radio {
    fn attach(&mut self, vid: u16, pid: u16) -> Result<(), i32> {
        if self.missing || (vid, pid) != (0x8087, 0x0a2b) {
            return Err(-ENODEV);
        }
        self.online = true;
        Ok(())
    }
    fn detach(&mut self) -> Result<(), i32> {
        self.online = false;
        self.input.clear();
        Ok(())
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
                let body: &[u8] = match u16::from_le_bytes([lo, hi]) {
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
    call(&mut c, ctl::CONNECT, 0x0605_0403_0201, 0, 1006).unwrap();
    c.pump(1006);
    assert_eq!(c.host.state(), State::Connected);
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
fn busy_retries_once_timeout_drops_pending_and_loss_invalidates_lease() {
    let mut c = Control::new(Radio {
        busy: true,
        ..Radio::default()
    });
    call(&mut c, ctl::ATTACH, 0x8087, 0x0a2b, 0).unwrap();
    c.pump(1);
    assert_eq!(c.usb.sends, 0);
    assert!(c.pending.is_some());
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
    assert!(c.pending.is_none() && !c.usb.online);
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
