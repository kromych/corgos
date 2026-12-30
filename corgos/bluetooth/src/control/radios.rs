//! One independent control session per radio. The service polls all active
//! adapters in rotation, with a bounded amount of work on each turn.
use super::*;

#[derive(Default)]
pub(super) struct Stats {
    pub tx: u64,
    pub rx: u64,
    pub busy: u64,
    pub errors: u64,
    pub commands: u64,
    pub max_ack: u64,
    pub command_since: Option<u64>,
    pub last_progress: Option<u64>,
    max_late: u64,
    max_turn: u64,
}

impl Stats {
    pub fn report(&self, now: u64) -> String {
        let elapsed = |since: Option<u64>| since.map_or(0, |t| now.saturating_sub(t));
        format!(
            "tx={} rx={} busy={} errors={} commands={} max_ack_ms={} awaiting_ack_ms={} since_progress_ms={} max_late_ms={} max_turn_ms={}",
            self.tx,self.rx,self.busy,self.errors,self.commands,self.max_ack,
            elapsed(self.command_since),elapsed(self.last_progress),self.max_late,self.max_turn
        )
    }
}

struct Radio<T> {
    control: Control<T>,
    due: Option<u64>,
}

pub struct Radios<T> {
    slots: Vec<Radio<T>>,
    first: usize,
}

impl<T: Transport> Radios<T> {
    pub fn new(mut create: impl FnMut() -> T) -> Self {
        let slots = (0..ctl::MAX_RADIOS)
            .map(|_| Radio {
                control: Control::new(create()),
                due: None,
            })
            .collect();
        Self { slots, first: 0 }
    }

    pub fn handle(&mut self, msg: &IpcMsg, now: u64) -> Result<IpcMsg, i32> {
        ctl::validate(msg)?;
        let radio = &mut self.slots[msg.words[4] as usize];
        let reply = radio.control.handle(msg, now);
        // An inspection must not defer another scheduled poll. Mutations
        // need prompt service even if the radio previously had a long wait.
        if !matches!(
            msg.words[0],
            ctl::STATUS | ctl::STATS | ctl::MORE | ctl::CONTROLLERS | ctl::DEVICES | ctl::RESULT
        ) {
            radio.due = Some(radio.due.map_or(now, |due| due.min(now)));
        }
        reply
    }

    pub fn pump(&mut self, clock: impl Fn() -> u64) {
        let count = self.slots.len();
        // Leave room for a slow USB call and the POSIX relay's next
        // request. A late turn resumes with the first unserved adapter.
        let stop = clock().saturating_add(25);
        for offset in 0..count {
            let index = (self.first + offset) % count;
            let radio = &mut self.slots[index];
            let Some(due) = radio.due else { continue };
            let start = clock();
            if start >= stop {
                self.first = index;
                return;
            }
            if start < due {
                continue;
            }
            radio.control.pump_until(start, stop, &clock);
            let end = clock();
            let wait = radio.control.wait_ms(end);
            let stats = &mut radio.control.stats;
            stats.max_late = stats.max_late.max(start.saturating_sub(due));
            stats.max_turn = stats.max_turn.max(end.saturating_sub(start));
            radio.due = (wait != 0).then_some(end.saturating_add(wait));
        }
        self.first = (self.first + 1) % count;
    }

    /// The desktop withdrew its lease, e.g. during console lock.
    pub fn revoke_input(&mut self, index: usize, now: u64) {
        if let Some(radio) = self.slots.get_mut(index) {
            radio.control.stop_input(now);
            radio.due = Some(now);
        }
    }

    pub fn wait_ms(&self, now: u64) -> u64 {
        self.slots
            .iter()
            .filter_map(|r| r.due)
            .min()
            .map_or(0, |due| due.saturating_sub(now).max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use core::cell::Cell;

    #[derive(Default)]
    struct Port {
        blocked: bool,
        next: Option<Rx>,
    }

    impl Transport for Port {
        fn controllers(&self) -> Result<(Vec<bt_usb::Controller>, bool), i32> {
            Ok((Vec::new(), false))
        }
        fn attach(&mut self, _: u16, _: u16, id: u64) -> Result<u64, i32> {
            Ok(id)
        }
        fn detach(&mut self) -> Result<(), i32> {
            Ok(())
        }
        fn recv(&mut self) -> Result<Option<Rx>, i32> {
            Ok(self.next.take())
        }
        fn send(&mut self, tx: &Tx) -> Result<(), i32> {
            if self.blocked {
                return Err(-EBUSY);
            }
            let Tx::Command(data) = tx else {
                panic!("unexpected ACL")
            };
            if data[..2] == [3, 12] {
                self.next = Some(Rx::Event(vec![14, 4, 1, 3, 12, 0]));
            }
            Ok(())
        }
    }

    #[test]
    fn one_blocked_controller_does_not_stop_its_neighbors() {
        let mut r = Radios::new(Port::default);
        assert_eq!(r.wait_ms(0), 0);
        for i in 0..3 {
            let mut msg = ctl::request(ctl::ATTACH, 0x1234, 0x5678, 10 + i);
            msg.words[4] = i;
            r.handle(&msg, 0).unwrap();
        }
        r.slots[1].control.usb.blocked = true;
        let now = Cell::new(0);
        r.pump(|| now.get());
        assert_eq!(r.slots[1].control.stats.busy, 1);
        assert_eq!(r.slots[1].control.stats.tx, 0);
        for i in [0, 2] {
            assert_eq!(r.slots[i].control.stats.tx, 2);
            assert_eq!(r.slots[i].control.stats.rx, 1);
        }
        now.set(50);
        r.slots[1].control.usb.blocked = false;
        r.pump(|| {
            let t = now.get();
            now.set(t + 1);
            t
        });
        assert_eq!(r.slots[1].control.stats.rx, 1);
        assert!(r.slots[1].control.stats.max_turn >= 2);
        assert!(r.slots[1].control.stats.max_ack > 0);
        assert!(r.slots[1].control.stats.max_late >= 40);
        assert_eq!(r.slots[1].control.stats.tx, 2);
        // Verify that reading a paged snapshot for the last slot cannot
        // replace the first slot's cursor or transmit anything.
        let first = r.slots[0].control.serial;
        let mut msg = ctl::request(ctl::STATS, 0, 0, 0);
        msg.words[4] = 2;
        let result = r.handle(&msg, 60).unwrap();
        assert!(result.words[2] > ctl::CHUNK as u64);
        assert_eq!(r.slots[0].control.serial, first);
        assert_eq!(r.slots[2].control.stats.tx, 2);
        msg.words[4] = 3;
        assert_eq!(r.handle(&msg, 61).unwrap_err(), -EINVAL);
    }
}
