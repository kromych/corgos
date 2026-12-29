//! One LE central attempt, followed by reuse of the same peer and handle
//! on a fresh attachment. Explore command submission, HCI replies, remote
//! disconnect and local deadlines independently. Each prefix is replayed
//! against the production Host for both legacy and Barrot extended 1M
//! initiation. Equal public states with different outstanding commands
//! or handles are never merged.
//!
//! The controller sends Command Status before LE Connection Complete.
//! A submitted command can lose its reply. Time advances to the next
//! deadline in one step. USB release and a successful reattach are assumed.
use crate::model_checker::{check_progress, FormalModel};
use corgos_bluetooth::{Address, Error, Event, Host, State, Tx, COMMAND_MS, CONNECT_MS};

const CREATE: u16 = 0x200d;
const EXT_CREATE: u16 = 0x2043;
const CANCEL: u16 = 0x200e;
const DISCONNECT: u16 = 0x0406;
const PEER: Address = Address {
    random: true,
    bytes: [1, 2, 3, 4, 5, 0xc6],
};
const LINK: [u8; 21] = [
    0x3e, 19, 1, 0, 0x42, 0, 0, 1, 1, 2, 3, 4, 5, 0xc6, 32, 0, 0, 0, 0x90, 1, 0,
];
const LOST: [u8; 6] = [5, 4, 0, 0x42, 0, 0x16];

#[derive(Clone, Copy, Eq, PartialEq)]
enum Family {
    Legacy,
    Barrot,
}

const FAMILIES: [Family; 2] = [Family::Legacy, Family::Barrot];

impl Family {
    // Keep the transition graph and traces identical. Only translate to the
    // controller's command and event formats at the Host boundary.
    fn opcode(self, op: u16) -> u16 {
        match (self, op) {
            (Self::Barrot, CREATE) => EXT_CREATE,
            _ => op,
        }
    }

    fn create_status(self) -> [u8; 6] {
        let [lo, hi] = self.opcode(CREATE).to_le_bytes();
        [15, 4, 0, 1, lo, hi]
    }

    fn link(self) -> Vec<u8> {
        let mut frame = LINK.to_vec();
        if self == Self::Barrot {
            frame[1..3].copy_from_slice(&[31, 0x0a]);
            // Enhanced Connection Complete v1 inserts two unused RPAs.
            frame.splice(14..14, [0; 12]);
        }
        frame
    }
}

fn submit(host: &mut Host, now: u64, family: Family, op: u16) {
    let opcode = family.opcode(op);
    let Some(Tx::Command(bytes)) = host.take_tx(now) else {
        panic!("missing HCI command {opcode:#06x}");
    };
    assert_eq!(&bytes[..2], &opcode.to_le_bytes());
    assert_eq!(bytes.len(), 3 + usize::from(bytes[2]));
    match opcode {
        CREATE => {
            assert_eq!(bytes[8], u8::from(PEER.random));
            assert_eq!(bytes[9..15], PEER.bytes);
        }
        EXT_CREATE => {
            assert_eq!(bytes[2..6], [26, 0, 0, u8::from(PEER.random)]);
            assert_eq!(bytes[6..12], PEER.bytes);
            assert_eq!(bytes[12..17], [1, 96, 0, 48, 0]);
        }
        0x0c6d => assert_eq!(bytes[3..], [1, 0]),
        0x2001 => {
            let mask = match family {
                Family::Legacy => [0x17, 0],
                Family::Barrot => [0x14, 0x12],
            };
            assert_eq!(bytes[3..5], mask);
            assert_eq!(bytes[5..], [0; 6]);
        }
        CANCEL => assert_eq!(bytes.len(), 3),
        DISCONNECT => assert_eq!(&bytes[3..], &[0x42, 0, 0x13]),
        _ => {}
    }
    assert!(host.take_tx(now).is_none());
}

// Both controller profiles have one dedicated ACL buffer.
fn attach(host: &mut Host, now: u64, family: Family) -> u64 {
    let id = host.attach(now).unwrap();
    let mut complete = |opcode: u16, payload: &[u8]| {
        submit(host, now, family, opcode);
        let [lo, hi] = opcode.to_le_bytes();
        let mut reply = vec![0x0e, 4 + payload.len() as u8, 1, lo, hi, 0];
        reply.extend_from_slice(payload);
        host.feed_event(id, now, &reply).unwrap();
    };
    complete(0x0c03, &[]);
    match family {
        Family::Legacy => {
            complete(0x1001, &[8, 0, 0, 8, 2, 0, 0, 0]);
            complete(0x1003, &[0, 0, 0, 0, 0x60, 0, 0, 0]);
            complete(0x2003, &[1, 0, 0, 0, 0, 0, 0, 0]);
        }
        Family::Barrot => {
            complete(0x1001, &[13, 2, 2, 13, 0xe7, 8, 2, 0]);
            complete(0x1003, &[0, 0, 0, 0, 0x40, 0, 0, 0]);
            complete(0x0c6d, &[]);
            complete(0x2003, &[1, 16, 0, 0, 0, 0, 0, 0]);
        }
    }
    complete(0x1009, &[6, 5, 4, 3, 2, 1]);
    complete(0x2002, &[27, 0, 1]);
    complete(0x0c01, &[]);
    complete(0x2001, &[]);
    assert_eq!(host.pop_event(), Some(Event::Ready));
    id
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Action {
    Send(u16),
    Reply(u16, u8),
    Cancel,
    Deadline,
    Connected,
    WrongType,
    Failed,
    Disconnect,
    Lost,
    Reattach,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Phase {
    QueueCreate,
    SentCreate,
    CancelBeforeStatus,
    AwaitLink,
    QueueCancel,
    SentCancel,
    AwaitCancelledLink,
    Live,
    // A link raced a submitted Cancel. The command slot remains occupied.
    AwaitCancelWithHandle,
    DrainCancel,
    QueueDisconnect,
    SentDisconnect,
    DrainDisconnect,
    AwaitLoss,
    Idle,
    Fault,
    Recovered,
}

impl Phase {
    // Public state, only legal transmission, and time remaining until expiry.
    fn expected(self) -> (State, Option<u16>, Option<u64>) {
        use Phase::*;
        let short = Some(COMMAND_MS);
        match self {
            QueueCreate => (State::Connecting, Some(CREATE), short),
            SentCreate => (State::Connecting, None, short),
            AwaitLink => (State::Connecting, None, Some(CONNECT_MS)),
            QueueCancel => (State::Cancelling, Some(CANCEL), short),
            CancelBeforeStatus | SentCancel | AwaitCancelledLink => {
                (State::Cancelling, None, short)
            }
            Live => (State::Connected, None, None),
            QueueDisconnect => (State::Disconnecting, Some(DISCONNECT), short),
            AwaitLoss => (State::Disconnecting, None, Some(4000 + COMMAND_MS)),
            AwaitCancelWithHandle | DrainCancel | SentDisconnect | DrainDisconnect => {
                (State::Disconnecting, None, short)
            }
            Idle | Recovered => (State::Ready, None, None),
            Fault => (State::Fault, None, None),
        }
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Attempt {
    phase: Phase,
    trace: Vec<Action>,
}

struct Connection {
    family: Family,
    reuse_on_cancel_ack: bool,
}

impl FormalModel for Connection {
    type State = Attempt;
    fn name(&self) -> &'static str {
        match self.family {
            Family::Legacy => "Bluetooth LE connection lifetime (legacy)",
            Family::Barrot => "Bluetooth LE connection lifetime (Barrot extended 1M)",
        }
    }

    fn initial_states(&self) -> Vec<Attempt> {
        vec![Attempt {
            phase: Phase::QueueCreate,
            trace: Vec::new(),
        }]
    }

    fn next_states(&self, s: &Attempt) -> Vec<(&'static str, Attempt)> {
        use Action::*;
        use Phase::*;
        let mut out = vec![];
        let mut add = |label, action, phase| {
            let mut trace = s.trace.clone();
            trace.push(action);
            out.push((label, Attempt { phase, trace }));
        };
        if s.phase.expected().2.is_some() {
            let next = if s.phase == AwaitLink {
                QueueCancel
            } else {
                Fault
            };
            add("controller silent until deadline", Deadline, next);
        }
        match s.phase {
            QueueCreate => {
                add("cancel before submission", Cancel, Idle);
                add("submit create", Send(CREATE), SentCreate);
            }
            SentCreate | CancelBeforeStatus => {
                let next = if s.phase == SentCreate {
                    add("cancel during create", Cancel, CancelBeforeStatus);
                    AwaitLink
                } else {
                    QueueCancel
                };
                add("create accepted", Reply(CREATE, 0), next);
                add("create rejected", Reply(CREATE, 12), Idle);
            }
            AwaitLink => {
                add("cancel after status", Cancel, QueueCancel);
                add("matching completion", Connected, Live);
                add("address type mismatch", WrongType, QueueDisconnect);
                add("connection failed", Failed, Idle);
            }
            QueueCancel | AwaitCancelledLink => {
                if s.phase == QueueCancel {
                    add("submit cancel", Send(CANCEL), SentCancel);
                }
                add("late success", Connected, QueueDisconnect);
                add("late failure", Failed, Idle);
            }
            SentCancel => {
                let next = if self.reuse_on_cancel_ack {
                    Idle
                } else {
                    AwaitCancelledLink
                };
                add("cancel accepted", Reply(CANCEL, 0), next);
                add("cancel disallowed", Reply(CANCEL, 12), AwaitCancelledLink);
                add("cancel failed", Reply(CANCEL, 1), Fault);
                add("link beats cancel reply", Connected, AwaitCancelWithHandle);
                add("failure beats cancel reply", Failed, DrainCancel);
            }
            AwaitCancelWithHandle | DrainCancel => {
                let next = if s.phase == AwaitCancelWithHandle {
                    add("lost before cancel reply", Lost, DrainCancel);
                    QueueDisconnect
                } else {
                    Idle
                };
                add("drain cancel success", Reply(CANCEL, 0), next);
                add("drain cancel rejection", Reply(CANCEL, 12), next);
            }
            Live => {
                add("local disconnect", Disconnect, QueueDisconnect);
                add("remote disconnect", Lost, Idle);
            }
            QueueDisconnect => {
                add("submit disconnect", Send(DISCONNECT), SentDisconnect);
                add("lost before submission", Lost, Idle);
            }
            SentDisconnect => {
                add("disconnect accepted", Reply(DISCONNECT, 0), AwaitLoss);
                add("disconnect rejected", Reply(DISCONNECT, 2), Fault);
                add("lost before status", Lost, DrainDisconnect);
            }
            DrainDisconnect => {
                add("drain disconnect success", Reply(DISCONNECT, 0), Idle);
                add("drain disconnect rejection", Reply(DISCONNECT, 2), Idle);
            }
            AwaitLoss => add("disconnect complete", Lost, Idle),
            Idle | Fault => add("detach and reuse handle", Reattach, Recovered),
            Recovered => {}
        }
        out
    }

    fn check_invariants(&self, s: &Attempt) -> Result<(), String> {
        use Action::*;
        let mut host = Host::new();
        let mut now = 0;
        let family = self.family;
        let link = family.link();
        let id = attach(&mut host, now, family);
        host.connect(now, PEER).unwrap();
        let mut published = None;
        for &step in &s.trace {
            let before = host.state();
            match step {
                Send(op) => submit(&mut host, now, family, op),
                Cancel => host.cancel(now).unwrap(),
                Disconnect => host.disconnect(now).unwrap(),
                Deadline => {
                    now = host.deadline_ms().unwrap();
                    host.tick(now);
                }
                Reply(op, status) => {
                    let [lo, hi] = family.opcode(op).to_le_bytes();
                    let frame = if op == CANCEL {
                        [14, 4, 1, lo, hi, status]
                    } else {
                        [15, 4, status, 1, lo, hi]
                    };
                    let result = host.feed_event(id, now, &frame);
                    if host.state() == State::Fault {
                        assert_eq!(result, Err(Error::Controller(status)));
                    } else {
                        result.unwrap();
                    }
                }
                Connected | WrongType | Failed => {
                    let mut frame = link.clone();
                    frame[3] = u8::from(step == Failed) * 2;
                    frame[7] = u8::from(step != WrongType);
                    host.feed_event(id, now, &frame).unwrap();
                }
                Lost => host.feed_event(id, now, &LOST).unwrap(),
                Reattach => {
                    if before == State::Fault {
                        assert_eq!(host.feed_event(id, now, &link), Err(Error::Detached));
                        assert!(host.connection().is_none());
                    }
                    host.detach(id).unwrap();
                    let fresh = attach(&mut host, now, family);
                    host.connect(now, PEER).unwrap();
                    submit(&mut host, now, family, CREATE);
                    host.feed_event(fresh, now, &family.create_status())
                        .unwrap();
                    assert_eq!(host.feed_event(id, now, &link), Err(Error::Stale));
                    assert!(host.connection().is_none());
                    host.feed_event(fresh, now, &link).unwrap();
                    assert_eq!(host.pop_event(), Some(Event::Connected(PEER)));
                    assert_eq!(host.connection().unwrap().peer, PEER);
                    assert_ne!(host.connection(), published);
                    assert_eq!(host.feed_event(id, now, &LOST), Err(Error::Stale));
                    assert_eq!(host.peer(), Some(PEER));
                    host.feed_event(fresh, now, &LOST).unwrap();
                }
            }
            let mut announcements = 0;
            while let Some(event) = host.pop_event() {
                if let Event::Connected(addr) = event {
                    assert_eq!(addr, PEER);
                    announcements += 1;
                    published = host.connection();
                }
            }
            if announcements != usize::from(before == State::Connecting && step == Connected) {
                return Err("missing, duplicate or unsolicited connection announcement".into());
            }
        }
        let (phase, command, timeout) = s.phase.expected();
        if host.state() != phase || host.deadline_ms() != timeout.map(|dt| now + dt) {
            return Err(format!(
                "unexpected state or deadline: {:?} {:?}",
                host.state(),
                host.deadline_ms()
            ));
        }
        let peer = (phase == State::Connected).then_some(PEER);
        if host.peer() != peer || host.connection().map(|c| c.peer) != peer {
            return Err("peer exposed outside a live connection".into());
        }
        if let Some(op) = command {
            submit(&mut host, now, family, op);
        } else if host.take_tx(now).is_some() {
            return Err("unexpected command or double submission".into());
        }
        if host.connect(now, PEER).is_ok() != (phase == State::Ready) {
            return Err("controller reuse disagrees with teardown".into());
        }
        Ok(())
    }

    fn is_valid_terminal(&self, s: &Attempt) -> bool {
        s.phase == Phase::Recovered
    }
}

#[test]
fn connection_progress_and_negative_control() {
    for family in FAMILIES {
        let model = |reuse_on_cancel_ack| Connection {
            family,
            reuse_on_cancel_ack,
        };
        let stats = check_progress(&model(false), 2048).unwrap();
        println!("{stats:?}");
        assert!(stats.states_explored > 200);
        let error = check_progress(&model(true), 2048).unwrap_err();
        assert!(error.contains("cancel accepted"), "{error}");
    }
}

#[test]
fn create_deadline_precedes_delivery_at_the_same_instant() {
    for family in FAMILIES {
        for time in [CONNECT_MS - 1, CONNECT_MS, CONNECT_MS + 1] {
            let mut host = Host::new();
            let id = attach(&mut host, 0, family);
            host.connect(0, PEER).unwrap();
            submit(&mut host, 0, family, CREATE);
            host.feed_event(id, 0, &family.create_status()).unwrap();
            host.feed_event(id, time, &family.link()).unwrap();
            if time < CONNECT_MS {
                assert_eq!(host.peer(), Some(PEER));
                assert_eq!(host.pop_event(), Some(Event::Connected(PEER)));
            } else {
                assert_eq!(host.peer(), None);
                assert_eq!(host.pop_event(), Some(Event::Error(Error::Timeout)));
                assert_eq!(host.pop_event(), Some(Event::ConnectCancelled));
                submit(&mut host, time, family, DISCONNECT);
            }
        }
    }
}
