//! ICMP echo progress under loss, delayed delivery, link reset and key reuse.
//! Two callers share the sequence and destination. After both finish, the
//! first caller retries with the same key. A poll expires uncollected replies
//! before receiving packets. The graph abstracts the wire as one event per
//! delivery. The second test exercises concrete Ethernet frames and timers.
use crate::model_checker::{check_model, check_progress, FormalModel};
use corgos_net::stack::{CorgosNetStack, PING_TIMEOUT_NS as TIMEOUT};

const OWNERS: [u64; 3] = [11, 22, 11];
const SEQ: u16 = 1;
const CLIENT: [u8; 4] = [10, 0, 2, 15];
const SERVER: [u8; 4] = [10, 0, 2, 2];

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Probe {
    New,
    Waiting,
    Ready(usize), // index of the original wire request
    Expired,
    Done,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct State {
    probes: [Probe; 3],
    completions: [u8; 3],
    elapsed: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Echo {
    Normal,
    NoTimeout,
    ReuseIdentifier,
    KeepWaiter,
}

impl FormalModel for Echo {
    type State = State;
    fn name(&self) -> &'static str {
        "ICMP echo waiters"
    }
    fn initial_states(&self) -> Vec<State> {
        vec![State {
            probes: [Probe::Waiting, Probe::Waiting, Probe::New],
            completions: [0; 3],
            elapsed: TIMEOUT - 1,
        }]
    }
    fn next_states(&self, s: &State) -> Vec<(&'static str, State)> {
        use Probe::*;
        if self.is_valid_terminal(s) {
            return vec![];
        }
        let mut out = Vec::new();
        if s.probes == [Done, Done, New] {
            let mut next = *s;
            next.probes[2] = Waiting;
            next.elapsed = TIMEOUT - 1;
            return vec![("retry same owner and sequence", next)];
        }
        for (i, &probe) in s.probes.iter().enumerate() {
            if matches!(probe, Ready(_) | Expired) {
                let mut next = *s;
                next.completions[i] += 1;
                if *self != Echo::KeepWaiter {
                    next.probes[i] = Done;
                }
                out.push(("reply to caller", next));
            }
            // Duplicates and old frames may still be on the wire after
            // their submitting waiter has gone away. All use the same SEQ.
            if probe != New && s.elapsed < TIMEOUT {
                let mut next = *s;
                for (j, recipient) in next.probes.iter_mut().enumerate() {
                    if *recipient == Waiting
                        && OWNERS[i] == OWNERS[j]
                        && (i == j || *self == Echo::ReuseIdentifier)
                    {
                        *recipient = Ready(i);
                    }
                }
                out.push(("deliver echo", next));
            }
        }
        // Loss takes the timer edge with no preceding delivery. An unrelated
        // wakeup can always occur, even if there is no useful work left.
        out.push(("unrelated wakeup", *s));
        if s.elapsed < TIMEOUT {
            for reset in [false, true] {
                let mut next = *s;
                if !reset {
                    next.elapsed = TIMEOUT;
                }
                if reset || *self != Echo::NoTimeout {
                    for probe in &mut next.probes {
                        if matches!(probe, Waiting | Ready(_)) {
                            *probe = Expired;
                        }
                    }
                }
                out.push((if reset { "link reset" } else { "deadline" }, next));
            }
        }
        out
    }
    fn check_invariants(&self, s: &State) -> Result<(), String> {
        for (i, &probe) in s.probes.iter().enumerate() {
            if matches!(probe, Probe::Ready(source) if source != i) {
                return Err("stale reply delivered to a new request".into());
            }
            if s.completions[i] > 1 {
                return Err("duplicate caller completion".into());
            }
            if probe == Probe::Done && s.completions[i] != 1 {
                return Err("waiter retired without completion".into());
            }
        }
        if s.probes[2] != Probe::New && s.probes[0] != Probe::Done {
            return Err("retried a live key".into());
        }
        Ok(())
    }
    fn is_valid_terminal(&self, s: &State) -> bool {
        s.probes == [Probe::Done; 3]
    }
}

#[test]
fn every_reachable_waiter_can_finish_even_if_all_packets_are_lost() {
    let stats = check_progress(&Echo::Normal, 256).unwrap();
    println!("{stats:?}");
}

#[test]
fn omitted_rules_have_counterexamples() {
    // A stale waiter can keep waking forever. Deadlock checks alone miss it.
    check_model(&Echo::NoTimeout, 256).unwrap();
    for (fault, expected) in [
        (Echo::NoTimeout, "No path to a valid terminal"),
        (Echo::ReuseIdentifier, "stale reply delivered"),
        (Echo::KeepWaiter, "duplicate caller completion"),
    ] {
        let error = check_progress(&fault, 256).unwrap_err();
        assert!(error.contains(expected), "{error}");
        println!("{fault:?}: {error}");
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Delivery {
    Lost,
    EarlyCollected,
    EarlyUncollected,
    AtDeadline,
    Late,
}

// Run the real ARP exchange and retain just the peer's ICMP frame so its
// return time is under test control. All traffic stays on these two stacks.
fn submit(
    client: &mut CorgosNetStack,
    server: &mut CorgosNetStack,
    owner: u64,
    now: u64,
) -> Vec<u8> {
    client.begin_ping(owner, SERVER, SEQ, now);
    assert_eq!(client.ping_result(owner, SEQ), None);
    assert!(client
        .poll_delay_ns(now)
        .is_some_and(|delay| delay <= TIMEOUT));
    for _ in 0..4 {
        while let Some(frame) = client.pop_tx_frame() {
            server.ingest_rx_slice(&frame);
        }
        server.poll(now);
        while let Some(frame) = server.pop_tx_frame() {
            // Ethernet II IPv4, ICMP, echo reply (these frames have no options).
            if frame[12..14] == [8, 0] && frame[23] == 1 && frame[34] == 0 {
                return frame.to_vec();
            }
            client.ingest_rx_slice(&frame);
        }
        client.poll(now);
    }
    panic!("peer failed to produce a held echo for {owner}");
}

#[test]
fn production_echo_schedules() {
    use Delivery::*;
    let cases = [Lost, EarlyCollected, EarlyUncollected, AtDeadline, Late];
    for first in cases {
        for second in cases {
            for retry in cases {
                for reset in [false, true] {
                    replay([first, second, retry], reset);
                }
            }
        }
    }
}

fn replay(plan: [Delivery; 3], reset: bool) {
    use Delivery::*;
    let mut client = CorgosNetStack::new([2, 0, 0, 0, 0, 1], CLIENT, SERVER);
    let mut server = CorgosNetStack::new([2, 0, 0, 0, 0, 2], SERVER, CLIENT);
    let baseline = client.sockets.iter().count();
    let mut frames = Vec::new();
    let mut accepted = 0;
    for (start, range) in [(0, 0..2), (TIMEOUT + 1, 2..3)] {
        for i in range.clone() {
            frames.push(submit(&mut client, &mut server, OWNERS[i], start));
        }
        for delta in [TIMEOUT - 1, TIMEOUT, TIMEOUT + 1] {
            // Old generations can still reach the receiver during a retry.
            if range.start == 2 && delta < TIMEOUT {
                client.ingest_rx_slice(&frames[0]);
            }
            for i in range.clone().rev() {
                let when = match plan[i] {
                    Lost => continue,
                    EarlyCollected | EarlyUncollected => TIMEOUT - 1,
                    AtDeadline => TIMEOUT,
                    Late => TIMEOUT + 1,
                };
                if when == delta {
                    client.ingest_rx_slice(&frames[i]);
                    client.ingest_rx_slice(&frames[i]);
                    accepted += u64::from(delta < TIMEOUT);
                }
            }
            client.poll(start + delta);
            assert_eq!(client.icmp_replies, accepted, "{plan:?}, reset={reset}");
            for i in range.clone() {
                if delta < TIMEOUT && plan[i] == EarlyUncollected {
                    continue;
                }
                let expected = if delta >= TIMEOUT {
                    Some(false)
                } else if plan[i] == EarlyCollected {
                    Some(true)
                } else {
                    None
                };
                let result = client.ping_result(OWNERS[i], SEQ);
                assert_eq!(
                    result, expected,
                    "{plan:?}, reset={reset}, i={i}, t={delta}"
                );
                if result == Some(true) {
                    assert_eq!(client.ping_result(OWNERS[i], SEQ), Some(false));
                }
            }
            if reset && range.start == 0 && delta < TIMEOUT {
                client.deactivate_external_link();
                for owner in &OWNERS[..2] {
                    assert_eq!(client.ping_result(*owner, SEQ), Some(false));
                }
                client.set_static_ipv4(CLIENT, 24, Some(SERVER));
            }
            if delta >= TIMEOUT || (reset && range.start == 0) {
                assert_eq!(client.sockets.iter().count(), baseline);
            }
        }
    }
}
