//! Two independent callers share one DNS question, then open independent
//! TCP streams. The graph tracks the caller and transport separately: a
//! reply wakes a live caller once, exit abandons its pending reply, and
//! the last close can leave a bounded FIN drain behind. A silent peer
//! never answers the FIN. In-memory production tests below check the
//! concrete boundary and cancellation rules behind these transitions.
use crate::model_checker::{check_progress, FormalModel};
use corgos_abi::posix::{
    EBADF, EINVAL, ENOENT, ETIMEDOUT, POLLERR, POLLHUP, POLLOUT, SOCK_DGRAM, SOCK_STREAM,
};
use corgos_net::stack::{
    CorgosNetStack as Stack, DNS_TIMEOUT_NS, TCP_CLOSE_TIMEOUT_NS, TCP_CONNECT_TIMEOUT_NS,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Caller {
    Resolving,
    Connecting,
    Open(u8), // one or two descriptors
    Exited,
    Finished,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Wire {
    None,
    Syn,
    Established,
    Draining,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct State {
    callers: [Caller; 2],
    tcp: [Wire; 2],
    replies: [u8; 2],
    dns_active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Normal,
    CancelOtherWaiters,
    KeepSynOnExit,
    NoDrainTimer,
}

impl FormalModel for Transport {
    type State = State;
    fn name(&self) -> &'static str {
        "Shared DNS to TCP"
    }
    fn initial_states(&self) -> Vec<State> {
        vec![State {
            callers: [Caller::Resolving; 2],
            tcp: [Wire::None; 2],
            replies: [0; 2],
            dns_active: true,
        }]
    }
    fn next_states(&self, s: &State) -> Vec<(&'static str, State)> {
        use Caller::*;
        if self.is_valid_terminal(s) {
            return vec![];
        }
        let mut out = vec![("unrelated wakeup", *s)];
        if s.dns_active {
            let mut n = *s;
            n.dns_active = false;
            for i in 0..2 {
                if n.callers[i] == Resolving {
                    n.callers[i] = Connecting;
                    n.tcp[i] = Wire::Syn;
                }
            }
            out.push(("DNS answer starts active opens", n));
        }
        for (i, &caller) in s.callers.iter().enumerate() {
            match caller {
                Resolving | Connecting => {
                    for exited in [false, true] {
                        let mut n = *s;
                        if exited {
                            n.callers[i] = Exited;
                        } else {
                            n.callers[i] = Finished;
                            n.replies[i] += 1;
                        }
                        if caller == Resolving {
                            n.dns_active =
                                *self != Self::CancelOtherWaiters && n.callers.contains(&Resolving);
                        } else if !exited || *self != Self::KeepSynOnExit {
                            n.tcp[i] = Wire::None;
                        }
                        out.push((
                            if exited {
                                "exit during wait"
                            } else {
                                "timeout or reset"
                            },
                            n,
                        ));
                    }
                    if caller == Connecting {
                        let mut n = *s;
                        n.callers[i] = Open(1);
                        n.tcp[i] = Wire::Established;
                        n.replies[i] += 1;
                        out.push(("handshake completes", n));
                    }
                }
                Open(refs) => {
                    let mut n = *s;
                    if refs == 1 {
                        n.callers[i] = Open(2);
                        out.push(("duplicate descriptor", n));
                        n.callers[i] = Finished;
                        n.tcp[i] = Wire::Draining;
                    } else {
                        n.callers[i] = Open(1);
                    }
                    out.push(("close descriptor", n));
                }
                Finished if s.tcp[i] == Wire::Draining && *self != Self::NoDrainTimer => {
                    let mut n = *s;
                    n.tcp[i] = Wire::None;
                    out.push(("silent peer FIN deadline", n));
                }
                _ => {}
            }
        }
        out
    }
    fn check_invariants(&self, s: &State) -> Result<(), String> {
        use Caller::*;
        if s.dns_active != s.callers.contains(&Resolving) {
            return Err("shared query lifetime".into());
        }
        for (i, &caller) in s.callers.iter().enumerate() {
            let valid = match caller {
                Resolving | Exited => s.tcp[i] == Wire::None,
                Connecting => s.tcp[i] == Wire::Syn,
                Open(1 | 2) => s.tcp[i] == Wire::Established,
                Open(_) => false,
                Finished => matches!(s.tcp[i], Wire::None | Wire::Draining),
            };
            if !valid {
                return Err("TCP lifetime disagrees with descriptor ownership".into());
            }
            if s.replies[i] != u8::from(matches!(caller, Open(_) | Finished)) {
                return Err("missing, duplicate or post-exit reply".into());
            }
        }
        Ok(())
    }
    fn is_valid_terminal(&self, s: &State) -> bool {
        s.callers
            .iter()
            .all(|c| matches!(c, Caller::Exited | Caller::Finished))
            && s.tcp == [Wire::None; 2]
    }
}

#[test]
fn progress_and_negative_controls() {
    use Transport::*;
    let stats = check_progress(&Normal, 256).unwrap();
    println!("{stats:?}");
    for (model, issue) in [
        (CancelOtherWaiters, "shared query lifetime"),
        (KeepSynOnExit, "TCP lifetime"),
        (NoDrainTimer, "No path to a valid terminal"),
    ] {
        let err = check_progress(&model, 256).unwrap_err();
        assert!(err.contains(issue), "{err}");
        println!("{model:?}: {err}");
    }
}

const CLIENT: [u8; 4] = [10, 0, 2, 15];
const SERVER: [u8; 4] = [10, 0, 2, 3];
const PEER: u32 = u32::from_be_bytes(SERVER);
const HOST: &str = "shared.test";

fn endpoints() -> (Stack, Stack) {
    let mut client = Stack::new([2, 0, 0, 0, 0, 1], CLIENT, SERVER);
    client.set_dns_servers(&[SERVER]);
    (client, Stack::new([2, 0, 0, 0, 0, 2], SERVER, CLIENT))
}

fn deliver(from: &mut Stack, to: &mut Stack, now: u64) {
    while let Some(frame) = from.pop_tx_frame() {
        to.ingest_rx_slice(&frame);
    }
    to.poll(now);
}

// Complete ARP and hold the server's SYN-ACK until a chosen poll.
fn syn_ack(client: &mut Stack, server: &mut Stack) -> Vec<u8> {
    for _ in 0..4 {
        deliver(client, server, 0);
        while let Some(frame) = server.pop_tx_frame() {
            if frame[12..14] == [8, 0] && frame[23] == 6 {
                return frame.to_vec();
            }
            client.ingest_rx_slice(&frame);
        }
        client.poll(0);
    }
    panic!("missing SYN-ACK");
}

#[test]
fn tcp_deadline_boundary_and_fin_without_peer() {
    for limit in [0, 20_000_000, TCP_CONNECT_TIMEOUT_NS * 2] {
        let deadline = if limit == 0 {
            TCP_CONNECT_TIMEOUT_NS
        } else {
            limit.min(TCP_CONNECT_TIMEOUT_NS)
        };
        for at in [deadline - 1, deadline, deadline + 1] {
            let (mut client, mut server) = endpoints();
            let baseline = client.sockets.iter().count();
            let listener = server.create_socket(SOCK_STREAM).unwrap();
            server.bind(listener, PEER, 8080).unwrap();
            server.listen(listener).unwrap();
            let id = client.create_socket(SOCK_STREAM).unwrap();
            client.connect_until(id, PEER, 8080, 0, limit).unwrap();
            let reply = syn_ack(&mut client, &mut server);
            assert_eq!(client.connect_state(id), Ok(false));
            assert_eq!(client.poll_revents(id), 0);
            assert!(client.try_recv_now(id, 16, 0).unwrap().is_none());
            client.ingest_rx_slice(&reply);
            client.poll(at);
            if at > deadline {
                assert_eq!(client.connect_state(id), Err(-ETIMEDOUT));
                assert_eq!(client.poll_revents(id), POLLERR | POLLHUP);
                client.close_socket(id, at);
            } else {
                let close = at + 2 * TCP_CONNECT_TIMEOUT_NS;
                client.poll(close);
                assert_eq!(client.connect_state(id), Ok(true));
                assert_ne!(client.poll_revents(id) & POLLOUT, 0);
                client.close_socket(id, close);
                assert_eq!(client.connect_state(id), Err(-EBADF));
                client.poll(close + TCP_CLOSE_TIMEOUT_NS - 1);
                assert_eq!(client.sockets.iter().count(), baseline + 1);
                client.poll(close + TCP_CLOSE_TIMEOUT_NS);
            }
            assert_eq!(client.sockets.iter().count(), baseline);
        }
    }
}

#[test]
fn canceled_open_does_not_follow_reused_slot() {
    for reset in [false, true] {
        let (mut client, mut server) = endpoints();
        let baseline = client.sockets.iter().count();
        let listener = server.create_socket(SOCK_STREAM).unwrap();
        server.bind(listener, PEER, 8080).unwrap();
        server.listen(listener).unwrap();
        let id = client.create_socket(SOCK_STREAM).unwrap();
        client.connect(id, PEER, 8080, 0).unwrap();
        let stale = syn_ack(&mut client, &mut server);
        if reset {
            client.deactivate_external_link();
            assert_eq!(client.connect_state(id), Err(-ETIMEDOUT));
            assert_eq!(client.sockets.iter().count(), baseline);
            client.set_static_ipv4(CLIENT, 24, Some(SERVER));
        }
        client.close_socket(id, 1);
        assert_eq!(client.sockets.iter().count(), baseline);
        assert_eq!(client.create_socket(SOCK_STREAM), Ok(id));
        client.connect(id, PEER, 8080, 2).unwrap();
        client.ingest_rx_slice(&stale);
        client.poll(TCP_CONNECT_TIMEOUT_NS);
        assert_eq!(client.connect_state(id), Ok(false));
        client.poll(TCP_CONNECT_TIMEOUT_NS + 2);
        assert_eq!(client.connect_state(id), Err(-ETIMEDOUT));
        assert_eq!(client.sockets.iter().count(), baseline);
    }
}

// Serve one real UDP A question. Coalescing means that a second caller
// must not place a second datagram on the wire.
fn answer(client: &mut Stack, server: &mut Stack, socket: u32, at: u64) {
    for step in 1..=8 {
        let now = step * 1_000_000;
        deliver(client, server, now);
        deliver(server, client, now);
    }
    let (mut response, ip, port) = server
        .try_recv_now(socket, 512, 8_000_000)
        .unwrap()
        .unwrap();
    assert!(server
        .try_recv_now(socket, 512, 8_000_000)
        .unwrap()
        .is_none());
    response[2..4].copy_from_slice(&[0x81, 0x80]);
    response[6..8].copy_from_slice(&1u16.to_be_bytes());
    // Pointer to the question, A, IN, TTL 60, four IPv4 octets.
    response.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    response.extend_from_slice(&SERVER);
    server.send_data(socket, ip, port, &response, at).unwrap();
    deliver(server, client, at);
}

#[test]
fn shared_dns_cancellation_and_deadline_boundaries() {
    const EARLY: u64 = 100_000_000;
    const LATE: u64 = 200_000_000;
    for cancel in [None, Some(1), Some(2)] {
        for at in [EARLY - 1, EARLY, EARLY + 1, LATE - 1, LATE, LATE + 1] {
            let (mut client, mut server) = endpoints();
            let socket = server.create_socket(SOCK_DGRAM).unwrap();
            server.bind(socket, PEER, 53).unwrap();
            for (id, end) in [(1, EARLY), (2, LATE)] {
                assert_eq!(client.resolve_dns(HOST, id, end, 0), Ok(None));
            }
            if let Some(id) = cancel {
                client.cancel_lookup(id);
                assert_eq!(client.resolve_dns(HOST, id, 0, 0), Err(-ENOENT));
            }
            answer(&mut client, &mut server, socket, at);
            let live = [(1, EARLY), (2, LATE)]
                .into_iter()
                .find(|&(id, end)| Some(id) != cancel && at < end);
            if let Some((id, _)) = live {
                assert_eq!(client.resolve_dns(HOST, id, 0, at), Ok(Some(PEER)));
                // Other live waiters use netd's cache-first path.
                assert_eq!(client.dns_lookup_cached(HOST, at), Some(PEER));
            } else {
                assert_eq!(client.dns_lookup_cached(HOST, at), None);
            }
            assert!(!client.has_lookups(), "{cancel:?} {at}");
        }
    }
}

#[test]
fn dns_last_owner_releases_once_and_stale_poll_cannot_restart() {
    let (mut client, _) = endpoints();
    assert_eq!(
        client.resolve_dns("wrong..name", 1, DNS_TIMEOUT_NS, 0),
        Err(-EINVAL)
    );
    assert_eq!(client.resolve_dns(HOST, 1, 5, 5), Err(-ETIMEDOUT));
    assert!(!client.has_lookups());
    for id in 1..=8 {
        assert_eq!(client.resolve_dns(HOST, id, DNS_TIMEOUT_NS, id), Ok(None));
        client.cancel_lookup(id - 1);
        assert_eq!(client.resolve_dns(HOST, id - 1, 0, id), Err(-ENOENT));
        assert_eq!(client.resolve_dns(HOST, id, 0, id), Ok(None));
        match id % 4 {
            0 => {
                client.deactivate_external_link();
                client.set_static_ipv4(CLIENT, 24, Some(SERVER));
                client.set_dns_servers(&[SERVER]);
            }
            1 => client.set_dns_servers(&[[10, 0, 2, 4]]),
            _ => client.cancel_lookup(id),
        }
        assert!(!client.resolving(HOST));
        client.cancel_lookup(id);
        assert_eq!(client.resolve_dns(HOST, id, 0, id), Err(-ENOENT));
        assert!(!client.resolving(HOST));
    }
}
