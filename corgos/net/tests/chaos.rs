//! In-memory Ethernet only. Replay the fault schedule with CORGOS_CHAOS_SEED.

use corgos_abi::posix::SOCK_STREAM;
use corgos_net::stack::{CorgosNetStack, FrameBuf};
use smoltcp::wire::{
    EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet, TcpPacket, TcpSeqNumber, UdpPacket,
};

const SERVER: [u8; 4] = [10, 0, 2, 2];

fn endpoints() -> (CorgosNetStack, CorgosNetStack) {
    let client = [10, 0, 2, 15];
    (
        CorgosNetStack::new([2, 0, 0, 0, 0, 1], client, SERVER),
        CorgosNetStack::new([2, 0, 0, 0, 0, 2], SERVER, client),
    )
}

fn deliver(src: &mut CorgosNetStack, dst: &mut CorgosNetStack) {
    while let Some(frame) = src.pop_tx_frame() {
        dst.ingest_rx_slice(&frame);
        src.recycle_frame(frame);
    }
}

fn tick(a: &mut CorgosNetStack, b: &mut CorgosNetStack, now: &mut u64) {
    *now += 5_000_000;
    deliver(a, b);
    deliver(b, a);
    a.poll(*now);
    b.poll(*now);
}

fn ipv4(frame: &FrameBuf) -> Option<Ipv4Packet<&[u8]>> {
    let eth = EthernetFrame::new_checked(frame.as_slice()).unwrap();
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    Some(Ipv4Packet::new_checked(eth.payload()).unwrap())
}

fn data_sequence(frame: &FrameBuf) -> Option<TcpSeqNumber> {
    let ip = ipv4(frame)?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    (!tcp.payload().is_empty()).then(|| tcp.seq_number())
}

/// Wait for a flight of distinct data segments, then change A B C to C C B.
/// Neither the sender nor the receiver gets a second copy of A from the wire.
fn disrupt(src: &mut CorgosNetStack, dst: &mut CorgosNetStack, seed: u64) -> Option<TcpSeqNumber> {
    let flight = &mut src.dev.tx_queue;
    let threshold = 3 + (seed % 4) as usize;
    if flight.len() < threshold || !flight.iter().all(|f| data_sequence(f).is_some()) {
        return None;
    }
    let at = (seed.rotate_left(17) % (flight.len() - 2) as u64) as usize;
    let lost = flight.remove(at).unwrap();
    let seq = data_sequence(&lost).unwrap();
    flight.swap(at, at + 1);
    src.recycle_frame(lost);
    for i in 0..=at {
        let frame = src.pop_tx_frame().unwrap();
        dst.ingest_rx_slice(&frame);
        if i == at {
            dst.ingest_rx_slice(&frame);
        }
        src.recycle_frame(frame);
    }
    Some(seq)
}

#[test]
fn chaos_tcp_recovers_after_loss_duplication_and_reordering() {
    for watermark in [0, 8] {
        tcp_loss_recovery(watermark);
    }
}

fn tcp_loss_recovery(watermark: usize) {
    let seed = std::env::var("CORGOS_CHAOS_SEED")
        .map(|s| {
            s.parse::<u64>()
                .expect("CORGOS_CHAOS_SEED must be a decimal u64")
        })
        .unwrap_or(20261226);
    eprintln!("CORGOS_CHAOS_SEED={seed}");
    let (mut client, mut server) = endpoints();
    client.set_tx_watermark(watermark);
    server.set_tx_watermark(watermark);
    let baseline = (client.sockets.iter().count(), server.sockets.iter().count());
    let mut now = 0;
    let ip = u32::from_be_bytes(SERVER);
    let listener = server.create_socket(SOCK_STREAM).unwrap();
    server.bind(listener, ip, 8080).unwrap();
    server.listen(listener).unwrap();
    let sender = client.create_socket(SOCK_STREAM).unwrap();
    client.connect(sender, ip, 8080, now).unwrap();
    for _ in 0..20 {
        tick(&mut client, &mut server, &mut now);
    }
    let receiver = server.accept_try(listener).unwrap().expect("TCP handshake");
    assert!(client.is_tcp_established(sender));

    // Distinct offsets make whole-segment swaps detectable. Submit once so
    // that only TCP itself can replace the omitted segment.
    let payload: Vec<u8> = (0..32_768u32).flat_map(u32::to_le_bytes).collect();
    let sent = client.send_data(sender, 0, 0, &payload, now).unwrap().0;
    assert_eq!(sent, payload.len());
    let mut lost = None;
    let mut retransmitted = false;
    let mut received = 0;
    let mut buf = [0; 4093];
    for _ in 0..4_000 {
        if let Some(seq) = lost {
            retransmitted |= client
                .dev
                .tx_queue
                .iter()
                .any(|f| data_sequence(f) == Some(seq));
        } else {
            lost = disrupt(&mut client, &mut server, seed);
        }
        tick(&mut client, &mut server, &mut now);
        if let Some((n, _, _)) = server.try_recv_into(receiver, &mut buf, now).unwrap() {
            assert_ne!(n, 0, "unexpected EOF at byte {received}");
            assert_eq!(
                &buf[..n],
                &payload[received..received + n],
                "offset {received}"
            );
            received += n;
            if received == sent {
                break;
            }
        }
    }
    assert!(lost.is_some(), "fault schedule did not run");
    assert!(retransmitted, "missing TCP retransmission");
    assert_eq!(received, sent, "delivery stalled after recovery");

    client.close_socket(sender, now);
    for _ in 0..100 {
        tick(&mut client, &mut server, &mut now);
    }
    let eof = server
        .try_recv_into(receiver, &mut buf, now)
        .unwrap()
        .expect("FIN");
    assert_eq!(eof.0, 0, "duplicate data after the payload");
    server.close_socket(receiver, now);
    server.close_socket(listener, now);
    for _ in 0..100 {
        tick(&mut client, &mut server, &mut now);
    }
    assert!(client.list_sockets().is_empty() && server.list_sockets().is_empty());
    assert_eq!(
        (client.sockets.iter().count(), server.sockets.iter().count()),
        baseline
    );
}

#[test]
fn overlapping_pings_expire_independently_and_link_loss_clears_names() {
    let (mut a, mut b) = endpoints();
    let mut now = 0;
    // Both processes use sequence one. Only the first request has a peer.
    a.begin_ping(1, SERVER, 1, now);
    a.begin_ping(2, [10, 0, 2, 99], 1, now);
    for _ in 0..10 {
        tick(&mut a, &mut b, &mut now);
    }
    assert_eq!(a.ping_result(2, 1), None);
    assert_eq!(a.ping_result(1, 1), Some(true));
    assert_eq!(a.ping_result(1, 1), Some(false));
    a.poll(corgos_net::stack::PING_TIMEOUT_NS);
    assert_eq!(a.ping_result(2, 1), Some(false));
    now = corgos_net::stack::PING_TIMEOUT_NS + 1;
    a.begin_ping(2, SERVER, 1, now);
    for _ in 0..10 {
        tick(&mut a, &mut b, &mut now);
    }
    assert_eq!(a.ping_result(2, 1), Some(true));
    a.begin_ping(3, SERVER, 1, now);
    a.dns_cache_insert("peer.local", u32::from_be_bytes(SERVER), now);
    a.deactivate_external_link();
    assert_eq!(a.ping_result(3, 1), Some(false));
    assert_eq!(a.dns_lookup_cached("peer.local", now), None);
    assert!(a.dns_servers().is_empty());
}

#[test]
fn chaos_canceled_dns_batches_stop_retransmitting() {
    fn drop_queries(stack: &mut CorgosNetStack) -> usize {
        let mut count = 0;
        while let Some(frame) = stack.pop_tx_frame() {
            if let Some(ip) = ipv4(&frame) {
                if ip.next_header() == IpProtocol::Udp
                    && UdpPacket::new_checked(ip.payload()).unwrap().dst_port() == 53
                {
                    count += 1;
                }
            }
            stack.recycle_frame(frame);
        }
        count
    }

    // Resolve ARP first so only the DNS request datagrams are lost.
    let (mut client, mut server) = endpoints();
    let mut now = 0;
    client.set_dns_servers(&[SERVER]);
    client.send_icmp_ping(SERVER, 1, now);
    for _ in 0..20 {
        tick(&mut client, &mut server, &mut now);
    }
    assert!(client.take_ping_reply(1));
    for _ in 0..32 {
        let batch: Vec<_> = (0..8)
            .map(|_| client.dns_start("cancel.example", now).unwrap())
            .collect();
        assert_eq!(drop_queries(&mut client), batch.len());
        for handle in batch.into_iter().rev() {
            assert_eq!(client.dns_poll(handle, now).unwrap(), None);
            client.dns_cancel(handle);
        }
    }

    // Retain one live query as a positive control across the retransmit timer.
    let active = client.dns_start("active.example", now).unwrap();
    assert_eq!(drop_queries(&mut client), 1);
    now += 1_100_000_000;
    client.poll(now);
    assert_eq!(drop_queries(&mut client), 1);
    client.dns_cancel(active);
    client.poll(now + 2_100_000_000);
    assert_eq!(drop_queries(&mut client), 0);
}

#[test]
fn tcp_handshake_deadline_frees_buffers_without_another_inbound_frame() {
    use corgos_abi::posix::{ETIMEDOUT, POLLERR, POLLHUP};
    use corgos_net::stack::TCP_CONNECT_TIMEOUT_NS;
    let (mut client, _) = endpoints();
    let baseline = client.sockets.iter().count();
    let peer = u32::from_be_bytes(SERVER);
    let id = client.create_socket(SOCK_STREAM).unwrap();
    let mut now = 50_000;
    for _ in 0..3 {
        client.connect(id, peer, 8080, now).unwrap();
        assert_eq!(client.sockets.iter().count(), baseline + 1);
        now += TCP_CONNECT_TIMEOUT_NS;
        client.poll(now - 1);
        assert_eq!(client.connect_state(id), Ok(false));
        assert_eq!(client.poll_delay_ns(now), Some(0));
        assert!(client.poll(now));
        assert_eq!(client.connect_state(id), Err(-ETIMEDOUT));
        assert_eq!(client.poll_revents(id), POLLERR | POLLHUP);
        assert_eq!(client.sockets.iter().count(), baseline);
        assert_eq!(client.send_data(id, 0, 0, b"x", now), Err(-ETIMEDOUT));
    }
    client.close_socket(id, now);
    assert_eq!(client.sockets.iter().count(), baseline);
}

#[test]
fn tcp_deadlines_do_not_follow_reused_ids_or_expire_established_connections() {
    use corgos_net::stack::{TCP_CLOSE_TIMEOUT_NS, TCP_CONNECT_TIMEOUT_NS};
    let (mut client, mut server) = endpoints();
    let baseline = (client.sockets.iter().count(), server.sockets.iter().count());
    let peer = u32::from_be_bytes(SERVER);
    let id = client.create_socket(SOCK_STREAM).unwrap();
    client.connect(id, peer, 8080, 0).unwrap();
    client.close_socket(id, 1);
    assert_eq!(client.sockets.iter().count(), baseline.0);
    let next = client.create_socket(SOCK_STREAM).unwrap();
    assert_eq!(id, next);
    client
        .connect(next, peer, 8080, TCP_CONNECT_TIMEOUT_NS / 2)
        .unwrap();
    let mut now = TCP_CONNECT_TIMEOUT_NS;
    client.poll(now);
    assert_eq!(client.connect_state(next), Ok(false));

    let listener = server.create_socket(SOCK_STREAM).unwrap();
    server.bind(listener, peer, 8080).unwrap();
    server.listen(listener).unwrap();
    for _ in 0..20 {
        tick(&mut client, &mut server, &mut now);
    }
    assert_eq!(client.connect_state(next), Ok(true));
    let receiver = server.accept_try(listener).unwrap().unwrap();
    now += 3 * TCP_CONNECT_TIMEOUT_NS.max(TCP_CLOSE_TIMEOUT_NS);
    tick(&mut client, &mut server, &mut now);
    assert_eq!(client.connect_state(next), Ok(true));
    client.send_data(next, 0, 0, b"still here", now).unwrap();
    for _ in 0..8 {
        tick(&mut client, &mut server, &mut now);
    }
    let (data, _, _) = server.try_recv_now(receiver, 64, now).unwrap().unwrap();
    assert_eq!(data, b"still here");

    // Losing carrier stops timer polls. Reclaim both a pending close and
    // a descriptor closed after carrier loss, keeping live sockets intact.
    client.close_socket(next, now);
    client.deactivate_external_link();
    server.deactivate_external_link();
    assert!(server.is_tcp_established(receiver));
    server.close_socket(receiver, now);
    server.close_socket(listener, now);
    assert_eq!(
        (client.sockets.iter().count(), server.sockets.iter().count()),
        baseline
    );
}

#[test]
fn tcp_close_during_simultaneous_open_releases_both_handshakes() {
    let (mut a, mut b) = endpoints();
    let baseline = (a.sockets.iter().count(), b.sockets.iter().count());
    let mut now = 0;
    // Resolve ARP, then cross the initial SYNs without delivering the ACKs.
    a.send_icmp_ping(SERVER, 1, now);
    for _ in 0..20 {
        tick(&mut a, &mut b, &mut now);
    }
    let client = u32::from_be_bytes(a.local_ip());
    let server = u32::from_be_bytes(b.local_ip());
    let left = a.create_socket(SOCK_STREAM).unwrap();
    let right = b.create_socket(SOCK_STREAM).unwrap();
    a.bind(left, client, 8081).unwrap();
    b.bind(right, server, 8082).unwrap();
    a.connect(left, server, 8082, now).unwrap();
    b.connect(right, client, 8081, now).unwrap();
    tick(&mut a, &mut b, &mut now);
    assert_eq!(a.debug_tcp_info(left).0, 4); // SYN-RECEIVED
    assert_eq!(b.debug_tcp_info(right).0, 4);
    a.close_socket(left, now);
    b.close_socket(right, now);
    assert_eq!(
        (a.sockets.iter().count(), b.sockets.iter().count()),
        baseline
    );
}

#[test]
fn tcp_close_reclaims_buffers_if_the_peer_never_finishes() {
    use corgos_net::stack::TCP_CLOSE_TIMEOUT_NS;
    for acknowledge_fin in [false, true] {
        let (mut client, mut server) = endpoints();
        let baseline = client.sockets.iter().count();
        let mut now = 0;
        let peer = u32::from_be_bytes(SERVER);
        let listener = server.create_socket(SOCK_STREAM).unwrap();
        server.bind(listener, peer, 8080).unwrap();
        server.listen(listener).unwrap();
        let sender = client.create_socket(SOCK_STREAM).unwrap();
        client.connect(sender, peer, 8080, now).unwrap();
        for _ in 0..20 {
            tick(&mut client, &mut server, &mut now);
        }
        let receiver = server.accept_try(listener).unwrap().unwrap();
        let deadline = now + TCP_CLOSE_TIMEOUT_NS;
        client.close_socket(sender, now);
        if acknowledge_fin {
            // The peer acknowledges our FIN but leaves its side open.
            for _ in 0..20 {
                tick(&mut client, &mut server, &mut now);
            }
            assert_eq!(
                server
                    .try_recv_now(receiver, 1, now)
                    .unwrap()
                    .unwrap()
                    .0
                    .len(),
                0
            );
        }
        client.poll(deadline - 1);
        assert_eq!(client.sockets.iter().count(), baseline + 1);
        assert_eq!(client.poll_delay_ns(deadline), Some(0));
        client.poll(deadline);
        assert_eq!(client.sockets.iter().count(), baseline);
        if !acknowledge_fin {
            // No frame was delivered to this still-open descriptor.
            server.poll(deadline * 2);
            assert!(server.is_tcp_established(receiver));
        }
    }
}
