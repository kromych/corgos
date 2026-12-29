//! Deterministic software controller for the host and guest smoke tests.
//! Check actual HCI and ATT bytes in both directions without a radio.
use super::*;
use alloc::vec;

pub(super) const PEER: Address = Address {
    random: false,
    bytes: [1, 2, 3, 4, 5, 6],
};
pub(super) const CONNECTION: [u8; 21] = [
    0x3e, 19, 1, 0, 0x42, 0, 0, 0, 1, 2, 3, 4, 5, 6, 32, 0, 0, 0, 0x90, 1, 0,
];
pub(super) const LOST: [u8; 6] = [5, 4, 0, 0x42, 0, 0x16];
pub(super) const COMPLETED: [u8; 7] = [0x13, 5, 1, 0x42, 0, 1, 0];

fn check(ok: bool) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::Replay)
    }
}

pub(super) fn complete(
    host: &mut Host,
    id: u64,
    now: u64,
    cmd: &[u8],
    reply: &[u8],
) -> Result<(), Error> {
    check(host.take_tx(now) == Some(Tx::Command(cmd.to_vec())))?;
    let [lo, hi] = [cmd[0], cmd[1]];
    let mut data = vec![0x0e, 4 + reply.len() as u8, 1, lo, hi, 0];
    data.extend_from_slice(reply);
    for chunk in data.chunks(3) {
        host.feed_event(id, now, chunk)?;
    }
    Ok(())
}

pub(super) fn initialize(host: &mut Host, now: u64) -> Result<u64, Error> {
    initialize_with_address(host, now, None)
}

pub(super) fn initialize_with_address(
    host: &mut Host,
    now: u64,
    address: Option<[u8; 6]>,
) -> Result<u64, Error> {
    let id = host.attach_with_address(now, address)?;
    // Dual-mode, one shared ACL buffer. Exercise the legacy buffer fallback.
    for (cmd, reply) in [
        (&[3, 12, 0][..], &[][..]),
        (&[1, 16, 0], &[8, 0x12, 0, 8, 2, 0, 0x34, 0]),
        (&[3, 16, 0], &[0, 0, 0, 0, 0x40, 0, 0, 0]),
        (&[0x6d, 12, 2, 1, 0], &[]),
        (&[3, 32, 0], &[1, 0, 0, 0, 0, 0, 0, 0]),
        (&[9, 16, 0], &[6, 5, 4, 3, 2, 1]),
        (&[2, 32, 0], &[0, 0, 0]),
        (&[5, 16, 0], &[27, 0, 0, 1, 0, 0, 0]),
        (&[1, 12, 8, 0x90, 0x80, 0, 0, 0, 0, 0, 0x20], &[]),
        (&[1, 32, 8, 0x17, 0, 0, 0, 0, 0, 0, 0], &[]),
    ] {
        complete(host, id, now, cmd, reply)?;
        if cmd == [9, 16, 0] {
            if let Some(bytes) = address {
                let mut set = [5, 32, 6, 0, 0, 0, 0, 0, 0];
                set[3..].copy_from_slice(&bytes);
                complete(host, id, now, &set, &[])?;
            }
        }
    }
    check(
        host.pop_event() == Some(Event::Ready)
            && host.state() == State::Ready
            && host.controller().acl_packets == 1,
    )?;
    Ok(id)
}

pub(super) fn begin(host: &mut Host, id: u64, now: u64) -> Result<(), Error> {
    host.connect(now, PEER)?;
    check(
        host.take_tx(now)
            == Some(Tx::Command(vec![
                13, 32, 25, 96, 0, 48, 0, 0, 0, 1, 2, 3, 4, 5, 6, 0, 24, 0, 40, 0, 0, 0, 0x90, 1,
                0, 0, 0, 0,
            ])),
    )?;
    host.feed_event(id, now, &[15, 4, 0, 1, 13, 32])
}

pub(super) fn connected(host: &mut Host, id: u64, now: u64) -> Result<(), Error> {
    begin(host, id, now)?;
    host.feed_event(id, now, &CONNECTION)?;
    check(host.pop_event() == Some(Event::Connected(PEER)) && host.peer() == Some(PEER))
}

fn scan(host: &mut Host, id: u64) -> Result<(), Error> {
    host.scan(0, 50)?;
    complete(host, id, 0, &[11, 32, 7, 1, 96, 0, 48, 0, 0, 0], &[])?;
    complete(host, id, 0, &[12, 32, 2, 1, 1], &[])?;
    check(host.pop_event() == Some(Event::ScanStarted))?;
    let report = [
        0x3e, 20, 2, 1, 0, 0, 1, 2, 3, 4, 5, 6, 8, 2, 1, 6, 4, 9, b'B', b'A', b'S', 216,
    ];
    host.feed_event(id, 25, &report)?;
    host.feed_event(id, 26, &report)?;
    check(
        host.devices().len() == 1
            && host.devices()[0].address == PEER
            && host.devices()[0].name() == Some("BAS"),
    )?;
    host.tick(50);
    complete(host, id, 50, &[12, 32, 2, 0, 0], &[])?;
    check(host.pop_event() == Some(Event::ScanStopped))
}

pub(super) fn inbound(host: &mut Host, id: u64, now: u64, pdu: &[u8]) -> Result<(), Error> {
    // Split an L2CAP PDU between two HCI packets, then split those into
    // arbitrary USB completions. Only the final fragment completes ATT.
    let mut data = vec![
        0x42,
        0x20,
        4,
        0,
        pdu.len() as u8,
        0,
        4,
        0,
        0x42,
        0x10,
        pdu.len() as u8,
        0,
    ];
    data.extend_from_slice(pdu);
    for chunk in data.chunks(3) {
        host.feed_acl(id, now, chunk)?;
    }
    Ok(())
}

fn exchange(
    host: &mut Host,
    id: u64,
    now: u64,
    request: &[u8],
    reply: &[u8],
    event: GattEvent,
) -> Result<(), Error> {
    let mut expected = vec![
        0x42,
        0,
        request.len() as u8 + 4,
        0,
        request.len() as u8,
        0,
        4,
        0,
    ];
    expected.extend_from_slice(request);
    check(host.take_tx(now) == Some(Tx::Acl(expected)))?;
    host.feed_event(id, now, &COMPLETED)?;
    inbound(host, id, now, reply)?;
    check(host.pop_event() == Some(Event::Gatt(event)))
}

fn battery(host: &mut Host, id: u64, now: u64) -> Result<(), Error> {
    host.exchange_mtu(now, MAX_MTU)?;
    exchange(host, id, now, &[2, 247, 0], &[3, 64, 0], GattEvent::Mtu(64))?;
    host.discover_services(now, 1, 0xffff)?;
    exchange(
        host,
        id,
        now,
        &[16, 1, 0, 255, 255, 0, 0x28],
        &[17, 6, 1, 0, 4, 0, 0x0f, 0x18],
        GattEvent::Attributes {
            entries: vec![Attribute::Service {
                start: 1,
                end: 4,
                uuid: Uuid::Short(0x180f),
            }],
            next: Some(5),
        },
    )?;
    host.discover_characteristics(now, 1, 4)?;
    exchange(
        host,
        id,
        now,
        &[8, 1, 0, 4, 0, 3, 0x28],
        &[9, 7, 2, 0, 0x12, 3, 0, 0x19, 0x2a],
        GattEvent::Attributes {
            entries: vec![Attribute::Characteristic {
                declaration: 2,
                value: 3,
                properties: 0x12,
                uuid: Uuid::Short(0x2a19),
            }],
            next: Some(4),
        },
    )?;
    host.discover_descriptors(now, 4, 4)?;
    exchange(
        host,
        id,
        now,
        &[4, 4, 0, 4, 0],
        &[5, 1, 4, 0, 2, 0x29],
        GattEvent::Attributes {
            entries: vec![Attribute::Descriptor {
                handle: 4,
                uuid: Uuid::Short(0x2902),
            }],
            next: None,
        },
    )?;
    host.read(now, 3)?;
    exchange(
        host,
        id,
        now,
        &[10, 3, 0],
        &[11, 86],
        GattEvent::Read {
            handle: 3,
            value: vec![86],
        },
    )?;
    host.subscribe(now, 3, 4, Subscription::Notify)?;
    exchange(
        host,
        id,
        now,
        &[18, 4, 0, 1, 0],
        &[19],
        GattEvent::Subscribed {
            handle: 3,
            mode: Subscription::Notify,
        },
    )?;
    inbound(host, id, now, &[27, 3, 0, 85])?;
    check(
        host.pop_event()
            == Some(Event::Gatt(GattEvent::Notification {
                connection: host.connection().ok_or(Error::Replay)?,
                handle: 3,
                value: vec![85],
            })),
    )
}

/// Replay reset, discovery, battery service, cancellation and 100 complete
/// attach/connect/disconnect/detach cycles. No access to host hardware or IPC.
pub fn self_test() -> Result<(), Error> {
    let mut host = Host::new();
    for n in 0..100 {
        let start = n * 20_000;
        let id = initialize(&mut host, start)?;
        if n == 0 {
            scan(&mut host, id)?;
            begin(&mut host, id, 60)?;
            host.tick(60 + CONNECT_MS);
            check(host.pop_event() == Some(Event::Error(Error::Timeout)))?;
            complete(&mut host, id, 60 + CONNECT_MS, &[14, 32, 0], &[])?;
            let mut cancelled = CONNECTION;
            cancelled[3] = 2;
            host.feed_event(id, 60 + CONNECT_MS, &cancelled)?;
            check(host.pop_event() == Some(Event::ConnectCancelled))?;
        }
        let now = start + 12_000;
        connected(&mut host, id, now)?;
        if n == 0 {
            battery(&mut host, id, now)?;
            // The one-packet controller must return the first credit before
            // the continuation can leave the host.
            host.write(now, 6, &[0x33; 32])?;
            let mut first = vec![66, 0, 27, 0, 35, 0, 4, 0, 18, 6, 0];
            first.extend_from_slice(&[0x33; 20]);
            check(host.take_tx(now) == Some(Tx::Acl(first)))?;
            check(host.take_tx(now).is_none())?;
            host.feed_event(id, now, &COMPLETED)?;
            let mut last = vec![66, 16, 12, 0];
            last.extend_from_slice(&[0x33; 12]);
            check(host.take_tx(now) == Some(Tx::Acl(last)))?;
            host.feed_event(id, now, &COMPLETED)?;
            inbound(&mut host, id, now, &[0x13])?;
            check(host.pop_event() == Some(Event::Gatt(GattEvent::Written(6))))?;
        } else {
            check(host.feed_event(id - 1, now, &LOST) == Err(Error::Stale))?;
        }
        host.disconnect(now)?;
        check(host.take_tx(now) == Some(Tx::Command(vec![6, 4, 3, 0x42, 0, 0x13])))?;
        host.feed_event(id, now, &[15, 4, 0, 1, 6, 4])?;
        host.feed_event(id, now, &LOST)?;
        check(host.pop_event() == Some(Event::Disconnected(0x16)) && host.state() == State::Ready)?;
        host.detach(id)?;
    }
    super::pairing::two_hosts()
}
