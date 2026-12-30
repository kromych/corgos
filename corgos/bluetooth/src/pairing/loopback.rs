//! Two production hosts, two software controllers and one simulated air link.
//! Test inputs are deterministic and never reach a transport.
use super::*;
use crate::replay::{connected, initialize, COMPLETED, CONNECTION, LOST, PEER};

fn require(ok: bool) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::Replay)
    }
}

fn command(host: &mut Host, opcode: u16) -> Result<Vec<u8>, Error> {
    let Some(Tx::Command(packet)) = host.take_tx(0) else {
        return Err(Error::Replay);
    };
    require(word(&packet) == opcode && packet.len() == 3 + packet[2] as usize)?;
    Ok(packet)
}

fn connect(central: &mut Host, peripheral: &mut Host) -> Result<(), Error> {
    peripheral.advertise(0, 30_000)?;
    for op in [0x2006, 0x2008, 0x200a] {
        command(peripheral, op)?;
        peripheral.feed_event(1, 0, &[14, 4, 1, op as u8, 0x20, 0])?;
    }
    require(peripheral.pop_event() == Some(Event::AdvertisingStarted))?;
    connected(central, 1, 0)?;
    let mut incoming = CONNECTION;
    incoming[6] = 1;
    incoming[8..14].copy_from_slice(&central.controller.address);
    peripheral.feed_event(1, 0, &incoming)?;
    require(
        peripheral.is_peripheral() && matches!(peripheral.pop_event(), Some(Event::Connected(_))),
    )
}

fn transmit(sender: &mut Host, receiver: &mut Host) -> Result<bool, Error> {
    let Some(tx) = sender.take_tx(0) else {
        return Ok(false);
    };
    let Tx::Acl(mut block) = tx else {
        return Err(Error::Replay);
    };
    // First-fragment flag differs between host and controller.
    if block[1] & 0x30 == 0 {
        block[1] |= 0x20;
    }
    sender.feed_event(1, 0, &COMPLETED)?;
    for part in block.chunks(7) {
        receiver.feed_acl(1, 0, part)?;
    }
    Ok(true)
}

pub(super) fn prompt(a: &mut Host, b: &mut Host) -> Result<u32, Error> {
    require(initialize(a, 0)? == 1 && initialize(b, 0)? == 1)?;
    b.controller.address = PEER.bytes;
    connect(a, b)?;
    b.pair(0, [0x34; 48])?;
    a.pair(0, [0x12; 48])?;
    for _ in 0..32 {
        transmit(a, b)?;
        transmit(b, a)?;
        if let PairStatus::Compare(n) = a.pairing_status() {
            if b.pairing_status() == PairStatus::Compare(n) {
                return Ok(n);
            }
        }
    }
    Err(Error::Replay)
}

fn encrypted(a: &mut Host, b: &mut Host) -> Result<(), Error> {
    let enable = command(a, ENABLE)?;
    require(enable.len() == 31 && enable[3..5] == [66, 0] && enable[5..15] == [0; 10])?;
    a.feed_event(1, 0, &[15, 4, 0, 1, 0x19, 0x20])?;
    b.feed_event(1, 0, &[62, 13, 5, 66, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])?;
    let reply = command(b, REPLY)?;
    require(reply.len() == 21 && reply[3..5] == [66, 0] && reply[5..] == enable[15..])?;
    b.feed_event(1, 0, &[14, 6, 1, 0x1a, 0x20, 0, 66, 0])?;
    for h in [a, b] {
        require(h.pairing_status() == PairStatus::Encrypting)?;
        h.feed_event(1, 0, &[8, 4, 0, 66, 0, 1])?;
        require(h.bond() == h.peer() && h.pairing_status() == PairStatus::Authenticated)?;
    }
    Ok(())
}

pub(crate) fn two_hosts() -> Result<(), Error> {
    let (mut a, mut b) = (Host::new(), Host::new());
    let n = prompt(&mut a, &mut b)?;
    a.compare(0, Some(n))?;
    require(transmit(&mut a, &mut b)?)?;
    require(a.bond().is_none() && b.bond().is_none())?;
    b.compare(0, Some(n))?;
    require(transmit(&mut b, &mut a)?)?;
    encrypted(&mut a, &mut b)?;
    // Check forward progress with two requests outstanding in opposite
    // directions on two single-credit controllers.
    for h in [&mut a, &mut b] {
        h.read(0, 3)?;
    }
    for _ in 0..2 {
        require(transmit(&mut a, &mut b)?)?;
        require(transmit(&mut b, &mut a)?)?;
    }
    for h in [&mut a, &mut b] {
        require(
            matches!(h.pop_event(),Some(Event::Gatt(GattEvent::Read { handle:3, value })) if value==b"CorgOS"),
        )?;
    }
    for h in [&mut a, &mut b] {
        h.feed_event(1, 0, &LOST)?;
        require(h.pop_event() == Some(Event::Disconnected(0x16)))?;
        require(h.pairing_status() == PairStatus::Idle && h.bond().is_some())?;
    }
    connect(&mut a, &mut b)?;
    a.start_encryption(0)?;
    encrypted(&mut a, &mut b)?;
    for h in [&mut a, &mut b] {
        h.forget(0)?;
        require(h.bond().is_none() && h.state() == State::Disconnecting)?;
    }
    Ok(())
}
