//! Explicit unencrypted two-way calls. Never selected by TLS negotiation.
//! Check the chosen subnet before connecting and the actual socket after
//! accepting or connecting, then again before sending each camera frame.
use super::{posix, PrivateBytes, Result, Socket};
use alloc::vec::Vec;
use core::net::Ipv4Addr;
use corgos_net::{
    router::prefix_mask,
    snout::{Frame, Wire, VIDEO_FRAMES},
};

const SUBNET: &str = "need a peer on the same IPv4 subnet";
const CHANGED: &str = "peer or local subnet changed";
const PROTOCOL: &str = "expected an unencrypted Snout peer on the same subnet";

fn on_link(local: u32, prefix: u8, peer: u32) -> bool {
    let mask = prefix_mask(prefix);
    let unicast = |ip: u32| {
        !matches!(ip >> 24, 0 | 127 | 224..=255)
            && (prefix == 31 || (ip & !mask != 0 && ip & !mask != !mask))
    };
    (1..=31).contains(&prefix)
        && local != peer
        && local & mask == peer & mask
        && unicast(local)
        && unicast(peer)
}

pub(super) fn destination(address: &str) -> Result<(Ipv4Addr, u16)> {
    let (ip, port) = address.split_once(':').ok_or("expected peer IPv4:PORT")?;
    let peer = ip.parse::<Ipv4Addr>().map_err(|_| SUBNET)?;
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|p| *p >= 1024)
        .ok_or("expected port 1024-65535")?;
    let interfaces = posix::net_stat(1).map_err(|_| SUBNET)?;
    for line in interfaces.lines() {
        let mut fields = line.split_ascii_whitespace();
        if fields.next() != Some("IFACE")
            || fields.next() == Some("lo")
            || fields.next() != Some("UP")
        {
            continue;
        }
        if let Some((ip, prefix)) = fields.nth(1).and_then(|v| v.split_once('/')) {
            if let (Ok(local), Ok(prefix)) = (ip.parse::<Ipv4Addr>(), prefix.parse::<u8>()) {
                if on_link(local.into(), prefix, peer.into()) {
                    return Ok((peer, port));
                }
            }
        }
    }
    Err(SUBNET)
}

pub(super) struct Plain {
    pub(super) wire: Socket,
    network: (u32, u8, u32),
    answering: bool,
    seq: u32,
    sent: u32,
    received: u32,
}

fn read_exact(wire: &mut Socket, mut out: &mut [u8]) -> Result<()> {
    while !out.is_empty() {
        let n = wire.read(out)?;
        if n == 0 || n > out.len() {
            return Err("peer disconnected");
        }
        out = &mut out[n..];
    }
    Ok(())
}

impl Plain {
    pub(super) fn open(mut wire: Socket, answering: bool, expected: Ipv4Addr) -> Result<Self> {
        let network = posix::socket_ipv4(wire.fd).map_err(|_| SUBNET)?;
        let (local, prefix, peer) = network;
        if peer != u32::from(expected) || !on_link(local, prefix, peer) {
            return Err(SUBNET);
        }
        // Confirm matching modes, complementary roles and identical CIDR
        // lengths before either camera starts. This does not authenticate.
        let mut hello = *b"SNOUT-PLAIN-1\0\0";
        hello[13] = u8::from(answering);
        hello[14] = prefix;
        wire.write_all(&hello)?;
        hello[13] ^= 1;
        let mut remote = [0; 15];
        read_exact(&mut wire, &mut remote)?;
        if remote != hello {
            return Err(PROTOCOL);
        }
        let call = Self {
            wire,
            network,
            answering,
            seq: 0,
            sent: 0,
            received: 0,
        };
        call.check()?;
        Ok(call)
    }

    fn check(&self) -> Result<()> {
        if posix::socket_ipv4(self.wire.fd) != Ok(self.network) {
            return Err(CHANGED);
        }
        Ok(())
    }

    fn send(&mut self, frame: Frame, jpeg: &[u8]) -> Result<()> {
        let header = frame.header(self.seq, self.sent, jpeg.len())?;
        let mut packet = PrivateBytes(Vec::with_capacity(header.len() + jpeg.len()));
        packet.0.extend_from_slice(&header);
        packet.0.extend_from_slice(jpeg);
        self.check()?;
        self.wire.write_all(&packet.0)?;
        self.sent = frame.elapsed_ms;
        Ok(())
    }

    fn receive(&mut self, buf: &mut [u8]) -> Result<Frame> {
        let mut header = [0; 16];
        read_exact(&mut self.wire, &mut header)?;
        let frame = Frame::from_header(&header, self.seq, self.received)?;
        read_exact(&mut self.wire, buf.get_mut(..frame.len).ok_or(PROTOCOL)?)?;
        self.received = frame.elapsed_ms;
        Ok(frame)
    }

    pub(super) fn exchange(&mut self, frame: Frame, jpeg: &[u8], buf: &mut [u8]) -> Result<Frame> {
        if self.seq >= VIDEO_FRAMES {
            return Err(PROTOCOL);
        }
        if !self.answering {
            self.send(frame, jpeg)?;
        }
        let image = self.receive(buf)?;
        if self.answering {
            self.send(frame, jpeg)?;
        }
        self.seq += 1;
        Ok(image)
    }
}

#[cfg(test)]
#[test]
fn cidr_uses_the_configured_mask_and_excludes_non_hosts() {
    let local = 0xc0a80182;
    assert!(on_link(local, 23, 0xc0a80002));
    assert!(!on_link(local, 24, 0xc0a80002));
    assert!(on_link(local, 24, 0xc0a80102));
    assert!(!on_link(local, 25, 0xc0a80102));
    assert!(on_link(local, 31, local + 1));
    for addr in [local, 0xc0a80180, 0xc0a801ff, 0x7f000001, 0, u32::MAX] {
        assert!(!on_link(local, 25, addr));
    }
    for prefix in [0, 32, 33, 255] {
        assert!(!on_link(local, prefix, local + 1));
    }
}
