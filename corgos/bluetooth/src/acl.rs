//! ACL packet credits, fragmentation, and LE fixed channels.
//! Core Vol 4, Part E §5.4.2 and Vol 3, Part A §§2-4.
use super::*;

const ATT: u16 = 4;
const SIGNALING: u16 = 5;
const SECURITY: u16 = 6;
const MAX_PDUS: usize = 8;
const FRAGMENT_MS: u64 = 5_000;
const SEND_MS: u64 = 10_000;

struct Outgoing {
    pdu: Vec<u8>,
    offset: usize,
    request: bool,
    due: u64,
}

#[derive(Default)]
pub(super) struct Link {
    outbound: VecDeque<Outgoing>,
    in_flight: u16,
    incoming: Vec<u8>,
    fragment_due: Option<u64>,
}

impl Link {
    pub fn deadline(&self) -> Option<u64> {
        self.fragment_due
            .into_iter()
            .chain(self.outbound.front().map(|tx| tx.due))
            .min()
    }

    pub fn request(&mut self, now: u64, bytes: &[u8]) -> Result<(), Error> {
        self.queue(now, ATT, bytes, true)
    }

    pub(super) fn attribute_reply(&mut self, now: u64, pdu: &[u8]) -> Result<(), Error> {
        self.queue(now, ATT, pdu, false)
    }

    pub(super) fn security(&mut self, now: u64, pdu: &[u8]) -> Result<(), Error> {
        self.queue(now, SECURITY, pdu, false)
    }

    fn queue(&mut self, now: u64, cid: u16, payload: &[u8], request: bool) -> Result<(), Error> {
        if self.outbound.len() >= MAX_PDUS {
            return Err(Error::Overflow);
        }
        let mut pdu = Vec::with_capacity(payload.len() + 4);
        pdu.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        pdu.extend_from_slice(&cid.to_le_bytes());
        pdu.extend_from_slice(payload);
        self.outbound.push_back(Outgoing {
            pdu,
            offset: 0,
            request,
            due: now.saturating_add(SEND_MS),
        });
        Ok(())
    }

    /// LE-U uses boundary flag zero for a first fragment sent to the controller,
    /// and two for a first fragment received from the controller.
    pub fn transmit<E>(
        &mut self,
        handle: u16,
        controller: &Controller,
        submit: impl FnOnce(&Tx) -> Result<(), E>,
    ) -> Result<Option<(Tx, bool)>, E> {
        if self.in_flight >= controller.acl_packets {
            return Ok(None);
        }
        let Some(tx) = self.outbound.front_mut() else {
            return Ok(None);
        };
        let header = if tx.offset == 0 {
            handle
        } else {
            handle | 0x1000
        };
        let n = (tx.pdu.len() - tx.offset).min(controller.acl_length as usize);
        let mut packet = Vec::with_capacity(n + 4);
        packet.extend_from_slice(&header.to_le_bytes());
        packet.extend_from_slice(&(n as u16).to_le_bytes());
        packet.extend_from_slice(&tx.pdu[tx.offset..tx.offset + n]);
        // Until USB accepts this fragment, keep its offset, credit and
        // original send deadline intact (Core Vol 4, Part E §4.1.1).
        let packet = Tx::Acl(packet);
        submit(&packet)?;
        self.in_flight += 1;
        tx.offset += n;
        let complete = tx.offset == tx.pdu.len();
        let request_done = complete && tx.request;
        if complete {
            self.outbound.pop_front();
        }
        Ok(Some((packet, request_done)))
    }

    fn fragment(&mut self, now: u64, boundary: u16, data: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        match (boundary, self.incoming.is_empty()) {
            (2, true) => self.fragment_due = Some(now.saturating_add(FRAGMENT_MS)),
            (1, false) => {}
            _ => return Err(Error::Malformed),
        }
        if data.is_empty() || self.incoming.len() + data.len() > MAX_MTU as usize + 4 {
            return Err(Error::Malformed);
        }
        self.incoming.extend_from_slice(data);
        if self.incoming.len() < 4 {
            return Ok(None);
        }
        let len = word(&self.incoming) as usize + 4;
        if len > MAX_MTU as usize + 4 || self.incoming.len() > len {
            return Err(Error::Malformed);
        }
        if self.incoming.len() < len {
            return Ok(None);
        }
        self.fragment_due = None;
        Ok(Some(core::mem::take(&mut self.incoming)))
    }

    /// No dynamic channels or peer-selected connection intervals yet. Give
    /// explicit negative responses, preserving the request identifier.
    fn signal(&mut self, now: u64, data: &[u8]) -> Result<(), Error> {
        if data.len() < 4 || data[1] == 0 || word(&data[2..]) as usize != data.len() - 4 {
            return Err(Error::Malformed);
        }
        match data[0] {
            0x01 => Ok(()), // command reject, do not generate a response loop
            0x12 if data.len() == 12 => {
                self.queue(now, SIGNALING, &[0x13, data[1], 2, 0, 1, 0], false)
            }
            0x12 => Err(Error::Malformed),
            _ => self.queue(now, SIGNALING, &[1, data[1], 2, 0, 0, 0], false),
        }
    }
}

impl Host {
    pub(super) fn on_completed(&mut self, data: &[u8]) -> Result<(), Error> {
        let (&count, pairs) = data.split_first().ok_or(Error::Malformed)?;
        if count as usize * 4 != pairs.len() {
            return Err(Error::Malformed);
        }
        for entry in pairs.as_chunks::<4>().0 {
            if self.state == State::Connected && self.handle == Some(word(entry)) {
                // Never accept extra credits for a packet we did not send.
                self.link.in_flight = self
                    .link
                    .in_flight
                    .checked_sub(word(&entry[2..]))
                    .ok_or(Error::Malformed)?;
            }
        }
        Ok(())
    }

    pub(super) fn on_acl(&mut self, now: u64, packet: &[u8]) -> Result<(), Error> {
        let header = word(packet);
        if self.state != State::Connected || self.handle != Some(header & 0xfff) {
            return Ok(());
        }
        let Some(pdu) = self.link.fragment(now, header >> 12, &packet[4..])? else {
            return Ok(());
        };
        let payload = &pdu[4..];
        match word(&pdu[2..]) {
            ATT => self.attribute(now, payload),
            SIGNALING => self.link.signal(now, payload),
            SECURITY => self.receive_smp(now, payload),
            _ => Ok(()),
        }
    }

    pub(super) fn confirm_indication(&mut self, now: u64) -> Result<(), Error> {
        self.link.queue(now, ATT, &[0x1e], false)
    }

    pub(super) fn reject_att(&mut self, now: u64, op: u8, handle: u16) -> Result<(), Error> {
        let [lo, hi] = handle.to_le_bytes();
        self.link.queue(now, ATT, &[1, op, lo, hi, 6], false)
    }
}
