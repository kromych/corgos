//! Intel 8265 single-queue RX A-MPDU. Firmware emits Block Acks while
//! userspace authenticates and releases each MPDU in sequence order.
use super::{crypto, fw, wlan, Result8265, Ring, Session, Station, Wpa2State, MGMT, MS};
use alloc::{boxed::Box, vec::Vec};

const TIDS: usize = 8;
const GAP_NS: u64 = 40 * MS;

// Retain the MPDU allocation. After authentication the Ethernet packet
// fits in the space previously occupied by the CCMP body and trailer.
struct Packet {
    bytes: Vec<u8>,
    offset: usize,
    pn: u64,
}

struct Agreement {
    request: wlan::AddbaReq,
    window: wlan::RxBaReorderBuf<Packet>,
}

#[derive(Default)]
pub(crate) struct State {
    agreements: [Option<Box<Agreement>>; TIDS],
    ready: Vec<Packet>,
    pn: [[u64; 16]; 2],
    pub(crate) started: u64,
    pub(crate) refused: u64,
    pub(crate) frames: u64,
    pub(crate) timeouts: u64,
}

impl State {
    pub(super) fn set_group_rsc(&mut self, rsc: u64) {
        self.pn[1].fill(rsc);
    }

    pub(crate) fn wait_ns(&self, now: u64) -> u64 {
        self.agreements
            .iter()
            .flatten()
            .filter_map(|ba| ba.window.wait_ns(now, GAP_NS))
            .min()
            .unwrap_or(50 * MS)
    }

    fn flush(&mut self, tid: usize, emit: &mut impl FnMut(&[u8])) {
        for packet in self.ready.drain(..) {
            release(&mut self.pn[0][tid], packet, emit);
        }
    }

    fn expire(&mut self, now: u64, emit: &mut impl FnMut(&[u8])) {
        for tid in 0..TIDS {
            if let Some(ba) = &mut self.agreements[tid] {
                ba.window.flush_expired(now, GAP_NS, &mut self.ready);
                if !self.ready.is_empty() {
                    self.timeouts += 1;
                    self.flush(tid, emit);
                }
            }
        }
    }
}

// Two authenticated frames in flight can have the same PN. Commit only
// on release, before handing the packet to a possibly full network ring.
// DELBA, BAR and a replacement agreement never reset this high-water mark.
fn release(high: &mut u64, packet: Packet, emit: &mut impl FnMut(&[u8])) {
    if packet.pn > *high {
        *high = packet.pn;
        if packet.bytes.len() > packet.offset {
            emit(&packet.bytes[packet.offset..]);
        }
    }
}

impl Session {
    fn modify_rx_ba(&mut self, bus: &impl Ring, tid: u8, ssn: u16, add: bool) -> Result8265<bool> {
        let mut cmd = fw::build_add_sta_rx_ba_cmd(fw::STATION_ID, 0, tid, ssn, add);
        cmd.resize(48, 0); // ADD_STA v10
                           // The association deadline can be long past by the first download.
                           // Use a bounded runtime command, retaining normal sequence checks.
        let saved = self.until;
        self.until = bus.now().saturating_add(40 * MS);
        let reply = self.send(bus, fw::MVM_ADD_STA, &cmd);
        self.until = saved;
        let reply = reply?;
        if reply.len() != 4 {
            return Err("invalid station RX BA response");
        }
        Ok(reply[0] == 1)
    }
}

impl Station {
    fn data(&mut self, mut bytes: Vec<u8>, now: u64, emit: &mut impl FnMut(&[u8])) -> Option<()> {
        let (hdr, body) = self.split(&bytes, true)?;
        let group = usize::from(hdr[4] & 1 != 0);
        let qos = hdr[0] == 0x88;
        let tid = if qos { usize::from(hdr[24] & 15) } else { 0 };
        let (key, id) = if group == 0 {
            (&self.keys.tk_sched, 0)
        } else {
            (&self.keys.gtk_sched, self.keys.gtk_key_id)
        };
        if *body.get(3)? != 0x20 | (id << 6) {
            return None;
        }
        let (llc, pn) = crypto::ccmp_decrypt_with_key(key, hdr, body)?;
        let high = &mut self.ba.pn[group][tid];
        if pn <= *high {
            return None;
        }
        let sn = u16::from_le_bytes([hdr[22], hdr[23]]) >> 4;
        let offset = hdr.len();
        let (hdr, dst) = bytes.split_at_mut(offset);
        // Authenticated non-Ethernet payloads still consume an SN and PN.
        let len = wlan::data_80211_to_eth_into(hdr, &llc, dst)
            .filter(|_| dst[12..14] != super::EAPOL)
            .unwrap_or(0);
        bytes.truncate(offset + len);
        let packet = Packet { bytes, offset, pn };
        if qos && group == 0 && tid < TIDS {
            if let Some(ba) = &mut self.ba.agreements[tid] {
                self.ba.frames += 1;
                match ba.window.try_consume_in_order(sn) {
                    Some(true) => release(high, packet, emit),
                    Some(false) => {}
                    None => {
                        ba.window.insert(sn, packet, now, &mut self.ba.ready);
                        self.ba.flush(tid, emit);
                    }
                }
                return Some(());
            }
        }
        release(high, packet, emit);
        Some(())
    }

    fn bar(&mut self, frame: &[u8], now: u64, emit: &mut impl FnMut(&[u8])) {
        if let Some((tid, ssn)) = wlan::parse_bar_tid_ssn(frame, self.keys.spa, self.keys.aa) {
            // Single-TID compressed BAR, no fragments.
            if frame.len() != 20
                || frame[1] & !8 != 0
                || frame[16] != 4
                || frame[17] & 15 != 0
                || frame[18] & 15 != 0
            {
                return;
            }
            let tid = usize::from(tid);
            if let Some(Some(ba)) = self.ba.agreements.get_mut(tid) {
                ba.window.on_bar(ssn, now, &mut self.ba.ready);
                self.ba.flush(tid, emit);
            }
        }
    }

    fn stop_ba(
        &mut self,
        bus: &impl Ring,
        session: &mut Session,
        tid: u8,
        emit: &mut impl FnMut(&[u8]),
    ) -> Result8265<()> {
        if let Some(Some(ba)) = self.ba.agreements.get_mut(usize::from(tid)) {
            if !session.modify_rx_ba(bus, tid, 0, false)? {
                return Err("station RX BA removal rejected");
            }
            ba.window.stop(&mut self.ba.ready);
            self.ba.agreements[usize::from(tid)] = None;
            self.ba.flush(usize::from(tid), emit);
        }
        Ok(())
    }

    fn action(
        &mut self,
        bus: &impl Ring,
        session: &mut Session,
        frame: &[u8],
        emit: &mut impl FnMut(&[u8]),
    ) -> Result8265<()> {
        let local = self.keys.spa;
        let ap = self.keys.aa;
        if frame.len() < 30
            || frame[1] & !0x28 != 0
            || frame[22] & 15 != 0
            || frame[10..16] != ap
            || !session.active()?.rate.ht_enabled()
        {
            return Ok(());
        }
        if let Some(tid) = wlan::parse_delba_tid(frame, local, ap) {
            // Only the AP as originator can tear down our RX agreement.
            if frame[27] & 8 != 0 {
                self.stop_ba(bus, session, tid, emit)?;
            }
            return Ok(());
        }
        let Some(mut req) = wlan::parse_addba_req(frame, local, ap) else {
            return Ok(());
        };
        let tid = usize::from(req.tid);
        if tid >= TIDS || frame[31] & 15 != 0 || session.active()?.queue(MGMT)?.full() {
            return Ok(());
        }
        // A zero advertised buffer size leaves the choice to the receiver.
        if u16::from_le_bytes([frame[27], frame[28]]) >> 6 == 0 {
            req.buf_size = 64;
        }
        let mut accepted = req.policy_immediate;
        let retry = self.ba.agreements[tid]
            .as_ref()
            .is_some_and(|ba| ba.request == req);
        if accepted && !retry {
            self.stop_ba(bus, session, req.tid, emit)?;
            accepted = session.modify_rx_ba(bus, req.tid, req.ssn, true)?;
            if accepted {
                let mut window = wlan::RxBaReorderBuf::new();
                window.start(req.ssn, req.buf_size, &mut self.ba.ready);
                self.ba.agreements[tid] = Some(Box::new(Agreement {
                    request: req,
                    window,
                }));
                self.ba.started += 1;
            }
        }
        let mut response = wlan::build_addba_resp(local, ap, self.sequence, req);
        if !accepted {
            self.ba.refused += 1;
            response[27] = 37; // REQUEST_DECLINED
        }
        self.sequence = self.sequence.wrapping_add(1);
        session.active()?.transmit(bus, MGMT, &response)
    }

    pub(crate) fn drain_rx(
        &mut self,
        bus: &impl Ring,
        session: &mut Session,
        mut push: impl FnMut(&[u8]) -> bool,
    ) -> Result8265<bool> {
        if self.keys.state != Wpa2State::Established {
            return Err("station not authorized");
        }
        let mut pushed = false;
        let mut dropped = 0;
        let mut emit = |packet: &[u8]| {
            if push(packet) {
                pushed = true;
            } else {
                dropped += 1;
            }
        };
        let now = bus.now();
        for _ in 0..super::super::live::SLOTS {
            let Some(frame) = session.active()?.incoming.pop_front() else {
                break;
            };
            match frame.first() {
                Some(0xd0) => {
                    // Commands may drain more RX pages. Handle at most one
                    // action per service pass and never recurse from observe.
                    self.action(bus, session, &frame, &mut emit)?;
                    break;
                }
                Some(0x84) => self.bar(&frame, now, &mut emit),
                _ => {
                    self.data(frame, now, &mut emit);
                }
            }
        }
        self.ba.expire(bus.now(), &mut emit);
        session.active()?.dropped += dropped;
        Ok(pushed)
    }
}
