//! 8265 gen1 station rings. See Intel iwlwifi v6.12 pcie/tx.c,
//! mvm/tx.c, fw/api/{tx,txq}.h. No TX aggregation or hardware key slots.
//! The short-lived diagnostic probe never enables this path.

use super::{fw, Result8265, Ring, Session, MS, RX_PUBLISHED, TFD_BYTES};
use alloc::{collections::VecDeque, string::String, vec::Vec};
use corgos_wifi::ieee80211::{parse_beacon_or_probe_resp, ScannedBss};
#[path = "rate.rs"]
mod rate;

pub(crate) const SLOTS: usize = 32;
pub(crate) const FRAME_BYTES: usize = 2048;
pub(crate) const DATA: u8 = 4; // DQA_BSS_CLIENT_QUEUE
pub(crate) const MGMT: u8 = 5; // DQA_MIN_MGMT_QUEUE
pub(crate) const RX_BUDGET: usize = 32;
const TX_TIMEOUT: u64 = 2000 * MS;

pub(crate) fn queue_slot(q: u8) -> Result8265<usize> {
    match q {
        DATA => Ok(0),
        MGMT => Ok(1),
        _ => Err("invalid station queue"),
    }
}

// The 8000 byte-count table uses DWORDs, including CRC and delimiter.
// CCMP is performed in software; frame already includes any CCMP trailer.
pub(crate) struct TxPacket<'a> {
    pub(crate) queue: u8,
    pub(crate) index: u8,
    pub(crate) tfd: [u8; TFD_BYTES],
    pub(crate) header: [u8; 60],
    pub(crate) frame: &'a [u8],
    pub(crate) count: u16,
}

fn packet<'a>(
    queue: u8,
    index: u8,
    pa: u64,
    frame: &'a [u8],
    antennas: u32,
    is_5ghz: bool,
    attempt: Option<rate::Attempt>,
) -> Result8265<TxPacket<'a>> {
    queue_slot(queue)?;
    if pa == 0
        || pa > (1 << 36) - FRAME_BYTES as u64
        || !pa.is_multiple_of(FRAME_BYTES as u64)
        || !(24..=FRAME_BYTES - 60).contains(&frame.len())
        || antennas & 3 == 0
    {
        return Err("invalid station frame");
    }
    // Restrict this initial station to 24-byte, unicast management and
    // non-QoS ToDS data headers. Firmware assigns the 802.11 sequence.
    let management = queue == MGMT;
    if frame[4] & 1 != 0
        || if management {
            let addba = frame[0] == 0xd0 && frame.len() == 33 && frame[24..26] == [3, 1];
            frame[1] != 0 || !(matches!(frame[0], 0xb0 | 0x00) || addba)
        } else {
            frame[0] != 8 || !matches!(frame[1], 1 | 0x41)
        }
    {
        return Err("unsupported station frame");
    }
    let mut header = [0; 60];
    header[..4].copy_from_slice(&[fw::MVM_TX_CMD, 0, index, queue]);
    let mut cmd = fw::build_mvm_tx_cmd_hdr_ex(
        frame.len(),
        24,
        false,
        fw::STATION_ID,
        is_5ghz,
        management,
        false,
        0,
        false,
        false,
        None,
        pa + 12,
    );
    // Select one of the NVM-approved chains for the initial legacy rate.
    let mut rate = u32::from_le_bytes(cmd[12..16].try_into().unwrap());
    rate = (rate & !(7 << 14)) | (1 << (14 + antennas.trailing_zeros()));
    cmd[12..16].copy_from_slice(&rate.to_le_bytes());
    if let Some(attempt) = attempt {
        attempt.apply(&mut cmd);
    }
    header[4..].copy_from_slice(&cmd);
    let mut tfd = [0; TFD_BYTES];
    for (offset, len) in [(0, 20), (20, 64), (84, frame.len() - 24)] {
        if len == 0 {
            break;
        }
        let addr = pa + offset;
        let at = 4 + usize::from(tfd[3]) * 6;
        tfd[at..at + 4].copy_from_slice(&(addr as u32).to_le_bytes());
        let hi = ((addr >> 32) as u16) | ((len as u16) << 4);
        tfd[at + 4..at + 6].copy_from_slice(&hi.to_le_bytes());
        tfd[3] += 1;
    }
    Ok(TxPacket {
        queue,
        index,
        tfd,
        header,
        frame,
        count: (frame.len() as u16 + 8).div_ceil(4),
    })
}

#[derive(Default)]
pub(crate) struct Queue {
    next: u8,
    oldest: u8,
    deadlines: [u64; SLOTS],
    pub(crate) acked: u64,
    pub(crate) failed: u64,
}
impl Queue {
    pub(crate) fn pending(&self) -> usize {
        usize::from(self.next.wrapping_sub(self.oldest))
    }
    pub(crate) fn full(&self) -> bool {
        self.pending() >= SLOTS
    }
    fn complete(&mut self, index: u8, payload: &[u8]) -> Result8265<bool> {
        // Single-frame gen1 TX_RSP v3: each status is followed by the SCD SSN.
        if self.pending() == 0
            || index != self.oldest
            || payload.len() < 44
            || payload[0] != 1
            || payload[40] != index.wrapping_add(1)
        {
            return Err("invalid station TX completion");
        }
        let acked = matches!(payload[36], 1 | 2);
        if acked {
            self.acked += 1;
        } else {
            self.failed += 1;
        }
        self.oldest = self.oldest.wrapping_add(1);
        Ok(acked)
    }
    fn expired(&self, now: u64) -> bool {
        self.pending() != 0 && now >= self.deadlines[self.oldest as usize % SLOTS]
    }
}

// Intel mvm/time-event.c: the reply identifies the requested event and
// assigns a UID. Only a matching, executed START notification grants time
// on the channel. It can arrive in the very same RX page as the reply.
#[derive(Default, Debug)]
pub(crate) struct AssociationEvent {
    reply_len: usize,
    reply: Option<[u32; 4]>, // status, event ID, unique ID, MAC context
    notice_len: usize,
    notice: Option<[u32; 4]>, // unique ID, MAC context, action, execution status
}

impl AssociationEvent {
    fn fields(bytes: &[u8]) -> Option<[u32; 4]> {
        let words: &[[u8; 4]; 4] = bytes.as_chunks::<4>().0.try_into().ok()?;
        Some(words.map(u32::from_le_bytes))
    }
    pub(crate) fn response(&mut self, bytes: &[u8]) -> Result8265<u32> {
        self.reply_len = bytes.len();
        self.reply = Self::fields(bytes);
        // Match TE_BSS_STA_AGGRESSIVE_ASSOC (0). As in the reference
        // driver, the command status and color are not evidence of START.
        match self.reply {
            Some([_, 0, uid, _]) if bytes.len() == 16 => Ok(uid),
            _ => Err("invalid association time event reply"),
        }
    }
    pub(crate) fn notify(&mut self, bytes: &[u8]) -> Result8265<()> {
        self.notice_len = bytes.len();
        let Some(data) = bytes
            .get(8..)
            .filter(|data| data.len() == 16)
            .and_then(Self::fields)
        else {
            return Err("invalid association time event notification");
        };
        if self.reply.is_none_or(|reply| reply[2] == data[0]) {
            self.notice = Some(data);
        }
        Ok(())
    }
    pub(crate) fn started(&self, uid: u32) -> Result8265<bool> {
        let Some([id, _, action, status]) = self.notice else {
            return Ok(false);
        };
        if id != uid {
            return Ok(false);
        }
        if status == 0 {
            return Err("association time event not executed");
        }
        if action & 3 != 1 {
            return Err("association time event ended");
        }
        Ok(true)
    }
}

// One fence and write pointer for a contiguous run on a single queue.
// The 8-bit next index wraps to zero even for a non-empty run.
fn publish_tx(bus: &impl Ring, queue: u8, next: u8) {
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    bus.write(
        fw::HBUS_TARG_WRPTR,
        (u32::from(queue) << 8) | u32::from(next),
    );
}

/// One bounded service pass. A PCIe status read can wait behind posted
/// writes. Check faults, RF kill and MAC clock together once before the
/// drain, then again if preemption or RX work made that snapshot stale.
pub(crate) struct Batch<'a, B: Ring> {
    bus: &'a B,
    pub(crate) irq: u32,
    checked: u64,
    remaining: usize,
    staged: Option<u8>,
}

impl<'a, B: Ring> Batch<'a, B> {
    pub(crate) fn begin(bus: &'a B) -> Result8265<Self> {
        let irq = bus.interrupts()?;
        Ok(Self {
            bus,
            irq,
            checked: bus.now(),
            remaining: SLOTS,
            staged: None,
        })
    }

    // The gen1 RX interrupt can precede the DMA update to closed_rb_num.
    // Schedule one follow-up, as on the 7265. Never rearm from a bare
    // periodic interrupt or cancel a pending timer on a TX-only wakeup.
    pub(crate) fn pace_rx(&self, mut set: impl FnMut(u8)) {
        let rx = self.irq & (fw::CSR_INT_BIT_FH_RX | fw::CSR_INT_BIT_SW_RX) != 0;
        if rx || self.irq & fw::CSR_INT_BIT_RX_PERIODIC != 0 {
            set(0);
            if rx {
                set(0xff);
            }
        }
    }

    // Recheck the DMA producer after processing the batch. TX replies use
    // this same RX ring. Avoid a full idle sleep with outstanding credits
    // even if the device misses a wake, without polling an idle adapter.
    pub(crate) fn wait_ns(&self, session: &mut Session, limit: u64) -> Result8265<u64> {
        if session.ready(self.bus)? != 0 {
            return Ok(0);
        }
        if session.active()?.tx.iter().any(|q| q.pending() != 0) {
            return Ok(limit.min(2 * MS));
        }
        Ok(limit)
    }

    pub(crate) fn drain(&self, session: &mut Session) -> Result8265<usize> {
        session.drain(self.bus)
    }

    fn recheck(&mut self) -> Result8265<u64> {
        let now = self.bus.now();
        if now.saturating_sub(self.checked) >= MS / 4 {
            self.bus.interrupts()?;
            self.checked = self.bus.now();
            return Ok(self.checked);
        }
        Ok(now)
    }

    pub(crate) fn send(&mut self, live: &mut Live, frame: &[u8]) -> Result8265<()> {
        if self.remaining == 0 {
            return Err("station batch exhausted");
        }
        let now = self.recheck()?;
        let next = live.stage_tx(self.bus, DATA, frame, now)?;
        self.staged = Some(next);
        self.remaining -= 1;
        Ok(())
    }

    // On a transport error the station exits and stops DMA. Never publish
    // a partial batch from Drop or after observing a fault.
    pub(crate) fn flush(&mut self) -> Result8265<()> {
        if let Some(next) = self.staged {
            self.recheck()?;
            publish_tx(self.bus, DATA, next);
            self.staged = None;
        }
        Ok(())
    }
}

pub(crate) struct Live {
    ssid: String,
    pub(crate) channels: Vec<u8>,
    pub(crate) matched_ssid: bool,
    pub(crate) profile_updates: u8,
    pub(crate) profile_source: Option<u8>,
    pub(crate) candidate: Option<ScannedBss>,
    pub(crate) local: [u8; 6],
    pub(crate) incoming: VecDeque<Vec<u8>>,
    pub(crate) dropped: u64,
    pub(crate) last_beacon: u64,
    pub(crate) time_event: AssociationEvent,
    pub(crate) rate: rate::Control,
    channel: u8,
    pub(crate) mimo: bool,
    ht: bool,
    antennas: u32,
    tx: [Queue; 2],
}

impl Live {
    pub(super) fn reset_scan(&mut self) {
        self.rate = Default::default();
        self.candidate = None;
        self.matched_ssid = false;
        self.last_beacon = 0;
        self.channel = 0;
        self.incoming.clear();
        self.channels.clear();
    }

    pub(crate) fn queue(&self, q: u8) -> Result8265<&Queue> {
        Ok(&self.tx[queue_slot(q)?])
    }
    pub(crate) fn transmit(&mut self, bus: &impl Ring, q: u8, frame: &[u8]) -> Result8265<()> {
        bus.interrupts()?;
        // Association, EAPOL and Block Ack responses must go out immediately.
        let next = self.stage_tx(bus, q, frame, bus.now())?;
        publish_tx(bus, q, next);
        Ok(())
    }

    fn stage_tx(&mut self, bus: &impl Ring, q: u8, frame: &[u8], now: u64) -> Result8265<u8> {
        let queue = &mut self.tx[queue_slot(q)?];
        if queue.full() {
            return Err("station TX queue full");
        }
        let index = queue.next;
        let pa = bus.tx_buffer(q, index)?;
        let attempt = if q == DATA {
            self.rate.choose(frame)
        } else {
            None
        };
        bus.stage_tx(packet(
            q,
            index,
            pa,
            frame,
            self.antennas,
            self.candidate.as_ref().is_some_and(|b| b.channel > 14),
            attempt,
        )?)?;
        if q == DATA {
            self.rate.sent(index, attempt);
        }
        queue.deadlines[index as usize % SLOTS] = now.saturating_add(TX_TIMEOUT);
        queue.next = index.wrapping_add(1);
        Ok(queue.next)
    }

    pub(super) fn observe(
        &mut self,
        op: u8,
        seq: u16,
        payload: &[u8],
        bus: &impl Ring,
    ) -> Result8265<()> {
        match op {
            fw::MVM_TX_CMD => {
                let q = ((seq >> 8) & 31) as u8;
                let acked = self.tx[queue_slot(q)?].complete(seq as u8, payload)?;
                if q == DATA {
                    self.rate.complete(seq as u8, acked, payload[3]);
                }
            }
            fw::MVM_TIME_EVENT_NOTIFICATION => self.time_event.notify(payload)?,
            fw::MVM_REPLY_RX_PHY_CMD if payload.len() >= 24 => self.channel = payload[22],
            fw::MVM_REPLY_RX_MPDU_CMD => {
                let Some(frame) = mpdu(payload) else {
                    return Ok(());
                };
                if frame[0] == 0x80 {
                    if let Some(peer) = &self.candidate {
                        if frame[10..16] == peer.bssid && frame[16..22] == peer.bssid {
                            self.last_beacon = bus.now();
                        }
                    } else if let Some(mut peer) = parse_beacon_or_probe_resp(frame, self.channel) {
                        self.matched_ssid |= peer.ssid == self.ssid;
                        if peer.ssid == self.ssid
                            && peer.bssid == frame[10..16]
                            && peer.bssid[0] & 1 == 0
                            && peer.bssid != [0; 6]
                            && peer.channel == self.channel
                            && self.channels.contains(&peer.channel)
                            && peer.capability & 0x11 == 0x11
                            && secured(&peer.rsn_ie)
                        {
                            self.last_beacon = bus.now();
                            self.rate.beacon(&frame[36..]);
                            peer.has_ht &= self.ht && self.rate.can_ht();
                            self.candidate = Some(peer);
                        }
                    }
                } else if let Some(peer) = &self.candidate {
                    if frame[10..16] == peer.bssid
                        && (frame[4..10] == self.local || frame[4] & 1 != 0)
                    {
                        if matches!(frame[0], 0xc0 | 0xa0) {
                            return Err("station disconnected");
                        }
                        // Only retain addressed Block Ack control traffic.
                        let ba = frame[4..10] == self.local
                            && (frame[0] == 0x84 || frame[0] == 0xd0 && frame.get(24) == Some(&3));
                        if (ba || matches!(frame[0], 0x10 | 0xb0 | 0x08 | 0x88))
                            && frame.len() <= FRAME_BYTES
                        {
                            if self.incoming.len() < 64 {
                                self.incoming.push_back(frame.to_vec());
                            } else {
                                self.dropped += 1;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

pub(super) fn mpdu(data: &[u8]) -> Option<&[u8]> {
    let len = usize::from(u16::from_le_bytes(*data.first_chunk()?));
    let status = data.get(4 + len..8 + len)?;
    let frame = &data[4..4 + len];
    let valid_len = if frame.first() == Some(&0x84) {
        len == 20
    } else {
        len >= 24
    };
    (valid_len && status[0] & 3 == 3).then_some(frame)
}

// WPA2 PSK, CCMP group and pairwise ciphers, no mandatory PMF.
fn secured(ie: &[u8]) -> bool {
    fn suites(data: &[u8], suite: u8) -> Option<&[u8]> {
        let (n, data) = data.split_first_chunk::<2>()?;
        let (list, rest) = data.split_at_checked(4 * usize::from(u16::from_le_bytes(*n)))?;
        list.as_chunks::<4>()
            .0
            .contains(&[0, 15, 172, suite])
            .then_some(rest)
    }
    if ie.len() < 8
        || ie[0] != 48
        || ie[1] as usize + 2 != ie.len()
        || ie[2..8] != [1, 0, 0, 15, 172, 4]
    {
        return false;
    }
    suites(&ie[8..], 4)
        .and_then(|rest| suites(rest, 2))
        .is_some_and(|flags| flags.is_empty() || (flags.len() >= 2 && flags[0] & 0x40 == 0))
}

impl Session {
    pub(crate) fn start_live(
        &mut self,
        bus: &impl Ring,
        ssid: &str,
        radio: &super::Radio,
    ) -> Result8265<()> {
        if self.live.is_some() || self.consumed > RX_PUBLISHED || ssid.is_empty() || ssid.len() > 32
        {
            return Err("invalid station epoch");
        }
        self.live = Some(Live {
            ssid: ssid.into(),
            local: radio.address,
            channel: 0,
            channels: Vec::new(),
            matched_ssid: false,
            profile_updates: 0,
            profile_source: None,
            candidate: None,
            incoming: VecDeque::new(),
            dropped: 0,
            last_beacon: 0,
            time_event: Default::default(),
            rate: Default::default(),
            ht: radio.ht,
            mimo: radio.mimo,
            antennas: (radio.phy >> 16) & 15,
            tx: Default::default(),
        });
        self.until = bus.now().saturating_add(15_000 * MS);
        for idx in 0..self.consumed {
            bus.clear_rx(idx);
        }
        self.repost(bus);
        Ok(())
    }
    pub(crate) fn active(&mut self) -> Result8265<&mut Live> {
        self.live.as_mut().ok_or("station not enabled")
    }

    pub(super) fn repost(&self, bus: &impl Ring) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        bus.write(
            fw::FH_RSCSR_CHNL0_RBDCB_WPTR_REG,
            ((self.consumed + RX_PUBLISHED) & 0xf8) as u32,
        );
    }

    pub(super) fn ready(&self, bus: &impl Ring) -> Result8265<usize> {
        let closed = usize::from(bus.closed() & 0xfff);
        let ready = closed.wrapping_sub(self.consumed) & 255;
        if closed >= 256 || ready > RX_PUBLISHED - (self.consumed & 7) {
            return Err("invalid live RX completion");
        }
        Ok(ready)
    }

    pub(crate) fn pump(&mut self, bus: &impl Ring) -> Result8265<usize> {
        bus.interrupts()?;
        self.drain(bus)
    }

    fn drain(&mut self, bus: &impl Ring) -> Result8265<usize> {
        let now = bus.now();
        // A driver preempted at the deadline may already have a TX reply
        // behind normal RX traffic. Check one snapshot of closed pages
        // (at most RX_PUBLISHED), never chase a moving producer.
        let expired = self.active()?.tx.iter().any(|q| q.expired(now));
        let budget = if expired { RX_PUBLISHED } else { RX_BUDGET };
        let before = self.consumed;
        self.receive(bus, None, budget)?;
        if expired && self.active()?.tx.iter().any(|q| q.expired(now)) {
            return Err("station TX timeout");
        }
        Ok(self.consumed.wrapping_sub(before))
    }
}
