//! OFDM and HT20 adaptation for the 8265's direct-rate TX_CMD path.
//! No firmware retry-table changes or host retransmission. A probe
//! here is one ordinary protected unicast frame at the next common rate.
use super::SLOTS;

// 802.11a/g rates offered by build_assoc_req, and their Intel PLCP codes
// (as in iwl7265_fw's OFDM_PLCPS). Rates in IEs use units of 500 kbps.
const LEGACY: [u8; 8] = [6, 9, 12, 18, 24, 36, 48, 54];
// Extend the ladder above legacy OFDM using long-guard-interval HT20.
// Stream two requires both chains and a peer accepting those MCS indices.
const HT_MCS: [u8; 5] = [6, 7, 13, 14, 15];
const MBPS: [u8; 13] = [6, 9, 12, 18, 24, 36, 48, 54, 59, 65, 104, 117, 130];

fn peer_mcs(mut ies: &[u8]) -> u16 {
    let mut mcs = None;
    let mut wmm = false;
    while let Some((&[tag, len], rest)) = ies.split_first_chunk::<2>() {
        let Some((ie, next)) = rest.split_at_checked(usize::from(len)) else {
            return 0;
        };
        ies = next;
        match tag {
            45 if ie.len() == 26 && mcs.is_none() => {
                let mut mask = u16::from_le_bytes([ie[3], ie[4]]);
                // Only use multiple streams when spatial multiplexing
                // power save is disabled at the receiver.
                if ie[0] & 0x0c != 0x0c {
                    mask &= 255;
                }
                mcs = Some(mask);
            }
            45 => return 0,
            221 if ie.starts_with(&[0, 0x50, 0xf2, 2, 1, 1]) && ie.len() == 24 => wmm = true,
            _ => {}
        }
    }
    if !ies.is_empty() || !wmm {
        return 0;
    }
    mcs.unwrap_or(0)
}
const PLCP: [u8; 8] = [13, 15, 5, 7, 9, 11, 1, 3];
const CLEAN: u8 = 8;
const BACKOFF: u8 = 64;

fn advertised(mut ies: &[u8]) -> u8 {
    let mut seen = 0;
    let mut rates = 0;
    while !ies.is_empty() {
        let Some((&[id, len], body)) = ies.split_first_chunk::<2>() else {
            return 0;
        };
        let Some((data, rest)) = body.split_at_checked(usize::from(len)) else {
            return 0;
        };
        ies = rest;
        let mask = match id {
            1 => 1,
            50 => 2,
            _ => continue,
        };
        if seen & mask != 0 || len == 0 || (id == 1 && len > 8) {
            return 0;
        }
        seen |= mask;
        for value in data {
            if let Some(i) = LEGACY.iter().position(|rate| 2 * rate == value & 127) {
                rates |= 1 << i;
            }
        }
    }
    if seen & 1 != 0 {
        rates
    } else {
        0
    }
}

#[derive(Clone, Copy)]
pub(super) struct Attempt {
    index: u8,
    probe: bool,
}

impl Attempt {
    pub(super) fn apply(self, cmd: &mut [u8; 56]) {
        let index = self.index as usize;
        if index < PLCP.len() {
            cmd[12] = PLCP[index];
        } else {
            let mcs = HT_MCS[index - PLCP.len()];
            cmd[12] = mcs;
            cmd[13] |= 1; // RATE_MCS_HT_MSK
            if mcs >= 8 {
                cmd[13] |= 0xc0;
            }
        }
        if self.index != 0 {
            cmd[50] = if self.probe { 2 } else { 4 };
        }
    }
}

#[derive(Default)]
pub(crate) struct Control {
    beacon: u8,
    mcs: u16,
    common: u16,
    current: u8,
    remaining: u8,
    probing: bool,
    pending: [Option<Attempt>; SLOTS],
    pub(crate) fallbacks: u64,
}

impl Control {
    pub(super) fn beacon(&mut self, ies: &[u8]) {
        self.beacon = advertised(ies);
        self.mcs = peer_mcs(ies);
    }

    pub(crate) fn can_ht(&self) -> bool {
        self.mcs & 0xff == 0xff
    }

    pub(crate) fn associated(&mut self, ies: &[u8], ht: bool, mimo: bool) {
        let common = self.beacon & advertised(ies);
        // Missing, conflicting or malformed rate sets keep the proven
        // 6 Mbps path, including when the AP omitted the baseline rate.
        self.common = if common & 1 != 0 {
            u16::from(common)
        } else {
            1
        };
        if ht && self.can_ht() && self.common > 1 {
            let rates = self.mcs & peer_mcs(ies);
            for (i, &mcs) in HT_MCS.iter().enumerate() {
                if (mcs < 8 || mimo) && rates & (1 << mcs) != 0 {
                    self.common |= 1 << (PLCP.len() + i);
                }
            }
        }
        self.restart(0, CLEAN);
    }

    pub(crate) fn ht_enabled(&self) -> bool {
        self.common >> LEGACY.len() != 0
    }

    pub(crate) fn maximum(&self) -> u8 {
        MBPS[15 - (self.common | 1).leading_zeros() as usize]
    }

    pub(crate) fn current(&self) -> u8 {
        MBPS[self.current as usize]
    }

    fn restart(&mut self, rate: u8, clean: u8) {
        self.current = rate;
        self.remaining = clean;
        self.probing = false;
        // Completions already in flight still release transport credits,
        // but cannot advance the new rate's success counter.
        self.pending.fill(None);
    }

    pub(super) fn choose(&self, frame: &[u8]) -> Option<Attempt> {
        // No management, EAPOL (plaintext), or multicast traffic.
        if frame.get(1) != Some(&0x41) || frame.get(16)? & 1 != 0 || self.common <= 1 {
            return None;
        }
        if self.remaining == 0 && !self.probing {
            if let Some(index) =
                ((self.current + 1)..MBPS.len() as u8).find(|i| self.common & (1 << i) != 0)
            {
                return Some(Attempt { index, probe: true });
            }
        }
        Some(Attempt {
            index: self.current,
            probe: false,
        })
    }

    pub(super) fn sent(&mut self, index: u8, attempt: Option<Attempt>) {
        self.pending[usize::from(index) % SLOTS] = attempt;
        self.probing |= attempt.is_some_and(|a| a.probe);
    }

    // Called only after the transport checked queue, slot and TX_RSP v3
    // length. failure_frame (byte 3) counts attempts without an ACK.
    pub(super) fn complete(&mut self, index: u8, acked: bool, retries: u8) {
        let Some(attempt) = self.pending[usize::from(index) % SLOTS].take() else {
            return;
        };
        if attempt.probe {
            if acked && retries == 0 {
                self.restart(attempt.index, CLEAN);
            } else {
                self.restart(self.current, BACKOFF);
            }
        } else if !acked || retries >= 3 {
            self.fallbacks += u64::from(self.current != 0);
            // One congested transmission should not strand the entire
            // queue at 6 Mbps. Drop a supported step on retry pressure,
            // and step down further after a complete loss.
            let mut next = self.current;
            for _ in 0..if acked { 1 } else { 2 } {
                next = (0..next)
                    .rev()
                    .find(|i| self.common & (1 << i) != 0)
                    .unwrap_or(0);
            }
            self.restart(next, if next == 0 { BACKOFF } else { CLEAN * 2 });
        } else if retries != 0 {
            self.remaining = self.remaining.max(CLEAN);
        } else {
            self.remaining = self.remaining.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RATES: &[u8] = &[
        1, 8, 0x82, 0x84, 0x8b, 0x96, 0x8c, 18, 0x98, 36, 50, 4, 0xb0, 72, 96, 108,
    ];
    const UNICAST: [u8; 24] = {
        let mut frame = [0; 24];
        frame[0] = 8;
        frame[1] = 0x41;
        frame
    };

    fn submit(ctrl: &mut Control, index: u8) -> (u8, u8) {
        let a = ctrl.choose(&UNICAST).unwrap();
        let mut cmd = [0; 56];
        cmd[50] = 15;
        cmd[13] = 0x40;
        a.apply(&mut cmd);
        assert_eq!(cmd[13], 0x40);
        ctrl.sent(index, Some(a));
        (cmd[12], cmd[50])
    }

    fn clean(ctrl: &mut Control, count: u8) {
        for _ in 0..count {
            submit(ctrl, 0);
            ctrl.complete(0, true, 0);
        }
    }

    #[test]
    fn rates_intersect_and_only_protected_unicast_data_changes() {
        let mut ctrl = Control::default();
        ctrl.beacon(RATES);
        // Mandatory bit ignored, IDs 1 and 50 combined. 54 absent in
        // the response, unknown rate selector ignored.
        ctrl.associated(&[1, 2, 0x8c, 0x98, 50, 2, 72, 0xff], false, false);
        assert_eq!(ctrl.maximum(), 36);
        clean(&mut ctrl, CLEAN);
        assert_eq!(submit(&mut ctrl, 255), (5, 2)); // 12 Mbps, skipping 9
        assert_eq!(submit(&mut ctrl, 0), (13, 15)); // one probe at a time
        ctrl.complete(255, true, 0);
        assert_eq!(ctrl.current(), 12);
        ctrl.complete(0, false, 3); // stale baseline credit
        assert_eq!(ctrl.current(), 12);
        assert_eq!(submit(&mut ctrl, 1), (5, 4));
        for (offset, value) in [(1, 1), (1, 0), (16, 1)] {
            let mut frame = UNICAST;
            frame[offset] = value;
            assert!(ctrl.choose(&frame).is_none());
        }
        for ies in [
            &[][..],
            &[1, 3, 12, 108],
            &[50, 2, 12, 108],
            &[1, 1, 108],
            &[1, 1, 12, 1, 1, 108],
            &[1, 2, 12, 108, 255],
        ] {
            ctrl.associated(ies, false, false);
            assert_eq!(ctrl.maximum(), 6);
            assert!(ctrl.choose(&UNICAST).is_none());
        }
        ctrl.beacon(&[1, 2, 0x8c, 0x98]);
        ctrl.associated(RATES, false, false);
        assert_eq!(ctrl.maximum(), 12);
    }

    #[test]
    fn ht20_rates_need_both_peer_maps_wmm_and_local_chains() {
        let mut ies = RATES.to_vec();
        let mut ht = [0; 28];
        ht[..7].copy_from_slice(&[45, 26, 12, 0, 0, 255, 255]);
        ies.extend_from_slice(&ht);
        let mut ctrl = Control::default();
        ctrl.beacon(&ies);
        assert!(!ctrl.can_ht());
        let mut wmm = [0; 26];
        wmm[..8].copy_from_slice(&[221, 24, 0, 0x50, 0xf2, 2, 1, 1]);
        ies.extend_from_slice(&wmm);
        ctrl.beacon(&ies);
        assert!(ctrl.can_ht());
        ctrl.associated(&ies, false, true);
        assert_eq!(ctrl.maximum(), 54);
        ctrl.associated(&ies, true, false);
        assert_eq!(ctrl.maximum(), 65);
        ctrl.associated(&ies[..ies.len() - 1], true, true);
        assert_eq!(ctrl.maximum(), 6);
        ctrl.associated(&ies, true, true);
        assert_eq!(ctrl.maximum(), 130);
        for rate in MBPS {
            assert_eq!(ctrl.current(), rate);
            for _ in 0..=CLEAN {
                let pick = ctrl.choose(&UNICAST).unwrap();
                let mut cmd = [0; 56];
                cmd[13] = 0x40;
                pick.apply(&mut cmd);
                if pick.index >= 8 {
                    let mcs = HT_MCS[pick.index as usize - 8];
                    assert_eq!(cmd[12], mcs);
                    assert_eq!(cmd[13], if mcs < 8 { 0x41 } else { 0xc1 });
                }
                ctrl.sent(3, Some(pick));
                ctrl.complete(3, true, 0);
            }
        }
        ctrl.sent(3, ctrl.choose(&UNICAST));
        ctrl.complete(3, true, 3);
        assert_eq!(ctrl.current(), 117);
        ies[RATES.len() + 2] = 0; // static SMPS
        ctrl.associated(&ies, true, true);
        assert_eq!(ctrl.maximum(), 65);
    }

    #[test]
    fn high_rate_requires_clean_acks_and_repeated_loss_returns_to_baseline() {
        let mut ctrl = Control::default();
        ctrl.beacon(RATES);
        ctrl.associated(RATES, false, false);
        for (index, rate) in LEGACY.iter().enumerate() {
            assert_eq!(ctrl.current(), *rate);
            clean(&mut ctrl, CLEAN);
            if index < 7 {
                assert_eq!(submit(&mut ctrl, 4), (PLCP[index + 1], 2));
                ctrl.complete(4, true, 0);
            }
        }
        assert_eq!(submit(&mut ctrl, 5), (3, 4));
        ctrl.complete(5, false, 0);
        assert_eq!((ctrl.current(), ctrl.fallbacks), (36, 1));
        for _ in 0..3 {
            submit(&mut ctrl, 5);
            ctrl.complete(5, false, 0);
        }
        assert_eq!(ctrl.current(), 6);
        clean(&mut ctrl, BACKOFF - 1);
        assert_eq!(submit(&mut ctrl, 6), (13, 15));
        ctrl.complete(6, true, 0);
        assert_eq!(submit(&mut ctrl, 7), (15, 2));
        ctrl.complete(7, true, 1);
        assert_eq!(ctrl.current(), 6);
        clean(&mut ctrl, BACKOFF + 1);
        assert_eq!(ctrl.current(), 9);
        submit(&mut ctrl, 8);
        ctrl.complete(8, true, 3);
        assert_eq!((ctrl.current(), ctrl.fallbacks), (6, 5));
    }
}
