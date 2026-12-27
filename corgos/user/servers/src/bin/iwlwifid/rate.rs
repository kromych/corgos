//! Legacy OFDM adaptation for the 8265's direct-rate TX_CMD path.
//! No HT, firmware retry-table changes, or host retransmission. A probe
//! here is one ordinary protected unicast frame at the next common rate.
use super::SLOTS;

// 802.11a/g rates offered by build_assoc_req, and their Intel PLCP codes
// (as in iwl7265_fw's OFDM_PLCPS). Rates in IEs use units of 500 kbps.
const MBPS: [u8; 8] = [6, 9, 12, 18, 24, 36, 48, 54];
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
            if let Some(i) = MBPS.iter().position(|rate| 2 * rate == value & 127) {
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
        // Change just the legacy PLCP byte, preserving the NVM-selected
        // antenna. Bound retries at higher rates, especially for a probe.
        cmd[12] = PLCP[self.index as usize];
        if self.index != 0 {
            cmd[50] = if self.probe { 2 } else { 4 };
        }
    }
}

#[derive(Default)]
pub(crate) struct Control {
    beacon: u8,
    common: u8,
    current: u8,
    remaining: u8,
    probing: bool,
    pending: [Option<Attempt>; SLOTS],
    pub(crate) fallbacks: u64,
}

impl Control {
    pub(super) fn beacon(&mut self, ies: &[u8]) {
        self.beacon = advertised(ies);
    }

    pub(crate) fn associated(&mut self, ies: &[u8]) {
        let common = self.beacon & advertised(ies);
        // Missing, conflicting or malformed rate sets keep the proven
        // 6 Mbps path, including when the AP omitted the baseline rate.
        self.common = if common & 1 != 0 { common } else { 1 };
        self.restart(0, CLEAN);
    }

    pub(crate) fn maximum(&self) -> u8 {
        MBPS[7 - (self.common | 1).leading_zeros() as usize]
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
            if let Some(index) = ((self.current + 1)..8).find(|i| self.common & (1 << i) != 0) {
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
            self.restart(0, BACKOFF);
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
        ctrl.associated(&[1, 2, 0x8c, 0x98, 50, 2, 72, 0xff]);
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
            ctrl.associated(ies);
            assert_eq!(ctrl.maximum(), 6);
            assert!(ctrl.choose(&UNICAST).is_none());
        }
        ctrl.beacon(&[1, 2, 0x8c, 0x98]);
        ctrl.associated(RATES);
        assert_eq!(ctrl.maximum(), 12);
    }

    #[test]
    fn high_rate_requires_clean_acks_and_loss_returns_to_baseline() {
        let mut ctrl = Control::default();
        ctrl.beacon(RATES);
        ctrl.associated(RATES);
        for (index, rate) in MBPS.iter().enumerate() {
            assert_eq!(ctrl.current(), *rate);
            clean(&mut ctrl, CLEAN);
            if index < 7 {
                assert_eq!(submit(&mut ctrl, 4), (PLCP[index + 1], 2));
                ctrl.complete(4, true, 0);
            }
        }
        assert_eq!(submit(&mut ctrl, 5), (3, 4));
        ctrl.complete(5, false, 0);
        assert_eq!((ctrl.current(), ctrl.fallbacks), (6, 1));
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
        assert_eq!((ctrl.current(), ctrl.fallbacks), (6, 2));
    }
}
