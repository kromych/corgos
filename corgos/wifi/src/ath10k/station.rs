//! QCA6174 station selection. Collect one bounded scan before choosing an
//! access point. A failed association can use another result from that scan.
use super::wmi_tlv::{
    channel_to_freq_mhz, plan_bss_channel, ChannelPlan, ScanEventInfo, WMI_HOST_SCAN_REQ_ID_PREFIX,
    WMI_SCAN_EVENT_COMPLETED, WMI_SCAN_EVENT_DEQUEUED, WMI_SCAN_EVENT_START_FAILED,
};
use crate::{ieee80211::ScannedBss, WifiConfig};
use alloc::vec::Vec;

const MAX_CANDIDATES: usize = 4;
const SCAN_TIMEOUT_NS: u64 = 6_000_000_000;
const RESCAN_NS: u64 = 1_500_000_000;
const RETRY_NS: u64 = 500_000_000;
const MAX_AGE_NS: u64 = 15_000_000_000;

fn suites<'a>(bytes: &mut &'a [u8]) -> Option<&'a [[u8; 4]]> {
    let (count, rest) = bytes.split_first_chunk::<2>()?;
    let n = usize::from(u16::from_le_bytes(*count));
    let (list, tail) = rest.split_at_checked(n * 4)?;
    *bytes = tail;
    Some(list.as_chunks::<4>().0)
}

// Our association request always advertises WPA2-Personal and CCMP-128.
// Mere presence of an RSN IE doesn't establish that this combination works.
fn supports_psk(ie: &[u8]) -> bool {
    const CCMP: [u8; 4] = [0, 15, 172, 4];
    const PSK: [u8; 4] = [0, 15, 172, 2];
    let [48, len, 1, 0, group @ ..] = ie else {
        return false;
    };
    if usize::from(*len) + 2 != ie.len() {
        return false;
    }
    let Some(mut rest) = group.strip_prefix(&CCMP) else {
        return false;
    };
    if !suites(&mut rest).is_some_and(|s| s.contains(&CCMP))
        || !suites(&mut rest).is_some_and(|s| s.contains(&PSK))
    {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    let Some((caps, rest)) = rest.split_first_chunk::<2>() else {
        return false;
    };
    if caps[0] & 0x40 != 0 {
        // management frame protection required
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    // Optional PMKID list, then optional group management cipher.
    let Some((count, rest)) = rest.split_first_chunk::<2>() else {
        return false;
    };
    let n = usize::from(u16::from_le_bytes(*count)) * 16;
    rest.len() == n || rest.len() == n + 4
}

fn matches_profile(cfg: &WifiConfig, bss: &ScannedBss) -> bool {
    // Only an infrastructure ESS with a unicast BSSID is usable.
    if bss.ssid != cfg.ssid
        || bss.capability & 3 != 1
        || bss.bssid == [0; 6]
        || bss.bssid[0] & 1 != 0
        || channel_to_freq_mhz(bss.channel) == 0
    {
        return false;
    }
    let privacy = bss.capability & 0x10 != 0;
    if cfg.psk.is_empty() {
        !privacy && !bss.has_rsn_wpa2 && bss.rsn_ie.is_empty()
    } else {
        privacy && bss.has_rsn_wpa2 && supports_psk(&bss.rsn_ie)
    }
}

pub struct Candidate {
    pub bss: ScannedBss,
    pub plan: ChannelPlan,
    snr: u8,
}

impl Candidate {
    fn rank(&self) -> (u8, u8, u8, [u8; 6]) {
        // For marginal signals, prefer reliability over advertised bandwidth.
        // A missing or out-of-range WMI sample is neutral, never the maximum.
        let tier = if self.snr < 15 {
            0
        } else if self.plan.has_vht {
            3
        } else if self.plan.has_ht {
            2
        } else {
            1
        };
        let width = if tier > 0 { self.plan.bw_mhz } else { 0 };
        (tier, width, self.snr, self.bss.bssid)
    }
}

#[derive(Default)]
pub struct Scan {
    generation: u32,
    active: bool,
    next_ns: u64,
    expires_ns: u64,
    candidates: Vec<Candidate>,
}

pub enum Action {
    Wait,
    Start(u32),
    Join(Candidate),
}

impl Scan {
    pub fn active(&self) -> bool {
        self.active
    }

    /// Start the watchdog when the command reaches the queue. Setting a
    /// provisional deadline in step() also bounds a missing submission.
    pub fn submitted(&mut self, now: u64) {
        self.next_ns = now.saturating_add(SCAN_TIMEOUT_NS);
    }

    pub fn consider(&mut self, cfg: &WifiConfig, bss: ScannedBss, snr: u32) {
        if !self.active || !matches_profile(cfg, &bss) {
            return;
        }
        let plan = plan_bss_channel(
            channel_to_freq_mhz(bss.channel),
            bss.has_ht,
            bss.ht_sec_chan_offset,
            bss.has_vht,
            bss.vht_chan_width,
            bss.vht_center_seg0,
        );
        let snr = if (1..=95).contains(&snr) {
            snr as u8
        } else {
            15
        };
        let candidate = Candidate { bss, plan, snr };
        if let Some(i) = self
            .candidates
            .iter()
            .position(|c| c.bss.bssid == candidate.bss.bssid)
        {
            if self.candidates[i].rank() >= candidate.rank() {
                return;
            }
            self.candidates.remove(i);
        }
        if self.candidates.len() == MAX_CANDIDATES {
            if self.candidates[0].rank() >= candidate.rank() {
                return;
            }
            self.candidates.remove(0);
        }
        let index = self
            .candidates
            .partition_point(|c| c.rank() < candidate.rank());
        self.candidates.insert(index, candidate);
    }

    pub fn retry(&mut self, now: u64, allow_fallback: bool) {
        if !allow_fallback {
            self.candidates.clear();
        }
        self.active = false;
        self.next_ns = now.saturating_add(RETRY_NS);
    }

    pub fn step(&mut self, now: u64, event: Option<ScanEventInfo>) -> Action {
        if self.active {
            let expected = WMI_HOST_SCAN_REQ_ID_PREFIX | (self.generation & 0xfff);
            let flags = event
                .filter(|e| e.vdev_id == 0 && e.scan_id == expected)
                .map_or(0, |e| e.event_type);
            if flags & (WMI_SCAN_EVENT_DEQUEUED | WMI_SCAN_EVENT_START_FAILED) != 0 {
                self.retry(now, false);
                return Action::Wait;
            }
            if flags & WMI_SCAN_EVENT_COMPLETED == 0 && now < self.next_ns {
                return Action::Wait;
            }
            self.active = false;
            self.next_ns = now.saturating_add(RESCAN_NS);
            self.expires_ns = now.saturating_add(MAX_AGE_NS);
            return self.candidates.pop().map_or(Action::Wait, Action::Join);
        }
        if now < self.next_ns {
            return Action::Wait;
        }
        if now < self.expires_ns {
            if let Some(other) = self.candidates.pop() {
                return Action::Join(other);
            }
        }
        self.candidates.clear();
        self.generation = self.generation.wrapping_add(1);
        self.active = true;
        self.next_ns = now.saturating_add(SCAN_TIMEOUT_NS);
        Action::Start(self.generation)
    }
}

#[cfg(test)]
mod tests;
