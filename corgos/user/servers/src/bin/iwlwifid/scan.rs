//! Bounded, receive-only UMAC scans on the signed 8265 API 36 image.
//! Intel iwlwifi v6.12: mvm/{fw,sta,nvm,scan}.c, fw/api/{sta,nvm-reg,
//! scan,rx}.h. This NIC uses the pre-CDB config and v7 request, with
//! 52 channel slots and the legacy (two-band) tail.

use super::{fw, Radio, Result8265, Ring, Session};
use alloc::vec::Vec;

const CFG: u8 = 0x0c;
const REQUEST: u8 = 0x0d;
const COMPLETE: u8 = 0x0f;
const MCC_CHANGE: u8 = 0xc9;
const CHANNEL_SLOTS: usize = 52;

fn allowed(flags: &[u8]) -> bool {
    // Require VALID and 20 MHz, exclude radar and indoor-only entries.
    u16::from_le_bytes([flags[0], flags[1]]) & 0x0131 == 0x0101
}

pub(super) fn lar_enabled(version: u32, tail: &[u8]) -> bool {
    let lar = 2 * if version < 0xe39 { 0x4c7 } else { 0x507 };
    tail.get(lar - 2048..lar - 2048 + 2)
        .is_some_and(|b| b[0] & 7 != 0)
}

// NVM and MCC both use iwl_ext_nvm_channels (iwl-nvm-parse.c).
// Keep even disabled entries in the index: 14 2.4 GHz slots, then 28
// slots for 36..=144 by fours, so 149 starts at 42. Never infer the
// offsets from the count of valid channels.
fn channel_index(ch: u8) -> Option<usize> {
    match ch {
        1..=11 => Some(usize::from(ch - 1)),
        36 | 40 | 44 | 48 => Some(14 + usize::from(ch - 36) / 4),
        149 | 153 | 157 | 161 | 165 => Some(42 + usize::from(ch - 149) / 4),
        _ => None,
    }
}
pub(super) fn candidates(reg: &[u8], bands: u8, station: bool) -> Vec<u8> {
    // With LAR, the factory map is an inventory for passive discovery.
    // Keep its valid, width, radar and indoor restrictions. The current
    // firmware MCC profile below must explicitly permit active operation.
    let candidates = [
        1, 6, 11, 2, 3, 4, 5, 7, 8, 9, 10, 36, 40, 44, 48, 149, 153, 157, 161, 165,
    ];
    candidates
        .into_iter()
        .take(if station { 20 } else { 3 })
        .filter(|&ch| {
            let band = if ch <= 14 { 1 } else { 2 };
            bands & band != 0
                && channel_index(ch).is_some_and(|i| reg.get(2 * i..2 * i + 2).is_some_and(allowed))
        })
        .collect()
}

fn eligible(data: &[u8], nvm: &[u8], station: bool) -> Result8265<Vec<u8>> {
    // GET_CURRENT response v3: accept only NEW or SAME channel profiles.
    let (header, map) = data.split_first_chunk::<16>().ok_or("short MCC response")?;
    let count = u32::from_le_bytes(header[12..16].try_into().unwrap()) as usize;
    if !matches!(header[..4], [0 | 1, 0, 0, 0])
        || !(11..=51).contains(&count)
        || map.len() != 4 * count
    {
        return Err("invalid MCC channel map");
    }
    Ok(nvm
        .iter()
        .copied()
        .filter(|c| {
            channel_index(*c).is_some_and(|i| {
                map.get(4 * i..4 * i + 4)
                    .is_some_and(|flags| allowed(flags) && (!station || flags[0] & 8 != 0))
            })
        })
        .collect())
}

fn aux_station() -> [u8; 48] {
    // ADD_STA v10. Only queue 1 belongs to the internal AUX station.
    let mut body = [0; 48];
    body[2..4].fill(0xff); // disable all TX TIDs
    body[4..8].copy_from_slice(&fw::MAC_INDEX_AUX.to_le_bytes());
    body[16] = fw::AUX_STA_ID;
    body[35] = 4; // AUX_ACTIVITY
    body[40..44].copy_from_slice(&(1u32 << fw::DQA_AUX_QUEUE).to_le_bytes());
    body
}

fn config(radio: &Radio, channels: &[u8]) -> [u8; 36 + CHANNEL_SLOTS] {
    let mut body = [0; 36 + CHANNEL_SLOTS];
    // Activate, forbid CHUB requests, set chains, AUX, dwell, channel
    // flags, rates and address. Disable fragmentation and passive-to-active.
    let flags = 1 | 1 << 2 | 0xef00 | 1 << 17 | (channels.len() as u32) << 26;
    body[..4].copy_from_slice(&flags.to_le_bytes());
    body[4] = ((radio.phy >> 16) & 15) as u8;
    body[8] = ((radio.phy >> 20) & 15) as u8;
    body[12..16].copy_from_slice(&0x0fff_0fffu32.to_le_bytes());
    body[24..28].copy_from_slice(&[10, 110, 44, 90]);
    body[28..34].copy_from_slice(&radio.address);
    body[34] = fw::AUX_STA_ID;
    body[36..36 + channels.len()].copy_from_slice(channels);
    body
}

fn request(channels: &[u8]) -> Vec<u8> {
    // UID zero is reserved for this single request. No directed SSIDs,
    // probes or passive-to-active channel flags. One schedule iteration.
    let tail = 48 + 8 * CHANNEL_SLOTS;
    let mut body = alloc::vec![0; tail+12+528+20*34];
    body[8] = 6;
    body[12] = (1 << 2) | (1 << 3); // PASS_ALL | PASSIVE
    body[16..21].copy_from_slice(&[10, 110, 44, 2, 10]);
    body[22..24].copy_from_slice(&300u16.to_le_bytes());
    body[40] = 6;
    body[45] = channels.len() as u8;
    for (i, &channel) in channels.iter().enumerate() {
        let offset = 48 + 8 * i;
        body[offset + 4] = channel;
        body[offset + 5] = 1;
    }
    body[tail + 2] = 1;
    body
}

#[derive(Default)]
pub(super) struct Progress {
    active: bool,
    pub(super) done: bool,
    beacons: usize,
    refreshable: bool,
    pending: Option<[u8; 3]>,
    confirmed: Option<[u8; 3]>,
}

impl Progress {
    pub(super) fn observe(&mut self, op: u8, data: &[u8]) -> Result8265<()> {
        match op {
            MCC_CHANGE => {
                // LAR_MCC_NOTIFY_S: little-endian MCC and source supplied
                // by firmware. As in mvm/nvm.c, pass these back unchanged
                // in MCC_UPDATE_CMD. Never infer a country from host data.
                let &[lo, hi, source, 0] = data else {
                    return Err("invalid MCC notification");
                };
                if !matches!(source, 0..=5 | 7)
                    || !((lo.is_ascii_uppercase() && hi.is_ascii_uppercase()) || [lo, hi] == *b"00")
                {
                    return Err("invalid MCC notification");
                }
                if !self.refreshable {
                    return Err("regulatory profile changed");
                }
                let change = [lo, hi, source];
                if self.confirmed != Some(change) || self.pending.is_some() {
                    self.pending = Some(change);
                }
            }
            COMPLETE => {
                if !self.active
                    || self.done
                    || data.len() != 16
                    || data[..4] != [0; 4]
                    || !(data[6] == 1 || (data[6] == 2 && self.pending.is_some()))
                {
                    return Err("invalid or aborted scan completion");
                }
                self.done = true;
            }
            fw::MVM_REPLY_RX_MPDU_CMD if self.active && !self.done && data.len() >= 8 => {
                // Count good beacons only, never copy, parse or log SSIDs.
                let len = usize::from(u16::from_le_bytes([data[0], data[1]]));
                if len >= 36
                    && data
                        .get(4 + len..8 + len)
                        .is_some_and(|status| status[0] & 3 == 3)
                    && data[4] == 0x80
                {
                    self.beacons += 1;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

impl Session {
    pub(crate) fn listen(
        &mut self,
        bus: &impl Ring,
        radio: &Radio,
    ) -> Result8265<Option<(usize, usize)>> {
        let station = self.live.is_some();
        let candidates = if station {
            &radio.station_channels
        } else {
            &radio.scan_channels
        };
        if candidates.is_empty() {
            return Ok(None);
        }
        if self.scan.is_some() || self.calibration.done {
            return Err("invalid scan epoch");
        }
        // BT coexistence v6 in network mode (MPLUT, SYNC2SCO, high-band retention).
        self.send(bus, fw::MVM_BT_CONFIG, &[1, 0, 0, 0, 0x15, 0, 0, 0])?;
        self.send_group(
            bus,
            fw::MVM_DATA_PATH_GROUP,
            fw::MVM_DQA_ENABLE_CMD,
            &fw::build_dqa_enable_cmd(fw::DQA_CMD_QUEUE),
        )?;
        bus.write(fw::HBUS_TARG_WRPTR, fw::DQA_AUX_QUEUE << 8);
        let queue = fw::build_scd_txq_cfg_cmd(
            fw::AUX_STA_ID,
            8,
            fw::DQA_AUX_QUEUE as u8,
            true,
            fw::TX_FIFO_MCAST,
        );
        if self.send(bus, fw::MVM_SCD_QUEUE_CFG, &queue)? != queue[..4] {
            return Err("unexpected AUX queue response");
        }
        let status = self.send(bus, fw::MVM_ADD_STA, &aux_station())?;
        if status.len() != 4 || status[0] != 1 {
            return Err("AUX station rejected");
        }
        self.send(
            bus,
            fw::MVM_POWER_TABLE_CMD,
            &fw::build_power_table_cmd(false),
        )?;
        let mut change: Option<[u8; 3]> = None;
        // No station TX during discovery. Let a started passive sweep finish
        // (or report its abort), discard every candidate from that sweep,
        // and refresh under the original command deadline. Never reconfigure
        // the scanner while an earlier request is still outstanding.
        for updates in 0..=2 {
            self.scan = Some(Progress {
                refreshable: station,
                ..Default::default()
            });
            if let Some(live) = &mut self.live {
                live.reset_scan();
                live.profile_updates = updates;
                live.profile_source = change.map(|c| c[2]);
            }
            let mut query = fw::build_mcc_update_cmd(*b"ZZ", true);
            if let Some(value) = change {
                query[..3].copy_from_slice(&value);
            }
            let profile = self.send(bus, fw::MVM_MCC_UPDATE_CMD, &query)?;
            let channels = eligible(&profile, candidates, station)?;
            let scan = self.scan.as_mut().unwrap();
            // Only coalesce an identical hint after the firmware itself
            // confirmed that MCC and source in a valid NEW/SAME profile.
            scan.confirmed = change.filter(|c| profile[4..6] == c[..2] && profile[7] == c[2]);
            if scan.confirmed == scan.pending {
                scan.pending = None;
            }
            if let Some(next) = scan.pending {
                change = Some(next);
                continue;
            }
            if channels.is_empty() {
                return Ok(None);
            }
            self.send(bus, CFG, &config(radio, &channels))?;
            if let Some(next) = self.scan.as_ref().unwrap().pending {
                change = Some(next);
                continue;
            }
            if let Some(live) = &mut self.live {
                live.channels = channels.clone();
            }
            self.scan.as_mut().unwrap().active = true;
            self.send(bus, REQUEST, &request(&channels))?;
            self.wait(bus, None, if station { 3500 } else { 1500 })?;
            let scan = self.scan.as_mut().unwrap();
            scan.refreshable = false;
            if let Some(next) = scan.pending {
                change = Some(next);
                continue;
            }
            return Ok(Some((channels.len(), scan.beacons)));
        }
        if let Some(live) = &mut self.live {
            live.reset_scan();
        }
        Err("unstable regulatory profile")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factory_passive_channel_requires_current_authorization() {
        let mut factory = [0; 102];
        factory[86..88].copy_from_slice(&[1, 1]);
        let list = candidates(&factory, 2, true);
        assert_eq!(list, [153]);
        assert!(candidates(&factory, 1, true).is_empty());
        assert!(candidates(&factory, 2, false).is_empty());
        let mut profile = [0; 16 + 4 * 51];
        profile[12] = 51;
        let off = 16 + 4 * 43;
        profile[off + 1] = 1;
        for flags in [1, 8, 9 | 16, 9 | 32] {
            profile[off] = flags;
            assert!(eligible(&profile, &list, true).unwrap().is_empty());
        }
        profile[off] = 9;
        assert_eq!(eligible(&profile, &list, true).unwrap(), [153]);
        for flags in [0, 1 | 16, 1 | 32] {
            factory[86] = flags;
            assert!(candidates(&factory, 2, true).is_empty());
        }
    }

    #[test]
    fn extended_upper_band_uses_same_slot_in_both_profiles() {
        let mut reg = [0; 2 * 51];
        let mut profile = [0; 16 + 4 * 51];
        for (index, ch) in [(42, 149), (43, 153), (44, 157), (45, 161), (46, 165)] {
            reg.fill(0);
            reg[index * 2..index * 2 + 2].copy_from_slice(&[9, 1]);
            let nvm = candidates(&reg, 2, true);
            assert_eq!(nvm, [ch]);
            profile.fill(0);
            profile[12] = 51;
            let at = 16 + index * 4;
            profile[at..at + 2].copy_from_slice(&[9, 1]);
            assert_eq!(eligible(&profile, &nvm, true).unwrap(), [ch]);
            profile[12] = index as u8;
            assert!(eligible(&profile[..at], &nvm, true).unwrap().is_empty());
            profile[12] = 51;
            profile[at] |= 16;
            assert!(eligible(&profile, &nvm, true).unwrap().is_empty());
        }
    }
}
