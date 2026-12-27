//! One non-HT WPA2-PSK station on the API 36 DQA firmware. All management
//! traffic is for the configured BSS. There is no plaintext data fallback.
//! See Intel iwlwifi fw/api/{sta,mac,binding,time-event}.h and mvm/sta.c.
use super::{
    fw,
    live::{DATA, MGMT},
    Radio, Result8265, Ring, Session, MS,
};
use alloc::vec::Vec;
use corgos_wifi::{
    crypto,
    ieee80211::{self as wlan, ScannedBss, Wpa2Handshake, Wpa2State},
    WifiConfig,
};

pub(crate) fn valid(config: &WifiConfig) -> bool {
    (1..=32).contains(&config.ssid.len())
        && (8..=63).contains(&config.psk.len())
        && config.psk.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

// Only explicit link-layer outcomes are transient. Firmware, transport,
// malformed regulatory and shutdown errors (including unknown errors) are terminal.
pub(crate) fn reconnect_delay(reason: &str, retries: usize) -> Option<u64> {
    match reason {
        "configured WPA2 network not found"
        | "AP authentication timeout"
        | "AP authentication rejected"
        | "AP association timeout"
        | "AP association rejected"
        | "WPA2 authentication failed"
        | "WPA2 handshake timeout"
        | "WPA2 response was not acknowledged"
        | "regulatory profile changed"
        | "station disconnected"
        | "station beacon timeout" => [3, 9, 27].get(retries).map(|s| s * 1000 * MS),
        _ => None,
    }
}

fn mac(peer: &ScannedBss, local: [u8; 6], aid: u16) -> Vec<u8> {
    let mut cmd = fw::build_mac_context_cmd(fw::MacContextCfg {
        mac_id: 0,
        action: if aid == 0 {
            fw::FW_CTXT_ACTION_ADD
        } else {
            fw::FW_CTXT_ACTION_MODIFY
        },
        node_mac: local,
        bssid: peer.bssid,
        associated: aid != 0,
        has_ht: peer.has_ht,
        erp_use_prot: peer.erp_use_prot,
        ht_prot_mode: if peer.has_ht { peer.ht_prot_mode } else { 0 },
        aid,
        beacon_interval: peer.beacon_interval,
        scan_listen: false,
    });
    // Always pass encrypted frames untouched and retain the beacon watchdog.
    cmd[52] |= (1 << 3) | (1 << 4) | (1 << 6);
    cmd[56..60].fill(0);
    if peer.channel > 14 {
        cmd[32..36].fill(0);
    }
    if aid != 0 {
        // v3 reserved and data_policy replace the old reciprocal fields.
        let bi = u32::from(peer.beacon_interval).to_le_bytes();
        cmd[116..120].copy_from_slice(&bi);
        cmd[120..124].fill(0);
        cmd[124..128].copy_from_slice(&bi);
        cmd[128..132].fill(0);
    }
    cmd
}

impl Session {
    fn station_entry(
        &mut self,
        bus: &impl Ring,
        peer: &ScannedBss,
        update: bool,
        aid: u16,
    ) -> Result8265<()> {
        // v10 appends the U-APSD service period and reserved bytes.
        let queues = if update { (1 << DATA) | (1 << MGMT) } else { 0 };
        let mut cmd = fw::build_add_sta_ht_cmd(
            fw::STATION_ID,
            0,
            peer.bssid,
            queues,
            0xffff,
            aid,
            peer.has_ht,
            self.active()?.mimo,
            peer.ht_ampdu_max_exp,
            peer.ht_mpdu_spacing,
            update,
        );
        cmd.resize(48, 0);
        // ADD_STA_STATUS_MASK selects the low byte. The upper bytes of
        // this four-byte response are not part of the status code.
        let reply = self.send(bus, fw::MVM_ADD_STA, &cmd)?;
        if reply.len() != 4 || reply[0] != 1 {
            return Err("station entry rejected");
        }
        Ok(())
    }

    pub(crate) fn configure(&mut self, bus: &impl Ring, radio: &Radio) -> Result8265<ScannedBss> {
        let peer = self
            .active()?
            .candidate
            .clone()
            .ok_or("configured WPA2 network not found")?;
        if !self.active()?.channels.contains(&peer.channel) || peer.beacon_interval == 0 {
            return Err("invalid station channel or beacon interval");
        }
        self.send(
            bus,
            fw::MVM_PHY_CONTEXT_CMD,
            &fw::build_phy_context_cmd(
                0,
                fw::FW_CTXT_ACTION_ADD,
                peer.channel,
                (radio.phy >> 16) & 15,
                (radio.phy >> 20) & 15,
            ),
        )?;
        self.send(bus, fw::MVM_MAC_CONTEXT_CMD, &mac(&peer, radio.address, 0))?;
        if self.send(
            bus,
            fw::MVM_BINDING_CONTEXT_CMD,
            &fw::build_binding_cmd(0, fw::FW_CTXT_ACTION_ADD, 0, 0),
        )? != [0; 4]
        {
            return Err("station binding rejected");
        }
        self.station_entry(bus, &peer, false, 0)?;
        for (q, tid) in [(MGMT, 8), (DATA, 0)] {
            bus.write(fw::HBUS_TARG_WRPTR, u32::from(q) << 8);
            let cmd = fw::build_scd_txq_cfg_cmd_ex(fw::STATION_ID, tid, q, true, q == DATA, 1, 0);
            if self.send(bus, fw::MVM_SCD_QUEUE_CFG, &cmd)? != cmd[..4] {
                return Err("station queue rejected");
            }
        }
        self.station_entry(bus, &peer, true, 0)?;
        Ok(peer)
    }

    pub(crate) fn associate(&mut self, bus: &impl Ring, peer: &ScannedBss) -> Result8265<()> {
        let local = self.active()?.local;
        self.active()?.time_event = Default::default();
        let event = self.send(
            bus,
            fw::MVM_TIME_EVENT_CMD,
            &fw::build_time_event_cmd(0, 2000),
        )?;
        let uid = self.active()?.time_event.response(&event)?;
        let until = bus.now().saturating_add(200 * MS);
        while !self.active()?.time_event.started(uid)? {
            if bus.now() >= until {
                return Err("association time event timeout");
            }
            self.pump(bus)?;
            bus.sleep(MS);
        }
        self.request(bus, peer, uid, true)?;
        let aid = self.request(bus, peer, uid, false)?;
        self.station_entry(bus, peer, true, aid)?;
        self.send(bus, fw::MVM_MAC_CONTEXT_CMD, &mac(peer, local, aid))?;
        // v2 quota: give all 128 fragments to the only active binding.
        let mut quota = [0; 64];
        quota[4] = 128;
        for i in [16, 32, 48] {
            quota[i..i + 4].fill(255);
        }
        self.send(bus, fw::MVM_TIME_QUOTA_CMD, &quota)?;
        self.send(
            bus,
            fw::MVM_MCAST_FILTER_CMD,
            &fw::build_mcast_filter_pass_all_cmd(peer.bssid),
        )?;
        Ok(())
    }

    fn request(
        &mut self,
        bus: &impl Ring,
        peer: &ScannedBss,
        uid: u32,
        auth: bool,
    ) -> Result8265<u16> {
        let local = self.active()?.local;
        self.active()?.incoming.clear();
        for seq in 0..2 {
            if !self.active()?.time_event.started(uid)? {
                return Err("association window closed");
            }
            let request = if auth {
                wlan::build_auth_req(local, peer.bssid, seq)
            } else {
                wlan::build_assoc_req_ht(
                    local,
                    peer.bssid,
                    &peer.ssid,
                    seq + 2,
                    peer.channel > 14,
                    true,
                    peer.has_ht,
                    self.active()?.mimo,
                )
            };
            self.active()?.transmit(bus, MGMT, &request)?;
            let until = bus.now().saturating_add(400 * MS);
            while bus.now() < until {
                self.pump(bus)?;
                while let Some(frame) = self.active()?.incoming.pop_front() {
                    if frame[1] & 0x47 != 0 {
                        continue;
                    }
                    if auth {
                        if let Some(status) = wlan::parse_auth_resp(&frame, local, peer.bssid) {
                            if status != 0 || frame[24..26] != [0, 0] {
                                return Err("AP authentication rejected");
                            }
                            return Ok(0);
                        }
                    } else if let Some((status, aid)) =
                        wlan::parse_assoc_resp(&frame, local, peer.bssid)
                    {
                        if status != 0 || !(1..=2007).contains(&aid) {
                            return Err("AP association rejected");
                        }
                        let live = self.active()?;
                        live.rate.associated(&frame[30..], peer.has_ht, live.mimo);
                        return Ok(aid);
                    }
                }
                bus.sleep(MS);
            }
        }
        Err(if auth {
            "AP authentication timeout"
        } else {
            "AP association timeout"
        })
    }
}

const EAPOL: [u8; 2] = [0x88, 0x8e];
pub(crate) struct Station {
    keys: Wpa2Handshake,
    replay: Option<u64>,
    rx_pn: [[u64; 16]; 2],
    sequence: u16,
}

impl Station {
    pub(crate) fn new(
        config: &WifiConfig,
        peer: &ScannedBss,
        local: [u8; 6],
        nonce: [u8; 32],
    ) -> Result8265<Self> {
        if !valid(config) || config.ssid != peer.ssid || nonce == [0; 32] {
            return Err("invalid station configuration or entropy");
        }
        let mut keys = Wpa2Handshake::new(&config.psk, &config.ssid, peer.bssid, local, 0);
        keys.snonce = nonce;
        Ok(Self {
            keys,
            replay: None,
            rx_pn: [[0; 16]; 2],
            sequence: 4,
        })
    }

    fn key_message(&mut self, e: &[u8], peer: &ScannedBss) -> Result8265<Option<Vec<u8>>> {
        if e.len() < 99 || e[1] != 3 || e[4] != 2 {
            return Ok(None);
        }
        let size = 99 + usize::from(u16::from_be_bytes([e[97], e[98]]));
        if size > e.len() || size != 4 + usize::from(u16::from_be_bytes([e[2], e[3]])) {
            return Ok(None);
        }
        let replay = u64::from_be_bytes(e[9..17].try_into().unwrap());
        if self.replay.is_some_and(|prev| prev >= replay) {
            return Ok(None);
        }
        let info = u16::from_be_bytes([e[5], e[6]]);
        // Descriptor version 2 only. Never pass duplicate install requests
        // or unrelated group handshakes to the shared key state machine.
        let install = match (self.keys.state, info) {
            (Wpa2State::AwaitingMsg1 | Wpa2State::AwaitingMsg3, 0x008a) if e[17..49] != [0; 32] => {
                false
            }
            (Wpa2State::AwaitingMsg3, 0x13ca) if e[17..49] == self.keys.anonce => true,
            _ => return Ok(None),
        };
        let reply = self
            .keys
            .handle_eapol(&e[..size])
            .ok_or("WPA2 authentication failed")?;
        if install {
            let key_data = crypto::aes_key_unwrap(&self.keys.kek, &e[99..size])
                .ok_or("invalid WPA2 key data")?;
            if !key_data.starts_with(&peer.rsn_ie)
                || self.keys.gtk == [0; 16]
                || self.keys.gtk_key_id == 0
            {
                return Err("WPA2 group key or RSN mismatch");
            }
            let mut rsc = [0; 8];
            rsc[..6].copy_from_slice(&e[65..71]);
            self.rx_pn[1].fill(u64::from_le_bytes(rsc));
        }
        self.replay = Some(replay);
        let mut eth = Vec::with_capacity(14 + reply.len());
        eth.extend(self.keys.aa);
        eth.extend(self.keys.spa);
        eth.extend(EAPOL);
        eth.extend(reply);
        self.wrap(&eth, false).map(Some)
    }

    pub(crate) fn authorize(
        &mut self,
        session: &mut Session,
        bus: &impl Ring,
        peer: &ScannedBss,
    ) -> Result8265<()> {
        let until = bus.now().saturating_add(4000 * MS);
        while bus.now() < until {
            session.pump(bus)?;
            if self.keys.state == Wpa2State::Established {
                let q = session.active()?.queue(DATA)?;
                if q.pending() == 0 {
                    return if q.failed == 0 {
                        Ok(())
                    } else {
                        Err("WPA2 response was not acknowledged")
                    };
                }
            } else {
                while let Some(frame) = session.active()?.incoming.pop_front() {
                    let Some((hdr, body)) = self.split(&frame, false) else {
                        continue;
                    };
                    if hdr[4..10] != self.keys.spa
                        || !body.starts_with(&[0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e])
                    {
                        continue;
                    }
                    if let Some(reply) = self.key_message(&body[8..], peer)? {
                        session.active()?.transmit(bus, DATA, &reply)?;
                        if self.keys.state == Wpa2State::Established {
                            break;
                        }
                    }
                }
            }
            bus.sleep(MS);
        }
        Err("WPA2 handshake timeout")
    }

    fn split<'a>(&self, frame: &'a [u8], protected: bool) -> Option<(&'a [u8], &'a [u8])> {
        if frame.len() < 24
            || !matches!(frame[0], 0x08 | 0x88)
            || frame[1] & 0x47 != if protected { 0x42 } else { 2 }
            || frame[22] & 15 != 0
            || frame[10..16] != self.keys.aa
            || (frame[4] & 1 == 0 && frame[4..10] != self.keys.spa)
        {
            return None;
        }
        let len = wlan::header_len_80211(frame)?;
        let (hdr, body) = frame.split_at_checked(len)?;
        if hdr[0] == 0x88 && hdr[24] & 0x80 != 0 {
            return None;
        } // no A-MSDU
        Some((hdr, body))
    }

    fn wrap(&mut self, eth: &[u8], protected: bool) -> Result8265<Vec<u8>> {
        let pn = if protected { self.keys.next_tx_pn() } else { 0 };
        if pn >= 1 << 48 {
            return Err("station packet number exhausted");
        }
        self.sequence = self.sequence.wrapping_add(1);
        wlan::eth_to_80211_data_with_key(
            eth,
            self.keys.aa,
            self.keys.spa,
            self.sequence,
            protected.then_some((&self.keys.tk_sched, pn)),
        )
        .ok_or("invalid Ethernet frame")
    }

    pub(crate) fn transmit(
        &mut self,
        bus: &impl Ring,
        session: &mut Session,
        eth: &[u8],
    ) -> Result8265<()> {
        if self.keys.state != Wpa2State::Established {
            return Err("station not authorized");
        }
        if !(14..=1518).contains(&eth.len()) || eth[6..12] != self.keys.spa || eth[12..14] == EAPOL
        {
            return Ok(());
        }
        session
            .active()?
            .transmit(bus, DATA, &self.wrap(eth, true)?)
    }

    pub(crate) fn receive(&mut self, frame: &[u8], dst: &mut [u8]) -> Option<usize> {
        if self.keys.state != Wpa2State::Established {
            return None;
        }
        let (hdr, body) = self.split(frame, true)?;
        let group = usize::from(hdr[4] & 1 != 0);
        let tid = if hdr[0] == 0x88 {
            usize::from(hdr[24] & 15)
        } else {
            0
        };
        let (key, id) = if group == 0 {
            (&self.keys.tk_sched, 0)
        } else {
            (&self.keys.gtk_sched, self.keys.gtk_key_id)
        };
        if *body.get(3)? != 0x20 | (id << 6) {
            return None;
        }
        let (llc, pn) = crypto::ccmp_decrypt_with_key(key, hdr, body)?;
        if pn <= self.rx_pn[group][tid] {
            return None;
        }
        self.rx_pn[group][tid] = pn;
        let n = wlan::data_80211_to_eth_into(hdr, &llc, dst)?;
        (dst[12..14] != EAPOL).then_some(n)
    }
}
