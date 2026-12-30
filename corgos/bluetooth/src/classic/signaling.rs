//! Core Vol 3, Part A §4. A signaling PDU can contain multiple commands.
//! The two configuration directions are independent, including continuations.

use super::*;

const SIGNAL_MTU: u16 = 48; // Table 4.1, ACL-U without extended flow specification.
const DEFAULT_MTU: u16 = 672;
const MIN_MTU: u16 = 48;
const CACHE: usize = 8;

pub(super) struct Reply {
    request: Vec<u8>,
    response: Vec<u8>,
}

impl Reply {
    // Keep disconnection responses for duplicate requests, never replay
    // acceptance of a CID after that channel has gone away.
    pub(super) fn establishes(&self, local: u16) -> bool {
        match self.response[0] {
            3 => word(&self.response[4..]) == local,
            5 => word(&self.request[4..]) == local,
            _ => false,
        }
    }
}

#[derive(Default)]
pub(super) struct Config {
    peer_mtu: Option<u16>,
    local_mtu: Option<u16>,
    continuations: u8,
}

fn command(code: u8, id: u8, fields: &[u16], options: &[u8]) -> Vec<u8> {
    let size = 2 * fields.len() + options.len();
    let mut out = Vec::with_capacity(4 + size);
    out.extend_from_slice(&[code, id]);
    out.extend_from_slice(&(size as u16).to_le_bytes());
    for field in fields {
        out.extend_from_slice(&field.to_le_bytes());
    }
    out.extend_from_slice(options);
    out
}

fn split(bytes: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    if bytes.len() < 4 {
        return Err(Error::Malformed);
    }
    bytes
        .split_at_checked(4 + usize::from(word(&bytes[2..])))
        .ok_or(Error::Malformed)
}

impl Link {
    pub(super) fn request(
        &mut self,
        now: u64,
        i: usize,
        code: u8,
        fields: &[u16],
    ) -> Result<(), Error> {
        // Identifier zero is invalid. Do not wrap onto another channel's RTX.
        loop {
            self.sequence = self.sequence.wrapping_add(1).max(1);
            if !self.channels.iter().any(|c| c.request == self.sequence) {
                break;
            }
        }
        let ch = &mut self.channels[i];
        ch.request = self.sequence;
        ch.extended = false;
        ch.due = None;
        let id = ch.id;
        self.queue(
            now,
            Some(id),
            SIGNAL,
            &command(code, self.sequence, fields, &[]),
        )
    }

    fn reply(
        &mut self,
        now: u64,
        cmd: &[u8],
        code: u8,
        fields: &[u16],
        options: &[u8],
    ) -> Result<(), Error> {
        let response = command(code, cmd[1], fields, options);
        self.queue(now, None, SIGNAL, &response)?;
        if self.replies.len() == CACHE {
            self.replies.pop_front();
        }
        self.replies.push_back(Reply {
            request: cmd.to_vec(),
            response,
        });
        Ok(())
    }

    pub(super) fn signal(&mut self, now: u64, bytes: &[u8]) -> Result<(), Error> {
        if bytes.is_empty() {
            return Err(Error::Malformed);
        }
        // Validate every command boundary before changing any channel.
        let mut rest = bytes;
        while !rest.is_empty() {
            let (cmd, tail) = split(rest)?;
            rest = tail;
            if bytes.len() > usize::from(SIGNAL_MTU)
                && cmd[1] != 0
                && matches!(cmd[0], 2 | 4 | 6 | 8 | 10 | 0x17 | 0x19)
            {
                let reject = command(1, cmd[1], &[1, SIGNAL_MTU], &[]);
                return self.queue(now, None, SIGNAL, &reject);
            }
        }
        if bytes.len() > usize::from(SIGNAL_MTU) {
            return Ok(());
        }
        rest = bytes;
        while !rest.is_empty() {
            let (cmd, tail) = split(rest)?;
            rest = tail;
            if cmd[1] == 0 {
                continue;
            }
            match cmd[0] {
                1 | 3 | 5 | 7 => self.response(now, cmd[0], cmd[1], &cmd[4..])?,
                9 | 11 | 0x18 | 0x1a => (), // no matching local requests
                _ => self.incoming(now, cmd)?,
            }
            if !self.active {
                return Err(Error::Overflow);
            }
        }
        Ok(())
    }

    fn incoming(&mut self, now: u64, cmd: &[u8]) -> Result<(), Error> {
        // An RTX retransmission gets only its original response. In particular
        // it must not allocate another channel or repeat our configuration.
        if let Some(old) = self.replies.iter().find(|r| r.request == cmd) {
            let response = old.response.clone();
            return self.queue(now, None, SIGNAL, &response);
        }
        let data = &cmd[4..];
        match cmd[0] {
            2 if data.len() == 4 => self.accept(now, cmd, word(data), word(&data[2..])),
            4 if data.len() >= 4 => self.configure(now, cmd),
            6 if data.len() == 4 => {
                let local = word(data);
                let peer = word(&data[2..]);
                let Some(i) = self
                    .channels
                    .iter()
                    .position(|c| c.id.local == local && c.peer != 0)
                else {
                    return self.reply(now, cmd, 1, &[2, local, peer], &[]);
                };
                if peer == self.channels[i].peer {
                    self.reply(now, cmd, 7, &[local, peer], &[])?;
                    self.finish(i, CloseReason::Disconnected);
                }
                Ok(())
            }
            8 => self.reply(now, cmd, 9, &[], &[]),
            10 if data.len() == 2 => match word(data) {
                // Only the mandatory BR/EDR signaling fixed channel.
                2 => self.reply(now, cmd, 11, &[2, 0, 0x80, 0], &[]),
                3 => self.reply(now, cmd, 11, &[3, 0, 2, 0, 0, 0], &[]),
                kind => self.reply(now, cmd, 11, &[kind, 1], &[]),
            },
            _ => self.reply(now, cmd, 1, &[0], &[]),
        }
    }

    fn peer_in_use(&self, cid: u16) -> bool {
        self.channels.iter().any(|c| c.peer == cid)
    }

    fn accept(&mut self, now: u64, cmd: &[u8], value: u16, peer: u16) -> Result<(), Error> {
        let psm = [Psm::Sdp, Psm::Rfcomm, Psm::Avdtp]
            .into_iter()
            .find(|&psm| value == psm as u16 && self.listeners & (1 << psm as u16) != 0);
        let Some(psm) = psm else {
            return self.reply(now, cmd, 3, &[0, peer, 2, 0], &[]);
        };
        let result = if peer < FIRST_CID {
            6
        } else if self.peer_in_use(peer) {
            7
        } else if let Ok(i) = self.allocate(psm, peer) {
            let local = self.channels[i].id.local;
            self.reply(now, cmd, 3, &[local, peer, 0, 0], &[])?;
            return self.start_config(now, i);
        } else {
            4
        };
        self.reply(now, cmd, 3, &[0, peer, result, 0], &[])
    }

    fn start_config(&mut self, now: u64, i: usize) -> Result<(), Error> {
        let ch = &mut self.channels[i];
        ch.phase = Phase::Configuring;
        let peer = ch.peer;
        // MTU option (type 1, length 2) advertises our receive capacity.
        self.request(now, i, 4, &[peer, 0, 0x0201, MAX_MTU])
    }

    fn configure(&mut self, now: u64, cmd: &[u8]) -> Result<(), Error> {
        let local = word(&cmd[4..]);
        let flags = word(&cmd[6..]) & 1;
        let Some(i) = self
            .channels
            .iter()
            .position(|c| c.id.local == local && c.peer != 0)
        else {
            return self.reply(now, cmd, 1, &[2, local, 0], &[]);
        };
        let ch = &mut self.channels[i];
        let peer = ch.peer;
        if ch.phase != Phase::Configuring || ch.tx_mtu != 0 {
            return self.reply(now, cmd, 5, &[peer, flags, 2], &[]);
        }
        let mtu = match options(&cmd[8..], ch.config.peer_mtu.take()) {
            Err((result, options)) => {
                return self.reply(now, cmd, 5, &[peer, flags, result], &options)
            }
            Ok(value) if flags != 0 => {
                ch.config.peer_mtu = value;
                return self.reply(now, cmd, 5, &[peer, flags, 0], &[]);
            }
            Ok(value) => value.unwrap_or(DEFAULT_MTU).min(MAX_MTU),
        };
        ch.tx_mtu = mtu;
        self.reply(now, cmd, 5, &[peer, 0, 0, 0x0201, mtu], &[])?;
        self.try_open(i);
        Ok(())
    }

    fn response(&mut self, now: u64, code: u8, id: u8, data: &[u8]) -> Result<(), Error> {
        let Some(i) = self
            .channels
            .iter()
            .position(|c| c.request == id && c.due.is_some())
        else {
            return Ok(());
        };
        let ch = &self.channels[i];
        match (code, ch.phase) {
            (1, _) if matches!(data, [0, 0] | [1, 0, _, _] | [2, 0, _, _, _, _]) => {
                self.finish(i, CloseReason::Rejected(word(data)));
            }
            (3, Phase::Connecting) if data.len() == 8 => {
                // §4.3: both CIDs may be invalid on pending or refusal.
                let peer = word(data);
                match word(&data[4..]) {
                    1 => self.pending(now, i),
                    0 if word(&data[2..]) != ch.id.local => (),
                    0 if peer < FIRST_CID || self.peer_in_use(peer) => {
                        self.finish(i, CloseReason::Configuration);
                    }
                    0 => {
                        self.channels[i].peer = peer;
                        self.start_config(now, i)?;
                    }
                    result => self.finish(i, CloseReason::Refused(result)),
                }
            }
            (5, Phase::Configuring) if data.len() >= 6 && word(data) == ch.id.local => {
                match word(&data[4..]) {
                    4 => self.pending(now, i),
                    0 => self.configured(now, i, data)?,
                    _ => self.close(now, i, CloseReason::Configuration)?,
                }
            }
            (7, Phase::Closing(reason))
                if data.len() == 4 && word(data) == ch.peer && word(&data[2..]) == ch.id.local =>
            {
                self.finish(i, reason);
            }
            _ => (), // wrong command, phase, CID or malformed response
        }
        Ok(())
    }

    fn pending(&mut self, now: u64, i: usize) {
        let ch = &mut self.channels[i];
        if !ch.extended {
            ch.extended = true;
            ch.due = Some(now.saturating_add(ERTX_MS));
        }
    }

    fn configured(&mut self, now: u64, i: usize, data: &[u8]) -> Result<(), Error> {
        let ch = &mut self.channels[i];
        let Ok(mtu) = options(&data[6..], ch.config.local_mtu) else {
            return self.close(now, i, CloseReason::Configuration);
        };
        if word(&data[2..]) & 1 != 0 {
            if ch.config.continuations == 4 {
                return self.close(now, i, CloseReason::Configuration);
            }
            ch.config.continuations += 1;
            ch.config.local_mtu = mtu;
            let peer = ch.peer;
            return self.request(now, i, 4, &[peer, 0]);
        }
        ch.rx_mtu = mtu.unwrap_or(MAX_MTU).min(MAX_MTU);
        ch.request = 0;
        ch.due = Some(now.saturating_add(RTX_MS)); // peer must also configure
        self.try_open(i);
        Ok(())
    }

    fn try_open(&mut self, i: usize) {
        let ch = &mut self.channels[i];
        if ch.tx_mtu != 0 && ch.rx_mtu != 0 {
            ch.phase = Phase::Open;
            ch.due = None;
            let event = Event::Opened {
                channel: ch.id,
                incoming: ch.incoming,
                tx_mtu: ch.tx_mtu,
                rx_mtu: ch.rx_mtu,
            };
            self.emit(event);
        }
    }
}

/// §5.1. Unknown hints are optional. Return mandatory unknown TLVs verbatim
/// and propose the minimum MTU if the peer cannot receive 48 bytes.
fn options(mut bytes: &[u8], mut mtu: Option<u16>) -> Result<Option<u16>, (u16, Vec<u8>)> {
    let mut unknown = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 2 || bytes.len() < 2 + usize::from(bytes[1]) {
            return Err((2, Vec::new()));
        }
        let (option, tail) = bytes.split_at(2 + usize::from(bytes[1]));
        bytes = tail;
        match (option[0] & 0x7f, &option[2..]) {
            (1, [lo, hi]) if mtu.is_none() => mtu = Some(u16::from_le_bytes([*lo, *hi])),
            (2, [0, 0]) => return Err((1, [2, 2, 0xff, 0xff].to_vec())),
            (2, [_, _]) => (),
            (3, [_, 1, ..]) if option[1] == 22 => (), // Best Effort (§5.3)
            (4, [0, ..]) if option[1] == 9 => (),     // Basic Mode (§5.4)
            (4, _) if option[1] == 9 => {
                return Err((1, [4, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0].to_vec()))
            }
            (1..=4, _) => return Err((2, Vec::new())),
            _ if option[0] & 0x80 != 0 => (),
            _ => unknown.extend_from_slice(option),
        }
    }
    if unknown.len() > usize::from(SIGNAL_MTU) - 10 {
        return Err((2, Vec::new()));
    }
    if !unknown.is_empty() {
        return Err((3, unknown));
    }
    if mtu.is_some_and(|m| m < MIN_MTU) {
        return Err((1, [1, 2, MIN_MTU as u8, 0].to_vec()));
    }
    Ok(mtu)
}
