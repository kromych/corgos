//! RFCOMM byte stream, HFP 1.10 §§4.2.1, 4.29 and 5. No optional AG
//! feature bits. In particular, the HF must skip BAC/BCS for baseline CVSD.
use super::{Error, Gateway, Peer};
use alloc::{format, vec::Vec};

const OK: &[u8] = b"\r\nOK\r\n";
const ERROR: &[u8] = b"\r\nERROR\r\n";
const INDICATORS: &[u8] = b"\r\n+CIND: (\"service\",(0,1)),(\"call\",(0,1)),\
    (\"callsetup\",(0-3)),(\"callheld\",(0-2)),(\"signal\",(0-5)),\
    (\"roam\",(0,1)),(\"battchg\",(0-5))\r\n";
const LINE: usize = 96;
const MAX_REPLY: usize = 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Call {
    #[default]
    Idle,
    Incoming,
    Dialing,
    Alerting,
    Active,
}

#[derive(Clone, Copy, Default)]
pub struct Indicators {
    pub service: bool,
    pub call: Call,
    pub signal: u8,
    pub roaming: bool,
    pub battery: u8,
}

impl Indicators {
    fn values(self) -> [u8; 7] {
        let setup = match self.call {
            Call::Incoming => 1,
            Call::Dialing => 2,
            Call::Alerting => 3,
            _ => 0,
        };
        [
            self.service as u8,
            (self.call == Call::Active) as u8,
            setup,
            0,
            self.signal,
            self.roaming as u8,
            self.battery,
        ]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Button {
    Answer,
    HangUp,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Step {
    Features,
    Indicators,
    Status,
    Reporting,
    Ready,
}

pub(super) struct Control {
    step: Step,
    due: u64,
    partial: Option<u64>,
    line: [u8; LINE],
    used: usize,
    reporting: bool,
    indicators: Indicators,
    button: Option<Button>,
    speaker: Option<u8>,
    microphone: Option<u8>,
}

fn decimal(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(s).ok()?.parse().ok()
}

fn reporting(args: &[u8]) -> Option<bool> {
    let mut fields = args.split(|&b| b == b',');
    if fields.next()? != b"3"
        || !matches!(fields.next()?, b"" | b"0")
        || !matches!(fields.next()?, b"" | b"0")
    {
        return None;
    }
    let enabled = match fields.next()? {
        b"0" => false,
        b"1" => true,
        _ => return None,
    };
    (matches!(fields.next(), None | Some(b"0" | b"1")) && fields.next().is_none())
        .then_some(enabled)
}

impl Control {
    pub(super) fn new(now: u64) -> Self {
        Self {
            step: Step::Features,
            due: now.saturating_add(crate::CONNECT_MS * 1_000_000),
            partial: None,
            line: [0; LINE],
            used: 0,
            reporting: false,
            indicators: Indicators::default(),
            button: None,
            speaker: None,
            microphone: None,
        }
    }

    pub(super) fn ready(&self) -> bool {
        self.step == Step::Ready
    }

    pub(super) fn deadline(&self) -> Option<u64> {
        self.partial
            .into_iter()
            .chain((!self.ready()).then_some(self.due))
            .min()
    }

    fn command(&mut self, line: &[u8], out: &mut Vec<u8>) -> bool {
        if let Some(bits) = line.strip_prefix(b"AT+BRSF=") {
            if self.step != Step::Features || decimal(bits).is_none() {
                return false;
            }
            out.extend_from_slice(b"\r\n+BRSF: 0\r\n");
            self.step = Step::Indicators;
        } else if line == b"AT+CIND=?" && self.step != Step::Features {
            out.extend_from_slice(INDICATORS);
            if self.step == Step::Indicators {
                self.step = Step::Status;
            }
        } else if line == b"AT+CIND?"
            && matches!(self.step, Step::Status | Step::Reporting | Step::Ready)
        {
            let [a, b, c, d, e, f, g] = self.indicators.values();
            out.extend_from_slice(format!("\r\n+CIND: {a},{b},{c},{d},{e},{f},{g}\r\n").as_bytes());
            if self.step == Step::Status {
                self.step = Step::Reporting;
            }
        } else if let Some(enabled) = line.strip_prefix(b"AT+CMER=").and_then(reporting) {
            if !(self.ready() || (enabled && self.step == Step::Reporting)) {
                return false;
            }
            self.step = Step::Ready;
            self.reporting = enabled;
        } else if !self.ready() {
            return false;
        } else if line == b"ATA" && self.indicators.call == Call::Incoming && self.button.is_none()
        {
            self.button = Some(Button::Answer);
        } else if line == b"AT+CHUP" {
            self.button = Some(Button::HangUp);
        } else if let Some(gain) = line
            .strip_prefix(b"AT+VGS=")
            .and_then(decimal)
            .filter(|&v| v <= 15)
        {
            self.speaker = Some(gain as u8);
        } else if let Some(gain) = line
            .strip_prefix(b"AT+VGM=")
            .and_then(decimal)
            .filter(|&v| v <= 15)
        {
            self.microphone = Some(gain as u8);
        } else {
            return line == b"AT";
        }
        true
    }

    fn feed(&mut self, data: &[u8], now: u64) -> Result<(Vec<u8>, bool), Error> {
        if data.len() > 512 {
            return Err(Error::Overflow);
        }
        let mut out = Vec::new();
        let mut stop = false;
        for &b in data {
            if b == b'\r' {
                let used = core::mem::take(&mut self.used);
                self.partial = None;
                if used == 0 {
                    continue;
                }
                let bytes = self.line;
                self.line.fill(0);
                let ok = bytes.get(..used).is_some_and(|line| {
                    let ok = self.command(line, &mut out);
                    stop |= ok && line == b"AT+CHUP";
                    ok
                });
                out.extend_from_slice(if ok { OK } else { ERROR });
                if out.len() > MAX_REPLY {
                    return Err(Error::Overflow);
                }
            } else if b != b'\n' || self.used != 0 {
                self.partial
                    .get_or_insert(now.saturating_add(crate::COMMAND_MS * 1_000_000));
                if self.used < LINE && (b' '..=b'~').contains(&b) {
                    self.line[self.used] = b.to_ascii_uppercase();
                    self.used += 1;
                } else {
                    // Drain the entire bad line. A suffix cannot become a command.
                    self.used = LINE + 1;
                }
            }
        }
        Ok((out, stop))
    }
}

impl Gateway {
    /// Feed up to 512 ordered RFCOMM payload bytes, including fragments.
    /// Output overflow closes this session to preserve response ordering.
    pub fn receive(&mut self, peer: Peer, data: &[u8], now_ns: u64) -> Result<Vec<u8>, Error> {
        if peer != self.peer {
            return Err(Error::Stale);
        }
        self.maintain(now_ns)?;
        match self
            .control
            .as_mut()
            .ok_or(Error::Detached)?
            .feed(data, now_ns)
        {
            Ok((reply, stop)) => {
                if stop {
                    self.revoke();
                }
                Ok(reply)
            }
            Err(e) => {
                self.disconnect();
                Err(e)
            }
        }
    }

    /// Update truthful local state. A voice note leaves the call idle. When
    /// both indicators change, HFP requires call before callsetup.
    pub fn set_indicators(&mut self, next: Indicators, now_ns: u64) -> Result<Vec<u8>, Error> {
        self.maintain(now_ns)?;
        if next.signal > 5 || next.battery > 5 {
            return Err(Error::Invalid);
        }
        let control = self.control.as_mut().ok_or(Error::Detached)?;
        let old = core::mem::replace(&mut control.indicators, next);
        let mut out = Vec::new();
        if control.reporting {
            for (i, (a, b)) in old.values().into_iter().zip(next.values()).enumerate() {
                if a != b {
                    out.extend_from_slice(format!("\r\n+CIEV: {},{b}\r\n", i + 1).as_bytes());
                }
            }
        }
        if old.call != next.call {
            control.button = None;
            if next.call == Call::Idle {
                self.revoke();
            }
        }
        Ok(out)
    }

    /// Buttons are requests for the call application, never local consent.
    pub fn take_button(&mut self) -> Option<Button> {
        self.control.as_mut()?.button.take()
    }

    /// Reported headset (speaker, microphone) gains. Neither controls local routing.
    pub fn gains(&self) -> Option<(Option<u8>, Option<u8>)> {
        self.control.as_ref().map(|c| (c.speaker, c.microphone))
    }
}
