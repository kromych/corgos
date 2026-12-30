//! Controller boot is private to the driver. A client can select a physical
//! device and a mode, never an opcode, USB request, image or configuration.
//! Advance at most one vendor step per event-loop turn. Polling status has
//! no effect on USB scheduling and cannot restart a failed upload.

use super::bt_io::{Output, Pipes};
use alloc::{format, string::String, vec, vec::Vec};
use corgos_abi::{
    bt_usb::{self as wire, MAX_COMMAND, MAX_FRAGMENT},
    posix::{EAGAIN, EOPNOTSUPP},
};
use corgos_usb::{bt_hci::Ports, bt_intel, bt_qca, bt_realtek, descriptors::UsbSetupPacket};

const MS: u64 = 1_000_000;
const STEP_NS: u64 = 4_000 * MS;
const LIMIT_NS: u64 = 90_000 * MS;
const MAX_STEPS: usize = 3_000;
const MAX_FIRMWARE_CHUNK: usize = 1024;

enum Driver {
    Intel(bt_intel::Intel),
    Rome(bt_qca::Qca),
    Realtek(bt_realtek::Realtek),
    Standard(Option<String>),
}

enum Step {
    Command(Vec<u8>),
    Bulk(Vec<u8>),
    Read(u8, u16),
    Header(Vec<u8>),
    Delay(u32),
    Wait,
    Done,
}

impl Driver {
    fn next(&mut self, data: &[u8]) -> Result<Step, String> {
        use bt_intel::Step as I;
        use bt_qca::Step as Q;
        use bt_realtek::Step as R;
        Ok(match self {
            Self::Intel(dev) => match dev.next(data).map_err(|e| format!("{e:?}"))? {
                I::Command(d) => Step::Command(d),
                I::Bulk(d) => Step::Bulk(d),
                I::Delay(n) => Step::Delay(n),
                I::Wait => Step::Wait,
                I::Done => Step::Done,
            },
            Self::Rome(dev) => match dev.next(data).map_err(|e| format!("{e:?}"))? {
                Q::Read { request, length } => Step::Read(request, length),
                Q::Header(d) => Step::Header(d),
                Q::Bulk(d) => Step::Bulk(d),
                Q::Delay(n) => Step::Delay(n),
                Q::Done => Step::Done,
            },
            Self::Realtek(dev) => match dev.next(data).map_err(|e| format!("{e:?}"))? {
                R::Command(d) => Step::Command(d),
                R::Delay(n) => Step::Delay(n),
                R::Done => Step::Done,
            },
            Self::Standard(info) => {
                if data.is_empty() {
                    return Ok(Step::Command(vec![1, 0x10, 0]));
                }
                let &[14, 12, _, 1, 16, 0, v, rl, rh, _, ml, mh, sl, sh] = data else {
                    return Err("Read Local Version failed".into());
                };
                *info = Some(format!("HCI {v} revision {rh:02x}{rl:02x} manufacturer {mh:02x}{ml:02x} subversion {sh:02x}{sl:02x}"));
                Step::Done
            }
        })
    }

    fn summary(&self) -> String {
        match self {
            Self::Intel(d) => d.summary(),
            Self::Rome(d) => d.summary(),
            Self::Realtek(d) => d.summary(),
            Self::Standard(info) => info.clone().unwrap_or_else(|| "standard HCI".into()),
        }
    }
}

#[derive(Clone, Copy)]
enum Waiting {
    Start,
    Event,
    Read(usize),
    Write,
    Delay(u64),
    Done,
}

pub(super) struct Boot {
    driver: Driver,
    program: bool,
    waiting: Waiting,
    // Interrupt and Intel bootloader bulk events may be fragmented
    // independently. Never splice one stream into the other.
    streams: [Vec<u8>; 2],
    steps: usize,
    started: u64,
    last: u64,
    max_wait: u64,
    error: Option<String>,
}

impl Boot {
    pub fn new(row: wire::Controller, ports: Ports, program: bool, now: u64) -> Result<Self, i32> {
        let driver = match (row.vid, row.pid) {
            (0x8087, 0x0a2b) => Driver::Intel(bt_intel::Intel::new(program)),
            (0x0489, 0xe0a2) if ports.acl_out.dci == 4 => Driver::Rome(bt_qca::Qca::new(program)),
            (0x0489, 0xe0a2) => return Err(-EOPNOTSUPP),
            (0x2357, 0x0604) => Driver::Realtek(bt_realtek::Realtek::new(program)),
            _ => Driver::Standard(None),
        };
        if !matches!(driver, Driver::Standard(_)) && !ports.whole_device() {
            return Err(-EOPNOTSUPP);
        }
        Ok(Self {
            driver,
            program,
            waiting: Waiting::Start,
            streams: Default::default(),
            steps: 0,
            started: now,
            last: now,
            max_wait: 0,
            error: None,
        })
    }

    pub fn programming(&self) -> bool {
        self.program
    }

    pub fn succeeded(&self) -> bool {
        matches!(self.waiting, Waiting::Done) && self.error.is_none()
    }

    // A completed probe just awaits its report and detach. A successful
    // initialization hands these same pipes to HCI without an input gap.
    pub fn needs_input(&self) -> bool {
        !matches!(self.waiting, Waiting::Done) || (self.program && self.succeeded())
    }

    pub fn report(&self, now: u64) -> (u64, String) {
        let mut wait = now.saturating_sub(self.last);
        let code = if self.error.is_some() {
            wire::FAILED
        } else if matches!(self.waiting, Waiting::Done) {
            wire::COMPLETE
        } else {
            wire::PENDING
        };
        if code != wire::PENDING {
            wait = 0;
        }
        let info = self.driver.summary();
        let error = self.error.as_deref().unwrap_or("");
        (
            code,
            format!(
                "{info} steps={} max_wait_ms={} waiting_ms={} {error}",
                self.steps,
                self.max_wait / MS,
                wait / MS
            ),
        )
    }

    fn event(
        &mut self,
        pipes: &mut Pipes,
        read: &impl Fn(usize, usize) -> Vec<u8>,
    ) -> Result<Option<Vec<u8>>, String> {
        // One complete frame or at most two USB completions per turn.
        for i in 0..=2 {
            for stream in &mut self.streams {
                if stream.len() >= 2 {
                    let len = 2 + usize::from(stream[1]);
                    if stream.len() >= len {
                        return Ok(Some(stream.drain(..len).collect()));
                    }
                }
            }
            if i == 2 {
                break;
            }
            match pipes.recv() {
                Ok((_, idx, len)) => {
                    if idx == 1 && !matches!(self.driver, Driver::Intel(_)) {
                        return Err("unexpected bulk input".into());
                    }
                    let bytes = read(idx * MAX_FRAGMENT, len);
                    self.streams[idx].extend_from_slice(&bytes);
                }
                Err(e) if e == -EAGAIN => break,
                Err(_) => return Err("input failed".into()),
            }
        }
        Ok(None)
    }

    // Only call after collecting both output completions. In particular
    // an HCI event does not release the corresponding command DMA region.
    fn next(
        &mut self,
        now: u64,
        pipes: &mut Pipes,
        read: &impl Fn(usize, usize) -> Vec<u8>,
    ) -> Result<Option<(Output, Vec<u8>)>, String> {
        let data = match self.waiting {
            Waiting::Read(n) => read(super::bluetooth::CMD_TX, n),
            Waiting::Event => {
                let Some(data) = self.event(pipes, read)? else {
                    return Ok(None);
                };
                data
            }
            Waiting::Delay(t) if now < t => return Ok(None),
            Waiting::Done => return Ok(None),
            _ => Vec::new(),
        };
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err("step limit".into());
        }
        self.max_wait = self.max_wait.max(now.saturating_sub(self.last));
        self.last = now;
        let step = self.driver.next(&data)?;
        // Only the Intel final result and boot notification can legitimately
        // be queued before the next request. Never use a preloaded duplicate
        // Command Complete to acknowledge a fragment we haven't sent.
        if !matches!(step, Step::Wait)
            && (pipes.readable() || self.streams.iter().any(|s| !s.is_empty()))
        {
            return Err("unexpected trailing firmware input".into());
        }
        self.waiting = Waiting::Event;
        let ctrl = |bm_request_type, b_request, w_length| {
            Output::Command(UsbSetupPacket {
                bm_request_type,
                b_request,
                w_length,
                ..Default::default()
            })
        };
        Ok(match step {
            Step::Command(d)
                if (3..=MAX_COMMAND).contains(&d.len()) && d[2] as usize + 3 == d.len() =>
            {
                let out = if matches!(self.driver, Driver::Standard(_)) {
                    Output::Command(pipes.ports.command(&d).ok_or("invalid HCI command")?)
                } else {
                    ctrl(0x20, 0, d.len() as u16)
                };
                Some((out, d))
            }
            Step::Bulk(d) if self.program && (1..=MAX_FIRMWARE_CHUNK).contains(&d.len()) => {
                if matches!(self.driver, Driver::Rome(_)) {
                    self.waiting = Waiting::Write;
                }
                Some((Output::Acl(pipes.ports.acl_out.dci), d))
            }
            Step::Read(r, n) if matches!((r, n), (9, 20) | (5, 1)) => {
                self.waiting = Waiting::Read(n.into());
                Some((ctrl(0xc0, r, n), vec![0; n.into()]))
            }
            Step::Header(d) if self.program && matches!(d.len(), 4 | 28) => {
                self.waiting = Waiting::Write;
                Some((ctrl(0x40, 1, d.len() as u16), d))
            }
            Step::Delay(n) if n <= 3000 => {
                self.waiting = Waiting::Delay(now.saturating_add(u64::from(n) * MS));
                None
            }
            Step::Wait => None,
            Step::Done => {
                self.waiting = Waiting::Done;
                None
            }
            _ => return Err("unexpected firmware transfer".into()),
        })
    }

    pub fn advance(
        &mut self,
        now: u64,
        pipes: &mut Pipes,
        read: impl Fn(usize, usize) -> Vec<u8>,
        submit: impl FnOnce(Output, &[u8]) -> Result<u64, i32>,
    ) -> u64 {
        if matches!(self.waiting, Waiting::Done) {
            return u64::MAX;
        }
        let limit = self.started.saturating_add(LIMIT_NS);
        if now >= limit || now >= self.last.saturating_add(STEP_NS) {
            self.error = Some("firmware timeout".into());
        } else if !pipes.transmitting() {
            match self.next(now, pipes, &read) {
                Ok(Some((out, bytes))) => {
                    if let Err(e) = pipes.submit(out, now, |o| submit(o, &bytes)) {
                        self.error = Some(format!("USB submission {e}"));
                    }
                }
                Err(e) => self.error = Some(e),
                Ok(None) => {}
            }
        }
        if self.error.is_some() {
            self.max_wait = self.max_wait.max(now.saturating_sub(self.last));
            self.waiting = Waiting::Done;
        }
        let due = match self.waiting {
            Waiting::Done => return u64::MAX,
            Waiting::Delay(t) => t,
            // The previous IRQ may have delivered a second event in the
            // same transfer or on the other endpoint. Neither needs a new IRQ.
            Waiting::Event
                if !pipes.transmitting()
                    && (pipes.readable()
                        || self
                            .streams
                            .iter()
                            .any(|s| s.len() >= 2 && s.len() >= 2 + s[1] as usize)) =>
            {
                now
            }
            _ => self.last.saturating_add(STEP_NS),
        };
        due.min(limit)
    }
}
