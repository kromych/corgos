//! Foreground Matrix video receiver. The Matrix parent owns membership and
//! lends this process a short-lived roster by anonymous pipe on descriptor 3.
//! Never expose the bearer, OpenID response or grant on a command line.
use super::{posix, preview, sys, write_frame, PrivateBytes};
use alloc::{string::String, vec::Vec};
use corgos_abi::posix::{PollFd, POLLERR, POLLHUP, POLLIN, POLLNVAL, POLLOUT};
use corgos_rtc::protected::{bridge, VerifiedKey};

const CONTROL: i32 = 3;
use corgos_net::matrix::{consent::CallKey, Lease, MAX_FRAME as LIMIT, MAX_GRANT, MAX_PEERS};
const INVALID: &str = "invalid Matrix session";
const ENDED: &str = "Matrix session ended";

fn now() -> u64 {
    sys::clock_ns() / 1_000_000
}

#[derive(Default)]
pub(super) struct Session {
    lease: Lease,
    url: String,
    identity: String,
    jwt: String,
    participants: Vec<String>,
    input: Vec<u8>,
    pending: Option<CallKey>,
    room: Option<String>,
    generation: u64,
    expires: u64,
    keys: Vec<VerifiedKey>,
}

impl Drop for Session {
    fn drop(&mut self) {
        drop(PrivateBytes(core::mem::take(&mut self.jwt).into_bytes()));
        drop(PrivateBytes(core::mem::take(&mut self.input)));
        posix::close(CONTROL);
    }
}

impl Session {
    pub(super) fn url(&self) -> &str {
        &self.url
    }
    pub(super) fn jwt(&self) -> &str {
        &self.jwt
    }
    pub(super) fn identity(&self) -> &str {
        &self.identity
    }
    pub(super) fn participants(&self) -> &[String] {
        &self.participants
    }
    pub(super) fn allows(&self, identity: &str) -> bool {
        self.lease.active(now()) && self.participants.iter().any(|s| s == identity)
    }

    // A fixed-size allocation holds one bounded message at a time. A NUL
    // separates printable fields. Newline terminates the message. Deadlines
    // are absolute, so queued updates cannot prolong an abandoned call.
    fn update(&mut self) -> Result<(), &'static str> {
        if self.input.starts_with(b"key-v1\0") {
            let auth = bridge::Authority {
                owner: posix::getppid(),
                generation: self.generation,
                expires_ms: self.expires,
                room: self.room.as_deref().ok_or(INVALID)?,
                local: &self.identity,
                peers: &self.participants,
            };
            if self.keys.len() >= 8 || !self.lease.active(now()) || !self.lease.owned_by(auth.owner)
            {
                return Err(INVALID);
            }
            self.keys.push(bridge::parse(&self.input, &auth, now())?);
            return Ok(());
        }
        let mut fields = core::str::from_utf8(&self.input)
            .map_err(|_| INVALID)?
            .split('\0');
        let mut field = || {
            fields
                .next()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic()))
                .ok_or(INVALID)
        };
        let kind = field()?;
        let first = matches!(kind, "start" | "start-e2ee");
        let owner: u32 = field()?.parse().map_err(|_| INVALID)?;
        let generation: u64 = field()?.parse().map_err(|_| INVALID)?;
        let expires: u64 = field()?.parse().map_err(|_| INVALID)?;
        let clock = now();
        if !self.lease.accept(owner, generation, first, expires, clock) {
            return Err(ENDED);
        }
        self.generation = generation;
        self.expires = expires;
        if first {
            let url = field()?;
            let rest = url.strip_prefix("wss://").ok_or(INVALID)?;
            if rest.is_empty()
                || rest.starts_with('/')
                || rest.contains(['#', '@', '?', '\\'])
                || url.len() > 2048
            {
                return Err(INVALID);
            }
            let jwt = field()?;
            if jwt.len() > MAX_GRANT
                || !jwt
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
            {
                return Err(INVALID);
            }
            self.url = url.into();
            self.jwt = jwt.into();
            self.identity = field()?.into();
            if kind == "start-e2ee" {
                let room = field()?;
                if !room.starts_with('!') || room.len() > 255 || room.len() < 2 {
                    return Err(INVALID);
                }
                self.room = Some(room.into());
            }
        } else if kind != "roster" {
            return Err(INVALID);
        }
        // A protected one-to-one call cannot silently become a group
        // call or switch devices under a live camera/microphone lease.
        if !first && self.room.is_some() {
            if fields.next() != self.participants.first().map(String::as_str)
                || fields.next().is_some()
            {
                return Err(ENDED);
            }
            return Ok(());
        }
        self.participants.clear();
        for peer in fields {
            if self.participants.len() >= MAX_PEERS
                || peer.is_empty()
                || peer.len() > 512
                || !peer.bytes().all(|b| b.is_ascii_graphic())
                || peer == self.identity
                || self.participants.iter().any(|s| s == peer)
            {
                return Err(INVALID);
            }
            self.participants.push(peer.into());
        }
        if self.participants.is_empty() || (self.room.is_some() && self.participants.len() != 1) {
            return Err(ENDED);
        }
        Ok(())
    }

    fn refresh(&mut self, wait: i32) -> Result<(), &'static str> {
        if !self.lease.owned_by(posix::getppid()) || posix::console_idle_timeout().is_none() {
            return Err(ENDED);
        }
        self.pending = preview::call_key(0, self.pending)?;
        if self.pending == Some(CallKey::Single(b'q')) {
            return Err(ENDED);
        }
        let mut fds = [PollFd {
            fd: CONTROL,
            events: POLLIN | POLLOUT | POLLHUP,
            revents: 0,
        }];
        for i in 0..8 {
            if posix::poll_timeout(&mut fds, if i == 0 { wait } else { 0 }) < 0
                || fds[0].revents & (POLLOUT | POLLHUP | POLLERR | POLLNVAL) != 0
            {
                return Err(ENDED);
            }
            if fds[0].revents & POLLIN == 0 {
                return Ok(());
            }
            let mut bytes = [0; 4096];
            let n = posix::read_private(CONTROL, &mut bytes);
            let result = (|| {
                if n <= 0 {
                    return Err(ENDED);
                }
                for &byte in &bytes[..n as usize] {
                    if byte == b'\n' {
                        self.update()?;
                        self.input.fill(0);
                        core::hint::black_box(&self.input);
                        self.input.clear();
                    } else if self.input.len() >= LIMIT {
                        return Err(INVALID);
                    } else {
                        self.input.push(byte);
                    }
                }
                Ok(())
            })();
            bytes.fill(0);
            core::hint::black_box(&bytes);
            result?;
        }
        Err(INVALID)
    }

    pub(super) fn protected(&self) -> bool {
        self.room.is_some()
    }
    pub(super) fn deliver_keys(
        &mut self,
        rx: &mut corgos_rtc::Receiver,
    ) -> Result<(), &'static str> {
        for key in self.keys.drain(..) {
            rx.install(key, now())?;
        }
        Ok(())
    }

    pub(super) fn stop_requested(&self) -> bool {
        self.pending.is_some() || !self.lease.active(now())
    }
    pub(super) fn command(&mut self) -> Option<CallKey> {
        self.pending.take()
    }

    pub(super) fn active(&mut self) -> bool {
        if !self.lease.active(now()) || self.refresh(0).is_err() || !self.lease.active(now()) {
            self.lease.stop();
            self.participants.clear();
            return false;
        }
        true
    }
}

pub(super) fn receive() -> Result<(), &'static str> {
    let mut session = Session::default();
    if posix::console_idle_timeout().is_none() || posix::isatty(CONTROL) {
        return Err("Matrix video requires a foreground call on the local console");
    }
    session.lease = Lease::new(posix::getppid());
    session
        .input
        .try_reserve_exact(LIMIT)
        .map_err(|_| INVALID)?;
    preview::with_console(|| {
        let deadline = now().saturating_add(5000);
        while session.lease.waiting() {
            if now() >= deadline {
                return Err(ENDED);
            }
            session.refresh(80)?;
        }
        let status:&[u8]=if session.protected() {
            b"Matrix video   Camera off   Mic muted   [Q] Hang up\nWaiting for verified media keys\n"
        } else {
            b"Matrix video   Camera off   Mic muted   [Q] Hang up\nMedia server can access this call\n"
        };
        if !write_frame(status) {
            return Err("cannot display call status");
        }
        super::rtc::run(&mut session)
     })?.report();
    Ok(())
}
