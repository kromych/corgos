//! Interactive, receive-only join. The account token and the sync cursor
//! remain here while the foreground Snout process owns video and the keyboard.
use super::{
    room::Room,
    service::{Account, Directory, Target},
    *,
};
use crate::{auth::Secret, request};
use client::{Client, Owner};
use corgos_abi::posix::{PollFd, POLLIN};
use libcorgo::sys;
use libposix::{self as posix, pprint, pprintln};
use serde_json::json;
use worker::Worker;

#[path = "client.rs"]
mod client;
#[path = "control.rs"]
mod control;
#[cfg(feature = "matrix-device")]
#[path = "device.rs"]
pub mod device;
#[cfg(feature = "matrix-device")]
#[path = "secure.rs"]
pub mod secure;
#[path = "worker.rs"]
mod worker;

type Result<T> = core::result::Result<T, &'static str>;
const CHANGED: &str = "Matrix call changed, join again to confirm";
const CONSOLE: &str = "Matrix video requires the foreground local console";
const LEAVE: &str = "Matrix leave unconfirmed, membership will expire";
const STICKY_MS: u64 = 300_000;
const DELAY_MS: u64 = 30_000;
const STATE_MS: u64 = 60_000;

fn now() -> u64 {
    sys::clock_ns() / 1_000_000
}
fn wall() -> u64 {
    sys::clock_realtime_ns() / 1_000_000
}
fn foreground() -> Result<()> {
    posix::console_idle_timeout().ok_or(CONSOLE).map(|_| ())
}

struct Membership<'a> {
    client: &'a Client<'a>,
    account: &'a Account,
    room: &'a str,
    path: String,
    target: Target,
    generation: u64,
    member: String,
    created: u64,
    renew: u64,
    delayed: Option<String>,
    restart: u64,
    expires: u64,
}

fn sent(doc: &Value) -> Result<()> {
    ident(&doc["event_id"])
        .filter(|s| s.starts_with('$'))
        .ok_or("unconfirmed Matrix event")
        .map(|_| ())
}

impl<'a> Membership<'a> {
    fn new(
        client: &'a Client<'a>,
        account: &'a Account,
        room: &'a str,
        target: Target,
    ) -> Result<Self> {
        let mut path = matrix::room_path(room)?;
        let member = if target.service.element.is_some() {
            let key = matrix::encode(&format!("_{}_{}_m.call", account.user, account.device));
            path.push_str(&format!("/state/{LEGACY}/{key}"));
            account.element_id()
        } else {
            format!(
                "{:016x}{:016x}{:016x}",
                sys::random_word(),
                sys::random_word(),
                sys::random_word()
            )
        };
        Ok(Self {
            client,
            account,
            room,
            path,
            target,
            member,
            // Canonical Matrix JSON limits integers to the exact 53-bit range.
            generation: (sys::random_word() & ((1 << 53) - 1)).max(1),
            created: wall(),
            renew: 0,
            delayed: None,
            restart: 0,
            expires: 0,
        })
    }
    fn element(&self) -> bool {
        self.target.service.element.is_some()
    }
    fn current_state(&self) -> Result<Value> {
        let doc = self.client.fetch(&self.path, true)?;
        if doc["org.corgos.generation"] != self.generation
            || doc["created_ts"] != self.created
            || doc["membershipID"] != self.member
            || doc["device_id"] != self.account.device
        {
            return Err(CHANGED);
        }
        Ok(doc)
    }
    fn put_state(&self) -> Result<()> {
        if self.renew != 0 {
            self.current_state()?;
        }
        let mut focus = json!({"type":"livekit","livekit_alias":self.room,"livekit_service_url":self.target.service.element});
        if self.target.service.via_home {
            focus["url"] = json!(self.target.service.signal);
        }
        let expires = wall().saturating_sub(self.created) + STATE_MS;
        let doc = json!({
            "application":"m.call","call_id":"","scope":"m.room","device_id":self.account.device,
            "membershipID":self.member,"created_ts":self.created,"expires":expires,
            "org.corgos.generation":self.generation,"m.call.intent":"video",
            "focus_active":{"type":"livekit","focus_selection":"multi_sfu"},
            "foci_preferred":[focus]
        });
        match self
            .client
            .put(&self.path, &doc)
            .and_then(|receipt| sent(&receipt))
        {
            Ok(()) => Ok(()),
            Err(err) => match self.current_state() {
                Ok(current) if current == doc => Ok(()),
                _ => Err(err),
            },
        }
    }
    fn sticky(&self, join: bool) -> Value {
        let mut doc = json!({"sticky_key":self.member,"slot_id":SLOT,
            "member":{"id":self.member,"membership":if join {"join"} else {"leave"}}});
        if join {
            doc["application"] =
                json!({"type":"m.call","intent":"m.video","capabilities":["m.render_video"]});
            doc["transports"] = json!({"can_subscribe":["m.livekit"]});
        }
        doc
    }
    fn send_sticky(&self, join: bool) -> Result<()> {
        let path = format!(
            "{}/send/{MEMBER}/{:016x}?sticky_duration_ms={STICKY_MS}",
            self.path,
            sys::random_word()
        );
        let body = self.sticky(join);
        let send = || self.client.put(&path, &body).and_then(|v| sent(&v));
        match send() {
            Err(
                "unexpected response, delivery unknown" | "Matrix send failed, delivery unknown",
            ) => send(),
            result => result,
        }
    }
    fn renew(&mut self) -> Result<()> {
        let t = now();
        if self.renew != 0 && t >= self.expires {
            return Err(CHANGED);
        }
        if self.element() {
            if t >= self.renew {
                self.put_state()?;
                self.renew = t + 20_000;
                self.expires = t + STATE_MS;
            }
        } else {
            if t >= self.restart {
                if let Some(path) = &self.delayed {
                    self.client.post(&format!("{path}/restart"), &json!({}))?;
                } else {
                    let path = format!(
                        "{}/delayed_event/{MEMBER}/{:016x}",
                        self.path,
                        sys::random_word()
                    );
                    let body = json!({"delay_ms":DELAY_MS,"sticky_duration_ms":STICKY_MS,"content":self.sticky(false)});
                    let doc = self.client.put(&path, &body)?;
                    let id = ident(&doc["delay_id"]).ok_or("delayed leave unsupported")?;
                    if matches!(id, "." | "..") {
                        return Err(INVALID);
                    }
                    self.delayed = Some(format!(
                        "/_matrix/client/v1/delayed_events/{}",
                        matrix::encode(id)
                    ));
                }
                self.restart = t + 10_000;
                self.expires = t + DELAY_MS;
            }
            if t >= self.renew {
                self.send_sticky(true)?;
                self.renew = t + STICKY_MS / 2;
            }
        }
        Ok(())
    }
    fn leave(&self) -> Result<()> {
        if self.element() {
            self.current_state()?;
            sent(&self.client.put(&self.path, &json!({}))?)
        } else if let Some(path) = &self.delayed {
            self.client
                .post(&format!("{path}/send"), &json!({}))
                .and_then(|reply| sent(&reply))
                .or_else(|_| self.send_sticky(false))
        } else {
            Ok(())
        }
    }
    fn check(&self, dir: &Directory, room: &Room) -> Result<u64> {
        let (target, until) = dir.target(
            room,
            self.account,
            now(),
            Some((&self.member, self.generation)),
        )?;
        if target != self.target || self.expires <= now() {
            return Err(CHANGED);
        }
        Ok(until.min(self.expires))
    }
    fn watch(&mut self, dir: &Directory, room: &mut Room, peer: Option<&str>) -> Result<()> {
        pprintln!("Joining Matrix room call...");
        self.renew()?;
        self.client.sync(room)?;
        if let Some(peer) = peer {
            self.ring(dir, room, peer)?;
        }
        self.check(dir, room)?;
        foreground()?;
        pprintln!("Requesting LiveKit grant...");
        let (grant, expires) =
            self.client
                .grant(&self.target, self.account, self.room, &self.member)?;
        self.renew()?;
        let identity = self
            .target
            .service
            .identity(&self.account.user, &self.member)?;
        let mut worker = Worker::start(self.generation)?;
        worker.notify(
            &self.target,
            Some((&grant, &identity)),
            self.check(dir, room)?.min(expires),
        )?;
        drop(grant);
        while worker.running()? {
            let start = now();
            let result = self.client.sync(room);
            if !worker.running()? {
                break;
            }
            result?;
            self.check(dir, room)?;
            self.renew()?;
            if !worker.running()? {
                break;
            }
            worker.notify(&self.target, None, self.check(dir, room)?.min(expires))?;
            // A busy room or a server returning immediate empty syncs must
            // not drive an unbounded loop of HTTPS handshakes.
            let wait = (start + 250).saturating_sub(now());
            if wait > 0 {
                sys::thread_sleep_ns(wait * 1_000_000);
            }
        }
        Ok(())
    }
}

pub fn run(server: &str, room: &str, auth: &str, mode: &str) -> Result<String> {
    foreground()?;
    matrix::room_path(room)?;
    let client = Client { server, auth };
    pprintln!("Checking Matrix device and room...");
    let account = Account::parse(&client.fetch("/_matrix/client/v3/account/whoami", true)?)?;
    let _owner = Owner::acquire(&account)?;
    let directory = client.directory()?;
    let mut state = Room::new(room);
    client.sync(&mut state)?;
    let (target, peer) = match mode {
        "wait" => (
            control::wait(&client, &account, &directory, &mut state)?,
            None,
        ),
        "start" => {
            let (peer, target) = directory.start(&state, &account, now())?;
            control::confirm(&account, room, &target, Some(&peer))?;
            state = Room::new(room);
            client.sync(&mut state)?;
            let (peer2, target2) = directory.start(&state, &account, now())?;
            if peer2 != peer || target2 != target {
                return Err(CHANGED);
            }
            (target, Some(peer))
        }
        "join" => {
            let (target, _) = directory.target(&state, &account, now(), None)?;
            control::confirm(&account, room, &target, None)?;
            state = Room::new(room);
            client.sync(&mut state)?;
            if directory.target(&state, &account, now(), None)?.0 != target {
                return Err(CHANGED);
            }
            (target, None)
        }
        _ => return Err(INVALID),
    };
    foreground()?;
    let mut membership = Membership::new(&client, &account, room, target)?;
    let result = membership.watch(&directory, &mut state, peer.as_deref());
    // Worker::drop has revoked media before any leave request can block.
    if membership.leave().is_err() {
        if let Err(err) = result {
            pprintln!("matrix: {err}");
        }
        return Err(LEAVE);
    }
    result?;
    Ok("Left Matrix call\n".into())
}
