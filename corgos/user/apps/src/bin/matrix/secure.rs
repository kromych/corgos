//! One verified Element peer. Membership chooses the service and candidate,
//! while only a pinned device's Olm session can supply that candidate's keys.
use super::*;
use alloc::vec::Vec;
use corgos_matrix_device::{Device, Store, VerifiedDevice};
use corgos_net::matrix::MAX_LEASE_MS;
use device::{matches_local, message, query};
use protection::{Peer, Profile, KEYS, STABLE_KEYS};

#[path = "media_keys.rs"]
mod media_keys;
#[path = "protection.rs"]
mod protection;
use media_keys::Keys;

const TRUST: &str = "verify the peer's Matrix device before joining";
const LOCAL: &str = "published Matrix keys do not match the local device";
const LOST: &str = "protected Matrix device or membership changed";

struct Snapshot {
    room: Room,
    profile: Profile,
}

impl Snapshot {
    fn new(room: &str) -> Self {
        Self {
            room: Room::new(room),
            profile: Profile::default(),
        }
    }

    fn sync(&mut self, client: &Client<'_>, cursor: Option<&str>) -> Result<Batch> {
        let initial = self.room.cursor.is_empty();
        let mut path = sync_path(
            &self.room.room,
            (!initial).then_some(self.room.cursor.as_str()),
            1000,
        )?;
        if initial {
            if let Some(previous) = cursor {
                write!(path, "&since={}", matrix::encode(previous)).map_err(|_| LIMIT)?;
            }
        }
        let request = now();
        let mut doc = client.fetch(&path, true)?;
        if initial {
            complete_create_for(&mut doc, &self.room.room, true, |path| {
                client.fetch(path, true)
            })?;
        }
        let lists = match doc.get_mut("device_lists") {
            Some(v) if v.is_object() => v.take(),
            Some(_) => return Err(LOST),
            None => Value::Null,
        };
        let messages = self.profile.apply(
            &mut self.room,
            doc,
            room::Time {
                request,
                now: now(),
                wall: wall(),
            },
        )?;
        Ok(Batch { messages, lists })
    }
}

struct Batch {
    messages: Vec<Value>,
    lists: Value,
}

struct Call {
    device: Device,
    store: Store,
    binding: Peer,
    peer: VerifiedDevice,
    keys: Keys,
    checked: u64,
}

impl Call {
    fn check_devices(&mut self, client: &Client<'_>, account: &Account) -> Result<()> {
        if !query(client, account)?.is_some_and(|key| matches_local(&key, &self.device)) {
            return Err(LOCAL);
        }
        if !query(client, &self.binding.account)?.is_some_and(|key| self.device.is_trusted(&key)) {
            self.device
                .revoke(self.peer.user_id(), self.peer.device_id());
            self.store.save(&self.device).map_err(message)?;
            return Err(LOST);
        }
        self.checked = now();
        Ok(())
    }

    fn process(
        &mut self,
        client: &Client<'_>,
        account: &Account,
        room: &Room,
        batch: Batch,
        active: bool,
    ) -> Result<()> {
        let mut changed = !active || now().saturating_sub(self.checked) > 30_000;
        for kind in ["left", "changed"] {
            if let Some(list) = batch.lists.get(kind) {
                let entries = list.as_array().ok_or(LOST)?;
                if entries.len() > 1024 || entries.iter().any(|id| user(id).is_none()) {
                    return Err(LOST);
                }
                if entries
                    .iter()
                    .any(|id| *id == account.user || *id == self.binding.account.user)
                {
                    if kind == "left" {
                        return Err(LOST);
                    }
                    changed = true;
                }
            }
        }
        if changed {
            self.check_devices(client, account)?;
        }
        if batch.messages.is_empty() {
            return Ok(());
        }
        // A dedicated, call-only device consumes only the selected peer's
        // Olm messages. Advance other traffic without passing it to Snout.
        for event in batch.messages {
            if event["type"] != "m.room.encrypted"
                || event["sender"] != self.peer.user_id()
                || event["content"]["sender_key"] != self.peer.curve25519()
            {
                continue;
            }
            let verified = self
                .device
                .decrypt(self.peer.user_id(), &event["content"])
                .map_err(message)?;
            if verified.user_id() != self.peer.user_id()
                || verified.device_id() != self.peer.device_id()
                || verified.curve25519() != self.peer.curve25519()
            {
                return Err(LOST);
            }
            // Pending keys from before our confirmed membership cannot
            // authorize this generation, even for a reused member ID.
            if !active || !matches!(verified.event_type(), KEYS | STABLE_KEYS) {
                continue;
            }
            let (index, key) =
                self.binding
                    .media(&room.room, verified.event_type(), verified.content())?;
            self.keys.receive(index, key)?;
        }
        // Nothing is released to the worker or acknowledged to the server
        // until the receiving ratchet and next_batch have been saved together.
        self.device
            .set_cursor(&room.room, &room.cursor)
            .map_err(message)?;
        self.store.save(&self.device).map_err(message)
    }

    fn update(
        &mut self,
        call: &mut Membership<'_>,
        dir: &Directory,
        state: &mut Snapshot,
    ) -> Result<u64> {
        let batch = state.sync(call.client, None)?;
        call.check(dir, &state.room)?;
        if Peer::select(&state.room, call.account, &call.target, now())? != self.binding {
            return Err(LOST);
        }
        self.process(call.client, call.account, &state.room, batch, true)?;
        call.renew()?;
        call.check(dir, &state.room)
    }

    fn watch(
        &mut self,
        call: &mut Membership<'_>,
        dir: &Directory,
        state: &mut Snapshot,
    ) -> Result<()> {
        pprintln!("Joining protected Matrix call...");
        call.renew()?;
        control::keyboard(|| {
            let until = now() + 25_000;
            pprintln!("Waiting for the verified peer's media key   [Q] Cancel");
            while now() < until {
                if control::key(0)? == Some(b'q') {
                    return Err("join cancelled");
                }
                let start = now();
                self.update(call, dir, state)?;
                if self.keys.ready() {
                    return Ok(());
                }
                pause(start);
            }
            Err("no verified Matrix media key received")
        })?;
        foreground()?;
        self.rotate(call)?;
        call.check(dir, &state.room)?;
        pprintln!("Verified Matrix media keys");
        let (grant, expires) =
            call.client
                .grant(&call.target, call.account, call.room, &call.member)?;
        let identity = call
            .target
            .service
            .identity(&call.account.user, &call.member)?;
        // Check again after authorization and key distribution. A revocation
        // that arrived during either round trip must win before first media.
        let lease = self
            .update(call, dir, state)?
            .min(expires)
            .min(now() + MAX_LEASE_MS);
        let mut worker = Worker::start(call.generation)?;
        worker.roster(
            &call.target,
            Some((&grant, &identity)),
            Some(call.room),
            lease,
        )?;
        drop(grant);
        self.notify(&worker, call, &identity, lease)?;
        while worker.running()? {
            let start = now();
            let result = self.update(call, dir, state);
            if !worker.running()? {
                break;
            }
            let until = result?.min(expires);
            self.rotate(call)?;
            let lease = until.min(now() + MAX_LEASE_MS);
            worker.roster(&call.target, None, None, lease)?;
            self.notify(&worker, call, &identity, lease)?;
            pause(start);
        }
        Ok(())
    }
}

fn pause(start: u64) {
    let delay = (start + 750).saturating_sub(now());
    if delay != 0 {
        sys::thread_sleep_ns(delay * 1_000_000);
    }
}

pub fn run(server: &str, room: &str, auth: &str, storage: &str) -> Result<String> {
    foreground()?;
    matrix::room_path(room)?;
    let client = Client { server, auth };
    let account = device::identity(&client)?;
    let _owner = Owner::acquire(&account)?;
    let store = Store::open(storage, &account.user, &account.device).map_err(message)?;
    let device = store
        .load()
        .map_err(message)?
        .ok_or("initialize and verify a dedicated device first")?;
    if !query(&client, &account)?.is_some_and(|key| matches_local(&key, &device)) {
        return Err(LOCAL);
    }
    let dir = client.directory()?;
    let mut first = Snapshot::new(room);
    first.sync(&client, None)?;
    let (target, _) = dir.target(&first.room, &account, now(), None)?;
    let binding = Peer::select(&first.room, &account, &target, now())?;
    let peer = query(&client, &binding.account)?
        .filter(|p| device.is_trusted(p))
        .ok_or(TRUST)?;
    pprintln!("Matrix video   Camera off   Mic muted");
    pprintln!("Account  {}   Device  {}", account.user, account.device);
    pprintln!("Room     {room}");
    pprintln!("Peer     {}   Device  {}", peer.user_id(), peer.device_id());
    pprintln!("Ed25519  {}", peer.ed25519());
    pprintln!("Service  {}", target.service.signal);
    if !target.service.via_home {
        pprintln!(
            "OpenID   {}",
            target.service.element.as_deref().ok_or(BAD_TRANSPORT)?
        );
    }
    pprintln!("Requires end-to-end protected media. Call membership is public to the room.");
    pprintln!("Use a dedicated call device. Unrelated to-device events are discarded.");
    device::confirm("Join this protected call?")?;
    let mut state = Snapshot::new(room);
    let batch = state.sync(&client, device.cursor(room))?;
    if state.profile != first.profile
        || dir.target(&state.room, &account, now(), None)?.0 != target
        || Peer::select(&state.room, &account, &target, now())? != binding
    {
        return Err(LOST);
    }
    let mut protected = Call {
        device,
        store,
        binding,
        peer,
        keys: Keys::default(),
        checked: 0,
    };
    protected.process(&client, &account, &state.room, batch, false)?;
    foreground()?;
    let mut membership = Membership::new(&client, &account, room, target)?;
    let result = protected.watch(&mut membership, &dir, &mut state);
    if membership.leave().is_err() {
        if let Err(detail) = result {
            pprintln!("matrix: {detail}");
        }
        return Err(LEAVE);
    }
    result?;
    Ok("Left Matrix call\n".into())
}
