//! One verified Element peer. Membership chooses the service and candidate,
//! while only a pinned device's Olm session can supply that candidate's keys.
use super::*;
use alloc::vec::Vec;
use corgos_matrix_device::{Device, Store, VerifiedDevice};
use corgos_net::matrix::MAX_LEASE_MS;
use device::{matches_local, message, query};
use protection::{Events, Peer, Profile, ENCRYPTED, KEYS, STABLE_KEYS};

#[path = "media_keys.rs"]
mod media_keys;
#[path = "protection.rs"]
mod protection;
#[path = "ringing.rs"]
mod ringing;
use media_keys::Keys;

const TRUST: &str = "verify the peer's Matrix device before joining";
const LOCAL: &str = "published Matrix keys do not match the local device";
const LOST: &str = "protected Matrix device or membership changed";

struct Snapshot {
    room: Room,
    profile: Profile,
    paired: bool,
    pending: Vec<(room::Time, Value)>,
}

impl Snapshot {
    fn new(room: &str, paired: bool) -> Self {
        Self {
            room: Room::new(room),
            profile: Profile::default(),
            paired,
            pending: Vec::new(),
        }
    }

    fn sync(&mut self, client: &Client<'_>, cursor: Option<&str>, ringing: bool) -> Result<Batch> {
        let initial = self.room.cursor.is_empty();
        let mut path = sync_path_for(
            &self.room.room,
            (!initial).then_some(self.room.cursor.as_str()),
            if ringing { 500 } else { 1000 },
            ringing,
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
        let time = room::Time {
            request,
            now: now(),
            wall: wall(),
        };
        let events = self.profile.apply(&mut self.room, doc, time)?;
        Ok(Batch {
            events,
            lists,
            time,
        })
    }
}

struct Batch {
    events: Events,
    lists: Value,
    time: room::Time,
}

struct Channel {
    device: Device,
    store: Store,
    peer: VerifiedDevice,
    checked: u64,
}

impl Channel {
    fn check_devices(&mut self, client: &Client<'_>, account: &Account) -> Result<()> {
        if !query(client, account)?.is_some_and(|key| matches_local(&key, &self.device)) {
            return Err(LOCAL);
        }
        let peer = Account {
            user: self.peer.user_id().into(),
            device: self.peer.device_id().into(),
        };
        if !query(client, &peer)?.is_some_and(|key| {
            self.device.is_trusted(&key) && key.curve25519() == self.peer.curve25519()
        }) {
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
        state: &mut Snapshot,
        batch: Batch,
        mut active: Option<(&Peer, &mut Keys)>,
    ) -> Result<()> {
        if state.paired && state.room.partner(&account.user)? != self.peer.user_id() {
            return Err(LOST);
        }
        let mut changed = self.checked == 0 || now().saturating_sub(self.checked) > 30_000;
        for kind in ["left", "changed"] {
            if let Some(list) = batch.lists.get(kind) {
                let entries = list.as_array().ok_or(LOST)?;
                if entries.len() > 1024 || entries.iter().any(|id| user(id).is_none()) {
                    return Err(LOST);
                }
                if entries
                    .iter()
                    .any(|id| *id == account.user || id == self.peer.user_id())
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
        let mut dirty = !batch.events.messages.is_empty();
        // Advance only this dedicated device's session. Import direct room
        // keys before considering encrypted notices in the same sync.
        for event in batch.events.messages {
            if event["type"] != ENCRYPTED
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
            if verified.event_type() == "m.room_key"
                && verified.content()["room_id"] == state.room.room
            {
                self.device
                    .import_room_key(&verified, &state.room.room)
                    .map_err(message)?;
            }
            // Pending keys from before our confirmed membership cannot
            // authorize this generation, even for a reused member ID.
            if let Some((binding, keys)) = &mut active {
                if matches!(verified.event_type(), KEYS | STABLE_KEYS) {
                    let (index, key) = binding.media(
                        &state.room.room,
                        verified.event_type(),
                        verified.content(),
                    )?;
                    keys.receive(index, key)?;
                }
            }
        }
        if state.paired && active.is_none() {
            dirty |= self.signals(state, batch.time, batch.events.timeline)?;
        }
        // Nothing is presented, released to the worker or acknowledged
        // until the receiving ratchets and next_batch are saved together.
        if dirty {
            self.device
                .set_cursor(&state.room.room, &state.room.cursor)
                .map_err(message)?;
            self.store.save(&self.device).map_err(message)?;
        }
        Ok(())
    }

    fn details(&self, account: &Account, room: &str, target: &Target) -> Result<()> {
        pprintln!("Matrix video   Camera off   Mic muted");
        pprintln!("Account  {}   Device  {}", account.user, account.device);
        pprintln!("Room     {room}");
        pprintln!(
            "Peer     {}   Device  {}",
            self.peer.user_id(),
            self.peer.device_id()
        );
        pprintln!("Ed25519  {}", self.peer.ed25519());
        pprintln!("Service  {}", target.service.signal);
        if !target.service.via_home {
            pprintln!(
                "OpenID   {}",
                target.service.element.as_deref().ok_or(BAD_TRANSPORT)?
            );
        }
        pprintln!("Requires end-to-end protected media. Call membership is public to the room.");
        pprintln!("Use a dedicated call device. Unrelated to-device events are discarded.");
        Ok(())
    }

    fn bind(&self, room: &Room, account: &Account, target: &Target) -> Result<Peer> {
        let binding = Peer::select(room, account, target, now())?;
        if binding.account.user != self.peer.user_id()
            || binding.account.device != self.peer.device_id()
        {
            return Err(LOST);
        }
        Ok(binding)
    }

    fn deliver(&mut self, client: &Client<'_>, encrypted: Value) -> Result<()> {
        self.store.save(&self.device).map_err(message)?;
        let path = format!(
            "/_matrix/client/v3/sendToDevice/m.room.encrypted/{:016x}",
            sys::random_word()
        );
        let body = json!({"messages":{self.peer.user_id():{self.peer.device_id():encrypted}}});
        let receipt = client.put(&path, &body)?;
        if !receipt.is_object() || receipt.get("errcode").is_some() {
            return Err("encrypted key delivery unconfirmed");
        }
        Ok(())
    }
}

struct Call {
    channel: Channel,
    binding: Peer,
    keys: Keys,
}

impl Call {
    fn update(
        &mut self,
        call: &mut Membership<'_>,
        dir: &Directory,
        state: &mut Snapshot,
    ) -> Result<u64> {
        let batch = state.sync(call.client, None, false)?;
        call.check(dir, &state.room)?;
        if Peer::select(&state.room, call.account, &call.target, now())? != self.binding {
            return Err(LOST);
        }
        self.channel.process(
            call.client,
            call.account,
            state,
            batch,
            Some((&self.binding, &mut self.keys)),
        )?;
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

pub fn run(server: &str, room: &str, auth: &str, storage: &str, mode: &str) -> Result<String> {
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
    let paired = mode != "join-secure";
    let mut state = Snapshot::new(room, paired);
    let batch = state.sync(
        &client,
        if paired { device.cursor(room) } else { None },
        paired,
    )?;
    let (mut channel, target, binding) = if paired {
        let user = state.room.partner(&account.user)?;
        let peer = device
            .only_trusted(user)
            .map_err(|_| "verify exactly one device for the other user")?;
        let mut channel = Channel {
            device,
            store,
            peer,
            checked: 0,
        };
        channel.process(&client, &account, &mut state, batch, None)?;
        match mode {
            "wait-secure" => {
                let (target, binding) = channel.wait(&client, &account, &dir, &mut state)?;
                (channel, target, Some(binding))
            }
            "start-secure" => {
                let target = channel.start(&client, &account, &dir, &mut state)?;
                (channel, target, None)
            }
            _ => return Err(INVALID),
        }
    } else {
        let (target, _) = dir.target(&state.room, &account, now(), None)?;
        let binding = Peer::select(&state.room, &account, &target, now())?;
        let peer = query(&client, &binding.account)?
            .filter(|p| device.is_trusted(p))
            .ok_or(TRUST)?;
        let mut channel = Channel {
            device,
            store,
            peer,
            checked: 0,
        };
        channel.details(&account, room, &target)?;
        device::confirm("Join this protected call?")?;
        let policy = state.profile;
        state = Snapshot::new(room, false);
        let batch = state.sync(&client, channel.device.cursor(room), false)?;
        if state.profile != policy
            || dir.target(&state.room, &account, now(), None)?.0 != target
            || channel.bind(&state.room, &account, &target)? != binding
        {
            return Err(LOST);
        }
        channel.process(&client, &account, &mut state, batch, None)?;
        (channel, target, Some(binding))
    };
    foreground()?;
    let mut membership = Membership::new(&client, &account, room, target)?;
    let result = (|| {
        let mut keys = Keys::default();
        let binding = match binding {
            Some(binding) => binding,
            None => channel.ring(&mut membership, &dir, &mut state, &mut keys)?,
        };
        state.pending.clear();
        Call {
            channel,
            binding,
            keys,
        }
        .watch(&mut membership, &dir, &mut state)
    })();
    if membership.leave().is_err() {
        if let Err(detail) = result {
            pprintln!("matrix: {detail}");
        }
        return Err(LEAVE);
    }
    result?;
    Ok("Left Matrix call\n".into())
}
