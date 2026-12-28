//! Protected ringing in a foreground two-person Element compatibility room.
//! A membership is public room state. It cannot, by itself, ring the console.
use super::*;
use corgos_matrix_device::Error;

impl Channel {
    pub(super) fn signals(
        &mut self,
        state: &mut Snapshot,
        time: room::Time,
        events: Vec<Value>,
    ) -> Result<bool> {
        let mut dirty = false;
        let pending = core::mem::take(&mut state.pending);
        let incoming = events.into_iter().map(|e| (time, e));
        for (mut received, event) in pending.into_iter().chain(incoming) {
            let wire = &event["content"];
            // Only the pinned peer's references are candidates. The device
            // verifies that the reference is inside the encrypted message.
            if event["sender"] != self.peer.user_id()
                || wire["sender_key"] != self.peer.curve25519()
                || wire["device_id"] != self.peer.device_id()
                || wire["m.relates_to"]["rel_type"] != "m.reference"
                || redacted(&event)
            {
                continue;
            }
            let Some(origin) = event["origin_server_ts"].as_u64() else {
                continue;
            };
            let age = event["unsigned"]["age"].as_u64().unwrap_or_default();
            let deadline = received.request.saturating_add(
                origin
                    .saturating_add(120_000)
                    .saturating_sub(received.wall.max(origin.saturating_add(age))),
            );
            received.now = now();
            if deadline <= received.now {
                continue;
            }
            let signal = match self
                .device
                .decrypt_ring(&self.peer, &state.room.room, &event)
            {
                Ok(signal) => signal,
                Err(Error::Replay | Error::Unsupported) => continue,
                Err(Error::MissingSession) => {
                    // To-device delivery may trail the timeline. Keep only
                    // bounded ciphertext, with its original receipt time.
                    if !state
                        .pending
                        .iter()
                        .any(|(_, p)| p["event_id"] == event["event_id"])
                    {
                        if state.pending.len() >= 16 || event.to_string().len() > 16384 {
                            return Err(LIMIT);
                        }
                        state.pending.push((received, event));
                    }
                    continue;
                }
                Err(err) => return Err(message(err)),
            };
            if signal.user_id() != self.peer.user_id()
                || signal.device_id() != self.peer.device_id()
            {
                return Err(LOST);
            }
            let clear = json!({"event_id":signal.event_id(),"sender":signal.user_id(),
                "origin_server_ts":origin,"unsigned":{"age":age},
                "type":signal.event_type(),"content":signal.content()});
            state.room.signals.record(&clear, received)?;
            dirty = true;
        }
        Ok(dirty)
    }

    fn poll(&mut self, client: &Client<'_>, account: &Account, state: &mut Snapshot) -> Result<()> {
        let batch = state.sync(client, None, true)?;
        self.process(client, account, state, batch, None)
    }

    fn send(&mut self, client: &Client<'_>, room: &str, kind: &str, body: Value) -> Result<String> {
        foreground()?;
        let (key, timeline) = self
            .device
            .prepare_ring(&self.peer, room, kind, &body)
            .map_err(message)?;
        self.deliver(client, key)?;
        foreground()?;
        control::send_event(client, room, ENCRYPTED, &timeline)
    }

    pub(super) fn wait(
        &mut self,
        client: &Client<'_>,
        account: &Account,
        dir: &Directory,
        state: &mut Snapshot,
    ) -> Result<(Target, Peer)> {
        control::keyboard(|| {
            control::clear_input()?;
            pprintln!(
                "Waiting for protected Matrix calls in {}   [Q] Cancel",
                state.room.room
            );
            let call = loop {
                if let Some(call) = state
                    .room
                    .signals
                    .incoming(&state.room, &account.user, now())
                {
                    break call;
                }
                if control::key(150)? == Some(b'q') {
                    return Err("stopped waiting");
                }
                self.poll(client, account, state)?;
            };
            let (target, _) = dir.target(&state.room, account, now(), None)?;
            let binding = self.bind(&state.room, account, &target)?;
            control::clear_input()?;
            pprintln!("Incoming Matrix call from {}", call.caller);
            self.details(account, &state.room.room, &target)?;
            pprintln!("[A] Answer as viewer   [D] Decline   [Q] Cancel");
            loop {
                control::recheck(&call, account, &state.room)?;
                let choice = control::key(150)?;
                if choice == Some(b'q') {
                    return Err("stopped waiting");
                }
                if matches!(choice, Some(b'a' | b'd')) {
                    self.checked = 0;
                }
                self.poll(client, account, state)?;
                foreground()?;
                control::recheck(&call, account, &state.room)?;
                if dir.target(&state.room, account, now(), None)?.0 != target
                    || self.bind(&state.room, account, &target)? != binding
                {
                    return Err(LOST);
                }
                match choice {
                    Some(b'a') => return Ok((target, binding)),
                    Some(b'd') => {
                        let mut body = calls::decline(&call.event);
                        body["msc4354_sticky_key"] = json!(call.event);
                        self.send(client, &state.room.room, calls::DECLINE, body)?;
                        return Err("Declined Matrix call");
                    }
                    _ => {}
                }
            }
        })
    }

    pub(super) fn start(
        &mut self,
        client: &Client<'_>,
        account: &Account,
        dir: &Directory,
        state: &mut Snapshot,
    ) -> Result<Target> {
        let (peer, target) = dir.start(&state.room, account, now())?;
        self.details(account, &state.room.room, &target)?;
        device::confirm(&format!("Ring {peer} as a viewer?"))?;
        self.checked = 0;
        self.poll(client, account, state)?;
        let (current, service) = dir.start(&state.room, account, now())?;
        if current != peer || service != target {
            return Err(LOST);
        }
        if !self.device.has_session(&self.peer) {
            let user = self.peer.user_id();
            let id = self.peer.device_id();
            let doc = client.post(
                "/_matrix/client/v3/keys/claim",
                &json!({"one_time_keys":{user:{id:"signed_curve25519"}},"timeout":4000}),
            )?;
            self.device
                .establish(&self.peer, protection::claimed(&doc, user, id)?)
                .map_err(message)?;
        }
        Ok(target)
    }

    pub(super) fn ring(
        &mut self,
        call: &mut Membership<'_>,
        dir: &Directory,
        state: &mut Snapshot,
        keys: &mut Keys,
    ) -> Result<Peer> {
        call.renew()?;
        self.poll(call.client, call.account, state)?;
        control::keyboard(|| {
            if call
                .answer(dir, &state.room, self.peer.user_id())?
                .is_some()
            {
                return Err(CHANGED);
            }
            let own = state.room.members(now()).pop().ok_or(CHANGED)?;
            control::clear_input()?;
            let end = now() + calls::LIFETIME;
            let event = self.send(
                call.client,
                call.room,
                calls::NOTICE,
                calls::notification(&own.event_id, wall()),
            )?;
            pprintln!("Ringing {}   [Q] Cancel", self.peer.user_id());
            loop {
                if control::key(150)? == Some(b'q') {
                    return Err("call cancelled");
                }
                let batch = state.sync(call.client, None, true)?;
                foreground()?;
                if now() >= end {
                    return Err("No answer");
                }
                if let Some(target) = call.answer(dir, &state.room, self.peer.user_id())? {
                    // The first key can arrive with the answer itself.
                    let binding = self.bind(&state.room, call.account, &target)?;
                    self.checked = 0;
                    self.process(
                        call.client,
                        call.account,
                        state,
                        batch,
                        Some((&binding, keys)),
                    )?;
                    call.target = target;
                    return Ok(binding);
                }
                self.process(call.client, call.account, state, batch, None)?;
                if state
                    .room
                    .signals
                    .declined(&state.room, self.peer.user_id(), &event, now())
                {
                    return Err("Call declined");
                }
                call.renew()?;
            }
        })
    }
}
